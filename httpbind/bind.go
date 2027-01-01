// Package httpbind implements a wireguard-go conn.Bind that carries WireGuard
// datagrams over HTTP, in one of two modes:
//
//   - h3: a WebTransport session over HTTP/3. Datagrams travel in unreliable
//     QUIC DATAGRAM frames, so TCP inside the tunnel behaves as over UDP.
//   - h2: a WebSocket. It needs only TCP, at the price of TCP-over-TCP behaviour
//     when packets are lost. Like browsers, it uses an HTTP/2 stream (RFC 8441) if
//     the server or proxy it reaches announces support, and otherwise an HTTP/1.1
//     Upgrade (RFC 6455), which is what nginx and most CDNs can forward.
//
// An https:// endpoint uses h3 and falls back to h2 when h3 is slow or blocked;
// while on h2 it keeps probing h3 and moves over once that works. h3:// and h2://
// endpoints force a mode. wss:// skips the HTTP/2 attempt.
//
// An endpoint can list several URLs of one server. The client is connected to all of
// them, and uses the one that answers fastest, see entrance. Each URL can have the
// host to connect to before it, see ParseEntrance.
//
// Five properties shape the code:
//
//   - Send never blocks on the network. Each endpoint has bounded queues that
//     absorb bursts but drop packets while they stay long, so that TCP inside
//     the tunnel gets a loss signal instead of ever-growing delay. Connections
//     inside the tunnel take turns, see fairQueue. WireGuard's handshakes and
//     keepalives have a queue of their own, which goes first.
//   - A broken connection is not a broken tunnel. The WireGuard session outlives
//     the HTTP connection; the client redials by itself, and the server learns the
//     new path through normal WireGuard roaming when the client next sends. A
//     client should send at once, see Options.Connected.
//   - Several connections can share the load, see lane. A packet lost on one of
//     them does not hold up what travels on the others.
//   - A client can look for a faster path through the network, see findPath.
//   - Switching modes is the same thing as reconnecting, so it is seamless.
package httpbind

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/K4NAgod/wsguard/internal/config"
	"golang.zx2c4.com/wireguard/conn"
)

const (
	maxDatagram   = 65535
	smallDatagram = 2048 // holds a WireGuard packet at any usual MTU
	batchSize     = 128

	// A batch of queued datagrams that is handed to a link at once ends when it
	// has this many, or when another full one might not fit in a TLS record.
	sendBatch      = 128
	sendBatchBytes = 16<<10 - (MTU + 32) - 2*sendBatch - 64
	maxBatch       = sendBatchBytes + maxDatagram + 2*sendBatch // with the length of each

	controlQueueLen = 64
	maxConnections  = 8

	writeTimeout = 10 * time.Second
	dialTimeout  = 10 * time.Second
	minBackoff   = 250 * time.Millisecond
	maxBackoff   = 15 * time.Second

	// retireDelay is how long a replaced connection keeps receiving. The server
	// moves to the new one when the client next sends, which WireGuard's passive
	// keepalive guarantees within 10 seconds of receiving data.
	retireDelay = 15 * time.Second

	// MTU is the recommended tunnel MTU. Its full packets fit an h3 datagram once
	// QUIC has found that the path carries 1500 bytes. With a smaller one, routers
	// drop large UDP packets that must not be fragmented, and few games adapt to
	// that: Steam's network library sends up to 1328 bytes with headers.
	MTU = 1360

	// MaxMTU is the largest tunnel MTU that h3 can carry at all, in two datagrams.
	MaxMTU = 2500

	defaultQueueLen      = 4096
	defaultFallbackDelay = time.Second
	defaultProbeInterval = 2 * time.Minute
)

// Options configures a Bind. The zero value is usable.
type Options struct {
	// Token, if set, is sent by clients and required by servers as a bearer token.
	Token string
	// TLSConfig is used by clients.
	TLSConfig *tls.Config
	// QueueLen is the most packets that a per-endpoint send queue holds. How long
	// they wait is limited separately, see codel.
	QueueLen int
	// FallbackDelay is how long an https:// endpoint waits for h3 before also
	// trying h2.
	FallbackDelay time.Duration
	// ProbeInterval is how often h3 is retried while on h2, and how often a faster
	// path is looked for, or the delays of several entrances are compared.
	ProbeInterval time.Duration
	// Connections is how many connections a client uses at once for an h2:// or
	// wss:// endpoint, at most 8, if the server supports it. The default is 1, which
	// is closest to plain WireGuard. Each entrance has that many. See lane.
	Connections int
	// PerformanceProfile selects the WebSocket send policy. The default
	// ("standard" or "") keeps the usual batching. "efficient" copies less on
	// an HTTP/1.1 server. "smooth" also sends shorter batches when a flow has
	// more than a round's worth.
	PerformanceProfile string
	// BulkMbps is an optional pacing target per WebSocket, in Mbit/s, for
	// backlogged flows in the smooth profile. Zero leaves the rate alone.
	BulkMbps int
	// TryPaths is how many more connections, from 9 to 32, a client opens for a
	// moment in each ProbeInterval, to find a faster path for an h2:// or wss://
	// endpoint. That is the total: all connections in use, of all entrances, take
	// turns. They are spread over all addresses that the server's name has. The
	// default is 0, which keeps the paths of the first connections. See findPath.
	TryPaths int
	// Redundant makes a client with several entrances send what needs little
	// bandwidth over all of them, and the server answer likewise. See group.
	Redundant bool
	// Logf receives connection state changes.
	Logf func(format string, args ...any)
	// Connected is called on clients after every connection to an endpoint, named
	// as it was configured. The server cannot reach the client before it has
	// received a WireGuard message on that connection, so this should send one: a
	// handshake, as the server may have restarted and lost the session, or any
	// message if moved is set, which means that a working connection was replaced.
	Connected func(endpoint string, moved bool)

	// Resolve, DialTCP and ListenUDP replace the operating system's name lookup and
	// sockets on clients. ListenUDP returns a socket for reaching server.
	Resolve   func(ctx context.Context, host string) ([]netip.Addr, error)
	DialTCP   DialFunc
	ListenUDP func(server netip.Addr) (net.PacketConn, error)
}

// Bind implements conn.Bind for both roles, and http.Handler for the server role.
type Bind struct {
	opts Options

	mu      sync.Mutex
	gen     *generation          // nil while closed
	clients map[string]*entrance // server side: those with several connections, by ID
	groups  map[string]*group    // server side: those with Options.Redundant, by ID
}

// generation is the state between one Open and the matching Close. WireGuard
// reopens its Bind whenever the device goes down and up.
type generation struct {
	ctx    context.Context
	cancel context.CancelFunc
	recv   chan datagram
}

type datagram struct {
	buf *[]byte
	n   int
	ep  *endpoint // set on received datagrams
	at  time.Time // set on queued datagrams: when they were queued
}

func (d datagram) bytes() []byte { return (*d.buf)[:d.n] }

func (d datagram) free() {
	if len(*d.buf) == maxDatagram {
		bufPool.Put(d.buf)
	} else {
		smallBufPool.Put(d.buf)
	}
}

// copyDatagram copies p into a buffer not much larger than needed, since a long
// queue may hold it.
func copyDatagram(p []byte) datagram {
	pool := &bufPool
	if len(p) <= smallDatagram {
		pool = &smallBufPool
	}
	buf := pool.Get().(*[]byte)
	return datagram{buf: buf, n: copy(*buf, p)}
}

// link is one established connection carrying datagrams.
type link interface {
	mode() mode
	// send sends datagrams in order. It may block. Any error means the link is dead.
	send(batch []datagram) error
	recv() (datagram, error)
	ping(ctx context.Context) error // client side: waits for the server's answer
	// close ends the link, and with it a send or recv in progress. When it returns,
	// the link does not use what is below it anymore.
	close()
}

// DialFunc is the type of net.Dialer.DialContext.
type DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

var (
	_ conn.Bind     = (*Bind)(nil)
	_ http.Handler  = (*Bind)(nil)
	_ conn.Endpoint = (*endpoint)(nil)

	bufPool      = sync.Pool{New: func() any { b := make([]byte, maxDatagram); return &b }}
	smallBufPool = sync.Pool{New: func() any { b := make([]byte, smallDatagram); return &b }}
)

// New returns a closed Bind; wireguard-go opens it when the device comes up.
func New(opts Options) *Bind {
	if opts.QueueLen <= 0 {
		opts.QueueLen = defaultQueueLen
	}
	if opts.FallbackDelay <= 0 {
		opts.FallbackDelay = defaultFallbackDelay
	}
	if opts.ProbeInterval <= 0 {
		opts.ProbeInterval = defaultProbeInterval
	}
	opts.Connections = min(max(opts.Connections, 1), maxConnections)
	if opts.TryPaths > 0 {
		opts.TryPaths = min(max(opts.TryPaths, minTryPaths), maxTryPaths)
	}
	if opts.Logf == nil {
		opts.Logf = func(string, ...any) {}
	}
	if opts.DialTCP == nil {
		opts.DialTCP = new(net.Dialer).DialContext
	}
	opts.DialTCP = dialTarget(opts.DialTCP)
	if opts.Resolve == nil {
		opts.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if opts.ListenUDP == nil {
		opts.ListenUDP = func(netip.Addr) (net.PacketConn, error) { return net.ListenUDP("udp", nil) }
	}
	return &Bind{opts: opts, clients: map[string]*entrance{}, groups: map[string]*group{}}
}

// Open implements conn.Bind. There is no port to listen on, so port is echoed.
func (b *Bind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if err := config.CheckPerformance(b.opts.PerformanceProfile, b.opts.BulkMbps); err != nil {
		return nil, 0, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.gen != nil {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	g := &generation{recv: make(chan datagram, batchSize)}
	g.ctx, g.cancel = context.WithCancel(context.Background())
	b.gen = g
	return []conn.ReceiveFunc{g.receive}, port, nil
}

// Close implements conn.Bind. It drops every connection.
func (b *Bind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.gen != nil {
		b.gen.cancel()
		b.gen = nil
	}
	return nil
}

func (b *Bind) SetMark(uint32) error { return nil }
func (b *Bind) BatchSize() int       { return batchSize }

func (b *Bind) current() *generation {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.gen
}

// ParseEntrance parses a part of an endpoint: a URL, which can have the host to connect
// to before it, as in "192.0.2.1@wss://example.com/path". That is a name or an IP
// address. The URL's host is the default. It still is the name in the TLS handshake and
// in the request if they differ. So the client can choose by which address it reaches a
// CDN, for example.
func ParseEntrance(s string) (u *url.URL, host string, err error) {
	s = strings.TrimSpace(s)
	host, rest, other := strings.Cut(s, "@")
	if other = other && !strings.Contains(host, "/"); other { // else the @ is in the URL
		s = rest
	}
	if u, err = url.Parse(s); err != nil {
		return nil, "", err
	}
	if _, ok := schemes[u.Scheme]; !ok || u.Hostname() == "" || strings.Contains(s, " ") {
		return nil, "", errors.New("httpbind: endpoint must be an https, h3, h2 or wss URL without spaces, or host@URL")
	}
	if !other {
		return u, u.Hostname(), nil
	}
	if _, err := netip.ParseAddr(host); host == "" || err != nil && strings.ContainsAny(host, " \t:[]") {
		return nil, "", fmt.Errorf("httpbind: %q before the @ is not a host name or IP address", host)
	}
	return u, host, nil
}

// ParseEndpoint implements conn.Bind. s has one or more entrances, separated by commas.
func (b *Bind) ParseEndpoint(s string) (conn.Endpoint, error) {
	e := &endpoint{name: s, joined: make(chan struct{}, 1), search: make(chan struct{}, 1)}
	for _, s := range strings.Split(s, ",") {
		u, host, err := ParseEntrance(s)
		if err != nil {
			return nil, err
		}
		n := &entrance{endpoint: e, label: strings.TrimSpace(s), url: u, host: host, mode: schemes[u.Scheme]}
		u.Scheme, u.Path = "https", cmp.Or(u.Path, "/")
		e.entrances = append(e.entrances, n)
	}
	e.active = e.entrances[0]
	if b.opts.Redundant && len(e.entrances) > 1 {
		e.group = &group{}
		client := rand.Text()
		for i, n := range e.entrances {
			n.redundantID = fmt.Sprintf("%s.%d", client, i)
		}
	}
	return e, nil
}

// Send implements conn.Bind. It copies and queues, dropping when the queue is full. As
// with UDP, what is for a client that went away is lost without an error.
func (b *Bind) Send(bufs [][]byte, cep conn.Endpoint) error {
	ep, ok := cep.(*endpoint)
	if !ok {
		return conn.ErrWrongEndpointType
	}
	g := b.current()
	if g == nil {
		return net.ErrClosed
	}
	if ep.entrances != nil {
		ep.ensureClient(b, g)
	}
	lanes, others := ep.current(), ep.others()
	if len(lanes) == 0 && len(others) > 0 {
		lanes, others = others[0], others[1:]
	}
	if len(lanes) == 0 {
		return nil // it has to reconnect to us
	}
	now := time.Now()
	for _, p := range bufs {
		ep.traffic.Add(int64(len(p)))
		queue(lanes, p, now)
		if len(others) > 0 && !isControl(p) && ep.group.mayCopy(p, len(others), now) {
			for _, o := range others {
				queue(o, p, now)
			}
		}
	}
	return nil
}

func (g *generation) receive(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	take := func(i int, d datagram) {
		sizes[i] = copy(packets[i], d.bytes())
		eps[i] = d.ep
		d.free()
	}
	select {
	case <-g.ctx.Done():
		return 0, net.ErrClosed
	case d := <-g.recv:
		take(0, d)
	}
	n := 1
	for n < len(packets) {
		select {
		case d := <-g.recv:
			take(n, d)
			n++
		default:
			return n, nil
		}
	}
	return n, nil
}

// readLoop delivers datagrams to g until the link fails or ctx is done, then closes
// the link. Blocking on a full g.recv is intended: h2 turns it into backpressure, and
// h3 drops in quic-go's bounded receive queue.
func readLoop(ctx context.Context, l link, g *generation, ep *endpoint) {
	defer l.close()
	for {
		d, err := l.recv()
		if err != nil || !g.deliver(ctx, d, ep) {
			return
		}
	}
}

func (g *generation) deliver(ctx context.Context, d datagram, ep *endpoint) bool {
	ep.traffic.Add(int64(d.n))
	d.ep = ep
	if ep.group != nil && ep.entrances == nil {
		d.ep = ep.group.received(ep, d.bytes(), time.Now())
	}
	select {
	case g.recv <- d:
		return true
	case <-ctx.Done():
		d.free()
		return false
	}
}
