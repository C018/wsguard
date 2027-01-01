package httpbind

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// A WebTransport session is an extended CONNECT stream; its datagrams are that
// stream's HTTP Datagrams (RFC 9297). WireGuard needs nothing else, so this uses
// quic-go's HTTP/3 directly and does not support WebTransport streams.

// HTTP/3 settings by which the WebTransport drafts in use announce support.
var webTransportSettings = map[uint64]uint64{
	0x2b603742: 1, // SETTINGS_ENABLE_WEBTRANSPORT, draft-02
	0xc671706a: 1, // SETTINGS_WEBTRANSPORT_MAX_SESSIONS, draft-07
}

func supportsWebTransport(s *http3.Settings) bool {
	for id := range webTransportSettings {
		if s.Other[id] > 0 {
			return s.EnableExtendedConnect && s.EnableDatagrams
		}
	}
	return false
}

func quicConfig() *quic.Config {
	return &quic.Config{
		EnableDatagrams: true,
		// The handshake pads to this size, so on a path that cannot carry it the
		// handshake fails and the client falls back to h2.
		InitialPacketSize:    1350,
		HandshakeIdleTimeout: 5 * time.Second,
		KeepAlivePeriod:      5 * time.Second,
		MaxIdleTimeout:       15 * time.Second, // time to notice that UDP got blocked
	}
}

func isWebTransport(r *http.Request) bool {
	return r.Proto == "webtransport" || r.Proto == "webtransport-h3"
}

type h3Stream interface {
	io.Reader
	SendDatagram([]byte) error
	ReceiveDatagram(context.Context) ([]byte, error)
}

type wtLink struct {
	str     h3Stream
	ctx     context.Context // done when the session has ended
	cancel  context.CancelFunc
	closing func()
	head    func(context.Context) error // client side: makes a request

	sent    uint32           // used by send only: number of the last message in parts
	out     []byte           // used by send only
	pending [maxPending]part // used by recv only: parts that wait for the other
}

func newWTLink(str h3Stream, dispose func()) *wtLink {
	l := &wtLink{str: str}
	l.ctx, l.cancel = context.WithCancel(context.Background())
	l.closing = sync.OnceFunc(func() { l.cancel(); dispose() })
	go func() {
		// The stream carries only capsules, none of which matter here. Its end is
		// the end of the session.
		io.Copy(io.Discard, str)
		l.cancel()
	}()
	return l
}

func (l *wtLink) mode() mode { return modeH3 }
func (l *wtLink) close()     { l.closing() }

// ping makes a request that the server refuses, since WebTransport has no pings, and
// QUIC's own measurement contains the time by which acknowledgments are delayed.
func (l *wtLink) ping(ctx context.Context) error { return l.head(ctx) }

// A message that does not fit a datagram is sent as two parts. That happens until
// path MTU discovery is done, and on paths with a small MTU. A part begins with a
// byte that no WireGuard message begins with, so versions that do not know parts
// drop them, and the number of the message.
const (
	firstPart    = 0xf0
	secondPart   = 0xf1
	partHeader   = 5
	maxPending   = 64
	maxStreamLen = 8 // of the stream number that HTTP/3 puts before each datagram
)

type part struct {
	kind   byte
	number uint32
	data   []byte
}

func (l *wtLink) send(batch []datagram) error {
	for _, d := range batch {
		if l.ctx.Err() != nil {
			return net.ErrClosed
		}
		err := l.str.SendDatagram(d.bytes())
		if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
			err = l.sendParts(d.bytes(), int(tooLarge.MaxDatagramPayloadSize)-maxStreamLen-partHeader)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (l *wtLink) sendParts(p []byte, size int) error {
	if size <= 0 || len(p) > 2*size {
		return nil // lost, as above any path MTU
	}
	size = min(size, len(p))
	l.sent++
	for i, data := range [][]byte{p[:size], p[size:]} {
		l.out = binary.BigEndian.AppendUint32(append(l.out[:0], firstPart+byte(i)), l.sent)
		l.out = append(l.out, data...)
		err := l.str.SendDatagram(l.out)
		if _, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok { // the path MTU has just shrunk
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (l *wtLink) recv() (datagram, error) {
	for {
		p, err := l.str.ReceiveDatagram(l.ctx)
		if err != nil {
			return datagram{}, err
		}
		if p = l.join(p); p != nil {
			return copyDatagram(p), nil
		}
	}
}

// join returns p, or if p is a part, the whole message once it has both.
func (l *wtLink) join(p []byte) []byte {
	if len(p) < partHeader || p[0] != firstPart && p[0] != secondPart {
		return p
	}
	b := part{p[0], binary.BigEndian.Uint32(p[1:]), p[partHeader:]}
	slot := &l.pending[b.number%maxPending]
	a := *slot
	if a.kind == 0 || a.number != b.number || a.kind == b.kind {
		*slot = b
		return nil
	}
	*slot = part{}
	if a.kind == secondPart {
		a, b = b, a
	}
	return slices.Concat(a.data, b.data)
}

func (b *Bind) dialH3(ctx context.Context, e *lane) (_ link, err error) {
	port, err := net.DefaultResolver.LookupPort(ctx, "udp", e.port())
	if err != nil {
		return nil, err
	}
	addrs, err := b.opts.Resolve(ctx, e.host)
	if err != nil {
		return nil, err
	}
	// Like package net, prefer IPv4 where only one address is tried.
	server := addrs[max(0, slices.IndexFunc(addrs, func(a netip.Addr) bool { return a.Unmap().Is4() }))].Unmap()
	pc, err := b.opts.ListenUDP(server)
	if err != nil {
		return nil, err
	}
	qt := &quic.Transport{Conn: pc}
	dispose := func() { qt.Close(); pc.Close() }
	defer func() {
		if err != nil {
			dispose()
		}
	}()
	cfg := quicConfig()
	if p := e.pinging(); p == fastPings {
		cfg.KeepAlivePeriod, cfg.MaxIdleTimeout = p.interval, p.timeout
	}
	qc, err := qt.Dial(ctx, net.UDPAddrFromAddrPort(netip.AddrPortFrom(server, uint16(port))), b.clientTLS(e.url, http3.NextProtoH3), cfg)
	if err != nil {
		return nil, err
	}
	tr := &http3.Transport{EnableDatagrams: true, AdditionalSettings: webTransportSettings}
	cc := tr.NewClientConn(qc)
	select {
	case <-cc.ReceivedSettings():
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if !supportsWebTransport(cc.Settings()) {
		return nil, errors.New("server or proxy does not support WebTransport") // CDNs, typically
	}
	str, err := cc.OpenRequestStream(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { str.CancelRead(0); str.CancelWrite(0) })
	req := &http.Request{
		Method: http.MethodConnect, Proto: "webtransport", URL: e.url, Host: e.url.Host, Header: b.requestHeader(e),
	}
	if err := str.SendRequestHeader(req); err != nil {
		return nil, err
	}
	resp, err := str.ReadResponse()
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server refused WebTransport: %s", resp.Status)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	l := newWTLink(str, func() {
		cc.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
		dispose()
	})
	l.head = func(ctx context.Context) error {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, e.url.String(), nil)
		if err != nil {
			return err
		}
		resp, err := cc.RoundTrip(req)
		if err != nil {
			return err
		}
		return resp.Body.Close()
	}
	return l, nil
}

func acceptH3(w http.ResponseWriter, r *http.Request) (link, error) {
	streamer, ok := w.(http3.HTTPStreamer)
	if !ok {
		http.Error(w, "HTTP/3 stream unavailable", http.StatusInternalServerError)
		return nil, errors.New("httpbind: the handler must be served by http3.Server without wrapping the ResponseWriter")
	}
	w.Header().Set("Sec-Webtransport-Http3-Draft", "draft02")
	w.WriteHeader(http.StatusOK)
	if err := http.NewResponseController(w).Flush(); err != nil {
		return nil, err
	}
	str := streamer.HTTPStream()
	return newWTLink(str, func() {
		str.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
		str.Close()
	}), nil
}
