package httpbind

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"math"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

// endpoint is a peer's address: a server to connect to (client side), or a client
// that is connected (server side).
type endpoint struct {
	name      string         // client side: as configured
	entrances []*entrance    // client side
	addr      netip.AddrPort // server side
	group     *group         // only with Options.Redundant

	leaveGroup func() // server side

	mu     sync.Mutex
	active *entrance   // the one that data is sent to
	gen    *generation // client side: generation whose lanes run

	traffic atomic.Int64  // bytes in both directions
	joined  chan struct{} // client side: an entrance has a new connection
	search  chan struct{} // client side: full while no lane may look for paths
}

// entrance is one of the ways into a server, such as a CDN or its own address. A client
// is connected to all of them. It sends to one of them only, and the server answers
// where it last heard from the client, as always in WireGuard. A server's endpoint
// has a single entrance.
type entrance struct {
	*endpoint
	label string   // client side: for log messages
	url   *url.URL // with the scheme https
	host  string   // client side: what to connect to, see ParseEntrance
	mode  mode

	redundantID string // client side: only with Options.Redundant
	nextAddr    int    // client side: for comparePaths, one at a time

	// These are guarded by endpoint.mu.
	lanes   []*lane       // those in use; never changed in place
	session *session      // client side: that of the first lane, or nil if it has none
	delay   time.Duration // client side: when last compared
}

// lane is one of the HTTP connections of an entrance. Each works as if it were the
// only one, with queues of its own. The connections inside the tunnel are spread
// over the lanes by their hash, so each keeps its order, and waits for the
// retransmission of lost packets only on its lane.
//
// The client's first lane is always in use, the others while they are connected. The
// client tells the server an ID for itself and the lane, so that one that reconnects
// takes the place of the old one. That one stays open for a while, since what is on
// its way there would be lost.
type lane struct {
	*entrance
	label string     // client side: for log messages
	first bool       // client side
	best  netip.Addr // client side: of the server, on the fastest path, if known
	id    string     // "client.lane", or empty if there is only one
	sendQueues
	cancel context.CancelFunc // server side: closes the connection
}

// port is the one to connect to.
func (e *entrance) port() string { return cmp.Or(e.url.Port(), "443") }

func (e *entrance) hostPort() string { return net.JoinHostPort(e.host, e.port()) }

func (e *endpoint) current() []*lane {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.active.lanes
}

// attach puts l in use, in place of an older lane with the same ID, if any.
func (e *entrance) attach(l *lane) {
	e.mu.Lock()
	defer e.mu.Unlock()
	lanes := []*lane{l}
	for _, o := range e.lanes {
		if o.id != l.id {
			lanes = append(lanes, o)
		} else {
			time.AfterFunc(retireDelay, o.cancel)
		}
	}
	e.lanes = lanes
}

func (e *entrance) detach(l *lane) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lanes = slices.DeleteFunc(slices.Clone(e.lanes), func(o *lane) bool { return o == l })
}

func (e *endpoint) ClearSrc()           {}
func (e *endpoint) SrcToString() string { return "" }
func (e *endpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e *endpoint) DstIP() netip.Addr   { return e.addr.Addr() }

// DstToString tells which entrance is in use, for the interface to WireGuard's state.
func (e *endpoint) DstToString() string {
	if e.entrances == nil {
		return e.addr.String()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.active.label
}

func (e *endpoint) DstToBytes() []byte {
	if e.entrances != nil {
		return []byte(e.name)
	}
	b, _ := e.addr.MarshalBinary()
	return b
}

func (e *endpoint) ensureClient(b *Bind, g *generation) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.gen == g {
		return
	}
	e.gen, e.active = g, e.entrances[0]
	for _, n := range e.entrances {
		n.session, n.delay = nil, math.MaxInt64
		n.connect(b, g)
	}
	if len(e.entrances) > 1 {
		go b.compareEntrances(g, e)
	} else if b.opts.Redundant {
		b.opts.Logf("%s: ignoring Redundant, which needs several entrances", e.name)
	}
}

// connect starts the lanes of e.
func (e *entrance) connect(b *Bind, g *generation) {
	n := b.opts.Connections
	if (n > 1 || b.opts.TryPaths > 0) && e.mode != modeH2 && e.mode != modeH1 {
		b.opts.Logf("%s: ignoring Connections and TryPaths, which need h2:// or wss://", e.label)
		n = 1
	}
	if b.opts.efficient() && e.mode == modeH3 {
		b.opts.Logf("%s: ignoring PerformanceProfile, which applies only to WebSocket", e.label)
	}
	client := rand.Text()
	for i := range n {
		l := &lane{entrance: e, label: e.label, sendQueues: b.newQueues()}
		if n > 1 {
			l.id = fmt.Sprintf("%s.%d", client, i)
		}
		if i == 0 {
			l.first = true
			e.lanes = []*lane{l}
		} else {
			l.label = fmt.Sprintf("%s (%d)", e.label, i+1)
		}
		go l.runClient(b, g)
	}
}
