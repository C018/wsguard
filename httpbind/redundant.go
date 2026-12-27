package httpbind

import (
	"strings"
	"sync"
	"time"

	"github.com/K4NAgod/wsguard/internal/flow"
)

// With Options.Redundant, connections inside the tunnel that need little bandwidth,
// such as games and calls, use all entrances at the same time. Each message goes out
// on every entrance, and the first to arrive counts: WireGuard drops the others, just
// as it drops replayed ones. So a lost packet, or an entrance that fails, holds nothing
// up while another entrance works. All else uses one entrance only, as usual.
//
// The server has one endpoint for each entrance, as if they were different clients
// (see endpoint). An ID tells it which ones belong together, so that it does the same.
// WireGuard would answer where the last message arrived first. That can change with
// each one, which puts a download out of order. So one endpoint is the main one, and
// WireGuard sees only that.
const redundantHeader = "Wsguard-Redundant-Id" // "client.entrance"

const (
	copyWindow = 100 * time.Millisecond

	// A connection that sends more than this in a window, 4 Mbit/s, gets no copies
	// for some windows. A download would gain nothing, but take twice the bandwidth.
	// With copies of only some of its messages, it would arrive out of order.
	maxFlowBytes = 50 << 10
	largeWindows = 10

	// This is the most that all copies together may take, 10 Mbit/s.
	maxCopyBytes = 125 << 10

	// The server's main endpoint changes if it is silent for this long while messages
	// arrive elsewhere.
	maxSilence = time.Second
)

// group is what the endpoints of one client have in common.
type group struct {
	mu      sync.Mutex
	members map[string]*endpoint // server side: by entrance
	main    *endpoint            // server side
	silent  time.Time            // when a message first arrived elsewhere, or zero

	window int64 // the current one
	copied int   // bytes in it
	flows  [flowQueues]struct {
		window int64 // of its last message
		sent   int   // bytes in that
		large  int64 // no copies up to this window
	}
}

// mayCopy reports whether to send n copies of the message p.
func (g *group) mayCopy(p []byte, n int, now time.Time) bool {
	w := now.UnixNano() / int64(copyWindow)
	g.mu.Lock()
	defer g.mu.Unlock()
	f := &g.flows[flow.Of(p)%flowQueues]
	if f.window != w {
		f.window, f.sent = w, 0
	}
	if f.sent += len(p); f.sent > maxFlowBytes {
		f.large = w + largeWindows
	}
	if g.window != w {
		g.window, g.copied = w, 0
	}
	if w <= f.large || g.copied+n*len(p) > maxCopyBytes {
		return false
	}
	g.copied += n * len(p)
	return true
}

// received returns the endpoint to answer to when p has arrived at e. The client sends
// WireGuard's own messages on the entrance that it uses, and nowhere else.
func (g *group) received(e *endpoint, p []byte, now time.Time) *endpoint {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch {
	case e == g.main:
		g.silent = time.Time{}
	case len(p) == 0: // takes over a lane, also on standby
	case g.main == nil || isControl(p) || !g.silent.IsZero() && now.Sub(g.silent) > maxSilence:
		g.main, g.silent = e, time.Time{}
	case g.silent.IsZero():
		g.silent = now
	}
	if g.main == nil {
		return e
	}
	return g.main
}

// others returns the lanes of each other entrance that is connected, or nothing if
// they are only on standby.
func (e *endpoint) others() (all [][]*lane) {
	if e.group == nil {
		return nil
	}
	if e.entrances != nil {
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, o := range e.entrances {
			if o != e.active && o.session != nil {
				all = append(all, o.lanes)
			}
		}
		return all
	}
	e.group.mu.Lock()
	defer e.group.mu.Unlock()
	for _, o := range e.group.members {
		if lanes := o.current(); o != e && len(lanes) > 0 {
			all = append(all, lanes)
		}
	}
	return all
}

// joinGroup makes e the client's endpoint for one of its entrances, as id says, in
// place of an older one. To be called with b.mu held, like the returned function.
func (b *Bind) joinGroup(e *endpoint, id string) (leave func()) {
	client, entrance, ok := strings.Cut(id, ".")
	if !ok {
		return func() {}
	}
	g := b.groups[client]
	if g == nil {
		g = &group{members: map[string]*endpoint{}}
		b.groups[client] = g
	}
	e.group = g
	g.mu.Lock()
	defer g.mu.Unlock()
	g.members[entrance] = e
	return func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if g.members[entrance] == e {
			delete(g.members, entrance)
		}
		if g.main == e {
			g.main = nil
		}
		if len(g.members) == 0 {
			delete(b.groups, client)
		}
	}
}
