package httpbind

import (
	"fmt"
	"strings"
	"time"
)

// settleTime is how long a client waits for more entrances before it compares them.
const settleTime = time.Second

// standby reports whether another entrance is in use.
func (e *entrance) standby() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.active != e && e.active.session != nil
}

// setSession says that e is connected by s now, or not at all if s is nil. If the
// entrance in use is not connected then, another one takes over: the one that was
// the fastest.
func (b *Bind) setSession(g *generation, e *entrance, s *session) {
	b.change(e.endpoint, func() {
		if e.gen != g || g.ctx.Err() != nil {
			return // the device is down
		}
		e.session = s
		if e.active.session != nil {
			return
		}
		for _, o := range e.entrances {
			if o.session != nil && (e.active.session == nil || o.delay < e.active.delay) {
				e.active = o
			}
		}
	})
	if s != nil {
		select {
		case e.joined <- struct{}{}:
		default:
		}
	}
}

// change calls f, which may change by which session data is sent, and then makes the
// server answer there too.
func (b *Bind) change(e *endpoint, f func()) {
	e.mu.Lock()
	before, session := e.active, e.active.session
	f()
	now := e.active
	moved, connected := session != nil, now.session != nil && now.session != session
	e.mu.Unlock()
	if now != before {
		b.opts.Logf("%s: in use now", now.label)
	}
	if connected && b.opts.Connected != nil {
		b.opts.Connected(e.name, moved)
	}
}

// compareEntrances puts the fastest entrance in use: soon after one has connected,
// and from time to time, since that can change.
func (b *Bind) compareEntrances(g *generation, e *endpoint) {
	news := false
	for {
		select {
		case <-g.ctx.Done():
			return
		case <-time.After(b.opts.ProbeInterval):
		case <-e.joined:
			news = true
			time.Sleep(settleTime)
			select {
			case <-e.joined:
			default:
			}
		}

		e.mu.Lock()
		entrances, sessions := []*entrance{e.active}, []*session{e.active.session}
		for _, o := range e.entrances {
			if o != e.active && o.session != nil {
				entrances, sessions = append(entrances, o), append(sessions, o.session)
			}
		}
		e.mu.Unlock()
		if len(sessions) == 1 || sessions[0] == nil {
			continue
		}
		e.probing.Lock()
		delays := e.compare(sessions)
		e.probing.Unlock()
		if delays == nil {
			continue
		}
		if news {
			var s []string
			for i, o := range entrances {
				s = append(s, fmt.Sprintf("%s %v", o.label, delays[i]))
			}
			b.opts.Logf("delays: %s", strings.Join(s, ", "))
			news = false
		}
		b.change(e, func() {
			for i, o := range entrances {
				o.delay = delays[i]
			}
			if best := entrances[fastest(delays)]; best.session != nil && e.gen == g {
				e.active = best
			}
		})
	}
}
