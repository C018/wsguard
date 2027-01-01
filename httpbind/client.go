package httpbind

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

type mode int

const (
	modeAuto mode = iota // h3, falling back to h2
	modeH3               // WebTransport over HTTP/3
	modeH2               // WebSocket over HTTP/2, or HTTP/1.1 where that is unavailable
	modeH1               // WebSocket over HTTP/1.1
)

var schemes = map[string]mode{"https": modeAuto, "h3": modeH3, "h2": modeH2, "wss": modeH1}

func (m mode) String() string { return [...]string{"auto", "h3", "h2", "http/1.1"}[m] }

// session is a link in use by a client's lane.
type session struct {
	link
	addr   netip.Addr // of the server, if findPath made this
	ctx    context.Context
	cancel context.CancelFunc
}

func (e *lane) start(g *generation, l link) *session {
	s := &session{link: l}
	s.ctx, s.cancel = context.WithCancel(g.ctx)
	context.AfterFunc(s.ctx, l.close)
	go func() {
		defer s.cancel()
		readLoop(s.ctx, l, g, e.endpoint)
	}()
	if l.mode() != modeH3 { // QUIC does this by itself
		go s.keepAlive(e.pinging())
	}
	return s
}

// pinging is how a client finds out that a connection is dead.
type pinging struct{ interval, timeout time.Duration }

var (
	// slowPings are below the 60s and 100s idle limits common in proxies.
	slowPings = pinging{25 * time.Second, writeTimeout}
	// fastPings are for a client that has another entrance to turn to.
	fastPings = pinging{time.Second, 3 * time.Second}
)

func (e *endpoint) pinging() pinging {
	if len(e.entrances) > 1 {
		return fastPings
	}
	return slowPings
}

// keepAlive detects dead paths and keeps idle connections open through proxies.
func (s *session) keepAlive(p pinging) {
	defer s.cancel()
	t := time.NewTicker(p.interval)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		ctx, cancel := context.WithTimeout(s.ctx, p.timeout)
		err := s.ping(ctx)
		cancel()
		if err != nil {
			return
		}
	}
}

// runClient keeps e connected and writes queued datagrams, until g is closed. It
// starts when there is first something to send. From then on it redials at once
// when a connection is lost, since the server cannot reach this side otherwise.
func (e *lane) runClient(b *Bind, g *generation) {
	h3Down := false // the last h3 attempt failed; do not wait for the next
	failed := false
	backoff := time.Duration(0)
	for g.ctx.Err() == nil {
		// Return to where it was fastest, but do not insist if that fails.
		l, pending, err := b.connect(withTarget(g.ctx, &target{e.best}), e, h3Down)
		if err != nil {
			e.best = netip.Addr{}
		} else {
			b.opts.Logf("%s: connected via %s", e.label, l.mode())
			failed = false
			start := time.Now()
			if !e.first {
				e.attach(e)
			}
			h3Down = e.runSession(b, g, l, pending)
			if !e.first {
				e.detach(e)
			}
			if time.Since(start) >= maxBackoff {
				backoff = 0
				continue
			}
		}
		backoff = min(max(backoff*2, minBackoff), maxBackoff)
		// Once is enough while another entrance works.
		if err != nil && g.ctx.Err() == nil && !(failed && e.standby()) {
			b.opts.Logf("%s: %v; retrying in %v", e.label, err, backoff)
			failed = true
		}
		select {
		case <-g.ctx.Done():
		case <-time.After(backoff):
		}
		e.clearControl()
		e.data.clear()
	}
}

// runSession uses l, and whatever better link is found to replace it, until the
// connection is lost. It reports whether h3 was unavailable at the end.
func (e *lane) runSession(b *Bind, g *generation, l link, pending *attempt) (h3Down bool) {
	cur := e.start(g, l)
	defer func() { cur.cancel() }()
	better := b.findPath(g, e, cur)
	if e.mode == modeAuto && l.mode() != modeH3 {
		h3Down = true
		better = b.probeH3(g, e, cur, pending)
	}
	// This comes before use, which sends what is queued.
	if e.standby() {
		// The server would answer here to what is left from before.
		e.clearControl()
		e.data.clear()
	} else if e.first && b.opts.Connected != nil {
		// A handshake from before would make the server ignore the new one, as
		// WireGuard limits how fast they may follow each other.
		e.clearControl()
	}
	if e.first {
		defer b.setSession(g, e.entrance, nil)
	}
	for {
		s := e.use(b, g, cur, better)
		if s == nil {
			return h3Down
		}
		if s.mode() != cur.mode() {
			b.opts.Logf("%s: moved from %s to %s", e.label, cur.mode(), s.mode())
		}
		time.AfterFunc(retireDelay, cur.cancel)
		cur, better, h3Down = s, b.findPath(g, e, s), false
		e.best = s.addr
	}
}

// use sends over s until that fails or there is a better session, which it returns.
func (e *lane) use(b *Bind, g *generation, s *session, better <-chan *session) *session {
	w := e.writer(b.opts, s)
	defer w.stop()
	if e.id != "" { // tells the server to use s for this lane; otherwise WireGuard does
		if w.sendQueued(copyDatagram(nil)) != nil {
			return nil
		}
	}
	if e.first {
		b.setSession(g, e.entrance, s)
	}
	return w.run(s.ctx, better)
}

type dialResult struct {
	link
	err error
}

// attempt is a dial in progress. Canceling it also disposes of a link that
// nobody received.
type attempt struct {
	result chan dialResult
	cancel context.CancelFunc
}

func (b *Bind) attempt(ctx context.Context, e *lane, m mode) *attempt {
	ctx, cancel := context.WithCancel(ctx)
	a := &attempt{result: make(chan dialResult), cancel: cancel}
	go func() {
		dctx, dcancel := context.WithTimeout(ctx, dialTimeout)
		defer dcancel()
		var r dialResult
		if r.link, r.err = b.dial(dctx, e, m); r.err != nil {
			r.err = fmt.Errorf("%s: %w", m, r.err)
		}
		select {
		case a.result <- r:
		case <-ctx.Done():
			if r.err == nil {
				r.link.close()
			}
		}
	}()
	return a
}

func (b *Bind) dial(ctx context.Context, e *lane, m mode) (link, error) {
	switch m {
	case modeH3:
		return b.dialH3(ctx, e)
	case modeH2:
		return b.dialWebSocket(ctx, e)
	default:
		return b.dialH1(ctx, e)
	}
}

func (b *Bind) requestHeader(e *lane) http.Header {
	h := http.Header{}
	if e.redundantID != "" {
		h.Set(redundantHeader, e.redundantID)
	}
	if b.opts.Token != "" {
		h.Set("Authorization", "Bearer "+b.opts.Token)
	}
	return h
}

func (b *Bind) clientTLS(u *url.URL, alpn ...string) *tls.Config {
	cfg := b.opts.TLSConfig.Clone()
	if cfg == nil {
		cfg = &tls.Config{}
	}
	if cfg.ServerName == "" {
		cfg.ServerName = u.Hostname()
	}
	cfg.NextProtos = alpn
	return cfg
}

// connect establishes a link. In auto mode it gives h3 a head start and takes the
// first of h3 and h2 to succeed; if that is h2 while h3 is still being tried, the
// h3 attempt is returned too.
func (b *Bind) connect(ctx context.Context, e *lane, h3Down bool) (link, *attempt, error) {
	if e.mode != modeAuto {
		ctx, cancel := context.WithTimeout(ctx, dialTimeout)
		defer cancel()
		l, err := b.dial(ctx, e, e.mode)
		return l, nil, err
	}

	delay := b.opts.FallbackDelay
	if h3Down {
		delay = 0
	}
	timer := time.NewTimer(delay) // until h2 starts
	defer timer.Stop()

	// Each attempt has one result, and h2 none before it starts.
	h3, h2 := b.attempt(ctx, e, modeH3), &attempt{cancel: func() {}}
	var h3Err, h2Err error
	for h3Err == nil || h2Err == nil {
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()
		case <-timer.C:
			h2 = b.attempt(ctx, e, modeH2)
		case r := <-h3.result:
			h3.cancel()
			if r.err == nil {
				h2.cancel()
				return r.link, nil, nil
			}
			h3Err = r.err
			if timer.Stop() {
				timer.Reset(0)
			}
		case r := <-h2.result:
			h2.cancel()
			if r.err != nil {
				h2Err = r.err
				continue
			}
			if h3Err == nil {
				return r.link, h3, nil
			}
			b.opts.Logf("%s: %v", e.name, h3Err)
			return r.link, nil, nil
		}
	}
	return nil, nil, errors.Join(h3Err, h2Err)
}

// probeH3 tries h3 until it works or cur, the h2 session, has ended. pending is an
// attempt already under way, or nil.
func (b *Bind) probeH3(g *generation, e *lane, cur *session, pending *attempt) <-chan *session {
	out := make(chan *session)
	ctx := cur.ctx
	go func() {
		for a := pending; ; a = nil {
			if a == nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(b.opts.ProbeInterval):
				}
				a = b.attempt(ctx, e, modeH3)
			}
			var r dialResult
			select {
			case <-ctx.Done():
			case r = <-a.result:
			}
			a.cancel()
			if r.link == nil {
				continue
			}
			s := e.start(g, r.link)
			select {
			case out <- s:
			case <-ctx.Done():
				s.cancel()
			}
			return
		}
	}()
	return out
}
