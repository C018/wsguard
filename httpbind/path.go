package httpbind

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// More than eight connections are tried for each one in use. With fewer, it would
	// be likely that none of them takes the best of several paths.
	minTryPaths = 9
	maxTryPaths = 32

	// A comparison takes this many samples, this far apart, which is about 4 s. It
	// is given up when three times as many do not suffice.
	pathSamples   = 20
	pathSampleGap = 100 * time.Millisecond

	// A sample does not count if the tunnel carried more than this meanwhile, about
	// 2 Mbit/s. The answers would wait behind the tunnel's own data, but only on the
	// connection in use, so that any other would seem faster.
	quietBytes = 64 << 10

	// A connection to one certain address of the server takes at most this long.
	// After that, it goes to any of them.
	targetTimeout = time.Second

	// Another path or entrance must be faster by a tenth, and by this much, to be
	// worth moving.
	minGain = 2 * time.Millisecond
)

// findPath yields a session to replace cur if it finds one on a faster path.
//
// Routers often have several paths to a destination that they take for equal (ECMP),
// and choose one by a hash of the addresses and ports. A connection stays on its
// path, but the next one has another source port and may take another path. That can
// be much better if one of them is full or takes a detour. So findPath opens many
// connections, compares how fast they and cur answer, and closes all but the best.
// It repeats this since paths change. If the server's name has several addresses,
// the connections are spread over them, as their paths can differ too.
//
// The lanes of all entrances take turns, one in each ProbeInterval, so that more of
// them do not open more connections. Those who wait to send to a channel are served
// in the order in which they came.
func (b *Bind) findPath(g *generation, e *lane, cur *session) <-chan *session {
	if _, ok := cur.link.(*wsLink); !ok || b.opts.TryPaths == 0 || e.mode == modeAuto {
		return nil
	}
	out := make(chan *session)
	go func() {
		for first := true; ; {
			select {
			case <-cur.ctx.Done():
				return
			case e.search <- struct{}{}:
			}
			best, delays := b.comparePaths(g, e, cur)
			time.AfterFunc(b.opts.ProbeInterval, func() { <-e.search })
			switch {
			case best != cur:
				b.opts.Logf("%s: moving to a faster path: %v instead of %v, via %s", e.label, slices.Min(delays), delays[0], best.addr)
				select {
				case out <- best:
				case <-cur.ctx.Done():
					best.cancel()
				}
				return
			case first && len(delays) > 1:
				b.opts.Logf("%s: keeping the path: %v, others %v", e.label, delays[0], delays[1:])
				first = false
			}
		}
	}()
	return out
}

// comparePaths returns the session to use from now on, which can be cur, and how
// fast cur and the others answered, or nil if it cannot tell.
func (b *Bind) comparePaths(g *generation, e *lane, cur *session) (best *session, delays []time.Duration) {
	found := make(chan *session, b.opts.TryPaths)
	ctx, cancel := context.WithTimeout(cur.ctx, dialTimeout)
	defer cancel()
	addrs := b.addresses(ctx, e.url.Hostname())
	var wg sync.WaitGroup
	for range b.opts.TryPaths {
		t := &target{}
		if len(addrs) > 1 {
			t.addr = addrs[e.nextAddr%len(addrs)]
			e.nextAddr++ // goes on in the next round, so that each has its turn
		}
		wg.Go(func() {
			if l, err := b.dial(withTarget(ctx, t), e, e.mode); err == nil {
				s := e.start(g, l)
				s.addr = t.addr
				found <- s
			}
		})
	}
	wg.Wait()
	close(found)
	all := []*session{cur}
	for s := range found {
		all = append(all, s)
	}
	best = cur
	defer func() {
		for _, s := range all[1:] {
			if s != best {
				s.cancel()
			}
		}
	}()

	delays = e.compare(all)
	if delays != nil {
		best = all[fastest(delays)]
	}
	return best, delays
}

// addresses returns all addresses of a host, always in the same order.
func (b *Bind) addresses(ctx context.Context, host string) []netip.Addr {
	found, _ := b.opts.Resolve(ctx, host)
	addrs := make([]netip.Addr, len(found))
	for i, a := range found {
		addrs[i] = a.Unmap()
	}
	slices.SortFunc(addrs, netip.Addr.Compare)
	return slices.Compact(addrs)
}

// target is the address of the server that a TCP connection should use, or none if
// it does not matter. Once connected, it is the one that is in use, which is another
// if that did not answer.
type target struct{ addr netip.Addr }

type targetKey struct{}

func withTarget(ctx context.Context, t *target) context.Context {
	return context.WithValue(ctx, targetKey{}, t)
}

// dialTarget makes dial respect the target in its context.
func dialTarget(dial func(ctx context.Context, network, addr string) (net.Conn, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		t, _ := ctx.Value(targetKey{}).(*target)
		if t == nil {
			return dial(ctx, network, addr)
		}
		var c net.Conn
		err := errors.ErrUnsupported
		if _, port, e := net.SplitHostPort(addr); e == nil && t.addr.IsValid() {
			short, cancel := context.WithTimeout(ctx, targetTimeout)
			c, err = dial(short, network, net.JoinHostPort(t.addr.String(), port))
			cancel()
		}
		if err != nil {
			c, err = dial(ctx, network, addr)
		}
		if err == nil {
			remote, _ := netip.ParseAddrPort(c.RemoteAddr().String())
			t.addr = remote.Addr().Unmap()
		}
		return c, err
	}
}

// compare returns how fast the sessions answer, or nil if it cannot tell. The first
// is the one in use.
func (e *endpoint) compare(all []*session) []time.Duration {
	delays := make([]time.Duration, len(all))
	for samples, tries := 0, 0; samples < pathSamples; tries++ {
		if tries == 3*pathSamples || all[0].ctx.Err() != nil {
			return nil
		}
		// All at the same time, so that what disturbs all of them does not matter.
		before := e.traffic.Load()
		sample := make([]time.Duration, len(all))
		var wg sync.WaitGroup
		for i, s := range all {
			wg.Go(func() { sample[i] = s.delay() })
		}
		wg.Wait()
		time.Sleep(pathSampleGap)
		if e.traffic.Load()-before > quietBytes {
			continue
		}
		samples++
		for i, d := range sample {
			delays[i] += d / pathSamples
		}
	}
	for i := range delays {
		delays[i] = delays[i].Round(100 * time.Microsecond)
	}
	return delays
}

// fastest returns which delay is the shortest, or 0 if it is not much shorter than
// the first.
func fastest(delays []time.Duration) int {
	i := slices.Index(delays, slices.Min(delays))
	if delays[0]-delays[i] > max(delays[0]/10, minGain) {
		return i
	}
	return 0
}

// delay is how long the server takes to answer. A lost packet makes that much
// longer, so the average of several shows a path with losses too. No answer counts
// as a very late one.
func (s *session) delay() time.Duration {
	ctx, cancel := context.WithTimeout(s.ctx, writeTimeout)
	defer cancel()
	start := time.Now()
	if s.ping(ctx) != nil {
		return writeTimeout
	}
	return time.Since(start)
}
