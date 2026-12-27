package httpbind

import (
	"context"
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
// It repeats this since paths change.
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
				b.opts.Logf("%s: moving to a faster path: %v instead of %v", e.label, slices.Min(delays), delays[0])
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
	var wg sync.WaitGroup
	for range b.opts.TryPaths {
		wg.Go(func() {
			if l, err := b.dial(ctx, e, e.mode); err == nil {
				found <- e.start(g, l)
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
