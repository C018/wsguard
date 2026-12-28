package httpbind

import "time"

// A smooth writer paces only the old list of the fair queue. A new connection
// can send its first quantum immediately, even when a download is waiting.
// Pacing is local to this writer. It never changes the socket or sleeps in Send.
type pacer struct {
	mbps  int
	next  time.Time
	timer *time.Timer
}

func (p *pacer) advance(now time.Time, n int) {
	if n == 0 {
		return
	}
	d := time.Duration(n) * 8 * time.Microsecond / time.Duration(p.mbps)
	// Allow one batch of catch-up for a late timer, never a burst after idle.
	if now.Sub(p.next) > d {
		p.next = now
	}
	p.next = p.next.Add(d)
}

func (p *pacer) schedule(q *fairQueue) {
	wait := time.Until(p.next)
	if p.timer == nil {
		p.timer = time.AfterFunc(wait, q.signal)
	} else {
		p.timer.Reset(wait)
	}
}

func (w *writer) stop() {
	if w.pace != nil && w.pace.timer != nil && w.pace.timer.Stop() {
		// A replacement takes over the queue without inheriting this delay.
		w.data.signal()
	}
}
