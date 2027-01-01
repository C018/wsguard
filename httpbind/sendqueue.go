package httpbind

import (
	"context"
	"time"

	"github.com/K4NAgod/wsguard/internal/flow"
)

// sendQueues hold what waits to be sent on a lane. Only one goroutine sends.
type sendQueues struct {
	control chan datagram
	data    *fairQueue
}

func (b *Bind) newQueues() sendQueues {
	return sendQueues{control: make(chan datagram, controlQueueLen), data: newFairQueue(b.opts.QueueLen)}
}

func (q *sendQueues) clearControl() {
	for len(q.control) > 0 {
		d := <-q.control
		d.free()
	}
}

// isControl reports whether a message is WireGuard's own: a handshake or a
// keepalive. These go first, so that a long queue does not end the session. Small
// data packets must not: they would overtake others of the same connection inside
// the tunnel, and with traffic both ways that can stall its TCP (seen with gVisor).
func isControl(p []byte) bool {
	const handshakeInitiation, cookieReply, keepaliveSize = 1, 3, 32
	return p[0] >= handshakeInitiation && p[0] <= cookieReply || len(p) == keepaliveSize
}

// A writer belongs to one connection, not to the queue that a replacement
// may take over. Only its send loop uses the scratch space.
type writer struct {
	*sendQueues
	link
	batch []datagram
	pace  *pacer
}

func (q *sendQueues) writer(opts Options, l link) writer {
	w := writer{sendQueues: q, link: l, batch: make([]datagram, 0, sendBatch)}
	if opts.PerformanceProfile == "smooth" && l.mode() != modeH3 {
		w.pace = &pacer{mbps: opts.BulkMbps}
	}
	return w
}

func (o Options) efficient() bool {
	return o.PerformanceProfile == "efficient" || o.PerformanceProfile == "smooth"
}

// run sends what is queued until the connection fails or ctx is done. A client also
// stops when it has found a better session, which is returned.
func (w *writer) run(ctx context.Context, better <-chan *session) *session {
	for {
		var err error
		select {
		case <-ctx.Done():
			return nil
		case s := <-better:
			return s
		case d := <-w.control:
			err = w.sendQueued(d)
		case <-w.data.ready:
			err = w.sendQueued()
		}
		if err != nil {
			return nil
		}
	}
}

// sendQueued sends first, which came from w.control, and whatever else is already
// queued, except the data that AQM drops. It does not wait for more, so batching
// costs no latency. To be called without first when w.data is ready.
func (w *writer) sendQueued(first ...datagram) error {
	batch, size := append(w.batch, first...), 0
	for _, d := range first {
		size += d.n
	}
	for more := true; more && len(batch) < sendBatch && size < sendBatchBytes; {
		select {
		case d := <-w.control:
			batch, size = append(batch, d), size+d.n
		default:
			more = false
		}
	}
	// If there is more data than fits, this makes w.data ready again.
	batch = w.data.pop(batch, size, time.Now(), w.pace)
	if len(batch) == 0 {
		return nil
	}
	err := w.send(batch)
	for _, d := range batch {
		d.free()
	}
	clear(batch)
	return err
}

// queue queues a copy of p on one of the lanes.
func queue(lanes []*lane, p []byte, now time.Time) {
	l := lanes[int(flow.Of(p)>>16)%len(lanes)] // the fair queue uses the lower bits
	d := copyDatagram(p)
	d.at = now
	if !isControl(p) {
		l.data.push(d, p)
		return
	}
	select {
	case l.control <- d:
	default:
		d.free()
	}
}
