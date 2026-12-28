package httpbind

import (
	"slices"
	"testing"
	"testing/synctest"
	"time"
)

func (l *fakeLink) mode() mode { return modeH1 }

func TestSmoothWriter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := New(Options{PerformanceProfile: "smooth", BulkMbps: 8})
		queues := b.newQueues()
		q := queueTest{fairQueue: queues.data}
		l := &fakeLink{}
		w := queues.writer(b.opts, l)
		defer w.stop()
		send := func() {
			t.Helper()
			<-q.ready
			if err := w.sendQueued(t.Context()); err != nil {
				t.Fatal(err)
			}
			for _, d := range w.batch[:cap(w.batch)] {
				if d.buf != nil || d.ep != nil {
					t.Fatal("writer retained a datagram")
				}
			}
		}
		now := time.Now()
		for range 24 {
			q.add(1, fullSize, now)
		}
		send()
		if len(l.batches[0]) != 6 || len(q.ready) != 0 {
			t.Fatalf("first batch %v, ready %d", l.batches, len(q.ready))
		}

		// Control and another flow can both go out while the download waits.
		queues.control <- copyDatagram(message(32, 0))
		// Two flow hashes can land in the same bucket.
		for port := uint16(2); q.fresh.head == nil; port++ {
			q.add(port, 96, now)
		}
		send()
		if !slices.Equal(l.batches[1], []int{32, 96}) || !time.Now().Equal(now) {
			t.Fatalf("priority batch %v at %v", l.batches[1], time.Since(now))
		}
		send()
		// The first packet used the fresh list. The other five cost 1 us/byte.
		if got := time.Since(now); got != 5*fullSize*time.Microsecond {
			t.Fatalf("waited %v", got)
		}

		// Replacing the writer must not strand the old queue behind its timer.
		replaced := time.Now()
		w.stop()
		oldBatch, oldPace := w.batch[:cap(w.batch)], w.pace
		w = queues.writer(b.opts, l)
		if &w.batch[:1][0] == &oldBatch[0] || w.pace == oldPace {
			t.Fatal("shared writer state")
		}
		send()
		if len(l.batches[3]) == 0 || !time.Now().Equal(replaced) {
			t.Fatal("replacement inherited the delay")
		}
		for q.n > 0 {
			send()
		}
		time.Sleep(time.Second)
		if len(q.ready) != 0 {
			t.Fatal("stale wake-up after idle")
		}
		q.add(1, fullSize, time.Now())
		send()
		if len(l.batches[len(l.batches)-1]) != 1 {
			t.Fatal("first packet after idle was held")
		}
	})
}

func TestWriterProfiles(t *testing.T) {
	for _, tc := range []struct {
		profile       string
		mode          mode
		reuse, smooth bool
	}{
		{"", modeH1, false, false},
		{"standard", modeH2, false, false},
		{"efficient", modeH1, true, false},
		{"smooth", modeH2, true, true},
		{"smooth", modeH3, false, false},
	} {
		opts := Options{PerformanceProfile: tc.profile}
		q := New(opts).newQueues()
		w := q.writer(opts, &wsLink{m: tc.mode})
		if (w.batch != nil) != tc.reuse || (w.pace != nil) != tc.smooth {
			t.Errorf("%s: %q", tc.mode, tc.profile)
		}
	}
}
