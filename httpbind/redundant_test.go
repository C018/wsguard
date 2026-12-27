package httpbind

import (
	"testing"
	"time"
)

func TestMayCopy(t *testing.T) {
	g, p := &group{}, make([]byte, 1000)
	now := time.Unix(1000, 0)
	count := func(n int) (copies int) {
		for range n {
			if g.mayCopy(p, 1, now) {
				copies++
			}
		}
		return copies
	}
	if n := count(40); n != 40 {
		t.Errorf("%d copies of a small flow", n)
	}
	if n := count(40); n != maxFlowBytes/1000-40 {
		t.Errorf("%d more when it grows", n)
	}
	now = now.Add(largeWindows * copyWindow)
	if n := count(10); n != 0 {
		t.Errorf("%d copies of what was a large flow just before", n)
	}
	now = now.Add(copyWindow)
	if n := count(10); n != 10 {
		t.Errorf("%d copies when it is small again", n)
	}
	now = now.Add(time.Minute)
	copies := 0
	for range 50 {
		if g.mayCopy(p, 5, now) { // to five other entrances
			copies += 5
		}
	}
	if copies != maxCopyBytes/1000/5*5 {
		t.Errorf("%d copies in all", copies)
	}
}

func TestMainEndpoint(t *testing.T) {
	g, a, b := &group{}, &endpoint{}, &endpoint{}
	data, keepalive := make([]byte, 100), make([]byte, 32)
	data[0], keepalive[0] = 4, 4
	now := time.Unix(1000, 0)
	for i, step := range []struct {
		from  *endpoint
		p     []byte
		after time.Duration
		want  *endpoint
	}{
		{b, nil, 0, b}, // takes over a lane, and does not count
		{a, data, 0, a},
		{b, data, 0, a},
		{a, data, time.Millisecond, a},
		{b, data, time.Minute, a}, // nothing was sent for long
		{a, data, time.Millisecond, a},
		{b, keepalive, 0, b}, // the client has moved
		{a, data, 0, b},
		{b, nil, 0, b},
		{a, data, maxSilence / 2, b},
		{b, data, 0, b},
		{a, data, maxSilence / 2, b},
		{a, data, maxSilence / 2, b},
		{a, data, maxSilence, a}, // b has failed
		{b, data, 0, a},
	} {
		now = now.Add(step.after)
		if got := g.received(step.from, step.p, now); got != step.want {
			t.Errorf("step %d: wrong endpoint", i)
		}
	}
}
