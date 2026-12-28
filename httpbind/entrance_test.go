package httpbind_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/httpbind"
	"golang.zx2c4.com/wireguard/device"
)

// setupEntrances makes a tunnel whose client can reach the server by a.test, b.test
// and so on, each along a path of its own. The schemes are those of the URLs.
func setupEntrances(t *testing.T, o httpbind.Options, schemes []string, paths ...*path) (*env, *router) {
	var routers []*router
	for _, p := range paths {
		routers = append(routers, &router{paths: []*path{p}})
	}
	return setupRouters(t, o, schemes, routers...)
}

// setupRouters is the same with several paths to each entrance. It returns a router
// with all of them.
func setupRouters(t *testing.T, o httpbind.Options, schemes []string, routers ...*router) (*env, *router) {
	all := &router{}
	var urls []string
	for i, r := range routers {
		all.paths = append(all.paths, r.paths...)
		urls = append(urls, fmt.Sprintf("%s://%c.test:PORT/", schemes[i%len(schemes)], 'a'+i))
	}
	o.DialTCP = func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, _ := net.SplitHostPort(addr)
		// All the test routers share one address. When a replacement tries
		// that address first, let dialTarget retry with the entrance name.
		if host == "127.0.0.1" {
			return nil, fmt.Errorf("test router needs a name")
		}
		return routers[host[0]-'a'].dial(ctx, network, "127.0.0.1:"+port)
	}
	o.Resolve = func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	ready := make(chan *env, 1)
	o.Connected = func(_ string, moved bool) {
		e := <-ready
		ready <- e
		e.greet(t, moved)
	}
	e := setupEndpoint(t, strings.Join(urls, ", "), o)
	ready <- e
	return e, all
}

// greet does what the program does for Options.Connected.
func (e *env) greet(t *testing.T, moved bool) {
	var key device.NoisePublicKey
	if key.FromHex(e.state(t, "public_key")) != nil {
		return // the test is over
	}
	peer := e.ClientDev.LookupPeer(key)
	if peer == nil {
		return
	}
	if !moved {
		peer.ExpireCurrentKeypairs()
	}
	peer.SendKeepalive()
}

// state returns a value from the state of the client's WireGuard.
func (e *env) state(t *testing.T, key string) string {
	s, err := e.ClientDev.IpcGet()
	if err != nil {
		t.Error(err)
	}
	_, s, _ = strings.Cut(s, key+"=")
	s, _, _ = strings.Cut(s, "\n")
	return s
}

func (e *env) inUse(t *testing.T, entrance string, d time.Duration) {
	t.Helper()
	for end := time.Now().Add(d); ; time.Sleep(10 * time.Millisecond) {
		s := e.state(t, "endpoint")
		if strings.Contains(s, "//"+entrance+".test:") {
			return
		}
		if time.Now().After(end) {
			e.log.mu.Lock()
			defer e.log.mu.Unlock()
			t.Fatalf("%s is in use, not %s; events:\n%s", s, entrance, strings.Join(e.log.s, "\n"))
		}
	}
}

func (l *eventLog) print() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.t.Log(strings.Join(l.s, "\n"))
}

// The fastest entrance is used, then the next one when that fails, and then again
// the fastest.
func TestEntrances(t *testing.T) {
	for _, tc := range []struct {
		scheme string
		lanes  int
	}{{"wss", 1}, {"h2", 1}, {"wss", 3}} {
		t.Run(fmt.Sprint(tc.scheme, tc.lanes), func(t *testing.T) {
			t.Parallel()
			a, b, c := newPath(60, 0), newPath(5, 0), newPath(30, 0)
			e, r := setupEntrances(t, httpbind.Options{Connections: tc.lanes}, []string{tc.scheme}, a, b, c)
			echo(t, e.dial(t), 16)
			e.log.wait("delays:", 10*time.Second)
			e.inUse(t, "b", time.Second)
			before := handshake(t, e.Pair)
			e.uses(t, r, b)

			// Nothing tells that this entrance is dead, except that answers stay away.
			stop := e.ping(t)
			b.cut.Store(true)
			start := time.Now()
			e.inUse(t, "c", 5*time.Second)
			t.Logf("moved after %v", time.Since(start))
			time.Sleep(time.Second)
			longest := stop()
			t.Logf("longest answer when the entrance disappeared: %v", longest)
			if longest > 7*time.Second { // TCP inside the tunnel waits longer and longer
				t.Error("too long")
			}
			e.uses(t, r, c)

			e.log.reset()
			b.cut.Store(false)
			stop = e.ping(t)
			e.log.wait("delays:", 40*time.Second)
			e.inUse(t, "b", time.Second)
			time.Sleep(200 * time.Millisecond)
			longest = stop()
			t.Logf("longest answer while moving back: %v", longest)
			if longest > 180*time.Millisecond { // a lost packet takes at least 200 ms
				t.Error("moving was not seamless")
			}
			e.uses(t, r, b)
			if after := handshake(t, e.Pair); after != before {
				t.Errorf("handshake repeated: %s -> %s", before, after)
			}
			e.log.print()
		})
	}
}

// Every entrance finds its own fastest path for all of its connections, also while it
// is on standby. The entrances are compared by these paths in the end.
func TestEntrancesFindPaths(t *testing.T) {
	for _, tc := range []struct {
		scheme string
		lanes  int
	}{{"wss", 1}, {"h2", 1}, {"wss", 2}} {
		t.Run(fmt.Sprint(tc.scheme, tc.lanes), func(t *testing.T) {
			t.Parallel()
			// The first connections take the slow paths, by which b is the last choice.
			var fast []*path
			var routers []*router
			for _, delay := range [][2]int64{{100, 70}, {120, 5}, {80, 30}} {
				r := &router{}
				for range tc.lanes + 1 {
					r.paths = append(r.paths, newPath(delay[0], 0))
				}
				fast = append(fast, newPath(delay[1], 0))
				r.paths = append(r.paths, fast[len(fast)-1])
				routers = append(routers, r)
			}
			opts := httpbind.Options{Connections: tc.lanes, TryPaths: 1, ProbeInterval: 500 * time.Millisecond}
			if tc.lanes > 1 {
				opts.PerformanceProfile = "smooth"
				opts.BulkMbps = 80
			}
			e, all := setupRouters(t, opts, []string{tc.scheme}, routers...)
			start := time.Now()
			stop := e.ping(t)
			before := handshake(t, e.Pair)
			e.inUse(t, "b", 60*time.Second)
			t.Logf("fastest entrance in use after %v", time.Since(start))
			for _, host := range "abc" {
				for i := range tc.lanes {
					name := fmt.Sprintf("//%c.test:%d/", host, e.srv.port)
					if i > 0 {
						name += fmt.Sprintf(" (%d)", i+1)
					}
					e.log.wait(name+": moving to a faster path", 60*time.Second)
				}
			}
			time.Sleep(200 * time.Millisecond)
			longest := stop()
			t.Logf("longest answer while moving: %v", longest)
			if longest > 180*time.Millisecond { // a lost packet takes at least 200 ms
				t.Error("moving was not seamless")
			}
			e.uses(t, all, fast[1])

			for _, p := range routers[1].paths {
				p.cut.Store(true)
			}
			e.inUse(t, "c", 5*time.Second)
			e.uses(t, all, fast[2])
			if after := handshake(t, e.Pair); after != before {
				t.Errorf("handshake repeated: %s -> %s", before, after)
			}
			e.log.print()
		})
	}
}

// With Redundant, nobody notices that the entrance in use has disappeared. Large
// transfers still use one entrance only.
func TestRedundant(t *testing.T) {
	for _, tc := range []struct {
		schemes string
		lanes   int
	}{{"wss", 1}, {"h2", 1}, {"wss", 3}, {"wss h3", 1}} {
		t.Run(fmt.Sprint(tc.schemes, tc.lanes), func(t *testing.T) {
			t.Parallel()
			a, b := newPath(10, 0), newPath(15, 0)
			if strings.Contains(tc.schemes, "h3") { // it has no emulated path
				a = newPath(0, 0)
			}
			e, r := setupEntrances(t, httpbind.Options{Connections: tc.lanes, Redundant: true}, strings.Fields(tc.schemes), a, b)
			echo(t, e.dial(t), 16)
			e.log.wait("delays:", 10*time.Second)
			e.inUse(t, "a", time.Second)
			before := handshake(t, e.Pair)

			n := b.bytes.Load()
			echo(t, e.dial(t), 8<<20)
			if n = b.bytes.Load() - n; n > 2<<20 {
				t.Errorf("a transfer of 8 MB took %d bytes on the other entrance", n)
			}
			time.Sleep(300 * time.Millisecond)

			stop := e.ping(t)
			time.Sleep(time.Second)
			a.cut.Store(true)
			e.inUse(t, "b", 5*time.Second)
			time.Sleep(time.Second)
			longest := stop()
			t.Logf("longest answer when the entrance disappeared: %v", longest)
			if longest > 180*time.Millisecond { // a lost packet takes at least 200 ms
				t.Error("this was not seamless")
			}
			if after := handshake(t, e.Pair); after != before {
				t.Errorf("handshake repeated: %s -> %s", before, after)
			}
			if strings.Contains(tc.schemes, "h3") {
				return // both are equally fast then, so it would not move back
			}
			e.uses(t, r, b)
			a.cut.Store(false)
			e.inUse(t, "a", 40*time.Second)
			echo(t, e.dial(t), 1<<20)
			e.log.print()
		})
	}
}

// Two handshakes at once would hold up the start for 5 seconds.
func TestStartWithLanes(t *testing.T) {
	for i := range 12 {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			e, _ := setupEntrances(t, httpbind.Options{Connections: 3}, []string{"wss"}, newPath(10, 0))
			start := time.Now()
			echo(t, e.dial(t), 16)
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("took %v", d)
			}
		})
	}
}

// An entrance that closes its connections is left at once.
func TestEntranceCloses(t *testing.T) {
	t.Parallel()
	paths := []*path{newPath(5, 0), newPath(20, 0)}
	e, r := setupEntrances(t, httpbind.Options{}, []string{"wss"}, paths...)
	echo(t, e.dial(t), 16)
	e.log.wait("delays:", 10*time.Second)
	e.inUse(t, "a", time.Second)
	stop := e.ping(t)
	paths[0].closeAll()
	e.inUse(t, "b", time.Second)
	time.Sleep(300 * time.Millisecond)
	longest := stop()
	t.Logf("longest answer: %v", longest)
	if longest > time.Second {
		t.Error("too long")
	}
	e.inUse(t, "a", 20*time.Second) // it has connected again
	e.uses(t, r, paths[0])
}

// Entrances that never answer do no harm, and do not fill the log.
func TestDeadEntrance(t *testing.T) {
	t.Parallel()
	dead, slow := newPath(1, 0), newPath(20, 0)
	dead.cut.Store(true)
	e, r := setupEntrances(t, httpbind.Options{}, []string{"wss"}, dead, slow)
	start := time.Now()
	echo(t, e.dial(t), 16)
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
	e.uses(t, r, slow)
	time.Sleep(24 * time.Second)
	e.log.mu.Lock()
	n := strings.Count(strings.Join(e.log.s, "\n"), "retrying")
	e.log.mu.Unlock()
	if n != 1 {
		t.Errorf("%d messages about the dead entrance", n)
	}
	e.log.print()
}

// When the server restarts, all entrances are gone for a moment.
func TestEntrancesServerRestart(t *testing.T) {
	t.Parallel()
	e, _ := setupEntrances(t, httpbind.Options{}, []string{"wss", "h3", "h2"}, newPath(30, 0), newPath(0, 0), newPath(20, 0))
	c := e.dial(t)
	echo(t, c, 16)
	e.log.wait("delays:", 10*time.Second)
	e.inUse(t, "b", time.Second) // h3 has no emulated path, so it is the fastest
	e.srv.stop()
	e.srv.start()
	start := time.Now()
	echo(t, c, 16<<10)
	t.Logf("recovered in %v", time.Since(start).Round(time.Millisecond))

	if err := e.ClientDev.Down(); err != nil {
		t.Fatal(err)
	}
	if err := e.ClientDev.Up(); err != nil {
		t.Fatal(err)
	}
	echo(t, c, 16<<10)
	e.log.print()
}
