package httpbind

import (
	"net/url"
	"testing"
	"time"

	"github.com/K4NAgod/wsguard/internal/selfcert"
	"github.com/K4NAgod/wsguard/internal/wgtest"
	"golang.zx2c4.com/wireguard/conn"
)

// A client that leaves while the server is sending must not crash the server: once
// the HTTP handler has returned, any use of its ResponseWriter panics. What is sent to
// it afterwards is dropped without an error, which WireGuard would log for every batch.
func TestDisconnectWhileSending(t *testing.T) {
	srvTLS, cliTLS, err := selfcert.ForTest("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	ln, pc, err := wgtest.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	server, client := New(Options{}), New(Options{TLSConfig: cliTLS})
	recv, _, err := server.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	go Serve(t.Context(), ln, pc, srvTLS, server)
	u := &url.URL{Scheme: "https", Host: ln.Addr().String(), Path: "/"}

	for _, m := range []mode{modeH1, modeH2, modeH3} {
		t.Run(m.String(), func(t *testing.T) {
			for range 100 {
				l, err := client.dial(t.Context(), &lane{entrance: &entrance{endpoint: &endpoint{}, url: u, host: u.Hostname()}, first: true}, m)
				if err != nil {
					t.Fatal(err)
				}
				if err := l.send([]datagram{copyDatagram(message(100, 1))}); err != nil {
					t.Fatal(err)
				}
				eps := make([]conn.Endpoint, 1)
				if _, err := recv[0]([][]byte{make([]byte, maxDatagram)}, make([]int, 1), eps); err != nil {
					t.Fatal(err)
				}
				go func() {
					for range 5 {
						l.recv()
					}
					l.close()
				}()
				full := message(MTU+32, 2)
				deadline := time.Now().Add(10 * time.Second)
				for left := false; !left; {
					left = len(eps[0].(*endpoint).current()) == 0
					if err := server.Send([][]byte{full, full, full, full}, eps[0]); err != nil {
						t.Fatal(err)
					}
					if time.Now().After(deadline) {
						t.Fatal("the server did not notice that the client left")
					}
				}
			}
		})
	}
}
