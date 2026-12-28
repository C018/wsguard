package httpbind

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

type frameRecorder struct {
	net.Conn
	http.ResponseWriter
	frame  bytes.Buffer
	writes int
}

func (r *frameRecorder) Write(p []byte) (int, error) {
	r.writes++
	return r.frame.Write(p)
}

func (r *frameRecorder) Close() error { return nil }

func (r *frameRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return r, bufio.NewReadWriter(bufio.NewReader(r), bufio.NewWriter(r)), nil
}

func h1Writer(t testing.TB, profile string) (*wsLink, *frameRecorder) {
	t.Helper()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
	req.Header.Set("Sec-WebSocket-Protocol", batchProtocol)
	r := &frameRecorder{ResponseWriter: httptest.NewRecorder()}
	l, err := New(Options{PerformanceProfile: profile}).acceptH1(r, req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(l.close)
	return l.(*wsLink), r
}

func TestH1Writer(t *testing.T) {
	for _, profile := range []string{"", "standard", "efficient", "smooth"} {
		l, r := h1Writer(t, profile)
		for _, sizes := range [][]int{{96}, slices.Repeat([]int{fullSize}, 11), {fullSize, maxDatagram}} {
			var batch []datagram
			var want []byte
			for i, n := range sizes {
				d := copyDatagram(message(n, byte(i)))
				batch = append(batch, d)
				want = binary.BigEndian.AppendUint16(want, uint16(n))
				want = append(want, d.bytes()...)
			}
			r.frame.Reset()
			r.writes = 0
			if err := l.send(t.Context(), batch); err != nil {
				t.Fatal(err)
			}
			for _, d := range batch {
				d.free()
			}
			header := []byte{0x82}
			switch {
			case len(want) < 126:
				header = append(header, byte(len(want)))
			case len(want) <= 65535:
				header = binary.BigEndian.AppendUint16(append(header, 126), uint16(len(want)))
			default:
				header = binary.BigEndian.AppendUint64(append(header, 127), uint64(len(want)))
			}
			if !bytes.Equal(r.frame.Bytes(), append(header, want...)) {
				t.Fatalf("%q: invalid frame for %v", profile, sizes)
			}
			if len(want) < maxCorked && r.writes != 1 {
				t.Fatalf("%q: %d writes", profile, r.writes)
			}
		}
		if (cap(l.conn.buf) == 0) != (profile == "efficient" || profile == "smooth") {
			t.Fatalf("%q: cork buffer capacity %d", profile, cap(l.conn.buf))
		}
	}
}

func BenchmarkH1Batch(b *testing.B) {
	for _, profile := range []string{"standard", "efficient", "smooth"} {
		b.Run(profile, func(b *testing.B) {
			l, r := h1Writer(b, profile)
			q := New(Options{PerformanceProfile: profile})
			queues := q.newQueues()
			w := queues.writer(q.opts, l)
			p := message(fullSize, 0)
			const count = 11
			b.SetBytes(count * fullSize)
			b.ReportAllocs()
			for b.Loop() {
				r.frame.Reset()
				now := time.Now()
				for range count {
					d := copyDatagram(p)
					d.at = now
					queues.data.push(d, p)
				}
				for len(queues.data.ready) > 0 {
					<-queues.data.ready
					if err := w.sendQueued(b.Context()); err != nil {
						b.Fatal(err)
					}
				}
			}
			b.ReportMetric(float64(r.writes)/float64(b.N), "writes/op")
		})
	}
}
