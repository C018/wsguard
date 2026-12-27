package main

import (
	"bytes"
	"log"
	"net"
	"net/netip"
	"os"
	"strings"
	"syscall"
	"testing"
)

// TestMultipath asks for Multipath TCP, which works whether the system has it or not.
func TestMultipath(t *testing.T) {
	l, err := net.Listen("tcp4", "127.0.0.1:0") // accepts it by default
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var out bytes.Buffer
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)

	o := newOutside(func(netip.Addr, syscall.RawConn) error { return nil })
	o.mptcp = true
	dial := logMultipath(o.dialTCP)
	want := "Multipath TCP is not available, using plain TCP"
	for range 2 {
		c, err := dial(t.Context(), "tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		if used, _ := c.(*net.TCPConn).MultipathTCP(); used {
			want = "using Multipath TCP"
		}
		c.Close()
	}
	if s := out.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, l.Addr().String()+": "+want) {
		t.Errorf("log: %q, want once: %s", s, want)
	}
	t.Log(out.String())
}
