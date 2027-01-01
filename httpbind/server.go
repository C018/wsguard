package httpbind

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"golang.zx2c4.com/wireguard/conn"
)

// ServeHTTP accepts a client's WebTransport session or WebSocket, over any HTTP
// version, and serves it until it closes. Requests that are neither, or lack the
// token, get 404 so that the endpoint does not advertise itself.
func (b *Bind) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	accept := b.acceptor(r)
	if accept == nil || !b.authorized(r) {
		http.NotFound(w, r)
		return
	}
	g := b.current()
	if g == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	l, err := accept(w, r)
	if err != nil {
		b.opts.Logf("%s: %v", logAddr(r), err)
		return
	}
	ctx, cancel := context.WithCancel(g.ctx)
	defer cancel()
	defer context.AfterFunc(r.Context(), cancel)()
	context.AfterFunc(ctx, l.close)
	// A client that looks for a faster path opens connections which it may not use.
	// It uses one from the first datagram on.
	d, err := l.recv()
	if err != nil {
		l.close()
		return
	}
	addr, _ := netip.ParseAddrPort(r.RemoteAddr)
	ln := &lane{
		entrance:   newClient(addr).active,
		id:         r.Header.Get(laneHeader),
		sendQueues: b.newQueues(),
		cancel:     cancel,
	}
	defer b.join(ln, r.Header.Get(redundantHeader))()
	b.opts.Logf("%s: connected via %s", logAddr(r), l.mode())
	var sender sync.WaitGroup
	sender.Go(func() {
		defer cancel()
		w := ln.writer(b.opts, l)
		defer w.stop()
		w.run(ctx, nil)
	})
	g.deliver(ctx, d, ln.endpoint)
	readLoop(ctx, l, g, ln.endpoint) // closes l, which ends a send in progress
	cancel()
	sender.Wait() // w must not be used after the handler has returned
	b.opts.Logf("%s: disconnected", logAddr(r))
}

// newClient returns the endpoint of a client, without a connection.
func newClient(addr netip.AddrPort) *endpoint {
	e := &endpoint{addr: addr}
	e.active = &entrance{endpoint: e}
	return e
}

// Offline returns an endpoint for a client that has not connected yet. WireGuard can
// send to it as to one that has left: the data is lost, without an error.
func Offline() conn.Endpoint {
	return newClient(netip.AddrPortFrom(netip.IPv4Unspecified(), 0))
}

// acceptor returns the function that accepts r's kind of tunnel, or nil.
func (b *Bind) acceptor(r *http.Request) func(http.ResponseWriter, *http.Request) (link, error) {
	connect := r.Method == http.MethodConnect
	switch {
	case connect && isWebTransport(r):
		return acceptH3
	case connect && r.ProtoMajor == 2 && r.Header.Get(":protocol") == "websocket":
		return acceptH2
	case r.ProtoMajor == 1 && strings.EqualFold(r.Header.Get("Upgrade"), "websocket"):
		return b.acceptH1
	}
	return nil
}

// join attaches l to the endpoint of its client, which is l's own if there is no
// other. The returned function detaches it.
func (b *Bind) join(l *lane, redundantID string) (leave func()) {
	client, _, _ := strings.Cut(l.id, ".")
	b.mu.Lock()
	defer b.mu.Unlock()
	if e := b.clients[client]; e != nil {
		l.entrance = e
	} else {
		if client != "" {
			b.clients[client] = l.entrance
		}
		l.leaveGroup = b.joinGroup(l.endpoint, redundantID)
	}
	l.attach(l)
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		l.detach(l)
		if len(l.current()) == 0 { // a client's only entrance is the active one
			delete(b.clients, client)
			l.leaveGroup()
		}
	}
}

// logAddr is the client's address for log messages. Behind a proxy the port is
// unknown and set to 0, which is left out.
func logAddr(r *http.Request) string {
	if a, err := netip.ParseAddrPort(r.RemoteAddr); err == nil && a.Port() == 0 {
		return a.Addr().String()
	}
	return r.RemoteAddr
}

func (b *Bind) authorized(r *http.Request) bool {
	return b.opts.Token == "" ||
		subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+b.opts.Token)) == 1
}

// Serve serves h over HTTP/1.1 and HTTP/2 on ln and over HTTP/3 on pc until ctx is
// done or one of them fails. Either may be nil, to offer only one mode. h is
// usually a Bind, or a mux that routes one path to it.
func Serve(ctx context.Context, ln net.Listener, pc net.PacketConn, cfg *tls.Config, h http.Handler) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errc := make(chan error, 2)

	if ln != nil {
		srv := newServer(ctx, h)
		srv.TLSConfig = cfg.Clone()
		if err := http2.ConfigureServer(srv, newHTTP2()); err != nil {
			return err
		}
		defer srv.Close()
		go func() { errc <- srv.ServeTLS(ln, "", "") }()
	}
	if pc != nil {
		srv := &http3.Server{
			Handler:            h,
			TLSConfig:          http3.ConfigureTLSConfig(cfg.Clone()),
			QUICConfig:         quicConfig(),
			EnableDatagrams:    true,
			AdditionalSettings: webTransportSettings,
		}
		defer srv.Close()
		go func() { errc <- srv.Serve(pc) }()
	}

	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		return errors.Join(errors.New("httpbind: server stopped"), err)
	}
}

// ServeProxied serves h over cleartext HTTP/1.1 and HTTP/2 on ln, for a reverse
// proxy that terminates TLS. It believes the proxy's X-Forwarded-For header, so ln
// must be reachable only by the proxy.
func ServeProxied(ctx context.Context, ln net.Listener, h http.Handler) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	srv := newServer(ctx, h2c.NewHandler(forwardedFor(h), newHTTP2()))
	defer context.AfterFunc(ctx, func() { srv.Close() })()
	err := srv.Serve(ln)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// forwardedFor sets RemoteAddr to the address the proxy saw, which it appends to
// any the client sent. WireGuard's handshake rate limiter is keyed on it.
func forwardedFor(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Values("X-Forwarded-For"); len(v) > 0 {
			last := v[len(v)-1]
			last = strings.TrimSpace(last[strings.LastIndexByte(last, ',')+1:])
			if a, err := netip.ParseAddr(last); err == nil {
				r = r.WithContext(r.Context()) // a shallow copy
				r.RemoteAddr = netip.AddrPortFrom(a, 0).String()
			}
		}
		h.ServeHTTP(w, r)
	})
}

func newServer(ctx context.Context, h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		// Close does not end upgraded HTTP/1.1 connections; their context does.
		BaseContext: func(net.Listener) context.Context { return ctx },
		ConnContext: func(ctx context.Context, c net.Conn) context.Context { tuneTCP(c); return ctx },
	}
}

func newHTTP2() *http2.Server {
	return &http2.Server{MaxUploadBufferPerConnection: h2ReceiveWindow, MaxUploadBufferPerStream: h2ReceiveWindow}
}
