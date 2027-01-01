// Package netem emulates two hosts joined by a rate-limited, delayed, lossy
// link, entirely in process.
package netem

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"time"

	"github.com/K4NAgod/wsguard/internal/netstack"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

const mtu = 1500

// Config describes the hosts and each direction of the link between them.
type Config struct {
	Mbps   float64       // bottleneck rate
	Delay  time.Duration // one-way propagation delay
	Loss   float64       // independent random loss probability, 0..1
	Buffer time.Duration // bottleneck buffer, as queueing time; tail drop beyond it
	Seed   uint64
	RACK   bool // use gVisor's RACK loss detection instead of classic SACK recovery
	Unsent int  // if positive, limits unsent data like Linux's TCP_NOTSENT_LOWAT
}

// Host is an IPv4 host with its own TCP/IP stack.
type Host struct {
	IP    netip.Addr
	Stack *stack.Stack
	ep    *channel.Endpoint
	sent  *sentTracker // nil without a limit
}

// NewPair returns two hosts joined by a link that runs until ctx is done.
func NewPair(ctx context.Context, a, b netip.Addr, c Config) (*Host, *Host, error) {
	ha, err := newHost(a, c.RACK)
	if err != nil {
		return nil, nil, err
	}
	hb, err := newHost(b, c.RACK)
	if err != nil {
		return nil, nil, err
	}
	if c.Unsent > 0 {
		ha.sent, hb.sent = newSentTracker(c.Unsent), newSentTracker(c.Unsent)
	}
	go pipe(ctx, ha, hb.ep, c, rand.New(rand.NewPCG(c.Seed, 1)))
	go pipe(ctx, hb, ha.ep, c, rand.New(rand.NewPCG(c.Seed, 2)))
	return ha, hb, nil
}

func newHost(ip netip.Addr, rack bool) (*Host, error) {
	var opts []tcpip.SettableTransportProtocolOption
	if rack {
		recovery := tcpip.TCPRACKLossDetection
		opts = append(opts, &recovery)
	}
	h := &Host{IP: ip, ep: channel.New(4096, mtu, "")}
	var err error
	if h.Stack, err = netstack.New(h.ep, opts...); err != nil {
		return nil, err
	}
	return h, netstack.AddAddress(h.Stack, ip)
}

// DialContext dials TCP; its signature suits http.Transport.
func (h *Host) DialContext(ctx context.Context, _, addr string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(addr)
	if err != nil {
		return nil, err
	}
	nc, err := gonet.DialContextTCP(ctx, h.Stack, netstack.FullAddress(ap), ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	return h.sent.wrap(nc), nil
}

func (h *Host) ListenTCP(port uint16) (net.Listener, error) {
	l, err := gonet.ListenTCP(h.Stack, netstack.FullAddress(netip.AddrPortFrom(h.IP, port)), ipv4.ProtocolNumber)
	if err != nil {
		return nil, err
	}
	return listener{l, h.sent}, nil
}

// ListenUDP opens a UDP socket with a 1 MiB receive buffer; gVisor's 32 KiB
// default would drop bursts that a real host absorbs.
func (h *Host) ListenUDP(port uint16) (net.PacketConn, error) {
	opt := tcpip.ReceiveBufferSizeOption{Min: 4 << 10, Default: 1 << 20, Max: 4 << 20}
	if err := h.Stack.SetOption(opt); err != nil {
		return nil, fmt.Errorf("udp buffer: %v", err)
	}
	la := netstack.FullAddress(netip.AddrPortFrom(h.IP, port))
	return gonet.DialUDP(h.Stack, &la, nil, ipv4.ProtocolNumber)
}

type packet struct {
	data []byte
	at   time.Time
}

func pipe(ctx context.Context, from *Host, to *channel.Endpoint, c Config, rng *rand.Rand) {
	q := make(chan packet, 1<<14)
	defer close(q)
	go func() {
		for p := range q {
			time.Sleep(time.Until(p.at))
			netstack.Inject(to, p.data)
		}
	}()

	var free time.Time // when the bottleneck finishes its current backlog
	for {
		pkt := from.ep.ReadContext(ctx)
		if pkt == nil {
			return
		}
		v := pkt.ToView()
		pkt.DecRef()
		data := append([]byte(nil), v.AsSlice()...)
		v.Release()
		from.sent.observe(data)

		now := time.Now()
		if free.Before(now) {
			free = now
		}
		if free.Sub(now) > c.Buffer {
			continue // buffer full
		}
		free = free.Add(time.Duration(float64(len(data)*8) / c.Mbps * 1e3))
		if rng.Float64() < c.Loss {
			continue // lost on the wire, after using bottleneck capacity
		}
		q <- packet{data, free.Add(c.Delay)}
	}
}
