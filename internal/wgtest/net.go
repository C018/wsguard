package wgtest

import (
	"context"
	"net"
	"net/netip"
	"os"

	"github.com/K4NAgod/wsguard/internal/netstack"
	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Net is a host with one address behind an in-memory TUN device. It stands in for
// wireguard-go's tun/netstack, which does not build with current gVisor versions.
type Net struct {
	stack *stack.Stack
	proto tcpip.NetworkProtocolNumber
}

// NewTUN returns a TUN device and the host with address ip on its other side.
func NewTUN(ip netip.Addr, mtu int) (tun.Device, *Net, error) {
	ep := channel.New(1024, uint32(mtu), "")
	s, err := netstack.New(ep)
	if err == nil {
		err = netstack.AddAddress(s, ip)
	}
	if err != nil {
		return nil, nil, err
	}
	d := &memTUN{ep: ep, stack: s, mtu: mtu, events: make(chan tun.Event, 1)}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	d.events <- tun.EventUp
	return d, &Net{s, netstack.Protocol(ip)}, nil
}

func (n *Net) DialTCP(ctx context.Context, to netip.AddrPort) (net.Conn, error) {
	return gonet.DialContextTCP(ctx, n.stack, netstack.FullAddress(to), n.proto)
}

func (n *Net) ListenTCP(at netip.AddrPort) (net.Listener, error) {
	return gonet.ListenTCP(n.stack, netstack.FullAddress(at), n.proto)
}

func (n *Net) DialUDP(to netip.AddrPort) (*gonet.UDPConn, error) {
	a := netstack.FullAddress(to)
	return gonet.DialUDP(n.stack, nil, &a, n.proto)
}

func (n *Net) ListenUDP(at netip.AddrPort) (*gonet.UDPConn, error) {
	a := netstack.FullAddress(at)
	return gonet.DialUDP(n.stack, &a, nil, n.proto)
}

type memTUN struct {
	ep     *channel.Endpoint
	stack  *stack.Stack
	mtu    int
	events chan tun.Event
	ctx    context.Context
	cancel context.CancelFunc
}

func (d *memTUN) Name() (string, error)    { return "mem", nil }
func (d *memTUN) File() *os.File           { return nil }
func (d *memTUN) Events() <-chan tun.Event { return d.events }
func (d *memTUN) MTU() (int, error)        { return d.mtu, nil }
func (d *memTUN) BatchSize() int           { return 1 }

func (d *memTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := d.ep.ReadContext(d.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	view := pkt.ToView()
	pkt.DecRef()
	defer view.Release()
	sizes[0] = copy(bufs[0][offset:], view.AsSlice())
	return 1, nil
}

func (d *memTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		netstack.Inject(d.ep, b[offset:])
	}
	return len(bufs), nil
}

// Close is called once, by the WireGuard device.
func (d *memTUN) Close() error {
	d.cancel()
	d.stack.RemoveNIC(netstack.NIC)
	d.stack.Close()
	d.ep.Close()
	close(d.events)
	return nil
}
