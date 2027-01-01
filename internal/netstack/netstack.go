// Package netstack makes TCP/IP stacks that run within this process.
package netstack

import (
	"fmt"
	"net/netip"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// NIC is the number of a stack's only interface.
const NIC = 1

// New returns a stack that sends everything to ep. It sets opts after its own
// options for TCP.
func New(ep stack.LinkEndpoint, opts ...tcpip.SettableTransportProtocolOption) (*stack.Stack, error) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocolCUBIC, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	// gVisor's default, RACK, is faster but can hang: when the last data is lost and
	// a FIN is sent as the tail loss probe, it stops all retransmission timers.
	recovery := tcpip.TCPRecovery(0)
	// Windows grow as on Linux; gVisor's defaults would limit long paths.
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 6 << 20}
	for _, o := range append([]tcpip.SettableTransportProtocolOption{&sack, &recovery, &moderate, &rcv, &snd}, opts...) {
		if err := s.SetTransportProtocolOption(tcp.ProtocolNumber, o); err != nil {
			return nil, fmt.Errorf("TCP option: %v", err)
		}
	}
	if err := s.CreateNIC(NIC, ep); err != nil {
		return nil, fmt.Errorf("create NIC: %v", err)
	}
	s.AddRoute(tcpip.Route{Destination: header.IPv4EmptySubnet, NIC: NIC})
	s.AddRoute(tcpip.Route{Destination: header.IPv6EmptySubnet, NIC: NIC})
	return s, nil
}

// AddAddress gives the stack an address of its own.
func AddAddress(s *stack.Stack, ip netip.Addr) error {
	a := tcpip.ProtocolAddress{Protocol: Protocol(ip), AddressWithPrefix: netip.PrefixFrom(ip, ip.BitLen())}
	if err := s.AddProtocolAddress(NIC, a, stack.AddressProperties{}); err != nil {
		return fmt.Errorf("add address: %v", err)
	}
	return nil
}

// Protocol returns the version of IP that ip belongs to.
func Protocol(ip netip.Addr) tcpip.NetworkProtocolNumber {
	if ip.Is4() {
		return ipv4.ProtocolNumber
	}
	return ipv6.ProtocolNumber
}

// FullAddress returns ap in gVisor's form.
func FullAddress(ap netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: NIC, Addr: ap.Addr(), Port: ap.Port()}
}

// Inject passes a packet to the stack behind ep, which gets a copy.
func Inject(ep *channel.Endpoint, packet []byte) {
	proto := ipv4.ProtocolNumber
	if packet[0]>>4 == 6 {
		proto = ipv6.ProtocolNumber
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(packet)})
	ep.InjectInbound(proto, p)
	p.DecRef()
}
