package wgtest

import (
	"fmt"
	"net"
	"time"
)

// Listen opens a port of 127.0.0.1 for both TCP and UDP. If port is 0 it finds one. UDP
// comes first, since Windows can reserve long ranges of UDP ports.
func Listen(port int) (ln net.Listener, pc net.PacketConn, err error) {
	for range 20 {
		if pc, err = net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			if ln, err = net.Listen("tcp", pc.LocalAddr().String()); err == nil {
				return ln, pc, nil
			}
			pc.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	return nil, nil, err
}
