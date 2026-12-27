package main

import (
	"context"
	"log"
	"net"
	"sync"
)

type dialFunc = func(ctx context.Context, network, address string) (net.Conn, error)

// logMultipath makes dial tell in the log whether its connections use Multipath TCP:
// for each address the first time, and when that changes. Go only asks for it. They
// are plain TCP if either system does not have it, or a proxy in between.
func logMultipath(dial dialFunc) dialFunc {
	var mu sync.Mutex
	last := map[string]bool{}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		c, err := dial(ctx, network, address)
		if t, ok := c.(*net.TCPConn); err == nil && ok {
			now, _ := t.MultipathTCP()
			mu.Lock()
			defer mu.Unlock()
			if before, known := last[address]; !known || now != before {
				last[address] = now
				if now {
					log.Printf("%s: using Multipath TCP", address)
				} else {
					log.Printf("%s: Multipath TCP is not available, using plain TCP", address)
				}
			}
		}
		return c, err
	}
}
