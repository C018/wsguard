//go:build !windows

package main

import (
	"github.com/K4NAgod/wsguard/internal/config"
	"golang.zx2c4.com/wireguard/tun"
)

func createTUN(name string, cfg *config.Config) (tun.Device, error) {
	return tun.CreateTUN(name, cfg.MTU)
}

// withNAT does nothing, as configureInterface sets up the system's own NAT.
func withNAT(dev tun.Device, _ *config.Config) (tun.Device, error) { return dev, nil }
