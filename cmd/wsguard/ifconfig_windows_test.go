package main

import (
	"strings"
	"testing"

	"github.com/K4NAgod/wsguard/internal/config"
)

// Windows records a new network whenever the adapter's ID changes.
func TestAdapterID(t *testing.T) {
	cfg := func(key string) *config.Config { return &config.Config{PrivateKey: strings.Repeat(key, 32)} }
	id := adapterID("client", cfg("11"))
	later := cfg("11")
	later.MTU, later.Peers = 1400, []config.Peer{{Endpoint: "wss://other.example/"}}
	if adapterID("client", later) != id {
		t.Error("changed with the settings")
	}
	if adapterID("client2", cfg("11")) == id || adapterID("client", cfg("12")) == id {
		t.Error("two tunnels share it")
	}
}
