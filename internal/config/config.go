// Package config reads wsguard configuration files: the wg-quick format plus
// a few keys in [Interface] for the HTTP transport.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Config is a parsed file.
type Config struct {
	PrivateKey string // hex, as are all keys here
	Addresses  []netip.Prefix
	MTU        int
	DNS        []netip.Addr
	NAT        bool // server: give clients access to the internet
	// Client with a full tunnel: replies from these local UDP ports stay outside.
	DirectUDPPorts []PortRange
	Peers          []Peer

	// Client and server.
	Token              string
	PerformanceProfile string
	BulkMbps           int
	// Client: the hash of a certificate that the server may have, see selfcert.
	CertSHA256 string
	// Client: whether to accept any certificate, for tests. CertSHA256 has no effect then.
	SkipCertCheck bool
	// Client: how many WebSocket connections to use at once. 0 means 1.
	Connections int
	// Client: how many more connections to try every 2 minutes, to find a faster path
	// for those in use, which take turns. 0 means none.
	TryPaths int
	// Client: whether to send what needs little bandwidth over all entrances.
	Redundant bool
	// Client: whether to use Multipath TCP, where the system and the server have it.
	MPTCP bool
	// Server: Listen accepts HTTPS, with Cert and Key, over H2 (TCP) and H3 (UDP).
	// ProxyListen accepts cleartext HTTP from a reverse proxy.
	Listen, ProxyListen, Path, Cert, Key string
	H2, H3                               bool
}

type PortRange struct{ First, Last uint16 }

func (r PortRange) String() string {
	if r.First == r.Last {
		return strconv.Itoa(int(r.First))
	}
	return fmt.Sprintf("%d-%d", r.First, r.Last)
}

type Peer struct {
	PublicKey    string
	PresharedKey string
	AllowedIPs   []netip.Prefix
	Endpoint     string // one or more entrances of the same server, separated by commas
	Keepalive    int
}

// Normalize returns the text of a file without a byte order mark and carriage returns.
func Normalize(text string) string {
	return strings.ReplaceAll(strings.TrimPrefix(text, "\ufeff"), "\r\n", "\n")
}

// Parse reads a configuration.
func Parse(r io.Reader) (*Config, error) {
	c := &Config{Path: "/", H2: true, H3: true}
	var peer *Peer
	section := ""
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(strings.TrimPrefix(sc.Text(), "\ufeff"), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			switch section {
			case "[interface]":
			case "[peer]":
				c.Peers = append(c.Peers, Peer{})
				peer = &c.Peers[len(c.Peers)-1]
			default:
				return nil, fmt.Errorf("line %d: unknown section %s", n, line)
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("line %d: expected key = value", n)
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		var err error
		switch section {
		case "[interface]":
			err = c.set(strings.ToLower(k), v)
		case "[peer]":
			err = peer.set(strings.ToLower(k), v)
		default:
			err = errors.New("key outside a section")
		}
		if err != nil {
			return nil, fmt.Errorf("line %d: %s: %w", n, k, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return c, c.validate()
}

var errUnknownKey = errors.New("unknown key")

func (c *Config) set(k, v string) (err error) {
	switch k {
	case "privatekey":
		c.PrivateKey, err = ParseKey(v)
	case "address":
		c.Addresses, err = prefixes(c.Addresses, v)
	case "mtu":
		c.MTU, err = strconv.Atoi(v)
		if err == nil && (c.MTU < 576 || c.MTU > 65000) {
			err = errors.New("out of range")
		}
	case "dns":
		var list []netip.Addr
		list, err = ParseAddrs(v)
		c.DNS = append(c.DNS, list...)
	case "nat":
		c.NAT, err = yes(v)
	case "directudpports":
		for _, f := range strings.Split(v, ",") {
			first, last, ok := strings.Cut(strings.TrimSpace(f), "-")
			if !ok {
				last = first
			}
			a, err1 := strconv.ParseUint(first, 10, 16)
			b, err2 := strconv.ParseUint(last, 10, 16)
			if err1 != nil || err2 != nil || a == 0 || b < a {
				return errors.New("must be like 53, 27000-27100")
			}
			c.DirectUDPPorts = append(c.DirectUDPPorts, PortRange{uint16(a), uint16(b)})
		}
	case "token":
		c.Token = v
	case "performanceprofile":
		if v == "" {
			return errors.New("expected standard, efficient or smooth")
		}
		if err := CheckPerformance(v, 0); err != nil {
			return err
		}
		c.PerformanceProfile = v
	case "bulkmbps":
		c.BulkMbps, err = strconv.Atoi(v)
		if err == nil {
			err = checkBulkMbps(c.BulkMbps)
		}
	case "certsha256":
		c.CertSHA256 = v
	case "skipcertcheck":
		c.SkipCertCheck, err = yes(v)
	case "connections":
		c.Connections, err = strconv.Atoi(v)
		if err == nil && (c.Connections < 1 || c.Connections > 8) {
			err = errors.New("must be from 1 to 8")
		}
	case "trypaths":
		c.TryPaths, err = strconv.Atoi(v)
		if err == nil && c.TryPaths != 0 && (c.TryPaths < 9 || c.TryPaths > 32) {
			err = errors.New("must be 0, or from 9 to 32")
		}
	case "redundant":
		c.Redundant, err = yes(v)
	case "mptcp":
		c.MPTCP, err = yes(v)
	case "listen":
		c.Listen = v
	case "proxylisten":
		c.ProxyListen = v
	case "protocols":
		c.H2, c.H3 = false, false
		for _, f := range strings.Split(v, ",") {
			switch strings.TrimSpace(f) {
			case "h2":
				c.H2 = true
			case "h3":
				c.H3 = true
			default:
				return errors.New(`must be "h2", "h3" or "h2, h3"`)
			}
		}
	case "path":
		c.Path = v
		if !strings.HasPrefix(v, "/") {
			err = errors.New("must start with /")
		}
	case "cert":
		c.Cert = v
	case "key":
		c.Key = v
	default:
		err = errUnknownKey
	}
	return err
}

func yes(v string) (bool, error) {
	if v != "yes" && v != "no" {
		return false, errors.New(`must be "yes" or "no"`)
	}
	return v == "yes", nil
}

func (p *Peer) set(k, v string) (err error) {
	switch k {
	case "publickey":
		p.PublicKey, err = ParseKey(v)
	case "presharedkey":
		p.PresharedKey, err = ParseKey(v)
	case "allowedips":
		p.AllowedIPs, err = prefixes(p.AllowedIPs, v)
	case "endpoint":
		p.Endpoint = v
	case "persistentkeepalive":
		if v == "off" {
			v = "0"
		}
		p.Keepalive, err = strconv.Atoi(v)
		if err == nil && (p.Keepalive < 0 || p.Keepalive > 65535) {
			err = errors.New("out of range")
		}
	default:
		err = errUnknownKey
	}
	return err
}

func checkBulkMbps(mbps int) error {
	if mbps < 0 || mbps > 1000000 {
		return errors.New("BulkMbps must be from 0 to 1000000 Mbit/s")
	}
	return nil
}

// CheckPerformance is shared by the file parser, the Bind and the benchmark.
func CheckPerformance(profile string, mbps int) error {
	switch profile {
	case "", "standard", "efficient", "smooth":
	default:
		return errors.New(`PerformanceProfile must be "standard", "efficient" or "smooth"`)
	}
	if err := checkBulkMbps(mbps); err != nil {
		return err
	}
	if mbps != 0 && profile != "smooth" {
		return errors.New("BulkMbps requires PerformanceProfile = smooth")
	}
	return nil
}

func (c *Config) validate() error {
	if err := CheckPerformance(c.PerformanceProfile, c.BulkMbps); err != nil {
		return err
	}
	if c.PrivateKey == "" {
		return errors.New("[Interface] PrivateKey is required")
	}
	if len(c.Addresses) == 0 {
		return errors.New("[Interface] Address is required")
	}
	if c.Listen != "" && (c.Cert == "" || c.Key == "") {
		return errors.New("Listen needs Cert and Key (see the gencert command)")
	}
	for i, p := range c.Peers {
		if p.PublicKey == "" {
			return fmt.Errorf("peer %d: PublicKey is required", i+1)
		}
	}
	return nil
}

// UAPI renders the WireGuard part in wireguard-go's IpcSet format.
func (c *Config) UAPI() string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\n", c.PrivateKey)
	for _, p := range c.Peers {
		fmt.Fprintf(&b, "public_key=%s\nreplace_allowed_ips=true\n", p.PublicKey)
		if p.PresharedKey != "" {
			fmt.Fprintf(&b, "preshared_key=%s\n", p.PresharedKey)
		}
		for _, a := range p.AllowedIPs {
			fmt.Fprintf(&b, "allowed_ip=%s\n", a)
		}
		if p.Endpoint != "" {
			fmt.Fprintf(&b, "endpoint=%s\n", p.Endpoint)
		}
		fmt.Fprintf(&b, "persistent_keepalive_interval=%d\n", p.Keepalive)
	}
	return b.String()
}

// ParseAddrs parses addresses that are separated by commas.
func ParseAddrs(s string) (list []netip.Addr, err error) {
	for _, f := range strings.Split(s, ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(f))
		if err != nil {
			return nil, err
		}
		list = append(list, a)
	}
	return list, nil
}

func prefixes(dst []netip.Prefix, s string) ([]netip.Prefix, error) {
	for _, f := range strings.Split(s, ",") {
		f = strings.TrimSpace(f)
		if !strings.Contains(f, "/") {
			a, err := netip.ParseAddr(f)
			if err != nil {
				return nil, err
			}
			dst = append(dst, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			return nil, err
		}
		dst = append(dst, p)
	}
	return dst, nil
}
