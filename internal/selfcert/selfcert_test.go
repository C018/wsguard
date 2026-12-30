package selfcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

func TestPinnedConfig(t *testing.T) {
	selfSigned := func(host string) tls.Certificate {
		certPEM, keyPEM, err := Generate([]string{host}, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		c, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	// sign returns a certificate from an authority, with the chain up to it, or a new
	// authority if there is none.
	sign := func(by *tls.Certificate, valid time.Duration, c x509.Certificate) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		c.SerialNumber, c.NotBefore, c.NotAfter = big.NewInt(time.Now().UnixNano()), time.Now().Add(-2*time.Hour), time.Now().Add(valid)
		out := tls.Certificate{PrivateKey: key}
		parent, signer := &c, key
		if by != nil {
			parent, signer = by.Leaf, by.PrivateKey.(*ecdsa.PrivateKey)
			out.Certificate = by.Certificate
		}
		der, err := x509.CreateCertificate(rand.Reader, &c, parent, &key.PublicKey, signer)
		if err != nil {
			t.Fatal(err)
		}
		out.Certificate = append([][]byte{der}, out.Certificate...)
		out.Leaf, _ = x509.ParseCertificate(der)
		return out
	}
	authority := func(name string) x509.Certificate {
		return x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	}
	root := sign(nil, time.Hour, authority("root"))
	between := sign(&root, time.Hour, authority("between"))
	between.Certificate = between.Certificate[:1] // servers do not send the root
	cdn := x509.Certificate{DNSNames: []string{"cdn.test"}, IPAddresses: []net.IP{net.IPv4(192, 0, 2, 1)}}

	pinned := selfSigned("192.0.2.1")
	cfg, err := PinnedConfig(Pin(pinned.Certificate[0]))
	if err != nil {
		t.Fatal(err)
	}
	cfg.RootCAs = x509.NewCertPool()
	cfg.RootCAs.AddCert(root.Leaf)

	for _, c := range []struct {
		what, host string
		cert       tls.Certificate
		ok         bool
	}{
		{"pinned, by address", "192.0.2.1", pinned, true},
		{"pinned, by any name", "cdn.test", pinned, true},
		{"from an authority, by address", "192.0.2.1", sign(&between, time.Hour, cdn), false},
		{"from an authority, by its name", "cdn.test", sign(&between, time.Hour, cdn), true},
		{"from an authority, by another name", "vpn.test", sign(&between, time.Hour, cdn), false},
		{"from an authority, expired", "cdn.test", sign(&between, -time.Hour, cdn), false},
		{"self-signed, by its name", "cdn.test", selfSigned("cdn.test"), false},
	} {
		l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{c.cert}})
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			if s, err := l.Accept(); err == nil {
				s.(*tls.Conn).Handshake()
				s.Close()
			}
		}()
		own := cfg.Clone()
		own.ServerName = c.host
		conn, err := tls.Dial("tcp", l.Addr().String(), own)
		if err == nil {
			conn.Close()
		}
		if t.Logf("%s: %v", c.what, err); (err == nil) != c.ok {
			t.Errorf("%s: unexpected", c.what)
		}
		l.Close()
	}
}
