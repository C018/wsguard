package config

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
)

// Keys are in base64 in files, and in hex in a Config, as WireGuard's own protocol
// has them.

// ParseKey returns a key from a file in hex.
func ParseKey(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", errors.New("not a base64 32-byte key")
	}
	return hex.EncodeToString(b), nil
}

// FormatKey returns a key as it is in files.
func FormatKey(key string) string {
	b, _ := hex.DecodeString(key)
	return base64.StdEncoding.EncodeToString(b)
}

// NewKey returns a new private key.
func NewKey() string {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		panic(err) // rand.Reader never fails
	}
	return hex.EncodeToString(k.Bytes())
}

// PublicKey returns the public key of a private one, or "" if that is not valid.
func PublicKey(priv string) string {
	b, err := hex.DecodeString(priv)
	if err != nil {
		return ""
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return ""
	}
	return hex.EncodeToString(k.PublicKey().Bytes())
}
