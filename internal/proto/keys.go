// Package proto is the cryptographic core of toyvpn: keys, the handshake that
// agrees on fresh session keys, and the per-packet encryption.
package proto

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// KeySize is the size of an X25519 key in bytes.
const KeySize = 32

// PrivateKey is an X25519 private key. Never send it anywhere.
type PrivateKey [KeySize]byte

// PublicKey is an X25519 public key. Safe to share; the other side needs it.
type PublicKey [KeySize]byte

// GeneratePrivateKey returns a new random private key.
func GeneratePrivateKey() (PrivateKey, error) {
	var k PrivateKey
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return k, err
	}
	copy(k[:], priv.Bytes())
	return k, nil
}

// Public derives the public key that belongs to k.
func (k PrivateKey) Public() PublicKey {
	var p PublicKey
	priv, err := ecdh.X25519().NewPrivateKey(k[:])
	if err != nil {
		panic(err) // only fails on a wrong length, impossible for a [32]byte
	}
	copy(p[:], priv.PublicKey().Bytes())
	return p
}

func (k PrivateKey) String() string { return base64.StdEncoding.EncodeToString(k[:]) }
func (p PublicKey) String() string  { return base64.StdEncoding.EncodeToString(p[:]) }

// dh is the Diffie-Hellman step: my private key + your public key gives a
// shared secret that only the two of us can compute.
func dh(priv PrivateKey, pub PublicKey) ([]byte, error) {
	sk, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		return nil, err
	}
	pk, err := ecdh.X25519().NewPublicKey(pub[:])
	if err != nil {
		return nil, err
	}
	// ECDH refuses "low-order" public keys, which would force the shared
	// secret to all zeros, a classic way to break naive implementations.
	out, err := sk.ECDH(pk)
	if err != nil {
		return nil, errors.New("peer public key is invalid (low-order point)")
	}
	return out, nil
}

func parseKey(s string) ([KeySize]byte, error) {
	var k [KeySize]byte
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return k, fmt.Errorf("key is not base64: %w", err)
	}
	if len(b) != KeySize {
		return k, fmt.Errorf("key is %d bytes, want %d", len(b), KeySize)
	}
	copy(k[:], b)
	return k, nil
}

// ParsePrivateKey reads a base64 private key.
func ParsePrivateKey(s string) (PrivateKey, error) {
	k, err := parseKey(s)
	return PrivateKey(k), err
}

// ParsePublicKey reads a base64 public key.
func ParsePublicKey(s string) (PublicKey, error) {
	k, err := parseKey(s)
	return PublicKey(k), err
}

// LoadPrivateKey reads a private key file and refuses one that other users
// on the machine could read.
func LoadPrivateKey(path string) (PrivateKey, error) {
	st, err := os.Stat(path)
	if err != nil {
		return PrivateKey{}, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return PrivateKey{}, fmt.Errorf("%s is readable by other users; run: chmod 600 %s", path, path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return PrivateKey{}, err
	}
	return ParsePrivateKey(string(b))
}

// LoadPublicKey reads a public key file.
func LoadPublicKey(path string) (PublicKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return PublicKey{}, err
	}
	return ParsePublicKey(string(b))
}
