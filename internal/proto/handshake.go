package proto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"time"
)

// Message types: the first byte of every UDP packet.
const (
	TypeInit     byte = 1 // client -> server: "let's start a session"
	TypeResponse byte = 2 // server -> client: "agreed, here is my half"
	TypeData     byte = 4 // an encrypted IP packet (or an empty keepalive)
)

const (
	macSize      = sha256.Size
	initSize     = 1 + KeySize + 8 + macSize // type | ephemeral | timestamp | mac
	responseSize = 1 + KeySize + macSize     // type | ephemeral | mac
)

var (
	ErrMalformed = errors.New("malformed packet")
	ErrBadMAC    = errors.New("handshake MAC does not verify (wrong key or tampered)")
	ErrStale     = errors.New("handshake timestamp is not newer than the last one (replayed?)")
)

// Identity holds the long-term keys of this side and of the one peer it
// talks to. toyvpn is point-to-point: one server, one client.
//
// Handshake (a simplified cousin of WireGuard's Noise IK):
//
//	static secret  ss = DH(my static private, peer static public)
//	client -> server  Init     = 1 | Ec | timestamp | HMAC(k_init, ...)
//	server -> client  Response = 2 | Es | HMAC(k_resp, ... | init's MAC)
//	session keys = HKDF(ikm = DH(ec, Es) | ss, salt = Ec | Es)
//
// The MACs prove each side holds a static key (authentication). The
// ephemeral keys Ec/Es are new for every handshake, so recording traffic
// today and stealing the static keys later does not decrypt it (forward
// secrecy). The timestamp stops a recorded Init from being replayed.
type Identity struct {
	local      PrivateKey
	localPub   PublicKey
	peer       PublicKey
	static     []byte
	initMACKey []byte
	respMACKey []byte
}

// NewIdentity prepares the keys for one side of the tunnel.
func NewIdentity(local PrivateKey, peer PublicKey) (*Identity, error) {
	ss, err := dh(local, peer)
	if err != nil {
		return nil, err
	}
	id := &Identity{local: local, localPub: local.Public(), peer: peer, static: ss}
	if id.initMACKey, err = id.derive(ss, nil, "toyvpn v1 init mac", 32); err != nil {
		return nil, err
	}
	if id.respMACKey, err = id.derive(ss, nil, "toyvpn v1 resp mac", 32); err != nil {
		return nil, err
	}
	return id, nil
}

// LocalPublic is this side's public key, for logging.
func (id *Identity) LocalPublic() PublicKey { return id.localPub }

// derive runs HKDF. Both sides must feed identical "info", so the two public
// keys are put in a fixed (sorted) order rather than "mine, then yours".
func (id *Identity) derive(secret, salt []byte, label string, n int) ([]byte, error) {
	lo, hi := id.localPub, id.peer
	if bytes.Compare(lo[:], hi[:]) > 0 {
		lo, hi = hi, lo
	}
	return hkdf.Key(sha256.New, secret, salt, label+string(lo[:])+string(hi[:]), n)
}

func hmacSum(key []byte, parts ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	return m.Sum(nil)
}

// PendingHandshake is what the client remembers between sending Init and
// receiving Response.
type PendingHandshake struct {
	eph     PrivateKey
	ephPub  PublicKey
	initMAC []byte
}

// CreateInit builds the client's first handshake message.
func (id *Identity) CreateInit(now time.Time) (*PendingHandshake, []byte, error) {
	eph, err := GeneratePrivateKey()
	if err != nil {
		return nil, nil, err
	}
	ephPub := eph.Public()
	msg := make([]byte, 0, initSize)
	msg = append(msg, TypeInit)
	msg = append(msg, ephPub[:]...)
	msg = binary.BigEndian.AppendUint64(msg, uint64(now.UnixNano()))
	mac := hmacSum(id.initMACKey, msg)
	msg = append(msg, mac...)
	return &PendingHandshake{eph: eph, ephPub: ephPub, initMAC: mac}, msg, nil
}

// ConsumeInit is the server's side: verify the Init, build the Response and
// the new session. lastTS is the newest Init timestamp accepted so far; the
// caller stores the returned ts after success.
func (id *Identity) ConsumeInit(msg []byte, lastTS uint64) (resp []byte, s *Session, ts uint64, err error) {
	if len(msg) != initSize || msg[0] != TypeInit {
		return nil, nil, 0, ErrMalformed
	}
	body, mac := msg[:initSize-macSize], msg[initSize-macSize:]
	// hmac.Equal is constant-time: comparing byte-by-byte and stopping at the
	// first difference leaks, through timing, how many bytes were right.
	if !hmac.Equal(mac, hmacSum(id.initMACKey, body)) {
		return nil, nil, 0, ErrBadMAC
	}
	ts = binary.BigEndian.Uint64(body[1+KeySize:])
	if ts <= lastTS {
		return nil, nil, 0, ErrStale
	}
	var clientEph PublicKey
	copy(clientEph[:], body[1:1+KeySize])

	eph, err := GeneratePrivateKey()
	if err != nil {
		return nil, nil, 0, err
	}
	ephPub := eph.Public()
	resp = make([]byte, 0, responseSize)
	resp = append(resp, TypeResponse)
	resp = append(resp, ephPub[:]...)
	// Including the Init's MAC binds this Response to that exact Init.
	resp = append(resp, hmacSum(id.respMACKey, resp, mac)...)

	s, err = id.newSession(eph, clientEph, clientEph, ephPub, false)
	if err != nil {
		return nil, nil, 0, err
	}
	return resp, s, ts, nil
}

// ConsumeResponse is the client's side: verify the Response and finish.
func (id *Identity) ConsumeResponse(p *PendingHandshake, msg []byte) (*Session, error) {
	if p == nil || len(msg) != responseSize || msg[0] != TypeResponse {
		return nil, ErrMalformed
	}
	body, mac := msg[:1+KeySize], msg[1+KeySize:]
	if !hmac.Equal(mac, hmacSum(id.respMACKey, body, p.initMAC)) {
		return nil, ErrBadMAC
	}
	var serverEph PublicKey
	copy(serverEph[:], body[1:])
	return id.newSession(p.eph, serverEph, p.ephPub, serverEph, true)
}

func (id *Identity) newSession(localEph PrivateKey, remoteEph, initEph, respEph PublicKey, initiator bool) (*Session, error) {
	ee, err := dh(localEph, remoteEph)
	if err != nil {
		return nil, err
	}
	ikm := append(ee, id.static...)
	salt := append(append([]byte{}, initEph[:]...), respEph[:]...)
	okm, err := id.derive(ikm, salt, "toyvpn v1 session", 64)
	if err != nil {
		return nil, err
	}
	// One key per direction, so the two sides never encrypt with the same
	// key and nonce.
	send, recv := okm[:32], okm[32:]
	if !initiator {
		send, recv = recv, send
	}
	return newSession(send, recv)
}
