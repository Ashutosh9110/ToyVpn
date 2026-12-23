package proto

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const headerSize = 1 + 8 // type | counter

// Overhead is what toyvpn adds to every IP packet. Add 28 for the outer
// IPv4+UDP headers: 25 + 28 = 53, so a 1500-byte link leaves room for a
// 1447-byte inner packet. The lab uses MTU 1420 on tun0 for margin.
const Overhead = headerSize + chacha20poly1305.Overhead

// RejectAfterMessages stops a session long before the 64-bit counter could
// wrap: a repeated nonce under the same key breaks ChaCha20-Poly1305 outright.
const RejectAfterMessages = 1 << 60

var (
	ErrReplay    = errors.New("replayed or too-old packet")
	ErrBadTag    = errors.New("packet failed authentication (wrong key or tampered)")
	ErrExhausted = errors.New("session used up; rekey")
)

// Session encrypts and decrypts data packets with the keys from one
// handshake. Safe for concurrent use.
type Session struct {
	send, recv  cipher.AEAD
	sendCounter atomic.Uint64
	mu          sync.Mutex
	window      replayWindow
	Created     time.Time
}

func newSession(sendKey, recvKey []byte) (*Session, error) {
	send, err := chacha20poly1305.New(sendKey)
	if err != nil {
		return nil, err
	}
	recv, err := chacha20poly1305.New(recvKey)
	if err != nil {
		return nil, err
	}
	return &Session{send: send, recv: recv, Created: time.Now()}, nil
}

// The counter is the nonce. Because the key is new per session and the
// counter only goes up, a (key, nonce) pair is never reused.
func nonceFor(n uint64) []byte {
	nonce := make([]byte, chacha20poly1305.NonceSize)
	binary.BigEndian.PutUint64(nonce[4:], n)
	return nonce
}

// Seal encrypts one packet: type | counter | ciphertext+tag. The header is
// authenticated too ("additional data"), so nobody can change the counter.
func (s *Session) Seal(plaintext []byte) ([]byte, error) {
	n := s.sendCounter.Add(1) - 1
	if n >= RejectAfterMessages {
		return nil, ErrExhausted
	}
	var hdr [headerSize]byte
	hdr[0] = TypeData
	binary.BigEndian.PutUint64(hdr[1:], n)
	out := make([]byte, headerSize, headerSize+len(plaintext)+chacha20poly1305.Overhead)
	copy(out, hdr[:])
	return s.send.Seal(out, nonceFor(n), plaintext, hdr[:]), nil
}

// Open authenticates and decrypts one packet, rejecting replays.
func (s *Session) Open(pkt []byte) ([]byte, error) {
	if len(pkt) < headerSize+chacha20poly1305.Overhead || pkt[0] != TypeData {
		return nil, ErrMalformed
	}
	n := binary.BigEndian.Uint64(pkt[1:headerSize])

	// Cheap early reject before spending CPU on decryption.
	s.mu.Lock()
	fresh := s.window.check(n)
	s.mu.Unlock()
	if !fresh {
		return nil, ErrReplay
	}

	pt, err := s.recv.Open(nil, nonceFor(n), pkt[headerSize:], pkt[:headerSize])
	if err != nil {
		return nil, ErrBadTag
	}

	// Check again under the lock: two copies of the same packet can both pass
	// the early check, and only one of them may get through.
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.window.check(n) {
		return nil, ErrReplay
	}
	s.window.update(n)
	return pt, nil
}
