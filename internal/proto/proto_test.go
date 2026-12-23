package proto

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func mustKey(t *testing.T) PrivateKey {
	t.Helper()
	k, err := GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func pair(t *testing.T) (client, server *Identity) {
	t.Helper()
	ck, sk := mustKey(t), mustKey(t)
	var err error
	if client, err = NewIdentity(ck, sk.Public()); err != nil {
		t.Fatal(err)
	}
	if server, err = NewIdentity(sk, ck.Public()); err != nil {
		t.Fatal(err)
	}
	return
}

func handshake(t *testing.T, c, s *Identity) (cs, ss *Session) {
	t.Helper()
	p, init, err := c.CreateInit(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	resp, ss, _, err := s.ConsumeInit(init, 0)
	if err != nil {
		t.Fatal(err)
	}
	if cs, err = c.ConsumeResponse(p, resp); err != nil {
		t.Fatal(err)
	}
	return
}

func TestKeyRoundTrip(t *testing.T) {
	k := mustKey(t)
	back, err := ParsePrivateKey(k.String())
	if err != nil || back != k {
		t.Fatalf("private key did not round-trip: %v", err)
	}
	pub, err := ParsePublicKey(k.Public().String())
	if err != nil || pub != k.Public() {
		t.Fatalf("public key did not round-trip: %v", err)
	}
}

func TestBothDirections(t *testing.T) {
	c, s := pair(t)
	cs, ss := handshake(t, c, s)
	for _, tc := range []struct {
		name     string
		from, to *Session
	}{{"client->server", cs, ss}, {"server->client", ss, cs}} {
		pkt, err := tc.from.Seal([]byte("hello " + tc.name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := tc.to.Open(pkt)
		if err != nil || string(got) != "hello "+tc.name {
			t.Fatalf("%s: got %q, %v", tc.name, got, err)
		}
	}
}

func TestWrongKeyCannotHandshake(t *testing.T) {
	c, s := pair(t)
	// An attacker who knows the server's PUBLIC key but not the client's private one.
	attacker, err := NewIdentity(mustKey(t), s.peer)
	if err != nil {
		t.Fatal(err)
	}
	_ = c
	_, init, _ := attacker.CreateInit(time.Now())
	if _, _, _, err := s.ConsumeInit(init, 0); !errors.Is(err, ErrBadMAC) {
		t.Fatalf("server accepted a handshake from the wrong key: %v", err)
	}
}

func TestInitReplayRefused(t *testing.T) {
	c, s := pair(t)
	_, init, _ := c.CreateInit(time.Now())
	_, _, ts, err := s.ConsumeInit(init, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.ConsumeInit(init, ts); !errors.Is(err, ErrStale) {
		t.Fatalf("replayed Init was accepted: %v", err)
	}
}

func TestTamperedPacketRejected(t *testing.T) {
	c, s := pair(t)
	cs, ss := handshake(t, c, s)
	pkt, _ := cs.Seal([]byte("pay 100"))
	for i := range pkt {
		bad := append([]byte{}, pkt...)
		bad[i] ^= 0x01
		if _, err := ss.Open(bad); err == nil {
			t.Fatalf("flipping byte %d went undetected", i)
		}
	}
}

func TestEachHandshakeHasFreshKeys(t *testing.T) {
	c, s := pair(t)
	cs1, _ := handshake(t, c, s)
	_, ss2 := handshake(t, c, s)
	pkt, _ := cs1.Seal([]byte("old session"))
	if _, err := ss2.Open(pkt); err == nil {
		t.Fatal("a packet from an old session opened under a new one")
	}
}

func TestReorderedPacketsAccepted(t *testing.T) {
	c, s := pair(t)
	cs, ss := handshake(t, c, s)
	var pkts [][]byte
	for i := 0; i < 10; i++ {
		p, _ := cs.Seal([]byte{byte(i)})
		pkts = append(pkts, p)
	}
	for _, i := range []int{3, 0, 9, 1, 2, 8, 4, 7, 5, 6} {
		if _, err := ss.Open(pkts[i]); err != nil {
			t.Fatalf("out-of-order packet %d refused: %v", i, err)
		}
	}
	if _, err := ss.Open(pkts[4]); !errors.Is(err, ErrReplay) {
		t.Fatalf("second copy of packet 4 accepted: %v", err)
	}
}

func TestTooOldPacketRefused(t *testing.T) {
	c, s := pair(t)
	cs, ss := handshake(t, c, s)
	first, _ := cs.Seal([]byte("first"))
	for i := 0; i < windowSize+1; i++ {
		p, _ := cs.Seal(nil)
		if _, err := ss.Open(p); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := ss.Open(first); !errors.Is(err, ErrReplay) {
		t.Fatalf("packet older than the window accepted: %v", err)
	}
}

// Fires the same packet from many goroutines at once. Exactly one copy may
// get through. A sequential loop would not exercise the race at all.
func TestParallelDuplicatesOnlyOneAccepted(t *testing.T) {
	c, s := pair(t)
	for round := 0; round < 200; round++ {
		cs, ss := handshake(t, c, s)
		pkt, _ := cs.Seal([]byte("once"))
		var ok atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				if _, err := ss.Open(pkt); err == nil {
					ok.Add(1)
				}
			}()
		}
		close(start)
		wg.Wait()
		if n := ok.Load(); n != 1 {
			t.Fatalf("round %d: %d copies of one packet accepted, want 1", round, n)
		}
	}
}
