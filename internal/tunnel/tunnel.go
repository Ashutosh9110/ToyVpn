// Package tunnel moves packets between the TUN device and the UDP socket:
//
//	app -> kernel -> tun0 -> [Read, Seal] -> UDP -> network
//	network -> UDP -> [Open, Write] -> tun0 -> kernel -> app
package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"toyvpn/internal/proto"
)

type Role int

const (
	Server Role = iota
	Client
)

func (r Role) String() string {
	if r == Server {
		return "server"
	}
	return "client"
}

type Config struct {
	Role       Role
	Identity   *proto.Identity
	Conn       *net.UDPConn
	Device     io.ReadWriter // the TUN device, or a fake in tests
	ServerAddr *net.UDPAddr  // client only

	RetryEvery     time.Duration // client: resend Init while no session; default 5s
	RekeyAfter     time.Duration // client: fresh handshake after this; default 2m
	KeepaliveEvery time.Duration // client: empty packet to keep NAT open; default 25s

	Logf func(format string, args ...any)
}

type Stats struct {
	TxPackets, RxPackets, Dropped atomic.Uint64
}

type Tunnel struct {
	cfg Config
	Stats

	cur, prev atomic.Pointer[proto.Session] // prev lets in-flight packets survive a rekey
	peer      atomic.Pointer[net.UDPAddr]

	mu         sync.Mutex
	pending    *proto.PendingHandshake // client
	lastInitTS uint64                  // server
}

func New(cfg Config) *Tunnel {
	if cfg.RetryEvery == 0 {
		cfg.RetryEvery = 5 * time.Second
	}
	if cfg.RekeyAfter == 0 {
		cfg.RekeyAfter = 2 * time.Minute
	}
	if cfg.KeepaliveEvery == 0 {
		cfg.KeepaliveEvery = 25 * time.Second
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Tunnel{cfg: cfg}
}

// Established reports whether a handshake has completed.
func (t *Tunnel) Established() bool { return t.cur.Load() != nil }

// Run moves packets until ctx is cancelled or a read fails. Close the Conn
// and Device after it returns to stop the reader goroutines.
func (t *Tunnel) Run(ctx context.Context) error {
	errc := make(chan error, 2)
	go func() { errc <- t.deviceToNetwork() }()
	go func() { errc <- t.networkToDevice() }()
	if t.cfg.Role == Client {
		t.peer.Store(t.cfg.ServerAddr)
		go t.clientTimers(ctx)
	}
	select {
	case <-ctx.Done():
		return nil
	case err := <-errc:
		return err
	}
}

func (t *Tunnel) deviceToNetwork() error {
	buf := make([]byte, 65535)
	for {
		n, err := t.cfg.Device.Read(buf)
		if err != nil {
			return fmt.Errorf("read tun: %w", err)
		}
		if !t.send(buf[:n]) {
			t.Dropped.Add(1) // no session yet, or the peer address is unknown
		}
	}
}

func (t *Tunnel) send(plaintext []byte) bool {
	s, peer := t.cur.Load(), t.peer.Load()
	if s == nil || peer == nil {
		return false
	}
	pkt, err := s.Seal(plaintext)
	if err != nil {
		t.cfg.Logf("seal: %v", err)
		return false
	}
	if _, err := t.cfg.Conn.WriteToUDP(pkt, peer); err != nil {
		t.cfg.Logf("send to %s: %v", peer, err)
		return false
	}
	t.TxPackets.Add(1)
	return true
}

func (t *Tunnel) networkToDevice() error {
	buf := make([]byte, 65535)
	for {
		n, from, err := t.cfg.Conn.ReadFromUDP(buf)
		if err != nil {
			return fmt.Errorf("read udp: %w", err)
		}
		if n == 0 {
			continue
		}
		pkt := buf[:n]
		switch {
		case pkt[0] == proto.TypeInit && t.cfg.Role == Server:
			t.handleInit(pkt, from)
		case pkt[0] == proto.TypeResponse && t.cfg.Role == Client:
			t.handleResponse(pkt, from)
		case pkt[0] == proto.TypeData:
			t.handleData(pkt, from)
		default:
			t.Dropped.Add(1)
		}
	}
}

func (t *Tunnel) rotate(s *proto.Session) {
	t.prev.Store(t.cur.Load())
	t.cur.Store(s)
}

func (t *Tunnel) handleInit(pkt []byte, from *net.UDPAddr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	resp, s, ts, err := t.cfg.Identity.ConsumeInit(pkt, t.lastInitTS)
	if err != nil {
		t.Dropped.Add(1)
		t.cfg.Logf("handshake from %s rejected: %v", from, err)
		return
	}
	t.lastInitTS = ts
	t.rotate(s)
	t.peer.Store(from)
	if _, err := t.cfg.Conn.WriteToUDP(resp, from); err != nil {
		t.cfg.Logf("send response to %s: %v", from, err)
		return
	}
	t.cfg.Logf("handshake with %s complete", from)
}

func (t *Tunnel) handleResponse(pkt []byte, from *net.UDPAddr) {
	srv := t.cfg.ServerAddr
	if !from.IP.Equal(srv.IP) || from.Port != srv.Port {
		t.Dropped.Add(1)
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s, err := t.cfg.Identity.ConsumeResponse(t.pending, pkt)
	if err != nil {
		t.Dropped.Add(1)
		t.cfg.Logf("handshake response rejected: %v", err)
		return
	}
	t.pending = nil
	t.rotate(s)
	t.cfg.Logf("handshake with %s complete", from)
}

func (t *Tunnel) handleData(pkt []byte, from *net.UDPAddr) {
	var pt []byte
	ok := false
	for _, s := range []*proto.Session{t.cur.Load(), t.prev.Load()} {
		if s == nil {
			continue
		}
		var err error
		if pt, err = s.Open(pkt); err == nil {
			ok = true
			break
		}
	}
	if !ok {
		t.Dropped.Add(1)
		return
	}
	// Roaming: if the client's address changed (new Wi-Fi, NAT rebinding),
	// follow it. Only after the packet authenticated, or anyone could
	// redirect our traffic by sending junk from another address.
	if t.cfg.Role == Server {
		t.peer.Store(from)
	}
	t.RxPackets.Add(1)
	if len(pt) == 0 {
		return // keepalive
	}
	if _, err := t.cfg.Device.Write(pt); err != nil {
		t.cfg.Logf("write tun: %v", err)
	}
}

func (t *Tunnel) startHandshake() {
	t.mu.Lock()
	p, msg, err := t.cfg.Identity.CreateInit(time.Now())
	if err == nil {
		t.pending = p
	}
	t.mu.Unlock()
	if err != nil {
		t.cfg.Logf("create handshake: %v", err)
		return
	}
	if _, err := t.cfg.Conn.WriteToUDP(msg, t.cfg.ServerAddr); err != nil {
		t.cfg.Logf("send handshake: %v", err)
	}
}

func (t *Tunnel) clientTimers(ctx context.Context) {
	t.startHandshake()
	retry := time.NewTicker(t.cfg.RetryEvery)
	defer retry.Stop()
	keep := time.NewTicker(t.cfg.KeepaliveEvery)
	defer keep.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-retry.C:
			if s := t.cur.Load(); s == nil || time.Since(s.Created) > t.cfg.RekeyAfter {
				t.startHandshake()
			}
		case <-keep.C:
			t.send(nil)
		}
	}
}
