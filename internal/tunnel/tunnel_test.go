package tunnel

import (
	"bytes"
	"context"
	"io"
	"net"
	"testing"
	"time"

	"toyvpn/internal/proto"
)

// fakeDev stands in for a TUN device, so the whole tunnel runs without root.
// toApp: packets the "kernel" hands to toyvpn. fromApp: what toyvpn injects.
type fakeDev struct {
	toApp, fromApp chan []byte
	done           chan struct{}
}

func newFakeDev() *fakeDev {
	return &fakeDev{make(chan []byte, 16), make(chan []byte, 16), make(chan struct{})}
}

func (d *fakeDev) Read(p []byte) (int, error) {
	select {
	case b := <-d.toApp:
		return copy(p, b), nil
	case <-d.done:
		return 0, io.EOF
	}
}

func (d *fakeDev) Write(p []byte) (int, error) {
	d.fromApp <- append([]byte{}, p...)
	return len(p), nil
}

func (d *fakeDev) Close() { close(d.done) }

func listen(t *testing.T) *net.UDPConn {
	t.Helper()
	c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func expect(t *testing.T, ch chan []byte, want []byte) {
	t.Helper()
	select {
	case got := <-ch:
		if !bytes.Equal(got, want) {
			t.Fatalf("got %q, want %q", got, want)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("packet %q never arrived", want)
	}
}

func TestEndToEnd(t *testing.T) {
	ck, _ := proto.GeneratePrivateKey()
	sk, _ := proto.GeneratePrivateKey()
	cid, _ := proto.NewIdentity(ck, sk.Public())
	sid, _ := proto.NewIdentity(sk, ck.Public())

	sconn, cconn := listen(t), listen(t)
	sdev, cdev := newFakeDev(), newFakeDev()
	srv := New(Config{Role: Server, Identity: sid, Conn: sconn, Device: sdev, Logf: t.Logf})
	cli := New(Config{Role: Client, Identity: cid, Conn: cconn, Device: cdev,
		ServerAddr: sconn.LocalAddr().(*net.UDPAddr), RetryEvery: 50 * time.Millisecond, Logf: t.Logf})

	ctx, cancel := context.WithCancel(context.Background())
	defer func() {
		cancel()
		sconn.Close()
		cconn.Close()
		sdev.Close()
		cdev.Close()
	}()
	go srv.Run(ctx)
	go cli.Run(ctx)

	deadline := time.Now().Add(3 * time.Second)
	for !cli.Established() {
		if time.Now().After(deadline) {
			t.Fatal("handshake never completed")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The client must send first: the server learns where the client is from
	// the client's first authenticated packet.
	cdev.toApp <- []byte("GET / from client")
	expect(t, sdev.fromApp, []byte("GET / from client"))
	sdev.toApp <- []byte("200 OK from server")
	expect(t, cdev.fromApp, []byte("200 OK from server"))

	// A stranger with a different key gets nothing through.
	stranger, _ := proto.GeneratePrivateKey()
	sxid, _ := proto.NewIdentity(stranger, sk.Public())
	_, init, _ := sxid.CreateInit(time.Now())
	evil := listen(t)
	defer evil.Close()
	before := srv.Dropped.Load()
	evil.WriteToUDP(init, sconn.LocalAddr().(*net.UDPAddr))
	time.Sleep(100 * time.Millisecond)
	if srv.Dropped.Load() != before+1 {
		t.Fatal("the stranger's handshake was not dropped")
	}
	// ...and the real client still works afterwards.
	cdev.toApp <- []byte("still here")
	expect(t, sdev.fromApp, []byte("still here"))
}
