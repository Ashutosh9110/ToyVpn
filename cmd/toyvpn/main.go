// Command toyvpn is a learning VPN: one server, one client, TUN + UDP,
// X25519 handshake, ChaCha20-Poly1305 packets. Not for real-world privacy.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"

	"toyvpn/internal/proto"
	"toyvpn/internal/tun"
	"toyvpn/internal/tunnel"
)

const usage = `usage:
  toyvpn genkey                       print a new private key
  toyvpn pubkey < private.key         print the public key for it
  toyvpn server -key F -peer F [-listen ADDR] [-tun NAME]
  toyvpn client -key F -peer F -server HOST:PORT [-tun NAME]`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "genkey":
		var k proto.PrivateKey
		if k, err = proto.GeneratePrivateKey(); err == nil {
			fmt.Println(k)
		}
	case "pubkey":
		var b []byte
		var k proto.PrivateKey
		if b, err = io.ReadAll(os.Stdin); err == nil {
			if k, err = proto.ParsePrivateKey(string(b)); err == nil {
				fmt.Println(k.Public())
			}
		}
	case "server":
		err = run(tunnel.Server, os.Args[2:])
	case "client":
		err = run(tunnel.Client, os.Args[2:])
	default:
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "toyvpn:", err)
		os.Exit(1)
	}
}

func run(role tunnel.Role, args []string) error {
	fs := flag.NewFlagSet(role.String(), flag.ExitOnError)
	keyPath := fs.String("key", "", "file with this side's private key")
	peerPath := fs.String("peer", "", "file with the other side's public key")
	tunName := fs.String("tun", "tun0", "TUN interface to attach to")
	defListen := ":51820"
	if role == tunnel.Client {
		defListen = ":0" // any free port
	}
	listen := fs.String("listen", defListen, "local UDP address")
	server := fs.String("server", "", "server HOST:PORT (client only)")
	fs.Parse(args)

	if *keyPath == "" || *peerPath == "" {
		return fmt.Errorf("-key and -peer are required")
	}
	priv, err := proto.LoadPrivateKey(*keyPath)
	if err != nil {
		return err
	}
	peer, err := proto.LoadPublicKey(*peerPath)
	if err != nil {
		return err
	}
	id, err := proto.NewIdentity(priv, peer)
	if err != nil {
		return err
	}

	cfg := tunnel.Config{Role: role, Identity: id, Logf: log.Printf}
	if role == tunnel.Client {
		if *server == "" {
			return fmt.Errorf("-server is required for the client")
		}
		if cfg.ServerAddr, err = net.ResolveUDPAddr("udp", *server); err != nil {
			return err
		}
	}

	dev, err := tun.Open(*tunName)
	if err != nil {
		return err
	}
	defer dev.Close()
	laddr, err := net.ResolveUDPAddr("udp", *listen)
	if err != nil {
		return err
	}
	conn, err := net.ListenUDP("udp", laddr)
	if err != nil {
		return err
	}
	defer conn.Close()
	cfg.Conn, cfg.Device = conn, dev

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	t := tunnel.New(cfg)
	log.Printf("%s up: tun=%s udp=%s my-pubkey=%s", role, dev.Name, conn.LocalAddr(), id.LocalPublic())
	err = t.Run(ctx)
	log.Printf("stopping: sent=%d received=%d dropped=%d",
		t.TxPackets.Load(), t.RxPackets.Load(), t.Dropped.Load())
	return err
}
