// Package tun opens a Linux TUN device: a fake network interface where the
// kernel hands raw IP packets to a program, and the program hands IP packets
// back to the kernel.
package tun

import (
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// Device is an open TUN interface. Read returns one IP packet; Write injects
// one IP packet into the kernel as if it had arrived on that interface.
type Device struct {
	*os.File
	Name string
}

// Open attaches to the TUN interface called name. If the interface was
// created beforehand with `ip tuntap add dev NAME mode tun user YOU`, no
// root is needed. Otherwise opening creates it, which needs CAP_NET_ADMIN.
func Open(name string) (*Device, error) {
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun: %w", err)
	}
	ifr, err := unix.NewIfreq(name)
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	// IFF_TUN: layer 3, IP packets (IFF_TAP would be layer 2, Ethernet frames).
	// IFF_NO_PI: no extra 4-byte header in front of each packet.
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("attach to %s: %w (create it first: see lab/setup.sh)", name, err)
	}
	// Non-blocking lets Go's poller manage the fd, so Close() wakes up a
	// goroutine blocked in Read() instead of leaving it stuck forever.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return &Device{File: os.NewFile(uintptr(fd), "/dev/net/tun"), Name: ifr.Name()}, nil
}
