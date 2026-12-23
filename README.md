# toyvpn: a VPN you build to understand VPNs

One server, one client. It moves IP packets through an encrypted UDP tunnel,
like WireGuard, only small enough to read in an evening. **For learning, not
for privacy**: it has not been audited, and it has known gaps (listed below).

## What each file teaches

| File | Concept |
|---|---|
| `internal/tun/tun_linux.go` | **TUN device**: a fake network card where the kernel hands IP packets to a program |
| `internal/proto/keys.go` | **X25519**: public/private keys; Diffie-Hellman gives two sides a shared secret |
| `internal/proto/handshake.go` | **Handshake**: mutual authentication, **forward secrecy** (fresh keys every session), replay-proof Init |
| `internal/proto/session.go` | **AEAD** (ChaCha20-Poly1305): encrypts *and* detects tampering; counter as **nonce** |
| `internal/proto/replay.go` | **Replay window**: refuse duplicated packets, accept reordered ones |
| `internal/tunnel/tunnel.go` | The packet pump; **keepalive** (holds NAT open); **roaming** (follows a client whose IP changed) |
| `lab/setup.sh` | **Network namespaces**, **veth** pairs, **routing**, **IP forwarding**, **NAT (masquerade)** |

## The lab (one laptop, no second machine)

```
[vpn-client]                    [vpn-server]                    [vpn-web]
 tun0 10.66.0.2 ~~~~~~~ encrypted tunnel ~~~~~~~ tun0 10.66.0.1
 c0   10.0.0.2 --------- "the internet" -------- s0 10.0.0.1
                                                 s1 172.16.0.1 ---- w0 172.16.0.2
```

The three boxes are network namespaces: separate network stacks inside your
laptop. Your real Wi-Fi and routes are not touched.

### 1. Build, test, make keys (no sudo)

```sh
cd ~/Desktop/Projects/VPN
make test        # unit + end-to-end tests, race detector on
make keys        # keys/server.{key,pub}, keys/client.{key,pub}
```

### 2. Create the lab (sudo, once per boot)

```sh
sudo ./lab/setup.sh
```

### 3. Run it: four terminals

```sh
# T1: VPN server
./lab/run.sh server

# T2: VPN client (watch both print "handshake ... complete")
./lab/run.sh client

# T3: a website behind the server
sudo ip netns exec vpn-web python3 -m http.server 8080 --bind 172.16.0.2

# T4: the client visits it through the tunnel
sudo ip netns exec vpn-client curl -s http://172.16.0.2:8080/ | head -5
sudo ip netns exec vpn-client ping -c 3 172.16.0.2
```

T3's log shows the visitor as **172.16.0.1** (the server), not 10.66.0.2.
That is NAT, and it is why a VPN "hides your IP" from sites.

### 4. See the encryption

```sh
# On the "internet" link: only UDP to port 51820, unreadable bytes
sudo ip netns exec vpn-server tcpdump -ni s0 -X udp port 51820

# Inside the tunnel: plain HTTP and ICMP
sudo ip netns exec vpn-server tcpdump -ni tun0
```

Stop the client (Ctrl-C) and run the curl again. It hangs: there is no other
route to 172.16.0.0/24.

### 5. Clean up (8 GB machine: don't leave things running)

Ctrl-C T1, T2 and T3, then:

```sh
sudo ./lab/teardown.sh
```

## How a packet travels

1. `curl` in vpn-client sends to 172.16.0.2. The route says: via `tun0`.
2. The kernel gives the IP packet to toyvpn (Read on the TUN fd).
3. toyvpn encrypts it: `type | counter | ciphertext | 16-byte tag`, and sends it over UDP to 10.0.0.1:51820.
4. The server checks the tag (forged or modified packets are rejected) and the counter (duplicates are rejected), then writes the plain packet into its `tun0`.
5. The server kernel forwards it out `s1`, rewriting the source to 172.16.0.1 (NAT).
6. The reply comes back the same way in reverse.

## Known gaps (good next exercises)

1. **Full-tunnel mode**: send *all* traffic through the VPN (`ip route add default dev tun0`, plus a route for the server's own IP via `c0`, or the tunnel would try to carry itself).
2. **DNS leaks**: in full-tunnel mode, DNS must also go through the tunnel, or your ISP still sees every site you visit.
3. **Handshake DoS**: anyone can make the server do X25519 work by sending junk Inits. WireGuard adds a "cookie" reply when under load.
4. **One peer only**: multiple clients need a peer table and a "receiver index" in each packet.
5. **Key-compromise impersonation**: if the server's private key leaks, an attacker can pose as the client to that server. Noise IK has the same property; know it.
6. **Server restart**: the replay timestamp lives in memory, so after a restart an old Init can be replayed once. This only breaks the live session (the client re-handshakes); it cannot decrypt anything.
7. **Performance**: one goroutine per direction, one allocation per packet. Measure with `iperf3`, then improve.

## Later: a real server (Oracle Cloud Always Free)

Run `toyvpn server` on the VM (`GOARCH=arm64 go build` for Ampere), open
UDP 51820 in the VCN security list *and* the VM firewall, and set up the tun0,
forwarding and NAT like `lab/setup.sh` does for vpn-server, with `-o` set to
the VM's real interface. Your laptop is the client. Do this only after the lab
works end to end.
