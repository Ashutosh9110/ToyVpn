#!/usr/bin/env bash
# Builds the lab: three network namespaces on this one laptop, acting as
# three separate machines.  Run:  sudo ./lab/setup.sh
#
#   [vpn-client]                    [vpn-server]                    [vpn-web]
#    tun0 10.66.0.2 ~~~~~~~ encrypted tunnel ~~~~~~~ tun0 10.66.0.1
#    c0   10.0.0.2 --------- "the internet" -------- s0 10.0.0.1
#                                                    s1 172.16.0.1 ---- w0 172.16.0.2
#
# The client has no route to 172.16.0.0/24 except through tun0. So if the
# client can reach 172.16.0.2, the traffic went through the VPN.

set -u

if [ "$(id -u)" -ne 0 ]; then
	echo "run with sudo: sudo ./lab/setup.sh" >&2
	exit 1
fi
OWNER="${SUDO_USER:-}"
if [ -z "$OWNER" ] || [ "$OWNER" = "root" ]; then
	echo "run via sudo from your normal user, so the tun devices belong to you" >&2
	exit 1
fi

NAMESPACES="vpn-client vpn-server vpn-web"

ns_exists() { ip netns list | awk '{print $1}' | grep -qx "$1"; }

# Every step is checked on its own; on any failure, stop and say what failed.
step() {
	if ! "$@"; then
		echo "FAILED: $*" >&2
		echo "A partial lab may be left behind. Clean up with: sudo ./lab/teardown.sh" >&2
		exit 1
	fi
}

for ns in $NAMESPACES; do
	if ns_exists "$ns"; then
		echo "$ns already exists. Run sudo ./lab/teardown.sh first." >&2
		exit 1
	fi
done

echo "== namespaces"
for ns in $NAMESPACES; do
	step ip netns add "$ns"
	step ip -n "$ns" link set lo up
done

echo "== 'internet' link: client <-> server"
step ip link add c0 netns vpn-client type veth peer name s0 netns vpn-server
step ip -n vpn-client addr add 10.0.0.2/24 dev c0
step ip -n vpn-server addr add 10.0.0.1/24 dev s0
step ip -n vpn-client link set c0 up
step ip -n vpn-server link set s0 up

echo "== private link: server <-> web"
step ip link add s1 netns vpn-server type veth peer name w0 netns vpn-web
step ip -n vpn-server addr add 172.16.0.1/24 dev s1
step ip -n vpn-web addr add 172.16.0.2/24 dev w0
step ip -n vpn-server link set s1 up
step ip -n vpn-web link set w0 up

echo "== tun devices, owned by $OWNER so toyvpn runs without root"
step ip -n vpn-server tuntap add dev tun0 mode tun user "$OWNER"
step ip -n vpn-server addr add 10.66.0.1/24 dev tun0
step ip -n vpn-server link set tun0 mtu 1420 up
step ip -n vpn-client tuntap add dev tun0 mode tun user "$OWNER"
step ip -n vpn-client addr add 10.66.0.2/24 dev tun0
step ip -n vpn-client link set tun0 mtu 1420 up

echo "== routing: client sends 172.16.0.0/24 into the tunnel"
step ip -n vpn-client route add 172.16.0.0/24 dev tun0

echo "== server: forward packets and NAT them (web sees the server, not the client)"
step ip netns exec vpn-server sysctl -qw net.ipv4.ip_forward=1
step ip netns exec vpn-server iptables -t nat -A POSTROUTING -s 10.66.0.0/24 -o s1 -j MASQUERADE

echo
echo "Lab is up. Your real network was not touched."
echo "Next: ./lab/run.sh server   (terminal 1)"
echo "      ./lab/run.sh client   (terminal 2)"
