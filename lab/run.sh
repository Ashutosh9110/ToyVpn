#!/usr/bin/env bash
# Starts one end of the tunnel inside its namespace, running as you (not
# root). sudo is only used to enter the namespace.
#   ./lab/run.sh server     then, in another terminal:    ./lab/run.sh client
# Stop with Ctrl-C.
set -u
cd "$(dirname "$0")/.." || exit 1

ME="$(id -un)"
if [ "$ME" = "root" ]; then
	echo "run this as your normal user, not with sudo" >&2
	exit 1
fi

case "${1:-}" in
server)
	ns=vpn-server
	args=(server -key keys/server.key -peer keys/client.pub -listen 10.0.0.1:51820)
	;;
client)
	ns=vpn-client
	args=(client -key keys/client.key -peer keys/server.pub -server 10.0.0.1:51820)
	;;
*)
	echo "usage: ./lab/run.sh server|client" >&2
	exit 2
	;;
esac

if [ ! -x bin/toyvpn ]; then
	echo "bin/toyvpn missing. Run: make build" >&2
	exit 1
fi
for f in keys/server.key keys/server.pub keys/client.key keys/client.pub; do
	if [ ! -f "$f" ]; then
		echo "$f missing. Run: make keys" >&2
		exit 1
	fi
done

exec sudo ip netns exec "$ns" sudo -u "$ME" ./bin/toyvpn "${args[@]}"
