#!/usr/bin/env bash
# Removes the lab. Deleting a namespace also deletes the veth and tun
# devices inside it.  Run:  sudo ./lab/teardown.sh
set -u

if [ "$(id -u)" -ne 0 ]; then
	echo "run with sudo: sudo ./lab/teardown.sh" >&2
	exit 1
fi

rc=0
for ns in vpn-client vpn-server vpn-web; do
	if ! ip netns list | awk '{print $1}' | grep -qx "$ns"; then
		continue
	fi
	pids=$(ip netns pids "$ns")
	if [ -n "$pids" ]; then
		echo "$ns still has running programs (pids: $pids). Stop them first (Ctrl-C toyvpn / the web server)." >&2
		rc=1
		continue
	fi
	if ip netns del "$ns"; then
		echo "deleted $ns"
	else
		echo "could not delete $ns" >&2
		rc=1
	fi
done
exit $rc
