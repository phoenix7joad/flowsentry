#!/usr/bin/env bash
# A small network inside one Linux machine. Every box is a network namespace.
#
#   users    (netns users)    10.1.0.1 to 10.1.0.20   u0 ---- gu --+
#                                                                  |  gw    gs ---- s0  server (netns server) 10.3.0.1
#   attacker (netns attacker) 10.2.0.1 to 10.2.0.20   a0 ---- ga --+  (netns gw, a router)
#
# flowsentry runs on the router's three interfaces gu, ga and gs, so it sees every packet once.
set -euo pipefail
case "${1:-}" in
up)
    "$0" down >/dev/null        # start from nothing if an old network is still there
    for n in users attacker server gw; do ip netns add $n; ip -n $n link set lo up; done
    n=1
    for x in users:u0:gu attacker:a0:ga server:s0:gs; do
        IFS=: read ns dev peer <<< "$x"
        ip link add $dev netns $ns type veth peer name $peer netns gw
        ip -n gw addr add 10.$n.255.254/16 dev $peer
        ip -n gw link set $peer up
        last=20; [ $ns = server ] && last=1
        for i in $(seq 1 $last); do ip -n $ns addr add 10.$n.0.$i/16 dev $dev; done
        ip -n $ns link set $dev up
        # Linux normally passes large blocks of up to 64 kB along virtual cables, but not while an
        # XDP program is attached. Turning this off makes recorded and live packets the same size.
        ip netns exec $ns ethtool -K $dev tso off gso off >/dev/null
        ip -n $ns route add default via 10.$n.255.254
        n=$((n + 1))
    done
    ip netns exec gw sysctl -qw net.ipv4.ip_forward=1
    ip netns exec server sysctl -qw net.core.somaxconn=4096
    ip netns exec users ping -c1 -W2 10.3.0.1 >/dev/null && echo "testbed up" ;;
down)
    for ns in users attacker server gw; do ip netns del $ns 2>/dev/null || true; done
    echo "testbed down" ;;
*) echo "usage: $0 up|down"; exit 1 ;;
esac
