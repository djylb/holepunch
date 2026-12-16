#!/usr/bin/env bash
# Opt in with ./e2e/tcpnat/run.sh on Linux with namespace and network admin rights.
set -euo pipefail
umask 077
case ${1-mapped} in
    mapped|simultaneous) export TCPNAT_MODE=${1-mapped} ;;
    *) echo 'usage: run.sh [mapped|simultaneous]' >&2; exit 2 ;;
esac
for tool in go timeout unshare mount nsenter ip nft sysctl mkfifo mktemp; do
    command -v "$tool" >/dev/null || { echo "tcpnat: missing $tool" >&2; exit 1; }
done

cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
# Build offline before entering the fixture. Keep the checkout read-only.
GOPROXY=off GOWORK=off GOTOOLCHAIN=local timeout 60s go test -mod=readonly -c -o "$tmp/test" ./e2e/tcpnat

# No entry point to the setup code without unshare. The private PID namespace
# reaps all descendants on failure, including a peer blocked on a FIFO.
timeout -k 2s 30s unshare --net --mount --propagation private --pid --fork --kill-child --mount-proc \
    bash -euo pipefail -s -- "$tmp/test" <<'ISOLATED'
testbin=$1
# Do not create or look up named namespaces in the caller's /run.
mount -t tmpfs -o mode=700 tmpfs /run
[[ /var/run -ef /run ]] || { echo "tcpnat: /var/run must resolve to /run" >&2; exit 1; }
mkdir /run/netns
in_ns() {
    local name=$1
    shift
    nsenter --net="/run/netns/$name" -- "$@"
}

# Only the switch lives in this outer namespace. No uplink or default route.
ip link add switch type bridge
ip link set switch up
for name in active passive ga gp coord; do
    ip netns add "$name"
    in_ns "$name" ip link set lo up
done

base=10.$((RANDOM % 256))
wan=$base.3
export TCPNAT_OBSERVER=$wan.3:21000
export TCPNAT_ACTIVE=$base.1.2:22001 TCPNAT_ACTIVE_WAN=$wan.1:22001
export TCPNAT_PASSIVE=$base.2.2:22002 TCPNAT_PASSIVE_WAN=$wan.2:23002

if [[ $TCPNAT_MODE == simultaneous ]]; then
    export TCPNAT_PASSIVE_WAN=$wan.2:22002
fi

attach_wan() {
    local name=$1 addr=$2
    ip link add "sw-$name" type veth peer name wan netns "$name"
    ip link set "sw-$name" master switch
    ip link set "sw-$name" up
    in_ns "$name" ip addr add "$addr/24" dev wan
    in_ns "$name" ip link set wan up
}
attach_wan coord "${TCPNAT_OBSERVER%:*}"

side() {
    local peer=$1 gw=$2 local_ep=$3 external=$4
    local addr=${local_ep%:*} port=${local_ep##*:} outer=${external%:*}
    local router=${addr%.*}.1 snat=$outer
    attach_wan "$gw" "$outer"
    ip link add lan type veth peer name eth0 netns "$peer"
    ip link set lan netns "$gw"
    in_ns "$gw" ip addr add "$router/24" dev lan
    in_ns "$gw" ip link set lan up
    in_ns "$peer" ip addr add "$addr/24" dev eth0
    in_ns "$peer" ip link set eth0 up
    in_ns "$peer" ip route add "$wan.0/24" via "$router"
    in_ns "$gw" sysctl -q -w net.ipv4.ip_forward=1

    # Active uses ordinary outbound SNAT. Passive also publishes a different
    # port and uses that same external port when observing.
    if [[ $TCPNAT_MODE == mapped && $peer == passive ]]; then snat=$external; fi
    in_ns "$gw" nft -f - <<RULES
table ip tcpnat {
    chain forward {
        type filter hook forward priority filter; policy drop;
        ct state established accept
        iifname "lan" oifname "wan" ip saddr $addr tcp sport $port accept
        iifname "wan" oifname "lan" ct status dnat accept
    }
    chain outgoing {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wan" ip saddr $addr tcp sport $port snat to $snat
    }
}
RULES
    if [[ $TCPNAT_MODE == mapped && $peer == passive ]]; then
        in_ns "$gw" nft -f - <<RULES
add chain ip tcpnat incoming { type nat hook prerouting priority dstnat; policy accept; }
add rule ip tcpnat incoming iifname "wan" ip daddr $outer tcp dport ${external##*:} dnat to $local_ep
RULES
    fi
}
side active ga "$TCPNAT_ACTIVE" "$TCPNAT_ACTIVE_WAN"
side passive gp "$TCPNAT_PASSIVE" "$TCPNAT_PASSIVE_WAN"

# One private signaling pipe per peer. Keep writers open until the coordinator
# has verified both observation EOFs, exited successfully and lost its link.
run_test() {
    TCPNAT_ROLE=$1 in_ns "$1" "$testbin" -test.v -test.timeout=20s -test.run='^TestMappedTCP$'
}
mkfifo /run/active /run/passive
run_test active &
a=$!
run_test passive &
p=$!
exec 3>/run/active 4>/run/passive
run_test coord
ip link del sw-coord
printf '!' >&3
printf '!' >&4
exec 3>&- 4>&-
wait "$a"
wait "$p"
echo "PASS: $TCPNAT_MODE"
ISOLATED
