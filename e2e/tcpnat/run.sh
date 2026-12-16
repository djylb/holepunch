#!/usr/bin/env bash
# Opt in with ./e2e/tcpnat/run.sh on Linux with namespace and network admin rights.
set -euo pipefail
umask 077
usage() {
    echo 'usage: run.sh [mapped|simultaneous|matrix [trials-per-cell]]' >&2
    exit 2
}
mode=${1-mapped}
first_port=20000
ports_per_trial=7
cells=19
case $mode in
    mapped|simultaneous) (( $# <= 1 )) || usage ;;
    matrix)
        trials=${2-20}
        # Reserve disjoint blocks for the observer and both sides' local,
        # observed and destination-dependent source ports.
        (( $# <= 2 )) && [[ $trials =~ ^[1-9][0-9]{0,2}$ ]] &&
            (( first_port + cells * ports_per_trial * trials <= 65536 )) || usage
        ;;
    *) usage ;;
esac
for tool in go timeout unshare mount nsenter ip nft sysctl mkfifo mktemp grep; do
    command -v "$tool" >/dev/null || { echo "tcpnat: missing $tool" >&2; exit 1; }
done

cd "$(dirname "$0")/../.."
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
# Build offline before entering the fixture. Keep the checkout read-only.
GOPROXY=off GOWORK=off GOTOOLCHAIN=local timeout -k 2s 60s go test -mod=readonly -c -o "$tmp/test" ./e2e/tcpnat

# No entry point to the setup code without unshare. The private PID namespace
# reaps all descendants on failure, including a peer blocked on a FIFO.
trial() {
    local limit=30
    if [[ $mode == matrix ]]; then limit=8; fi
    timeout -k 2s "${limit}s" unshare --net --mount --propagation private --pid --fork --kill-child --mount-proc \
        bash -euo pipefail -s -- "$tmp/test" "$@" <<'ISOLATED'
testbin=$1
export TCPNAT_MODE=$2 TCPNAT_RELEASE=$4
export TCPNAT_ACTIVE_DELAY=${5}ms TCPNAT_PASSIVE_DELAY=${6}ms
start=$3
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
export TCPNAT_OBSERVER=$wan.3:$start
export TCPNAT_ACTIVE=$base.1.2:$((start+1)) TCPNAT_PASSIVE=$base.2.2:$((start+2))
export TCPNAT_ACTIVE_WAN=$wan.1:$((start+1)) TCPNAT_PASSIVE_WAN=$wan.2:$((start+2))
case $TCPNAT_MODE in
    mapped) TCPNAT_PASSIVE_WAN=$wan.2:$((start+4)) ;;
    translated|dependent)
        TCPNAT_ACTIVE_WAN=$wan.1:$((start+3))
        TCPNAT_PASSIVE_WAN=$wan.2:$((start+4))
        ;;
esac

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
    local peer=$1 gw=$2 local_ep=$3 external=$4 other=$5 direct_port=$6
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

    # Ordinary SNAT preserves the port here. Pin translated ports for
    # observation and direct traffic alike, except in the negative control.
    if [[ ${external##*:} != "$port" ]]; then snat=$external; fi
    local direct_rule=
    if [[ $TCPNAT_MODE == dependent ]]; then
        direct_rule="oifname \"wan\" ip saddr $addr tcp sport $port ip daddr $other counter snat to $outer:$direct_port"
    fi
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
        $direct_rule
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
side active ga "$TCPNAT_ACTIVE" "$TCPNAT_ACTIVE_WAN" "$wan.2" "$((start+5))"
side passive gp "$TCPNAT_PASSIVE" "$TCPNAT_PASSIVE_WAN" "$wan.1" "$((start+6))"

# One private signaling pipe per peer. Keep writers open until the coordinator
# has verified both observation EOFs, exited successfully and lost its link.
run_test() {
    TCPNAT_ROLE=$1 in_ns "$1" "$testbin" -test.v -test.timeout=20s -test.run='^TestMappedTCP$' >"/run/$1.log" 2>&1 &&
        grep -q '^--- PASS: TestMappedTCP ' "/run/$1.log"
}
mkfifo /run/active /run/passive /run/pong
run_test active &
a=$!
run_test passive &
p=$!
exec 3>/run/active 4>/run/passive
coord_ok=0
if run_test coord; then
    coord_ok=1
    ip link del sw-coord
    printf '!' >&3
    printf '!' >&4
fi
exec 3>&- 4>&-
# Even on early refusal let the slower side actually attempt its dial.
active_ok=0 passive_ok=0
if wait "$a"; then active_ok=1; fi
if wait "$p"; then passive_ok=1; fi
cat /run/{coord,active,passive}.log
if grep -q '^--- SKIP:' /run/{coord,active,passive}.log; then
    echo "SKIP: $TCPNAT_MODE"
    exit 1
fi
if [[ $TCPNAT_MODE == dependent ]]; then
    for gw in ga gp; do
        in_ns "$gw" nft -n list chain ip tcpnat outgoing | grep -E 'counter packets [1-9][0-9]* '
    done
fi
if (( coord_ok && active_ok && passive_ok )); then
    echo "PASS: $TCPNAT_MODE"
elif grep -q 'active direct miss:' /run/active.log && grep -q 'passive direct miss:' /run/passive.log; then
    echo "MISS: $TCPNAT_MODE"
    exit 10
else
    exit 1
fi
ISOLATED
}

if [[ $mode != matrix ]]; then
    trial "$mode" "$first_port" '' 0 0
    exit
fi

port=$first_port
failed=0
SECONDS=0
cell() {
    local nat=$1 release=$2 a=$3 p=$4 i rc result
    local label="nat=$1 release=$2 one_way_ms=$3/$4"
    local success=0 miss=0
    for ((i=1; i<=trials; i++)); do
        if (( SECONDS >= 480 )); then
            echo "INCOMPLETE $label success=$success miss=$miss requested=$trials (matrix time limit)" >&2
            exit 124
        fi
        rc=0
        trial "$nat" "$port" "$release" "$a" "$p" >"$tmp/log" 2>&1 || rc=$?
        if (( rc == 0 )) && grep -Fxq "PASS: $nat" "$tmp/log"; then
            result=success
            ((++success))
        elif (( rc == 10 )) && grep -Fxq "MISS: $nat" "$tmp/log"; then
            result=miss
            ((++miss))
        elif grep -Fxq "SKIP: $nat" "$tmp/log"; then
            result=skip
        else
            result=invalid
        fi
        echo "SAMPLE $label trial=$i base_port=$port result=$result exit=$rc"
        cat "$tmp/log"
        if [[ $result == skip || $result == invalid ]]; then
            echo "INCOMPLETE $label success=$success miss=$miss $result=1 requested=$trials" >&2
            exit 1
        fi
        ((port+=ports_per_trial))
    done
    printf 'SUMMARY %s success=%d/%d miss=%d rate=%d.%02d%%\n' "$label" "$success" "$trials" "$miss" \
        "$((100 * success / trials))" "$((10000 * success / trials % 100))"
    if [[ $nat == mapped && $success != "$trials" || $nat == dependent && $success != 0 ]]; then
        failed=1
    fi
}

cell mapped immediate 0 0
for nat in simultaneous translated dependent; do
    for release in immediate half-rtt; do
        cell "$nat" "$release" 5 5
        cell "$nat" "$release" 5 30
        cell "$nat" "$release" 30 5
    done
done
echo "COMPLETE trials=$((cells*trials)) elapsed_s=$SECONDS controls_failed=$failed"
exit "$failed"
