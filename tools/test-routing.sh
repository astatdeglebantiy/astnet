#!/usr/bin/env bash
# SPDX-License-Identifier: MPL-2.0
set -euo pipefail
bin=$(realpath "${1:-target/debug/astnet}")
keys=$(mktemp -d)
nodes=(src r1 r2 r3 dst)
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        for log in "$keys/"*.log; do
            [ -f "$log" ] || continue
            echo "--- $log ---"
            cat "$log"
        done
    fi
    for n in "${nodes[@]}"; do
        sudo ip netns pids "ast-route-$n" 2>/dev/null | xargs -r sudo kill 2>/dev/null || true
        sudo ip netns del "ast-route-$n" 2>/dev/null || true
    done
    sudo rm -rf -- "$keys"
}
trap cleanup EXIT

for n in "${nodes[@]}"; do
    "$bin" identity init "$keys/$n" > "$keys/$n.id"
    sudo ip netns add "ast-route-$n"
    sudo ip netns exec "ast-route-$n" sysctl -qw net.ipv6.conf.all.disable_ipv6=1
    sudo ip netns exec "ast-route-$n" sysctl -qw net.ipv6.conf.default.disable_ipv6=1
done

join() {
    local a=$1 ai=$2 b=$3 bi=$4
    sudo ip link add "$ai" type veth peer name "$bi"
    sudo ip link set "$ai" netns "ast-route-$a"
    sudo ip link set "$bi" netns "ast-route-$b"
    sudo ip -n "ast-route-$a" link set "$ai" up
    sudo ip -n "ast-route-$b" link set "$bi" up
}

# Two intermediate relays on the initial path.
join src s0 r1 a0
join r1 a1 r2 b0
join r2 b1 dst d0
# Alternate path creates a triangle between r1, r2 and r3.
join r1 a2 r3 c0
join r3 c1 r2 b2

for n in "${nodes[@]}"; do
    test -z "$(sudo ip -n "ast-route-$n" -o addr show)"
done

start() {
    local n=$1 mode=$2 interfaces=$3
    sudo ip netns exec "ast-route-$n" "$bin" "$mode" "$interfaces" "$keys/$n" > "$keys/$n.log" 2>&1 &
}

stop() {
    sudo ip netns pids "ast-route-$1" | xargs -r sudo kill
    for attempt in {1..30}; do
        if [ -z "$(sudo ip netns pids "ast-route-$1")" ]; then
            return 0
        fi
        sleep 0.1
    done
    return 1
}

seen() {
    grep -qF "Authenticated $(cat "$keys/$2.id")" "$keys/$1.log"
}

ready() {
    for attempt in {1..25}; do
        if seen r1 r2 && seen r2 r1 && seen r2 dst && seen dst r2; then
            return 0
        fi
        sleep 1
    done
    cat "$keys/"*.log
    return 1
}

ping_dst() {
    sudo ip netns exec ast-route-src timeout 16 "$bin" ping s0 "$(cat "$keys/dst.id")" "$keys/src"
}

# First prove that attaching several interfaces does not opt into forwarding.
start dst run d0
start r2 run b0,b1,b2
start r1 relay a0,a1,a2
ready
if ping_dst > "$keys/blocked.log" 2>&1; then
    echo "Non-relay unexpectedly forwarded a packet" >&2
    exit 1
fi
cat "$keys/blocked.log"
grep -F "Authenticated $(cat "$keys/r1.id")" "$keys/blocked.log"
grep -F "echo reply timeout" "$keys/blocked.log"

# Enable the second relay and verify two-hop forwarding without --via.
stop r2
start r2 relay b0,b1,b2
ready
ping_dst | tee "$keys/chain.log"
grep -F "Reply from $(cat "$keys/dst.id")" "$keys/chain.log"
if grep -qF "Authenticated $(cat "$keys/dst.id")" "$keys/chain.log"; then
    echo "Destination unexpectedly directly reachable" >&2
    exit 1
fi

# A second probe within the cache TTL must reuse the verified relay path.
ping_dst | tee "$keys/cached.log"
grep -F "Reply from $(cat "$keys/dst.id")" "$keys/cached.log"
grep -F "Cached route to $(cat "$keys/dst.id")" "$keys/r1.log"

# Enable the alternate branch; all three relay links form a cycle.
start r3 relay c0,c1
for attempt in {1..25}; do
    if seen r1 r3 && seen r3 r1 && seen r2 r3 && seen r3 r2; then
        break
    fi
    sleep 1
done
seen r1 r3
seen r3 r1
seen r2 r3
seen r3 r2
ping_dst | tee "$keys/cycle.log"
grep -F "Reply from $(cat "$keys/dst.id")" "$keys/cycle.log"
test "$(grep -cF "Reply from " "$keys/cycle.log")" -eq 1
# Disable the direct relay-to-relay link; the alternate path must survive.
sudo ip -n ast-route-r1 link set a1 down
sudo ip -n ast-route-r2 link set b0 down
sleep 2
ping_dst | tee "$keys/failover.log"
grep -F "Reply from $(cat "$keys/dst.id")" "$keys/failover.log"
# Restore the link and remove the alternate path; both original processes must recover.
sudo ip -n ast-route-r1 link set a1 up
sudo ip -n ast-route-r2 link set b0 up
sleep 8
sudo ip -n ast-route-r1 link set a2 down
sudo ip -n ast-route-r2 link set b2 down
sleep 2
ping_dst | tee "$keys/recovered.log"
grep -F "Reply from $(cat "$keys/dst.id")" "$keys/recovered.log"
stop dst
start dst receive d0
for attempt in {1..15}; do
    if seen dst r2; then
        break
    fi
    sleep 1
done
seen dst r2
# Drop outgoing ACK frames only, then restore delivery after the first timeout.
sudo ip netns exec ast-route-dst tc qdisc add dev d0 clsact
sudo ip netns exec ast-route-dst tc filter add dev d0 egress protocol 0x88b5 basic match \
    'cmp(u8 at 15 layer link eq 7)' action drop
sudo ip netns exec ast-route-src timeout 25 "$bin" send s0 "$(cat "$keys/dst.id")" hello "$keys/src" > "$keys/data.log" 2>&1 &
sender=$!
for attempt in {1..20}; do
    if grep -qF "Retry DATA" "$keys/data.log" 2>/dev/null; then
        break
    fi
    sleep 1
done
grep -F "Retry DATA" "$keys/data.log"
sudo ip netns exec ast-route-dst tc -s filter show dev d0 egress
sudo ip netns exec ast-route-dst tc qdisc del dev d0 clsact
wait "$sender"
cat "$keys/data.log"
grep -F "Delivered 5 bytes (authenticated ACK)" "$keys/data.log"
test "$(grep -cF "Received DATA: 68656c6c6f" "$keys/dst.log")" -eq 1
stop dst
dd if=/dev/urandom of="$keys/input.bin" bs=1024 count=128 status=none
sudo ip netns exec ast-route-dst "$bin" receive-file d0 "$keys/output.bin" "$keys/dst" > "$keys/file-recv.log" 2>&1 &
sleep 5
sudo ip netns exec ast-route-src tc qdisc add dev s0 root netem delay 35ms
sudo ip netns exec ast-route-src timeout 45 "$bin" send-file s0 "$(cat "$keys/dst.id")" "$keys/input.bin" "$keys/src" | tee "$keys/file-send.log"
grep -F "Delivered 131072 bytes (authenticated ACK)" "$keys/file-send.log"
sudo cmp "$keys/input.bin" "$keys/output.bin"
stop dst
if sudo ip netns exec ast-route-dst timeout 3 "$bin" receive-file d0 "$keys/output.bin" "$keys/dst" > "$keys/existing.log" 2>&1; then
    echo "Existing output unexpectedly accepted" >&2
    exit 1
fi
grep -F "output already exists:" "$keys/existing.log"
sudo cmp "$keys/input.bin" "$keys/output.bin"
join src s1 dst d1
sudo ip netns exec ast-route-src tc qdisc add dev s1 root netem delay 45ms
sudo ip netns exec ast-route-dst "$bin" receive-file d0,d1 "$keys/multi.bin" "$keys/dst" > "$keys/multi-recv.log" 2>&1 &
sleep 5
sudo ip netns exec ast-route-src timeout 45 "$bin" send-file s0,s1 "$(cat "$keys/dst.id")" "$keys/input.bin" "$keys/src" > "$keys/multi-send.log" 2>&1
cat "$keys/multi-send.log"
grep -F "Delivered 131072 bytes (authenticated ACK)" "$keys/multi-send.log"
sudo cmp "$keys/input.bin" "$keys/multi.bin"
echo "Isolated routing checks passed"
