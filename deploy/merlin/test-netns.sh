#!/bin/sh
# Fault-injection test for qiankui-merlin.sh in throwaway network namespaces.
#
#   test-netns.sh [redirect|tproxy ...]     Default: both modes
#
# Needs root, ip, iptables, ipset, and python3. QK_TEST_REQUIRE_ALL=1 makes skips fail.
# QK_TEST_BIN enables tests with openssl and the sibling qiankui-relay binary
# (override the relay path with QK_TEST_RELAY_BIN).
# Neither the network nor the firewall of the host is touched:
#
#   client 192.168.50.2 --- br0 [router] wan --- "internet" with a few public addresses
#
# The internet side and the router's own services answer every request with their name,
# so each check sees which path a connection took.
set -u

here=$(cd "$(dirname "$0")" && pwd)
gateway=$here/qiankui-merlin.sh

DOMESTIC=114.114.114.114
OVERSEAS=93.184.216.34
RELAY=20.40.60.80
LISTED=114.114.0.0/16
OVERSEAS6=2001:db8:64::80
STRICT=192.168.50.2
ORDINARY=192.168.50.3

skip() {
    echo "SKIP: $*"
    [ "${QK_TEST_REQUIRE_ALL:-0}" != 1 ] || exit 1
    exit 77
}

[ "$(id -u)" = 0 ] || skip "root is required"
for tool in ip iptables iptables-save ipset python3; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool was not found"
done

work=$(mktemp -d "${TMPDIR:-/tmp}/qiankui-netns.XXXXXXXX") || exit 1
client=qkc$$
router=qkr$$
internet=qki$$

cleanup() {
    for namespace in "$client" "$router" "$internet"; do
        ip netns pids "$namespace" 2>/dev/null | while read -r pid; do
            kill -9 "$pid" 2>/dev/null
        done
        ip netns del "$namespace" 2>/dev/null
    done
    rm -rf "${work:?}"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

failures=0
skip_feature() {
    if [ "${QK_TEST_REQUIRE_ALL:-0}" = 1 ]; then
        echo "FAIL  $1 (required)"
        failures=$((failures + 1))
    else
        echo "skip  $1"
    fi
}

check() { # <description> <expected> <actual>
    if [ "$2" = "$3" ]; then
        echo "ok    $1"
    else
        echo "FAIL  $1: expected \"$2\", got \"$3\""
        failures=$((failures + 1))
    fi
}

in_router() {
    ip netns exec "$router" "$@"
}

router_sysctl() {
    in_router sh -c 'printf "%s\n" "$2" >"/proc/sys/$1"' sh "$1" "$2"
}

wait_for() {
    wait_tries=0
    while [ "$wait_tries" -lt 100 ]; do
        "$@" && return 0
        wait_tries=$((wait_tries + 1))
        sleep 0.1
    done
    return 1
}

alive() {
    in_router ipset test qiankui_alive "$OVERSEAS" >/dev/null 2>&1
}

expired() {
    ! alive
}

wait_expired() {
    if wait_for expired; then
        echo "ok    $1"
    else
        echo "FAIL  $1: heartbeat did not expire"
        failures=$((failures + 1))
    fi
}

# ----- Topology -----

ip netns add "$client" 2>/dev/null || skip "network namespaces are not available"
ip netns add "$router" && ip netns add "$internet" || exit 1
for namespace in "$client" "$router" "$internet"; do
    ip -n "$namespace" link set lo up
done
ip link add lan0 netns "$client" type veth peer name lan1 netns "$router" &&
    ip link add wan0 netns "$router" type veth peer name net0 netns "$internet" || exit 1
ip -n "$router" link add br0 type bridge || skip "bridges are not available"
ip -n "$router" link set lan1 master br0
ip -n "$router" addr add 192.168.50.1/24 dev br0
ip -n "$router" addr add 100.64.0.2/24 dev wan0
ip -n "$client" addr add 192.168.50.2/24 dev lan0
ip -n "$internet" addr add 100.64.0.1/24 dev net0
for address in "$DOMESTIC" "$OVERSEAS" "$RELAY"; do
    ip -n "$internet" addr add "$address/32" dev lo
done
ip -n "$client" link set lan0 up
for link in lan1 br0 wan0; do
    ip -n "$router" link set "$link" up
done
ip -n "$internet" link set net0 up
ip -n "$client" route add default via 192.168.50.1
ip -n "$router" route add default via 100.64.0.1
ip -n "$internet" route add 192.168.50.0/24 via 100.64.0.2
router_sysctl net/ipv4/ip_forward 1 &&
    router_sysctl net/ipv4/conf/all/src_valid_mark 0 &&
    router_sysctl net/ipv4/conf/br0/src_valid_mark 0 &&
    router_sysctl net/ipv4/icmp_ratelimit 0 || exit 1
# Container software loads br_netfilter, which routers do not have. It would run bridged
# packets through iptables before they are routed, where TPROXY cannot work.
in_router sh -c 'echo 0 >/proc/sys/net/bridge/bridge-nf-call-iptables' 2>/dev/null
# A second LAN device that has no special rules.
ip -n "$client" addr add "$ORDINARY/24" dev lan0 || exit 1

# ----- Services -----

cat >"$work/serve.py" <<'PYTHON'
"""serve.py [tcp|udp|tproxy]:address:port=name ...: answers everything with a name.

TCP connections get it once at the start, and again for everything they send."""
import socket
import sys
import threading


def answer(connection, name):
    try:
        if name == b"by-peer":
            # The relay lives beside this destination. Direct LAN traffic is masqueraded.
            peer = connection.getpeername()[0]
            name = b"direct" if peer == "100.64.0.2" else b"relayed"
        connection.sendall(name)
        while connection.recv(64):
            connection.sendall(name)
    except OSError:
        pass
    connection.close()


def tcp(listener, name):
    while True:
        connection, _ = listener.accept()
        threading.Thread(target=answer, args=(connection, name), daemon=True).start()


def udp(listener, name):
    while True:
        _, peer = listener.recvfrom(2048)
        listener.sendto(name, peer)


threads = []
for argument in sys.argv[1:]:
    spec, name = argument.split("=")
    kind, endpoint = spec.split(":", 1)
    address, port = endpoint.rsplit(":", 1)
    stream = kind != "udp"
    listener = socket.socket(
        socket.AF_INET6 if ":" in address else socket.AF_INET,
        socket.SOCK_STREAM if stream else socket.SOCK_DGRAM,
    )
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if kind == "tproxy":
        listener.setsockopt(socket.SOL_IP, 19, 1)  # IP_TRANSPARENT
    listener.bind((address, int(port)))
    if stream:
        listener.listen(16)
    threads.append(
        threading.Thread(target=tcp if stream else udp, args=(listener, name.encode()))
    )
for thread in threads:
    thread.start()
print("ready", flush=True)
PYTHON

cat >"$work/ask.py" <<'PYTHON'
"""ask.py tcp|udp address port [source]: prints the name that answers, or what went wrong."""
import socket
import sys

kind, address, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
probe = socket.socket(
    socket.AF_INET6 if ":" in address else socket.AF_INET,
    socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM,
)
probe.settimeout(3)
if len(sys.argv) > 4:
    probe.bind((sys.argv[4], 0))
try:
    probe.connect((address, port))
    if kind == "udp":
        probe.send(b"hello")
    print(probe.recv(64).decode())
except ConnectionRefusedError:
    print("refused")
except OSError as error:
    print("timeout" if isinstance(error, socket.timeout) else error)
PYTHON

cat >"$work/hold.py" <<'PYTHON'
"""hold.py address port file: asks twice over one connection, the second time once the
file exists, and prints both answers."""
import os
import socket
import sys
import time

connection = socket.create_connection((sys.argv[1], int(sys.argv[2])), 3)
print(connection.recv(64).decode(), end=" ", flush=True)
while not os.path.exists(sys.argv[3]):
    time.sleep(0.05)
try:
    connection.sendall(b"again")
    print(connection.recv(64).decode() or "closed")
except OSError as error:
    print("timeout" if isinstance(error, socket.timeout) else "reset")
PYTHON

cat >"$work/hammer.py" <<'PYTHON'
"""hammer.py address port file: signals readiness after 20 attempts and prints how
many connections bypassed the proxy once the file exists."""
import os
import socket
import sys
import time

tried = passed = 0
deadline = time.monotonic() + 30
while not os.path.exists(sys.argv[3]):
    if time.monotonic() >= deadline:
        sys.exit("hammer timed out")
    tried += 1
    try:
        with socket.create_connection((sys.argv[1], int(sys.argv[2])), 1) as connection:
            passed += connection.recv(1) == b"d"  # "direct" from the internet service
    except OSError:
        pass
    if tried == 20:
        print("ready", flush=True)
    time.sleep(0.001)
print(passed)
PYTHON

# serve <namespace> <log> <specs...>
serve() {
    serve_namespace=$1
    serve_log=$work/$2.log
    shift 2
    ip netns exec "$serve_namespace" python3 "$work/serve.py" "$@" >"$serve_log" 2>&1 &
    serve_tries=0
    until grep -q ready "$serve_log"; do
        serve_tries=$((serve_tries + 1))
        if [ "$serve_tries" -gt 100 ]; then
            cat "$serve_log"
            exit 1
        fi
        sleep 0.1
    done
}

# in_background <script> <arguments...>: `finish` lets it end and prints its output.
in_background() {
    script=$1
    shift
    rm -f "$work/finish" "$work/finished" "$work/$script.log"
    {
        ip netns exec "$client" python3 "$work/$script" "$@" "$work/finish" \
            >"$work/$script.log" 2>&1
        : >"$work/finished"
    } &
    if ! wait_for test -s "$work/$script.log"; then
        echo "FAIL  $script did not become ready"
        failures=$((failures + 1))
    fi
}

finish() {
    : >"$work/finish"
    wait_for test -e "$work/finished" || { echo "probe did not finish"; return 1; }
    sed '/^ready$/d' "$work/$script.log"
}

ask() {
    ip netns exec "$client" python3 "$work/ask.py" "$@"
}

# UDP sockets need the exact address, or they would answer from another one.
serve "$internet" internet tcp:0.0.0.0:80=by-peer tcp:0.0.0.0:22=direct \
    tcp:0.0.0.0:53=direct-dns \
    "udp:$DOMESTIC:443=direct-udp" "udp:$OVERSEAS:443=direct-udp" \
    "udp:$OVERSEAS:3478=direct-udp" "udp:$OVERSEAS:53=direct-dns"
serve "$router" router tcp:0.0.0.0:7892=proxy tproxy:0.0.0.0:7893=proxy \
    udp:0.0.0.0:5354=split-dns tcp:0.0.0.0:5354=split-dns \
    udp:192.168.50.1:53=dnsmasq tcp:192.168.50.1:53=dnsmasq \
    tcp:127.0.0.1:7999=loopback udp:127.0.0.1:5999=loopback tcp:127.0.0.1:5999=loopback

# ----- Things of the firmware that must survive -----

firmware_rules() {
    in_router iptables -t nat -N FIRMWARE &&
        in_router iptables -t nat -A FIRMWARE -d 192.0.2.99 -j ACCEPT &&
        in_router iptables -t nat -A PREROUTING -i br0 -j FIRMWARE &&
        in_router iptables -t nat -A POSTROUTING -o wan0 -j MASQUERADE &&
        in_router iptables -A FORWARD -i br0 -m comment --comment 'firmware rule' -j ACCEPT &&
        in_router iptables -t mangle -A FORWARD -o wan0 -j MARK --set-xmark 0x1/0x7
}

firmware_rules && in_router ipset create firmware_set hash:ip || exit 1

rules() {
    for table in nat mangle filter; do
        in_router iptables-save -t "$table"
    done | sed '/^#/d; s/\[[0-9]*:[0-9]*\]//'
    in_router ip rule show
    in_router ip route show table 251 2>/dev/null
}

run() {
    in_router env QK_CONF=/dev/null QK_DIR="$work/jffs" QK_RUN="$work/run" \
        QK_CN_FILE="$work/domestic.txt" QK_RELAY_IPS="${relay_ips:-$RELAY}" \
        QK_ALIVE_TIMEOUT="${alive_timeout:-4}" QK_STRICT_SRC="${strict_src:-}" \
        ${tcp_dports+"QK_TCP_DPORTS=$tcp_dports"} \
        QK_COMMIT_SECS="${commit_secs:-300}" QK_MODE="$mode" QK_TCP_PORT="$port" \
        QK_DNS_PORT="${dns_port:-5354}" QK_ALLOW_IPV6="${allow_ipv6:-0}" \
        "$gateway" "$@" >"$work/output" 2>&1
}

expect_success() {
    if run "$@"; then
        echo "ok    $1 succeeds"
    else
        echo "FAIL  $1: $(cat "$work/output")"
        failures=$((failures + 1))
    fi
}

expect_failure() {
    if run "$@"; then
        echo "FAIL  $1 succeeds, but must not"
        failures=$((failures + 1))
    else
        echo "ok    $1 fails: $(tail -n 1 "$work/output")"
    fi
}

ask_alive() {
    if run heartbeat; then
        ask "$@"
    else
        cat "$work/output"
        return 1
    fi
}

check_direct() {
    check "$1: overseas TCP is direct" direct "$(ask tcp "$OVERSEAS" 80 "$ORDINARY")"
    check "$1: overseas QUIC is direct" direct-udp "$(ask udp "$OVERSEAS" 443 "$ORDINARY")"
    check "$1: DNS reaches dnsmasq" dnsmasq "$(ask udp 192.168.50.1 53 "$ORDINARY")"
    check "$1: foreign DNS is direct" direct-dns "$(ask udp "$OVERSEAS" 53 "$ORDINARY")"
}

check_intercepted() {
    check "$1: overseas TCP is intercepted" proxy "$(ask_alive tcp "$OVERSEAS" 80)"
    check "$1: overseas QUIC is rejected" refused "$(ask_alive udp "$OVERSEAS" 443)"
    check "$1: other overseas UDP is direct" direct-udp "$(ask_alive udp "$OVERSEAS" 3478)"
    check "$1: domestic TCP is direct" direct "$(ask_alive tcp "$DOMESTIC" 80)"
    check "$1: domestic QUIC is direct" direct-udp "$(ask_alive udp "$DOMESTIC" 443)"
    check "$1: relay TCP is direct" direct "$(ask_alive tcp "$RELAY" 80)"
    # The relays refuse other ports by default, so taking them over would break them.
    check "$1: overseas SSH is direct" direct "$(ask_alive tcp "$OVERSEAS" 22)"
    for protocol in udp tcp; do
        check "$1: $protocol DNS to the router is split" split-dns \
            "$(ask_alive "$protocol" 192.168.50.1 53)"
        check "$1: $protocol DNS to others is split" split-dns "$(ask_alive "$protocol" "$OVERSEAS" 53)"
    done
    check "$1: the router's own traffic is direct" direct \
        "$(in_router python3 "$work/ask.py" tcp "$OVERSEAS" 80)"
    check "$1: the router itself still uses dnsmasq" dnsmasq \
        "$(in_router python3 "$work/ask.py" udp 192.168.50.1 53)"
}

test_firewall_recovery() {
    echo "== $mode: N5 firewall recovery =="
    check "N5: the gateway intercepts before the firmware wipe" proxy "$(ask_alive tcp "$OVERSEAS" 80 "$ORDINARY")"
    for table in nat mangle filter; do
        in_router iptables -t "$table" -F && in_router iptables -t "$table" -X || exit 1
    done
    firmware_rules || exit 1
    check "N5: the firmware wipe removes the strict guard" direct "$(ask tcp "$OVERSEAS" 22 "$STRICT")"
    expect_success apply
    check "N5: reapply restores the interception and strict hooks" "$strict" "$(rules)"
    check "N5: ordinary traffic is intercepted again" proxy "$(ask_alive tcp "$OVERSEAS" 80 "$ORDINARY")"
    check "N5: strict devices still cannot forward overseas SSH" refused "$(ask tcp "$OVERSEAS" 22 "$STRICT")"

    # Model the exact states after a kill between deleting the old chain and renaming
    # the hooked replacement. Keep sending strict traffic throughout each recovery.
    for suffix in NEW TMP; do
        in_router iptables -t filter -E QIANKUI_STRICT "QIANKUI_STRICT_$suffix" || exit 1
        in_background hammer.py "$OVERSEAS" 22
        expect_success apply
        check "N5: strict devices never leak while recovering _$suffix" 0 "$(finish)"
        check "N5: recovery of _$suffix leaves no extra hooks or chains" "$strict" "$(rules)"
    done
}

# Devices in QK_STRICT_SRC have no direct connection to foreign addresses at any time.
test_strict() {
    for strict_src in fd00::1 192.168.50 '192.168.50.2 nonsense' 0.0.0.0/0; do
        expect_failure apply
        check "invalid strict source \"$strict_src\" changes nothing" "$first" "$(rules)"
    done
    strict_src='192.168.50.2 192.168.50.128/25'
    in_router ipset flush qiankui_alive
    expect_success apply
    strict=$(rules)
    expect_success apply
    check "a second strict apply changes nothing" "$strict" "$(rules)"
    echo '<html>' >"$work/domestic.txt"
    expect_failure apply
    check "strict apply with a corrupt list keeps the last domestic set" "add qiankui_cn $LISTED" \
        "$(in_router ipset save qiankui_cn | sed -n '/^add /p')"
    check "strict apply with a corrupt list leaves the existing rules" "$strict" "$(rules)"
    printf '%s\n' "$LISTED" >"$work/domestic.txt"
    check "strict off: overseas TCP is refused" refused "$(ask tcp "$OVERSEAS" 80)"
    check "strict off: other overseas TCP is refused" refused "$(ask tcp "$OVERSEAS" 22)"
    for port_number in 53 443 3478; do
        check "strict off: overseas UDP $port_number is refused" refused \
            "$(ask udp "$OVERSEAS" "$port_number")"
    done
    check "strict off: domestic TCP is direct" direct "$(ask tcp "$DOMESTIC" 80)"
    check "strict off: domestic UDP is direct" direct-udp "$(ask udp "$DOMESTIC" 443)"
    check "strict off: relay TCP is direct" direct "$(ask tcp "$RELAY" 80)"
    check "strict off: other devices are direct" direct \
        "$(ask tcp "$OVERSEAS" 80 192.168.50.3)"
    check "strict off: the router is direct" direct \
        "$(in_router python3 "$work/ask.py" tcp "$OVERSEAS" 80)"

    in_background hammer.py "$OVERSEAS" 80
    for _ in 1 2 3; do
        expect_success apply
    done
    check "strict devices do not slip through during apply" 0 "$(finish)"

    # The client keeps the switch armed while the interception is replaced.
    for port_number in 80 22; do
        expect_success heartbeat
        in_background hammer.py "$OVERSEAS" "$port_number"
        for _ in 1 2 3; do
            expect_success heartbeat
            expect_success apply
        done
        check "strict devices do not slip through on port $port_number while armed" \
            0 "$(finish)"
    done

    check "strict on: overseas TCP is intercepted" proxy "$(ask_alive tcp "$OVERSEAS" 80)"
    check "strict on: other overseas TCP is refused" refused "$(ask tcp "$OVERSEAS" 22)"
    for port_number in 443 3478; do
        check "strict on: overseas UDP $port_number is refused" refused \
            "$(ask udp "$OVERSEAS" "$port_number")"
    done
    check "strict on: DNS is split" split-dns "$(ask_alive udp "$OVERSEAS" 53)"
    check "strict on: domestic TCP is direct" direct "$(ask_alive tcp "$DOMESTIC" 80)"
    check "strict on: other devices reach other ports" direct \
        "$(ask tcp "$OVERSEAS" 22 192.168.50.3)"
    wait_expired "the strict test heartbeat expires in the kernel"
    check "strict expired: overseas TCP is refused" refused "$(ask tcp "$OVERSEAS" 80)"

    test_firewall_recovery

    strict_src=
    expect_success apply
    check "without strict sources the chain is gone" "$first" "$(rules)"
    strict_src=192.168.50.2
    expect_success apply
    strict_src=
}

test_ipv6_late() {
    echo "== $mode: N6 late IPv6 =="
    strict_src=$STRICT
    expect_success apply
    v6_before=$(rules)
    if ! in_router ip -6 addr add 2001:db8:50::1/64 dev br0 nodad 2>/dev/null; then
        skip_feature "the router namespace has no IPv6"
        strict_src=
        expect_success apply
        return
    fi
    router_sysctl net/ipv6/conf/all/forwarding 1 &&
        ip -n "$router" -6 addr add 2001:db8:64::2/64 dev wan0 nodad &&
        ip -n "$internet" -6 addr add "$OVERSEAS6/64" dev net0 nodad &&
        ip -n "$client" -6 addr add 2001:db8:50::2/64 dev lan0 nodad &&
        ip -n "$internet" -6 route add 2001:db8:50::/64 via 2001:db8:64::2 &&
        ip -n "$client" -6 route add 2001:db8:64::/64 via 2001:db8:50::1 || exit 1
    serve "$internet" ipv6 "tcp:$OVERSEAS6:80=direct-v6"
    ipv6_pid=$!
    check "N6: a late IPv6 address bypasses active IPv4 interception" direct-v6 \
        "$(ask_alive tcp "$OVERSEAS6" 80)"
    check "N6: IPv4 is still intercepted" proxy "$(ask_alive tcp "$OVERSEAS" 80)"
    check "N6: IPv4 strict forwarding still blocks overseas SSH" refused "$(ask tcp "$OVERSEAS" 22 "$STRICT")"
    expect_failure apply
    check "N6: reapply explains the IPv6 bypass" 1 "$(grep -c 'global IPv6 address.*bypass' "$work/output")"
    check "N6: refused reapply leaves IPv4 rules in place" "$v6_before" "$(rules)"
    # Simulate a firmware firewall restart flushing filter/FORWARD and recreating its own rule
    # while LAN IPv6 is present.
    in_router iptables -t filter -F FORWARD &&
        in_router iptables -t filter -F QIANKUI_STRICT &&
        in_router iptables -t filter -X QIANKUI_STRICT &&
        in_router iptables -A FORWARD -i br0 -m comment --comment 'firmware rule' -j ACCEPT || exit 1
    expect_failure apply
    check "N6: refused apply after flush reports QIANKUI_STRICT restored" 1 \
        "$(grep -c 'QIANKUI_STRICT was restored for QK_STRICT_SRC' "$work/output")"
    check "N6: refused apply after flush still blocks strict IPv4 overseas SSH" refused \
        "$(ask tcp "$OVERSEAS" 22 "$STRICT")"
    # Also cover flushing QIANKUI_STRICT rules while keeping the FORWARD jump intact.
    in_router iptables -t filter -F QIANKUI_STRICT || exit 1
    expect_failure apply
    check "N6: refused apply after emptying strict chain restores QIANKUI_STRICT" 1 \
        "$(grep -c 'QIANKUI_STRICT was restored for QK_STRICT_SRC' "$work/output")"
    check "N6: refused apply after emptying strict chain still blocks strict IPv4 overseas SSH" refused \
        "$(ask tcp "$OVERSEAS" 22 "$STRICT")"
    allow_ipv6=1
    expect_success apply
    allow_ipv6=
    kill "$ipv6_pid" || exit 1
    wait "$ipv6_pid" 2>/dev/null || :
    ip -n "$client" -6 route del 2001:db8:64::/64 via 2001:db8:50::1 &&
        ip -n "$internet" -6 route del 2001:db8:50::/64 via 2001:db8:64::2 &&
        ip -n "$client" -6 addr del 2001:db8:50::2/64 dev lan0 &&
        ip -n "$internet" -6 addr del "$OVERSEAS6/64" dev net0 &&
        ip -n "$router" -6 addr del 2001:db8:64::2/64 dev wan0 &&
        ip -n "$router" -6 addr del 2001:db8:50::1/64 dev br0 || exit 1
    strict_src=
    expect_success apply
}

test_strict_first_apply() {
    echo "== $mode: Opus #13 first strict apply =="
    strict_src=$STRICT
    for bad_input in missing-domestic bad-relay; do
        expect_success remove
        check "#13: $bad_input starts without Qiankui ipsets" firmware_set "$(in_router ipset list -n)"
        case $bad_input in
            missing-domestic) rm -f "$work/domestic.txt" ;;
            bad-relay) relay_ips="$RELAY invalid" ;;
        esac
        expect_failure apply
        check "#13: $bad_input rejects strict foreign traffic" refused "$(ask tcp "$OVERSEAS" 22 "$STRICT")"
        check "#13: $bad_input leaves ordinary devices direct" direct "$(ask tcp "$OVERSEAS" 80 "$ORDINARY")"
        check "#13: $bad_input installs no interception hooks" 0 \
            "$(rules | grep -c '^-A .* -j QIANKUI_\(TCP\|UDP\|DNS\)$')"
        check "#13: $bad_input retains the valid relay bypass" direct "$(ask tcp "$RELAY" 80 "$STRICT")"
        if [ "$bad_input" = missing-domestic ]; then
            check "#13: missing domestic list leaves an empty domestic set" 0 \
                "$(in_router ipset save qiankui_cn | grep -c '^add ')"
        fi
        printf '%s\n' "$LISTED" >"$work/domestic.txt"
        unset relay_ips
    done

    # Astra P1-3 + P2-2: an existing guard covering only one source (or missing its non-TCP
    # reject) must still be rebuilt before load_sets dies when a new strict source is added
    # or a rule is missing. Probe the listening UDP/3478 responder with positive controls
    # before each negative assertion.
    strict_src=$STRICT
    expect_success apply
    check "P2-2: ordinary source reaches UDP/3478 directly before strict applies" direct-udp \
        "$(ask udp "$OVERSEAS" 3478 "$ORDINARY")"
    strict_src="$STRICT $ORDINARY"
    relay_ips="$RELAY invalid"
    expect_failure apply
    check "P1-3: newly added strict source TCP is refused after failed apply" refused \
        "$(ask tcp "$OVERSEAS" 22 "$ORDINARY")"
    check "P1-3: newly added strict source UDP/3478 is refused after failed apply" refused \
        "$(ask udp "$OVERSEAS" 3478 "$ORDINARY")"
    check "P1-3: original strict source stays refused" refused \
        "$(ask tcp "$OVERSEAS" 22 "$STRICT")"
    unset relay_ips

    # Remove only the non-TCP REJECT rule for $STRICT (leaving TCP REJECT intact) and verify
    # a failing apply still detects the partial chain and restores UDP protection.
    strict_src=$STRICT
    expect_success apply
    in_router iptables -t filter -D QIANKUI_STRICT -s "$STRICT" \
        -j REJECT --reject-with icmp-port-unreachable || exit 1
    check "P2-2: removing non-TCP REJECT lets strict reach UDP/3478 directly" direct-udp \
        "$(ask udp "$OVERSEAS" 3478 "$STRICT")"
    relay_ips="$RELAY invalid"
    expect_failure apply
    check "P1-3: partial chain missing UDP REJECT is rebuilt before failing" refused \
        "$(ask udp "$OVERSEAS" 3478 "$STRICT")"
    unset relay_ips

    # Prepend a firmware LAN ACCEPT rule ahead of an otherwise complete QIANKUI_STRICT
    # chain, proving a shadowed strict hook is detected and restored ahead of ACCEPT even
    # when relay_ips is invalid.
    strict_src=$STRICT
    expect_success apply
    in_router iptables -t filter -I FORWARD 1 -i br0 -m comment --comment 'firmware shadow' -j ACCEPT || exit 1
    check "P1-3: firmware rule ahead of QIANKUI_STRICT shadows strict guard (TCP)" direct \
        "$(ask tcp "$OVERSEAS" 22 "$STRICT")"
    check "P2-2: firmware rule ahead of QIANKUI_STRICT shadows strict guard (UDP/3478)" direct-udp \
        "$(ask udp "$OVERSEAS" 3478 "$STRICT")"
    relay_ips="$RELAY invalid"
    expect_failure apply
    check "P1-3: shadowed strict guard is restored ahead of firmware ACCEPT (TCP)" refused \
        "$(ask tcp "$OVERSEAS" 22 "$STRICT")"
    check "P1-3: shadowed strict guard is restored ahead of firmware ACCEPT (UDP/3478)" refused \
        "$(ask udp "$OVERSEAS" 3478 "$STRICT")"
    in_router iptables -t filter -D FORWARD -i br0 -m comment --comment 'firmware shadow' -j ACCEPT || exit 1
    unset relay_ips

    expect_success remove
    strict_src=
}

test_firewall() {
    echo
    echo "== $mode: rules =="
    printf '# comment\n%s # inline\n\n2001:db8::/32\n' "$LISTED" >"$work/domestic.txt"
    baseline=$(rules)
    check_direct "before"

    if [ "$mode" = tproxy ] && ! in_router sh -c "
        iptables -t mangle -N QKPROBE &&
        iptables -t mangle -A QKPROBE -p tcp -j TPROXY --on-port 1 --tproxy-mark 1/1" \
        >/dev/null 2>&1; then
        in_router iptables -t mangle -X QKPROBE
        skip_feature "the kernel has no TPROXY"
        return 1
    fi
    in_router iptables -t mangle -F QKPROBE 2>/dev/null
    in_router iptables -t mangle -X QKPROBE 2>/dev/null

    if [ "$mode" = tproxy ]; then
        for scope in all br0; do
            router_sysctl "net/ipv4/conf/$scope/src_valid_mark" 1 || exit 1
            expect_failure apply
            check "N1: $scope explains the conflict" 1 \
                "$(grep -c "conf.$scope.src_valid_mark=1 conflicts with TPROXY routing table 251" "$work/output")"
            check "N1: $scope leaves rules and policy routing untouched" "$baseline" "$(rules)"
            check "N1: $scope leaves no Qiankui ipsets" firmware_set "$(in_router ipset list -n)"
            router_sysctl "net/ipv4/conf/$scope/src_valid_mark" 0 || exit 1
        done

        strict_src=$STRICT
        expect_success apply
        in_router iptables -t filter -F FORWARD || exit 1
        router_sysctl net/ipv4/conf/all/src_valid_mark 1 || exit 1
        expect_failure apply
        check "#14: N1 refusal restores QIANKUI_STRICT after flushing FORWARD" 1 \
            "$(grep -c 'QIANKUI_STRICT was restored for QK_STRICT_SRC' "$work/output")"
        check "#14: N1 refusal blocks strict foreign egress" refused "$(ask tcp "$OVERSEAS" 22 "$STRICT")"
        router_sysctl net/ipv4/conf/all/src_valid_mark 0 || exit 1
        expect_success remove
        strict_src=
        in_router iptables -A FORWARD -i br0 -m comment --comment 'firmware rule' -j ACCEPT || exit 1
    fi

    test_strict_first_apply

    # (a) Applying twice leaves the same rules, once each.
    expect_success apply
    first=$(rules)
    expect_success apply
    check "a second apply changes nothing" "$first" "$(rules)"
    check "one jump per hook" 4 "$(echo "$first" | grep -c '^-A [A-Z]* .*-j QIANKUI_')"
    check "OUTPUT is not used" 0 "$(echo "$first" | grep -c '^-A OUTPUT')"
    check_direct "without a heartbeat"

    # The switch stays off while a port is closed or only served on loopback.
    working_port=$port
    for port in 7998 7999; do
        expect_failure heartbeat
    done
    port=$working_port
    for dns_port in 5998 5999; do
        expect_failure heartbeat
    done
    dns_port=
    check_direct "without listeners"

    # (b) The switch expires in the kernel; nothing runs to clean up.
    check_intercepted "alive"
    alive_timeout=60
    expect_success heartbeat
    remaining=$(in_router ipset save qiankui_alive |
        awk '$3 == "0.0.0.0/1" && $4 == "timeout" { print $5 }')
    check "renewing a live entry extends the kernel timeout" 1 \
        "$(test "${remaining:-0}" -gt 4 && echo 1)"
    alive_timeout=
    expect_success heartbeat
    wait_expired "the heartbeat expires in the kernel"
    check "the rules are still there" "$first" "$(rules)"
    check_direct "expired"
    check "the next heartbeat intercepts again" proxy "$(ask_alive tcp "$OVERSEAS" 80)"

    # Open connections survive when the switch goes off and on.
    expect_success heartbeat
    in_background hold.py "$OVERSEAS" 80
    in_router ipset flush qiankui_alive
    check "an intercepted connection survives a gap" "proxy proxy" "$(finish)"
    in_background hold.py "$OVERSEAS" 80
    expect_success heartbeat
    check "a direct connection survives the next heartbeat" "direct direct" "$(finish)"

    # An explicit empty list means every port.
    tcp_dports=
    expect_success apply
    check "every port can be intercepted" proxy "$(ask_alive tcp "$OVERSEAS" 22)"

    # The kernel takes 15 ports, of which a range uses two; more must not break anything.
    for tcp_dports in 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 \
        1:2,3:4,5:6,7:8,9:10,11:12,13:14,15; do
        expect_success apply
    done
    ports_before=$(rules)
    for tcp_dports in 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 \
        1:2,3:4,5:6,7:8,9:10,11:12,13:14,15:16 '80,443,' ,80 80,,443 : 100:80; do
        expect_failure apply
        check "port list \"$tcp_dports\" changes nothing" "$ports_before" "$(rules)"
    done
    unset tcp_dports

    # A set that rules refer to cannot simply be created again.
    alive_timeout=9
    expect_success apply
    check "a new timeout is applied" 9 \
        "$(in_router ipset list qiankui_alive -t | sed -n 's/.*timeout \([0-9]*\).*/\1/p')"
    check "only one set is left of it" 0 "$(in_router ipset list -n | grep -c _new)"
    alive_timeout=
    expect_success apply
    check "the rules did not change" "$first" "$(rules)"

    test_ipv6_late

    # A broken list never replaces a working one.
    for broken in '' '<html>' '0.0.0.0/0' '1.2.3.4/33'; do
        echo "$broken" >"$work/domestic.txt"
        expect_success apply
        check "list \"$broken\" is ignored" 1 "$(grep -c 'keeping the 1 networks' "$work/output")"
    done
    check "domestic TCP is still direct" direct "$(ask_alive tcp "$DOMESTIC" 80)"
    printf '%s\n' "$LISTED" >"$work/domestic.txt"

    test_strict

    echo "== $mode: N4 explicit stop =="
    alive_timeout=60
    strict_src=$STRICT
    expect_success apply
    check "N4: ordinary LAN traffic is intercepted before stop" proxy "$(ask_alive tcp "$OVERSEAS" 80 "$ORDINARY")"
    expect_success stop
    check "N4: stop clears the long-lived heartbeat immediately" 0 "$(expired; echo "$?")"
    check_direct "N4: after stop"
    check "N4: stop leaves strict devices blocked" refused "$(ask tcp "$OVERSEAS" 80 "$STRICT")"
    alive_timeout=
    strict_src=

    # (c) Only our own objects disappear.
    expect_success remove
    check "remove restores the original rules" "$baseline" "$(rules)"
    check "only foreign ipsets are left" firmware_set "$(in_router ipset list -n)"
    expect_failure heartbeat
    expect_success remove
    check_direct "removed"

    # Without any list, domestic traffic would be intercepted, so nothing is installed.
    rm -f "$work/domestic.txt"
    expect_failure apply
    check "a failed apply leaves no rules" "$baseline" "$(rules)"
    expect_success remove
    return 0
}

relay_ready() {
    in_router timeout 2 openssl s_client -connect "$RELAY:8443" -CAfile "$work/ca.pem" \
        -verify_ip "$RELAY" -verify_return_error </dev/null >/dev/null 2>&1
}

setup_real_relay() {
    real_bin=${QK_TEST_BIN:-}
    [ -n "$real_bin" ] || { skip_feature "N2 and N3 require QK_TEST_BIN"; return 1; }
    relay_bin=${QK_TEST_RELAY_BIN:-$(dirname "$real_bin")/qiankui-relay}
    if [ ! -x "$real_bin" ] || [ ! -x "$relay_bin" ] || ! command -v openssl >/dev/null 2>&1; then
        echo "FAIL  N2 and N3 require executable client and relay binaries and openssl"
        failures=$((failures + 1))
        return 1
    fi
    token=netns-test-only-token-0123456789abcdef
    printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$RELAY" >"$work/relay.ext"
    {
        openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=netns-test-ca \
            -keyout "$work/ca.key" -out "$work/ca.pem" &&
            openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$RELAY" \
                -keyout "$work/relay.key" -out "$work/relay.csr" &&
            openssl x509 -req -in "$work/relay.csr" -CA "$work/ca.pem" -CAkey "$work/ca.key" \
                -CAcreateserial -days 1 -extfile "$work/relay.ext" -out "$work/relay.pem"
    } >"$work/openssl.log" 2>&1 || { cat "$work/openssl.log"; exit 1; }
    ip netns exec "$internet" "$relay_bin" --listen "$RELAY:8443" --cert "$work/relay.pem" \
        --key "$work/relay.key" --token "$token" >"$work/relay.log" 2>&1 &
    wait_for relay_ready || { cat "$work/relay.log"; exit 1; }
}

require_real_heartbeat() {
    if wait_for alive; then
        echo "ok    $1"
    else
        echo "FAIL  $1"
        cat "$work/run/qiankui.log" "$work/run/status.toml" "$work/relay.log" 2>/dev/null
        exit 1
    fi
}

rule_counters() {
    sed -n '/^rules_generation = /p; /^rules_reload_attempts = /p' "$work/run/status.toml"
}

test_real_client() {
    echo "== $mode: N2 real heartbeat and watchdog =="
    dummy_port=$port
    port=7894
    dns_port=5355
    strict_src=$STRICT
    mkdir -p "$work/jffs" || exit 1
    printf '%s\n' "$LISTED" >"$work/domestic.txt"
    printf '%s\n' "$LISTED" >"$work/client-cidrs.txt"
    cat >"$work/no-rules.toml" <<CONF
schema_version = 1

[[relays]]
name = "local"
transport = "h2-stream"
endpoint = "https://$RELAY:8443"
ca = "$work/ca.pem"
ca_mode = "custom_only"
token = "$token"

[[groups]]
name = "local"
members = ["local"]

[[inbounds]]
name = "transparent"
kind = "$mode"
listen = "0.0.0.0:$port"
group = "local"
sniff = false

[dns]
listen = "0.0.0.0:$dns_port"
local_upstream = "192.168.50.1:53"
domestic_upstreams = ["192.168.50.1:53"]

[health]
interval_ms = 500
probe_timeout_ms = 1500
recover_threshold = 1
wan_check_addr = "$RELAY:8443"
heartbeat_command = ["$gateway", "heartbeat"]
CONF
    cp "$work/no-rules.toml" "$work/jffs/config.toml" || exit 1
    cat >>"$work/jffs/config.toml" <<CONF

[routing]
direct_cidr_file = "$work/client-cidrs.txt"
CONF
    expect_success apply
    expect_success upgrade "$real_bin"
    require_real_heartbeat "N2: the client itself arms the heartbeat"
    check "N2: ordinary LAN traffic reaches the relay" relayed "$(ask tcp "$OVERSEAS" 80 "$ORDINARY")"
    check "N2: strict LAN traffic reaches the relay" relayed "$(ask tcp "$OVERSEAS" 80 "$STRICT")"
    old_pid=$(cat "$work/run/qiankui.pid") || exit 1
    kill -9 "$old_pid" || exit 1
    wait_expired "N2: heartbeat entries expire after SIGKILL"
    check "N2: ordinary LAN traffic goes direct on expiry" direct "$(ask tcp "$OVERSEAS" 80 "$ORDINARY")"
    check "N2: strict LAN traffic is blocked on expiry" refused "$(ask tcp "$OVERSEAS" 80 "$STRICT")"
    expect_success watchdog
    check "N2: watchdog starts a different process" 1 \
        "$(test "$old_pid" != "$(cat "$work/run/qiankui.pid")" && echo 1)"
    require_real_heartbeat "N2: watchdog restores the real heartbeat"
    check "N2: the restarted client intercepts traffic again" relayed "$(ask tcp "$OVERSEAS" 80 "$ORDINARY")"
    check "N2: the strict guard survives restart" refused "$(ask tcp "$OVERSEAS" 22 "$STRICT")"

    echo "== $mode: N3 real rule reloads =="
    # Distinct lists let us observe both routing decisions. Include duplicate, bare IP,
    # /32-equivalent, and non-zero host-bit CIDRs to verify exact canonicalized kernel
    # cardinality (P2-6) against real `ipset save` output.
    before_digest=$(sed -n 's/^rules_digest = "\([0-9a-f]*\)"$/\1/p' "$work/run/status.toml")
    printf '%s\n%s/32\n%s/32\n198.18.10.7/24\n198.18.10.0/24\n' \
        "$DOMESTIC" "$DOMESTIC" "$DOMESTIC" >"$work/domestic.txt"
    printf '%s\n' "$LISTED" "$OVERSEAS/32" >"$work/client-cidrs.txt"
    expect_success reload
    after_digest=$(sed -n 's/^rules_digest = "\([0-9a-f]*\)"$/\1/p' "$work/run/status.toml")
    check "N3: valid reload advances the client's generation" \
        "$(printf 'rules_generation = 2\nrules_reload_attempts = 1')" "$(rule_counters)"
    check "N3: valid reload updates rules_digest in status.toml" 1 \
        "$([ -n "$before_digest" ] && [ -n "$after_digest" ] && [ "$before_digest" != "$after_digest" ] && echo 1 || echo 0)"
    check "N3: valid reload replaces the kernel set with exact deduplicated canonical entries" \
        "$(printf 'add qiankui_cn %s\nadd qiankui_cn 198.18.10.0/24' "$DOMESTIC")" \
        "$(in_router ipset save qiankui_cn | sed -n '/^add /p' | sed 's|/32$||' | LC_ALL=C sort)"
    check "N3: the new client table sends overseas TCP directly" direct "$(ask tcp "$OVERSEAS" 80 "$STRICT")"

    old_set=$(in_router ipset save qiankui_cn)
    printf '%s\n' "$LISTED" >"$work/domestic.txt"
    printf '%s\n' 'invalid-cidr' >"$work/client-cidrs.txt"
    expect_failure reload
    check "N3: a corrupt rule file fails offline validation" 1 "$(grep -c 'pre-check failed' "$work/output")"
    check "N3: offline rejection preserves the kernel set" "$old_set" "$(in_router ipset save qiankui_cn)"
    check "N3: offline rejection preserves the client's table and sends no SIGHUP" \
        "$(printf 'rules_generation = 2\nrules_reload_attempts = 1')" "$(rule_counters)"
    check "N3: the old client table still sends overseas TCP directly" direct "$(ask tcp "$OVERSEAS" 80 "$STRICT")"

    cp "$work/no-rules.toml" "$work/jffs/config.toml" || exit 1
    expect_success restart
    require_real_heartbeat "N3: the client runs with no rule files"
    expect_success reload
    check "N3: a no-rule-files reload is confirmed" 1 \
        "$(grep -c 'lists reloaded (rules generation 2)' "$work/output")"
    check "N3: a no-rule-files reload still updates the kernel set" "add qiankui_cn $LISTED" \
        "$(in_router ipset save qiankui_cn | sed -n '/^add /p')"
    check "N3: no-rule-files reload advances the generation" \
        "$(printf 'rules_generation = 2\nrules_reload_attempts = 1')" "$(rule_counters)"
    expect_success stop
    check_direct "N4: after stopping the real client"
    expect_success remove
    rm -rf "$work/jffs" "$work/run"
    strict_src=
    port=$dummy_port
    dns_port=
}

# A stand-in for the client: it only has to stay alive and know its version.
fake_binary() { # <file> <version> <command run by `qiankui run`>
    cat >"$1" <<SCRIPT
#!/bin/sh
case "\$*" in
    --version) echo "qiankui $2" ;;
    *"config show") ;;
    *run) $3 ;;
    *) echo "fake status" ;;
esac
SCRIPT
    chmod +x "$1"
}

running_version() {
    slot=$(cat "$work/jffs/current" 2>/dev/null)
    pid=$(cat "$work/run/qiankui.pid" 2>/dev/null)
    if [ -n "$pid" ] && tr '\0' ' ' 2>/dev/null <"/proc/$pid/cmdline" | grep -q "slot-$slot/"; then
        "$work/jffs/slot-$slot/qiankui" --version
    else
        echo "not running"
    fi
}

version_is() {
    [ "$(running_version)" = "qiankui $1" ]
}

test_upgrades() {
    echo
    echo "== upgrades =="
    mkdir -p "$work/jffs"
    : >"$work/jffs/config.toml"
    stay='trap "exit 0" TERM; while :; do sleep 0.2; done'
    fake_binary "$work/v1" 1 "$stay"
    fake_binary "$work/v2" 2 "$stay"
    fake_binary "$work/v3" 3 "exit 1"
    echo "not a program" >"$work/broken"

    expect_failure start
    expect_success upgrade "$work/v1"
    check "the first install runs" "qiankui 1" "$(running_version)"
    expect_failure commit

    expect_success upgrade "$work/v2"
    check "the upgrade runs" "qiankui 2" "$(running_version)"
    expect_failure upgrade "$work/v1"
    expect_success commit
    expect_success start
    check "the committed upgrade stays" "qiankui 2" "$(running_version)"

    expect_success rollback
    check "rollback returns to the previous binary" "qiankui 1" "$(running_version)"

    expect_failure upgrade "$work/broken"
    expect_failure upgrade "$work/v3"
    check "failed upgrades change nothing" "qiankui 1" "$(running_version)"

    commit_secs=7
    expect_success upgrade "$work/v2"
    check "the unconfirmed upgrade runs" "qiankui 2" "$(running_version)"
    wait_for version_is 1
    check "it is rolled back in time" "qiankui 1" "$(running_version)"
    commit_secs=300

    # A power loss: processes and /tmp are gone, but the pending upgrade is not.
    expect_success upgrade "$work/v2"
    kill -9 "$(cat "$work/run/qiankui.pid")" "$(cat "$work/run/rollback-timer.pid")"
    rm -rf "${work:?}/run"
    expect_success start
    check "a reboot rolls back too" "qiankui 1" "$(running_version)"
    expect_success stop
    check "stop" "not running" "$(running_version)"
}

[ $# -gt 0 ] || set -- redirect tproxy
real_ready=0
if setup_real_relay; then real_ready=1; fi
for mode in "$@"; do
    case $mode in
        redirect) port=7892 ;;
        tproxy) port=7893 ;;
        *)
            echo "unknown mode: $mode" >&2
            exit 2
            ;;
    esac
    if test_firewall && [ "$real_ready" = 1 ]; then
        test_real_client
    fi
done
mode=redirect
port=7892
test_upgrades

echo
if [ "$failures" -gt 0 ]; then
    echo "$failures checks failed"
    exit 1
fi
echo "All checks passed"
