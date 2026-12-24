#!/bin/sh
# Fault-injection test for qiankui-merlin.sh in throwaway network namespaces.
#
#   test-netns.sh [redirect|tproxy ...]     Default: both modes
#
# Needs root, ip, iptables, ipset, and python3; exits with 77 if something is missing.
# Neither the network nor the firewall of the host is touched:
#
#   client 192.168.50.2 --- br0 [router] wan --- "internet" with a few public addresses
#
# The internet side and the router's own services answer every request with their name,
# so each check sees which path a connection took. No real qiankui is involved.
set -u

here=$(cd "$(dirname "$0")" && pwd)
gateway=$here/qiankui-merlin.sh

DOMESTIC=114.114.114.114
OVERSEAS=93.184.216.34
RELAY=20.40.60.80
LISTED=114.114.0.0/16

skip() {
    echo "SKIP: $*"
    exit 77
}

[ "$(id -u)" = 0 ] || skip "root is required"
for tool in ip iptables iptables-save ipset python3; do
    command -v "$tool" >/dev/null 2>&1 || skip "$tool was not found"
done

work=$(mktemp -d) || exit 1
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
in_router sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward' || exit 1
# Container software loads br_netfilter, which routers do not have. It would run bridged
# packets through iptables before they are routed, where TPROXY cannot work.
in_router sh -c 'echo 0 >/proc/sys/net/bridge/bridge-nf-call-iptables' 2>/dev/null
# A second LAN device that has no special rules.
ip -n "$client" addr add 192.168.50.3/24 dev lan0

# ----- Services -----

cat >"$work/serve.py" <<'PYTHON'
"""serve.py [tcp|udp|tproxy]:address:port=name ...: answers everything with a name.

TCP connections get it once at the start, and again for everything they send."""
import socket
import sys
import threading


def answer(connection, name):
    try:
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
    kind, address, port = spec.split(":")
    stream = kind != "udp"
    listener = socket.socket(
        socket.AF_INET, socket.SOCK_STREAM if stream else socket.SOCK_DGRAM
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
    socket.AF_INET, socket.SOCK_STREAM if kind == "tcp" else socket.SOCK_DGRAM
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
"""hammer.py address port file: connects until the file exists, and prints how many
connections were made and how many got through to the internet."""
import os
import socket
import sys

tried = passed = 0
while not os.path.exists(sys.argv[3]):
    tried += 1
    try:
        with socket.create_connection((sys.argv[1], int(sys.argv[2])), 1) as connection:
            passed += connection.recv(64) != b"proxy"
    except OSError:
        pass
print("enough" if tried > 100 else tried, passed)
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
    rm -f "$work/finish" "$work/finished"
    script=$1
    shift
    {
        ip netns exec "$client" python3 "$work/$script" "$@" "$work/finish" \
            >"$work/$script.log" 2>&1
        : >"$work/finished"
    } &
    sleep 0.5
}

finish() {
    : >"$work/finish"
    until [ -e "$work/finished" ]; do
        sleep 0.1
    done
    cat "$work/$script.log"
}

ask() {
    ip netns exec "$client" python3 "$work/ask.py" "$@"
}

# UDP sockets need the exact address, or they would answer from another one.
serve "$internet" internet tcp:0.0.0.0:80=direct tcp:0.0.0.0:22=direct \
    tcp:0.0.0.0:53=direct-dns \
    "udp:$DOMESTIC:443=direct-udp" "udp:$OVERSEAS:443=direct-udp" \
    "udp:$OVERSEAS:3478=direct-udp" "udp:$OVERSEAS:53=direct-dns"
serve "$router" router tcp:0.0.0.0:7892=proxy tproxy:0.0.0.0:7893=proxy \
    udp:0.0.0.0:5354=split-dns tcp:0.0.0.0:5354=split-dns \
    udp:192.168.50.1:53=dnsmasq tcp:192.168.50.1:53=dnsmasq \
    tcp:127.0.0.1:7999=loopback udp:127.0.0.1:5999=loopback tcp:127.0.0.1:5999=loopback

# ----- Things of the firmware that must survive -----

in_router iptables -t nat -N FIRMWARE
in_router iptables -t nat -A FIRMWARE -d 192.0.2.99 -j ACCEPT
in_router iptables -t nat -A PREROUTING -i br0 -j FIRMWARE
in_router iptables -t nat -A POSTROUTING -o wan0 -j MASQUERADE
in_router iptables -A FORWARD -i br0 -m comment --comment 'firmware rule' -j ACCEPT
in_router iptables -t mangle -A FORWARD -o wan0 -j MARK --set-xmark 0x1/0x7
in_router ipset create firmware_set hash:ip

rules() {
    for table in nat mangle filter; do
        in_router iptables-save -t "$table"
    done | sed '/^#/d; s/\[[0-9]*:[0-9]*\]//'
    in_router ip rule show
}

run() {
    in_router env QK_CONF=/dev/null QK_DIR="$work/jffs" QK_RUN="$work/run" \
        QK_CN_FILE="$work/domestic.txt" QK_RELAY_IPS="$RELAY" \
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

check_direct() {
    check "$1: overseas TCP is direct" direct "$(ask tcp "$OVERSEAS" 80)"
    check "$1: overseas QUIC is direct" direct-udp "$(ask udp "$OVERSEAS" 443)"
    check "$1: DNS reaches dnsmasq" dnsmasq "$(ask udp 192.168.50.1 53)"
    check "$1: foreign DNS is direct" direct-dns "$(ask udp "$OVERSEAS" 53)"
}

check_intercepted() {
    check "$1: overseas TCP is intercepted" proxy "$(ask tcp "$OVERSEAS" 80)"
    check "$1: overseas QUIC is rejected" refused "$(ask udp "$OVERSEAS" 443)"
    check "$1: other overseas UDP is direct" direct-udp "$(ask udp "$OVERSEAS" 3478)"
    check "$1: domestic TCP is direct" direct "$(ask tcp "$DOMESTIC" 80)"
    check "$1: domestic QUIC is direct" direct-udp "$(ask udp "$DOMESTIC" 443)"
    check "$1: relay TCP is direct" direct "$(ask tcp "$RELAY" 80)"
    # The relays refuse other ports by default, so taking them over would break them.
    check "$1: overseas SSH is direct" direct "$(ask tcp "$OVERSEAS" 22)"
    for protocol in udp tcp; do
        check "$1: $protocol DNS to the router is split" split-dns \
            "$(ask "$protocol" 192.168.50.1 53)"
        check "$1: $protocol DNS to others is split" split-dns "$(ask "$protocol" "$OVERSEAS" 53)"
    done
    check "$1: the router's own traffic is direct" direct \
        "$(in_router python3 "$work/ask.py" tcp "$OVERSEAS" 80)"
    check "$1: the router itself still uses dnsmasq" dnsmasq \
        "$(in_router python3 "$work/ask.py" udp 192.168.50.1 53)"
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
    check "strict devices do not slip through during apply" "enough 0" "$(finish)"

    # The client keeps the switch armed while the interception is replaced.
    for port_number in 80 22; do
        expect_success heartbeat
        in_background hammer.py "$OVERSEAS" "$port_number"
        for _ in 1 2 3; do
            expect_success heartbeat
            expect_success apply
        done
        check "strict devices do not slip through on port $port_number while armed" \
            "enough 0" "$(finish)"
    done

    expect_success heartbeat
    check "strict on: overseas TCP is intercepted" proxy "$(ask tcp "$OVERSEAS" 80)"
    check "strict on: other overseas TCP is refused" refused "$(ask tcp "$OVERSEAS" 22)"
    for port_number in 443 3478; do
        check "strict on: overseas UDP $port_number is refused" refused \
            "$(ask udp "$OVERSEAS" "$port_number")"
    done
    check "strict on: DNS is split" split-dns "$(ask udp "$OVERSEAS" 53)"
    check "strict on: domestic TCP is direct" direct "$(ask tcp "$DOMESTIC" 80)"
    check "strict on: other devices reach other ports" direct \
        "$(ask tcp "$OVERSEAS" 22 192.168.50.3)"
    sleep 5
    check "strict expired: overseas TCP is refused" refused "$(ask tcp "$OVERSEAS" 80)"

    strict_src=
    expect_success apply
    check "without strict sources the chain is gone" "$first" "$(rules)"
    strict_src=192.168.50.2
    expect_success apply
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
        echo "skip  the kernel has no TPROXY"
        return
    fi
    in_router iptables -t mangle -F QKPROBE 2>/dev/null
    in_router iptables -t mangle -X QKPROBE 2>/dev/null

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
    expect_success heartbeat
    check_intercepted "alive"
    expect_success heartbeat
    sleep 2
    expect_success heartbeat
    sleep 3
    check "heartbeats extend the switch" proxy "$(ask tcp "$OVERSEAS" 80)"
    sleep 3
    check "the rules are still there" "$first" "$(rules)"
    check_direct "expired"
    expect_success heartbeat
    check "the next heartbeat intercepts again" proxy "$(ask tcp "$OVERSEAS" 80)"

    # Open connections survive when the switch goes off and on.
    in_background hold.py "$OVERSEAS" 80
    in_router ipset flush qiankui_alive
    check "an intercepted connection survives a gap" "proxy proxy" "$(finish)"
    in_background hold.py "$OVERSEAS" 80
    expect_success heartbeat
    check "a direct connection survives the next heartbeat" "direct direct" "$(finish)"

    # An explicit empty list means every port.
    tcp_dports=
    expect_success apply
    check "every port can be intercepted" proxy "$(ask tcp "$OVERSEAS" 22)"

    # The kernel takes 15 ports, of which a range uses two; more must not break anything.
    for tcp_dports in 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 \
        1:2,3:4,5:6,7:8,9:10,11:12,13:14,15; do
        expect_success apply
    done
    ports_before=$(rules)
    for tcp_dports in 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 \
        1:2,3:4,5:6,7:8,9:10,11:12,13:14,15:16 80,443, ,80 80,,443 : 100:80; do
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

    # LAN IPv6 would bypass the rules, so it has to be accepted explicitly.
    if in_router ip -6 addr add 2001:db8:50::1/64 dev br0 nodad 2>/dev/null; then
        expect_failure apply
        check "a refused apply changes nothing" "$first" "$(rules)"
        allow_ipv6=1
        expect_success apply
        allow_ipv6=
        in_router ip -6 addr del 2001:db8:50::1/64 dev br0
    else
        echo "skip  the kernel has no IPv6"
    fi

    # A broken list never replaces a working one.
    for broken in '' '<html>' '0.0.0.0/0' '1.2.3.4/33'; do
        echo "$broken" >"$work/domestic.txt"
        expect_success apply
        check "list \"$broken\" is ignored" 1 "$(grep -c 'keeping the 1 networks' "$work/output")"
    done
    expect_success heartbeat
    check "domestic TCP is still direct" direct "$(ask tcp "$DOMESTIC" 80)"

    test_strict

    # (c) Only our own objects disappear.
    expect_success remove
    check "remove restores the original rules" "$baseline" "$(rules)"
    check "only foreign ipsets are left" firmware_set "$(in_router ipset list -n)"
    expect_failure heartbeat
    expect_success remove
    check_direct "removed"

    # Without any list, domestic traffic would be intercepted, so nothing is installed.
    expect_failure apply
    check "a failed apply leaves no rules" "$baseline" "$(rules)"
    run remove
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

    commit_secs=2
    expect_success upgrade "$work/v2"
    check "the unconfirmed upgrade runs" "qiankui 2" "$(running_version)"
    sleep 6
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
for mode in "$@"; do
    case $mode in
        redirect) port=7892 ;;
        tproxy) port=7893 ;;
        *)
            echo "unknown mode: $mode" >&2
            exit 2
            ;;
    esac
    test_firewall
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
