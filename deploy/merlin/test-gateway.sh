#!/bin/sh
# Tests the process handling and the rule order of qiankui-merlin.sh. Needs neither root
# nor iptables: iptables, ipset, and ip are replaced by functions that record their
# arguments. How a kernel treats the rules is covered by test-netns.sh.
#
#   test-gateway.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
gateway=$here/qiankui-merlin.sh
work=$(mktemp -d) || exit 1

daemon_pid() {
    cat "$work/run/qiankui.pid" 2>/dev/null
}

cleanup() {
    for pid_file in "$work"/run/*.pid; do
        [ ! -r "$pid_file" ] || kill -9 "$(cat "$pid_file")" 2>/dev/null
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

mkdir -p "$work/jffs"
: >"$work/jffs/config.toml"
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"

# The gateway reads this file after it has set PATH.
cat >"$work/conf" <<CONF
record() { echo "\$*" >>"$work/calls"; }
iptables() { record iptables "\$@"; }
ipset() {
    case \$1 in
        list | test) return 1 ;;
        *restore) cat >/dev/null ;;
    esac
    record ipset "\$@"
}
conntrack() { record conntrack "\$@"; }
logger() { :; }
ip() {
    case "\$*" in
        '-4 -o addr show'*) echo '1: br0 inet 192.168.50.1/24 scope global br0' ;;
        'rule del'*) return 1 ;;
    esac
}
CONF

run() {
    : >"$work/calls"
    env QK_CONF="$work/conf" QK_DIR="$work/jffs" QK_RUN="$work/run" QK_RELAY_IPS=20.40.60.80 \
        QK_COMMIT_SECS="${commit_secs:-300}" ${strict_src+"QK_STRICT_SRC=$strict_src"} \
        ${tcp_dports+"QK_TCP_DPORTS=$tcp_dports"} \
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

# rules <pattern>: the recorded iptables commands that match, without the wait option.
rules() {
    sed -n 's/^iptables \(-w \)\{0,1\}//p' "$work/calls" | grep -e "$1"
}

echo "== rules =="
expect_success apply
check "only the ports that relays allow are intercepted" \
    "-t nat -A QIANKUI_TCP -p tcp -m multiport --dports 80,443 -j REDIRECT --to-ports 7892" \
    "$(rules 'A QIANKUI_TCP .*REDIRECT')"
check "there is no strict chain by default" "" "$(rules 'N QIANKUI_STRICT')"

tcp_dports=
expect_success apply
check "an empty port list intercepts every port" \
    "-t nat -A QIANKUI_TCP -p tcp -j REDIRECT --to-ports 7892" \
    "$(rules 'A QIANKUI_TCP .*REDIRECT')"
unset tcp_dports

strict_src='192.168.50.20 192.168.50.64/27'
expect_success apply
check "the strict chain refuses only what is neither intercepted nor direct" \
    "-t filter -N QIANKUI_STRICT_NEW
-t filter -A QIANKUI_STRICT_NEW -m set --match-set qiankui_alive dst -j RETURN
-t filter -A QIANKUI_STRICT_NEW -m set --match-set qiankui_bypass dst -j RETURN
-t filter -A QIANKUI_STRICT_NEW -m set --match-set qiankui_cn dst -j RETURN
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.20 -p tcp -j REJECT --reject-with tcp-reset
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.20 -p udp -j REJECT --reject-with icmp-port-unreachable
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.64/27 -p tcp -j REJECT --reject-with tcp-reset
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.64/27 -p udp -j REJECT --reject-with icmp-port-unreachable
-t filter -I FORWARD -i br0 -j QIANKUI_STRICT_NEW
-t filter -E QIANKUI_STRICT_NEW QIANKUI_STRICT" \
    "$(rules '-[NAIE] .*QIANKUI_STRICT')"
check "the new chain is in place before the old one goes" \
    "-t filter -I FORWARD -i br0 -j QIANKUI_STRICT_NEW -t filter -F QIANKUI_STRICT" \
    "$(rules '-I FORWARD .*STRICT\|-F QIANKUI_STRICT$' | tr '\n' ' ' | sed 's/ $//')"
for strict_src in fd00::1 192.168.50 'nonsense 192.168.50.20' 0.0.0.0/0; do
    expect_failure apply
    check "strict source \"$strict_src\" changes no rule" "" "$(rules '-[NAIDFXE] ')"
done
unset strict_src
expect_success remove
check "remove deletes the strict chain" "-t filter -X QIANKUI_STRICT" \
    "$(rules '-X QIANKUI_STRICT$')"

# A stand-in for the client: it only has to stay alive and know its version.
fake_binary() { # <file> <version>
    cat >"$1" <<SCRIPT
#!/bin/sh
case "\$*" in
    --version) echo "qiankui $2" ;;
    *run) echo "output of $2"; trap "exit 0" TERM; while :; do sleep 0.2; done ;;
esac
SCRIPT
    chmod +x "$1"
}

running() {
    slot=$(cat "$work/jffs/current" 2>/dev/null)
    if tr '\0' ' ' 2>/dev/null <"/proc/$(daemon_pid)/cmdline" | grep -q "slot-$slot/"; then
        "$work/jffs/slot-$slot/qiankui" --version
    else
        echo "not running"
    fi
}

crash() {
    kill -9 "$(daemon_pid)"
    tries=0
    while [ "$(running)" != "not running" ] && [ "$tries" -lt 50 ]; do
        tries=$((tries + 1))
        sleep 0.1
    done
}

expect_quiet_watchdog() { # <description> <expected process>
    before=$(daemon_pid)
    expect_success watchdog
    check "$1: no output" "" "$(cat "$work/output")"
    check "$1: the process" "$2" "$(running)"
    check "$1: the PID" "$before" "$(daemon_pid)"
}

echo
echo "== watchdog =="
fake_binary "$work/v1" 1
fake_binary "$work/v2" 2
expect_quiet_watchdog "nothing installed" "not running"
expect_success upgrade "$work/v1"
expect_quiet_watchdog "running" "qiankui 1"

crash
expect_success watchdog
check "a crashed client is started again" "qiankui 1" "$(running)"
check "the restart is logged with the last output" 1 \
    "$(grep -c 'client died.*output of 1' "$work/output")"

expect_success stop
check "stop forgets DNS flows to the closed port" "conntrack -D -p udp --dport 53" \
    "$(grep '^conntrack' "$work/calls")"
expect_quiet_watchdog "stopped on purpose" "not running"
expect_success start
crash
expect_success watchdog
check "start ends the manual stop" "qiankui 1" "$(running)"
expect_success stop
expect_success restart
check "restart ends it too" "qiankui 1" "$(running)"
crash
expect_success watchdog
check "and the watchdog works again" "qiankui 1" "$(running)"

# A reboot empties /tmp, which ends a manual stop.
expect_success stop
rm -rf "${work:?}/run"
expect_success watchdog
check "a reboot ends the manual stop" "qiankui 1" "$(running)"

# Another command holds the lock, such as an upgrade between two processes.
crash
mkdir -p "$work/run/lock.d"
echo $$ >"$work/run/lock.d/pid"
if command -v flock >/dev/null 2>&1; then
    exec 8>"$work/run/lock"
    flock -n 8
fi
expect_quiet_watchdog "another command is running" "not running"
exec 8>&-
rm -rf "$work/run/lock.d"

# An upgrade that dies before `commit`: the watchdog keeps it running until the timer
# returns to the previous binary, and a manual stop outlasts that.
expect_success start
commit_secs=6
expect_success upgrade "$work/v2"
crash
expect_success watchdog
check "an uncommitted upgrade is started again" "qiankui 2" "$(running)"
expect_success stop
sleep 7
check "a manual stop outlasts the rollback" "not running" "$(running)"
check "the previous slot is selected" "a" "$(cat "$work/jffs/current")"
expect_success start
check "start uses the previous binary" "qiankui 1" "$(running)"
expect_success stop

echo
if [ "$failures" -gt 0 ]; then
    echo "$failures checks failed"
    exit 1
fi
echo "All checks passed"
