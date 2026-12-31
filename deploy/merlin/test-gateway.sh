#!/bin/sh
# Tests the process handling and the rule order of qiankui-merlin.sh. Needs neither root
# nor iptables: iptables, ipset, and ip are replaced by functions that record their
# arguments. How a kernel treats the rules is covered by test-netns.sh.
#
#   test-gateway.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
gateway=$here/qiankui-merlin.sh
work=$(mktemp -d "${TMPDIR:-/tmp}/qiankui-gateway.XXXXXXXX") || exit 1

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
if [ -e "$work/bad-ports" ]; then
    QK_TCP_DPORTS=http
fi
record() { echo "\$*" >>"$work/calls"; }
iptables() {
    record iptables "\$@"
    case "\$*" in
        *'-t filter -S' | *'-t filter -S FORWARD')
            if [ -e "$work/strict-recovery" ]; then
                echo '-A FORWARD -i br0 -j QIANKUI_STRICT_NEW'
            elif [ -e "$work/strict-wrong-lan" ]; then
                echo '-A FORWARD -i br1 -j QIANKUI_STRICT'
            elif [ -e "$work/strict-behind-accept" ]; then
                echo '-A FORWARD -i br0 -m comment --comment "firmware rule" -j ACCEPT'
                echo '-A FORWARD -i br0 -j QIANKUI_STRICT'
            elif [ -e "$work/strict-partial-src" ] || [ -e "$work/strict-partial-proto" ] || [ -e "$work/strict-complete" ]; then
                echo '-A FORWARD -i br0 -j QIANKUI_STRICT'
            fi
            ;;
        *'-t filter -S QIANKUI_STRICT'*)
            if [ -e "$work/strict-partial-src" ]; then
                echo '-A QIANKUI_STRICT -m set --match-set qiankui_bypass dst -j RETURN'
                echo '-A QIANKUI_STRICT -m set --match-set qiankui_cn dst -j RETURN'
                echo '-A QIANKUI_STRICT -s 192.168.50.20/32 -p tcp -j REJECT --reject-with tcp-reset'
                echo '-A QIANKUI_STRICT -s 192.168.50.20/32 -j REJECT --reject-with icmp-port-unreachable'
            elif [ -e "$work/strict-partial-proto" ]; then
                echo '-A QIANKUI_STRICT -m set --match-set qiankui_bypass dst -j RETURN'
                echo '-A QIANKUI_STRICT -m set --match-set qiankui_cn dst -j RETURN'
                echo '-A QIANKUI_STRICT -s 192.168.50.20/32 -p tcp -j REJECT --reject-with tcp-reset'
                echo '-A QIANKUI_STRICT -s 192.168.50.64/27 -p tcp -j REJECT --reject-with tcp-reset'
            elif [ -e "$work/strict-complete" ] || [ -e "$work/strict-wrong-lan" ] || [ -e "$work/strict-behind-accept" ]; then
                echo '-A QIANKUI_STRICT -m set --match-set qiankui_bypass dst -j RETURN'
                echo '-A QIANKUI_STRICT -m set --match-set qiankui_cn dst -j RETURN'
                echo '-A QIANKUI_STRICT -s 192.168.50.20/32 -p tcp -j REJECT --reject-with tcp-reset'
                echo '-A QIANKUI_STRICT -s 192.168.50.20/32 -j REJECT --reject-with icmp-port-unreachable'
                echo '-A QIANKUI_STRICT -s 192.168.50.64/27 -p tcp -j REJECT --reject-with tcp-reset'
                echo '-A QIANKUI_STRICT -s 192.168.50.64/27 -j REJECT --reject-with icmp-port-unreachable'
            fi
            ;;
        *REDIRECT*) [ ! -e "$work/no-redirect" ] ;;
    esac
}
ipset() {
    case \$1 in
        list) return 1 ;;
        test) [ -e "$work/alive" ]; return ;;
        *restore) cat >/dev/null ;;
    esac
    record ipset "\$@"
}
conntrack() { record conntrack "\$@"; }
logger() { :; }
ip() {
    case "\$*" in
        '-6 addr show'*) [ ! -e "$work/lan-ipv6" ] || echo 'inet6 2001:db8::1/64' ;;
        '-4 -o addr show'*) echo '1: br0 inet 192.168.50.1/24 scope global br0' ;;
        'rule del'*) return 1 ;;
    esac
}
CONF

run() {
    : >"$work/calls"
    env QK_CONF="$work/conf" QK_DIR="$work/jffs" QK_RUN="$work/run" QK_RELAY_IPS="${relay_ips-20.40.60.80}" \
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
ports_15=1,2,3,4,5,6,7,8,9,10,11,12,13,14,15
ranges_15=1:2,3:4,5:6,7:8,9:10,11:12,13:14,15
for tcp_dports in 443 80,443,8000:8100 0:65535 "$ports_15" "$ranges_15"; do
    expect_success apply
    check "port list \"$tcp_dports\" is used as it is" 1 \
        "$(rules "--dports $tcp_dports -j REDIRECT" | grep -c .)"
done
for tcp_dports in "$ports_15,16" "$ranges_15,16" "1:2,$ranges_15"; do
    expect_failure apply
    check "port list \"$tcp_dports\" is too long" 1 "$(grep -c 'accepts 15' "$work/output")"
    check "port list \"$tcp_dports\" changes nothing" "" "$(cat "$work/calls")"
done
for tcp_dports in '80,443,' ,80 80,,443 ',' : 80: :80 1:2:3 100:80 65536 99999999999999999999 \
    0443 '80, 443' 80-90 http; do
    expect_failure apply
    check "port list \"$tcp_dports\" is malformed" 1 \
        "$(grep -c 'must look like' "$work/output")"
    check "port list \"$tcp_dports\" changes nothing" "" "$(cat "$work/calls")"
done
unset tcp_dports

# strict_verdict <protocol>: the target of the first rule in the recorded strict chain that
# matches a packet from 192.168.50.20 to a foreign address. The switch counts as armed.
strict_verdict() {
    rules '-A QIANKUI_STRICT_NEW ' | awk -v protocol="$1" '
        {
            matches = 1
            for (i = 1; i < NF; i++) {
                if ($i == "--match-set") matches = matches && $(i + 1) == "qiankui_alive"
                if ($i == "-s") matches = matches && $(i + 1) == "192.168.50.20"
                if ($i == "-p") matches = matches && $(i + 1) == protocol
                if ($i == "-j") target = $(i + 1)
            }
            if (matches) { print target; found = 1; exit }
        }
        END { if (!found) print "RETURN" }'
}

strict_src='192.168.50.20 192.168.50.64/27'
echo "== L3 first apply with invalid inputs =="
for bad_input in missing-domestic corrupt-domestic bad-relay; do
    case $bad_input in
        missing-domestic) rm -f "$work/jffs/domestic-cidrs.txt" ;;
        corrupt-domestic) echo '<html>' >"$work/jffs/domestic-cidrs.txt" ;;
        bad-relay) relay_ips='20.40.60.80 invalid' ;;
    esac
    expect_failure apply
    check "$bad_input installs the strict FORWARD hook" 1 "$(rules '-I FORWARD .*STRICT' | grep -c .)"
    check "$bad_input rejects strict foreign traffic" REJECT "$(strict_verdict tcp)"
    check "$bad_input adds no interception hook" "" "$(rules '-I PREROUTING')"
    echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
    unset relay_ips
done

echo "== L4 strict recovery with invalid inputs =="
: >"$work/lan-ipv6"
rm -f "$work/jffs/domestic-cidrs.txt"
relay_ips='20.40.60.80 invalid'
expect_failure apply
check "IPv6 refusal restores the strict guard with missing sets" 1     "$(grep -c 'QIANKUI_STRICT was restored' "$work/output")"
check "recovered guard rejects strict foreign traffic" REJECT "$(strict_verdict tcp)"
rm -f "$work/lan-ipv6"
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
unset relay_ips

echo "== P1-3: incomplete or shadowed strict guard triggers rebuild even on invalid input =="
for case_flag in strict-partial-src strict-partial-proto strict-wrong-lan strict-behind-accept; do
    : >"$work/$case_flag"
    relay_ips='20.40.60.80 invalid'
    expect_failure apply
    check "$case_flag rebuilds QIANKUI_STRICT for second strict source" 2 \
        "$(rules '-A QIANKUI_STRICT_NEW -s 192\.168\.50\.64/27.* -j REJECT' | grep -c .)"
    check "$case_flag hooks QIANKUI_STRICT_NEW on br0" 1 \
        "$(rules '-I FORWARD -i br0 -j QIANKUI_STRICT_NEW' | grep -c .)"
    rm -f "$work/$case_flag"
    unset relay_ips
done
: >"$work/strict-complete"
relay_ips='20.40.60.80 invalid'
expect_failure apply
check "complete strict guard on br0 is not rebuilt unnecessarily before failing" "" \
    "$(rules '-I FORWARD .*STRICT')"
rm -f "$work/strict-complete"
unset relay_ips

expect_success apply
check "the strict chain refuses everything but bypassed and domestic addresses" \
    "-t filter -N QIANKUI_STRICT_NEW
-t filter -A QIANKUI_STRICT_NEW -m set --match-set qiankui_bypass dst -j RETURN
-t filter -A QIANKUI_STRICT_NEW -m set --match-set qiankui_cn dst -j RETURN
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.20 -p tcp -j REJECT --reject-with tcp-reset
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.20 -j REJECT --reject-with icmp-port-unreachable
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.64/27 -p tcp -j REJECT --reject-with tcp-reset
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.64/27 -j REJECT --reject-with icmp-port-unreachable
-t filter -I FORWARD -i br0 -j QIANKUI_STRICT_NEW
-t filter -E QIANKUI_STRICT_NEW QIANKUI_STRICT" \
    "$(rules '-[NAIE] .*QIANKUI_STRICT')"
check "the new chain is in place before the old one goes" \
    "-t filter -I FORWARD -i br0 -j QIANKUI_STRICT_NEW -t filter -F QIANKUI_STRICT" \
    "$(rules '-I FORWARD .*STRICT\|-F QIANKUI_STRICT$' | tr '\n' ' ' | sed 's/ $//')"

# A heartbeat only shows that the client runs, so it must not open the strict chain.
: >"$work/alive"
expect_success apply
for protocol in tcp udp icmp; do
    check "strict devices cannot forward $protocol while the switch is armed" REJECT \
        "$(strict_verdict "$protocol")"
done
: >"$work/no-redirect"
expect_failure apply
check "a failed apply names the guarantee" 1 \
    "$(grep -c 'QK_STRICT_SRC cannot reach foreign addresses' "$work/output")"
check "a failed apply still refuses strict devices" REJECT "$(strict_verdict tcp)"
check "a failed apply leaves the strict chain in place" \
    "-t filter -E QIANKUI_STRICT_NEW QIANKUI_STRICT" "$(rules STRICT | tail -n 1)"
rm -f "$work/alive" "$work/no-redirect"

: >"$work/strict-recovery"
expect_success apply
check "apply hooks the replacement before deleting the recovered chain" \
    "-t filter -I FORWARD -i br0 -j QIANKUI_STRICT_TMP
-t filter -D FORWARD -i br0 -j QIANKUI_STRICT_NEW
-t filter -F QIANKUI_STRICT_NEW
-t filter -X QIANKUI_STRICT_NEW
-t filter -E QIANKUI_STRICT_TMP QIANKUI_STRICT" \
    "$(rules '-[ID] FORWARD .*STRICT\|-[FX] QIANKUI_STRICT_NEW$\|-E QIANKUI_STRICT_TMP ')"
rm -f "$work/strict-recovery"

for strict_src in fd00::1 192.168.50 'nonsense 192.168.50.20' 0.0.0.0/0; do
    expect_failure apply
    check "strict source \"$strict_src\" changes no rule" "" "$(rules '-[NAIDFXE] ')"
done
unset strict_src
: >"$work/bad-ports"
expect_success remove
check "remove deletes all strict chains with a malformed port list" \
    "-t filter -X QIANKUI_STRICT
-t filter -X QIANKUI_STRICT_NEW
-t filter -X QIANKUI_STRICT_TMP" \
    "$(rules '-X QIANKUI_STRICT')"
rm -f "$work/bad-ports"

echo
echo "== reload =="
expect_success reload
check "reload updates the kernel without a client" "ipset swap qiankui_cn_new qiankui_cn" \
    "$(grep '^ipset swap' "$work/calls")"

mkdir -p "$work/jffs/slot-a"
echo a >"$work/jffs/current"
cat >"$work/jffs/slot-a/qiankui" <<SCRIPT
#!/bin/sh
status=$work/run/status.toml
generation=1
attempts=0
write_status() {
    {
        echo "pid = \$\$"
        echo "running = true"
        echo "rules_generation = \$generation"
        echo "rules_reload_attempts = \$attempts"
        echo "rules_reload_ok = \$1"
        events=0
        while [ "\$events" -lt "\$no_files" ]; do
            printf '\n[[recent_events]]\nat_unix = 1\nmessage = "SIGHUP: no rule files to reload"\n'
            events=\$((events + 1))
        done
    } >"\$status.tmp"
    mv "\$status.tmp" "\$status"
}
reload() {
    echo hup >>"$work/calls"
    [ ! -e "$work/ignore-reload" ] || return 0
    if [ -e "$work/no-rule-files" ]; then
        no_files=\$((no_files + 1))
        write_status true
        return
    fi
    if [ -e "$work/no-rule-files-new" ]; then
        attempts=\$((attempts + 1))
        generation=\$((generation + 1))
        no_files=\$((no_files + 1))
        write_status true
        return
    fi
    attempts=\$((attempts + 1))
    if [ -e "$work/reject-reload" ]; then
        write_status false
    else
        generation=\$((generation + 1))
        write_status true
    fi
}
case "\$*" in
    --help)
        if [ ! -e "$work/no-check" ]; then echo "  check  Validate rules"; fi
        ;;
    *check)
        echo "check \$*" >>"$work/calls"
        if [ -e "$work/fail-check" ]; then
            echo "Error: corrupt rule file"
            exit 1
        fi
        ;;
    *"config show")
        echo "config show \$*" >>"$work/calls"
        ;;
    --version) echo "qiankui candidate" ;;
    run)
        if command -v python3 >/dev/null 2>&1; then
            exec python3 -c '
import os, signal, sys, time
work, status = sys.argv[1], sys.argv[2]
gen, attempts, no_files = [1], [0], [0]
def write_status(ok):
    tmp = status + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(
            f"pid = {os.getpid()}\n"
            f"running = true\n"
            f"rules_generation = {gen[0]}\n"
            f"rules_reload_attempts = {attempts[0]}\n"
            f"rules_reload_ok = {str(ok).lower()}\n"
        )
        fh.write(
            ("\n[[recent_events]]\nat_unix = 1\n"
             "message = \\"SIGHUP: no rule files to reload\\"\n") * no_files[0]
        )
    os.replace(tmp, status)
def on_hup(_signum, _frame):
    with open(os.path.join(work, "calls"), "a") as fh:
        fh.write("hup\n")
    if os.path.exists(os.path.join(work, "ignore-reload")):
        return
    if os.path.exists(os.path.join(work, "no-rule-files")):
        no_files[0] += 1
        write_status(True)
        return
    if os.path.exists(os.path.join(work, "no-rule-files-new")):
        attempts[0] += 1
        gen[0] += 1
        no_files[0] += 1
        write_status(True)
        return
    attempts[0] += 1
    if os.path.exists(os.path.join(work, "reject-reload")):
        write_status(False)
    else:
        gen[0] += 1
        write_status(True)
signal.signal(signal.SIGHUP, on_hup)
signal.signal(signal.SIGTERM, lambda _s, _f: sys.exit(0))
write_status(True)
deadline = time.monotonic() + 60.0
while time.monotonic() < deadline:
    time.sleep(0.1)
' "$work" "\$status" "\$0"
        fi
        trap reload HUP
        trap 'exit 0' TERM
        no_files=0
        write_status true
        while :; do sleep 0.1; done
        ;;
esac
SCRIPT
chmod +x "$work/jffs/slot-a/qiankui"
"$work/jffs/slot-a/qiankui" run >/dev/null 2>&1 &
echo $! >"$work/run/qiankui.pid"
for delay in 0 1 1; do
    [ "$delay" -eq 0 ] || sleep "$delay"
    [ ! -r "$work/run/status.toml" ] || break
done

: >"$work/fail-check"
expect_failure reload
check "reload reports a failed pre-check" 1 "$(grep -c 'pre-check failed' "$work/output")"
check "a failed pre-check never updates ipset or signals the client" "" \
    "$(grep -e '^ipset ' -e '^hup$' "$work/calls")"
before=$(daemon_pid)
expect_failure upgrade "$work/jffs/slot-a/qiankui"
check "upgrade reports the corrupt rule file from offline check" 1 \
    "$(grep -c 'rejects .*corrupt rule file' "$work/output")"
check "upgrade uses offline check" "check --config $work/jffs/config.toml check" \
    "$(grep '^check ' "$work/calls")"
check "failed upgrade keeps the selected slot" a "$(cat "$work/jffs/current")"
check "failed upgrade keeps the same PID" "$before" "$(daemon_pid)"
check "failed upgrade leaves the client alive" 0 "$(kill -0 "$before" 2>/dev/null; echo "$?")"
check "failed upgrade does not clear the heartbeat" "" "$(grep '^ipset flush' "$work/calls")"
rm -f "$work/fail-check"
expect_success reload
check "reload checks the config, swaps ipset, then signals the client" \
    "check --config $work/jffs/config.toml check
ipset swap qiankui_cn_new qiankui_cn
hup" "$(grep -e '^check ' -e '^ipset swap ' -e '^hup$' "$work/calls")"
check "reload reports the confirmed generation" 1 "$(grep -c 'lists reloaded (rules generation 2)' "$work/output")"

: >"$work/reject-reload"
expect_failure reload
check "reload reports rejection after updating ipset" 1 \
    "$(grep -c 'client rejected the rule reload.*kernel set was updated' "$work/output")"
check "rejection keeps the generation" "rules_generation = 2" "$(grep '^rules_generation' "$work/run/status.toml")"
check "rejection never reports success" 0 "$(grep -c 'lists reloaded' "$work/output")"

: >"$work/ignore-reload"
expect_failure reload
check "an old rejection does not count as a new reply" 1 \
    "$(grep -c 'did not confirm a new rules generation' "$work/output")"
rm -f "$work/reject-reload" "$work/ignore-reload"
: >"$work/no-check"
expect_success reload
check "reload can confirm recovery without the check subcommand" 1 \
    "$(grep -c 'lists reloaded (rules generation 3)' "$work/output")"
check "reload skips an unsupported check subcommand" "" "$(grep '^check ' "$work/calls")"
rm -f "$work/no-check"
: >"$work/no-rule-files"
for _ in 1 2; do
    expect_success reload
    check "reload acknowledges a fresh no-rule-files response" 1 \
        "$(grep -c 'client has no rule files to reload' "$work/output")"
    check "no-rule-files reload keeps the generation" "rules_generation = 3" \
        "$(grep '^rules_generation' "$work/run/status.toml")"
done
: >"$work/ignore-reload"
expect_failure reload
check "a previous no-rule-files response cannot confirm reload" 1 \
    "$(grep -c 'did not confirm a new rules generation' "$work/output")"
rm -f "$work/no-rule-files" "$work/ignore-reload"
: >"$work/no-rule-files-new"
expect_success reload
check "reload confirms a current client no-rule-files response" 1 \
    "$(grep -c 'lists reloaded (rules generation 4)' "$work/output")"
check "current client no-rule-files reload advances generation" "rules_generation = 4" \
    "$(grep '^rules_generation' "$work/run/status.toml")"
rm -f "$work/no-rule-files-new"
expect_success stop
rm -f "$work/jffs/current" "$work/run/stopped" "$work/run/status.toml"

# A stand-in for the client: it only has to stay alive and know its version.
fake_binary() { # <file> <version>
    cat >"$1" <<SCRIPT
#!/bin/sh
case "\$*" in
    --version) echo "qiankui $2" ;;
    --help) echo "  config  Manage configuration" ;;
    *"config show") echo "legacy config show" >>"$work/calls" ;;
    *run) echo "output of $2"; trap "exit 0" TERM; while :; do sleep 0.2; done ;;
    *) exit 1 ;;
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
check "upgrade falls back to config show for a legacy binary" "legacy config show" \
    "$(grep '^legacy config show$' "$work/calls")"
expect_quiet_watchdog "running" "qiankui 1"

crash
expect_success watchdog
check "a crashed client is started again" "qiankui 1" "$(running)"
check "the restart is logged with the last output" 1 \
    "$(grep -c 'client died.*output of 1' "$work/output")"

: >"$work/bad-ports"
expect_success stop
rm -f "$work/bad-ports"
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
