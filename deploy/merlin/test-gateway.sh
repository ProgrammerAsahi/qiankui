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
for tcp_dports in 80,443, ,80 80,,443 , : 80: :80 1:2:3 100:80 65536 99999999999999999999 \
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

echo
echo "== macOS restart preflight =="
# Run an isolated copy with launchctl and platform identity stubbed out.
touch "$work/macos.plist"
sed -e "s|^BINARY=.*|BINARY='$work/jffs/slot-a/qiankui'|" \
    -e "s|^CONFIG_DIR=.*|CONFIG_DIR='$work/jffs'|" \
    -e "s|^PLIST=.*|PLIST='$work/macos.plist'|" \
    -e '/^command=/,$d' "$here/../macos/qiankui-macos.sh" >"$work/macos.sh"
cat >>"$work/macos.sh" <<SCRIPT
launchctl() {
    echo "\$*" >>"$work/launchctl"
    case \$1 in
        print) echo 'pid = 123' ;;
    esac
}
cmd_restart
SCRIPT
: >"$work/fail-check"
: >"$work/calls"
rc=0
sh "$work/macos.sh" >"$work/output" 2>&1 || rc=$?
check "macOS restart rejects a corrupt rule file" 1 "$rc"
check "macOS restart uses offline check" "check --config $work/jffs/config.toml check" \
    "$(cat "$work/calls")"
check "macOS restart reports the corrupt file" 1 "$(grep -c 'corrupt rule file' "$work/output")"
check "macOS restart leaves the launchd service running" 0 "$(test ! -e "$work/launchctl"; echo "$?")"
rm -f "$work/fail-check"

: >"$work/no-check"
: >"$work/calls"
cat >"$work/macos-legacy.sh" <<SCRIPT
$(sed -e "s|^BINARY=.*|BINARY='$work/jffs/slot-a/qiankui'|" \
    -e "s|^CONFIG_DIR=.*|CONFIG_DIR='$work/jffs'|" \
    -e "s|^PLIST=.*|PLIST='$work/macos.plist'|" \
    -e '/^command=/,$d' "$here/../macos/qiankui-macos.sh")
check_files
SCRIPT
rc=0
sh "$work/macos-legacy.sh" >"$work/output" 2>&1 || rc=$?
check "macOS preflight falls back to config show for a legacy binary" 0 "$rc"
check "macOS legacy preflight invokes config show" 1 "$(grep -c 'config show' "$work/calls")"
rm -f "$work/no-check"

echo
echo "== macOS install staging & rollback =="
mkdir -p "$work/mac-root/bin" "$work/mac-root/etc" "$work/mac-root/run" \
    "$work/mac-root/log" "$work/mac-root/ld"
cat >"$work/mac-v1" <<'SCRIPT'
#!/bin/sh
case "$*" in
    --help) echo "  check  Validate config" ;;
    --version) echo "qiankui mac-v1" ;;
    *check) exit 0 ;;
esac
SCRIPT
cat >"$work/mac-v2-bad" <<'SCRIPT'
#!/bin/sh
case "$*" in
    --help) echo "  check  Validate config" ;;
    --version) echo "qiankui mac-v2-bad" ;;
    *check) echo "rejected by v2"; exit 1 ;;
esac
SCRIPT
cat >"$work/mac-v2-good" <<'SCRIPT'
#!/bin/sh
case "$*" in
    --help) echo "  check  Validate config" ;;
    --version) echo "qiankui mac-v2-good" ;;
    *check) exit 0 ;;
esac
SCRIPT
chmod +x "$work/mac-v1" "$work/mac-v2-bad" "$work/mac-v2-good"
echo 'relay = "https://relay.example.com:8443"' >"$work/mac-cfg.toml"
sed -e "s|^BINARY=.*|BINARY='$work/mac-root/bin/qiankui'|" \
    -e "s|^CONFIG_DIR=.*|CONFIG_DIR='$work/mac-root/etc'|" \
    -e "s|^STATUS_DIR=.*|STATUS_DIR='$work/mac-root/run'|" \
    -e "s|^LOG_DIR=.*|LOG_DIR='$work/mac-root/log'|" \
    -e "s|^PLIST=.*|PLIST='$work/mac-root/ld/com.qiankui.client.plist'|" \
    -e "s|^TEMPLATE=.*|TEMPLATE='$here/../macos/com.qiankui.client.plist'|" \
    -e '/^command=/,$d' "$here/../macos/qiankui-macos.sh" >"$work/macos-install.sh"
cat >>"$work/macos-install.sh" <<SCRIPT
chown() {
    if [ -f "$work/mac-fail-plist-chown" ]; then
        case "\$2" in
            *.plist.new.*)
                rm -f "$work/mac-fail-plist-chown"
                return 1
                ;;
        esac
    fi
    return 0
}
plutil() { :; }
sleep() { :; }
launchctl() {
    case \$1 in
        print)
            [ -f "$work/mac-loaded" ] || return 1
            echo "pid = \$(cat "$work/mac-loaded")"
            ;;
        enable) return 0 ;;
        bootout) rm -f "$work/mac-loaded" ;;
        bootstrap)
            if [ -f "$work/mac-fail-bootstrap" ]; then
                rm -f "$work/mac-fail-bootstrap"
                return 1
            fi
            echo 4242 >"$work/mac-loaded"
            ;;
    esac
}
cmd_install "\$@"
SCRIPT

: >"$work/mac-root/bin/qiankui.new.999999"
rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v2-bad" --config "$work/mac-cfg.toml" >"$work/output" 2>&1 || rc=$?
check "macOS rejected first install fails" 1 "$rc"
check "macOS rejected first install leaves no config.toml" 1 "$(test -e "$work/mac-root/etc/config.toml"; echo "$?")"
check "macOS rejected first install cleans staged config" "" "$(find "$work/mac-root/etc" -name 'config.toml.new*')"
check "macOS rejected first install leaves no binary" 1 "$(test -e "$work/mac-root/bin/qiankui"; echo "$?")"
check "macOS rejected first install preserves other PID staged file" 0 "$(test -e "$work/mac-root/bin/qiankui.new.999999"; echo "$?")"
check "macOS rejected first install cleans only its own staged binary" "$work/mac-root/bin/qiankui.new.999999" "$(find "$work/mac-root/bin" -name 'qiankui.new*')"
rm -f "$work/mac-root/bin/qiankui.new.999999"

: >"$work/mac-fail-plist-chown"
rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v1" --config "$work/mac-cfg.toml" >"$work/output" 2>&1 || rc=$?
check "macOS first install fails if plist chown fails" 1 "$rc"
check "macOS failed plist staging leaves no plist" 1 "$(test -e "$work/mac-root/ld/com.qiankui.client.plist"; echo "$?")"
check "macOS failed plist staging cleans plist.new" "" "$(find "$work/mac-root/ld" -name '*.plist.new*')"
check "macOS failed plist staging cleans staged binary" "" "$(find "$work/mac-root/bin" -name 'qiankui.new*')"
check "macOS failed plist staging cleans staged config" "" "$(find "$work/mac-root/etc" -name 'config.toml.new*')"
check "macOS failed plist staging leaves no binary" 1 "$(test -e "$work/mac-root/bin/qiankui"; echo "$?")"
check "macOS failed plist staging leaves no config" 1 "$(test -e "$work/mac-root/etc/config.toml"; echo "$?")"

mkdir -p "$work/mac-root/run/install.lock"
echo "$$" >"$work/mac-root/run/install.lock/pid"
rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v1" --config "$work/mac-cfg.toml" >"$work/output" 2>&1 || rc=$?
check "macOS concurrent install is rejected while lock is active" 1 "$rc"
check "macOS concurrent install leaves no binary" 1 "$(test -e "$work/mac-root/bin/qiankui"; echo "$?")"
rm -rf "$work/mac-root/run/install.lock"

# Stale lock (dead PID) is recovered cleanly during install.
mkdir -p "$work/mac-root/run/install.lock"
echo "999999" >"$work/mac-root/run/install.lock/pid"
rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v1" --config "$work/mac-cfg.toml" >"$work/output" 2>&1 || rc=$?
check "macOS clean first install recovers stale lock and succeeds" 0 "$rc"
check "macOS first install puts v1 in place" "qiankui mac-v1" "$("$work/mac-root/bin/qiankui" --version)"
cfg_mode=$(stat -c '%a' "$work/mac-root/etc/config.toml" 2>/dev/null || stat -f '%Lp' "$work/mac-root/etc/config.toml")
check "macOS first install writes config with 0600" 600 "$cfg_mode"

rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v2-bad" >"$work/output" 2>&1 || rc=$?
check "macOS upgrade with rejected config fails" 1 "$rc"
check "macOS rejected upgrade preserves v1 binary" "qiankui mac-v1" "$("$work/mac-root/bin/qiankui" --version)"
check "macOS rejected upgrade cleans staged binary" "" "$(find "$work/mac-root/bin" -name 'qiankui.new*')"

: >"$work/mac-fail-bootstrap"
rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v2-good" >"$work/output" 2>&1 || rc=$?
check "macOS upgrade fails when launchd bootstrap fails" 1 "$rc"
check "macOS failed launchd load restores v1 binary" "qiankui mac-v1" "$("$work/mac-root/bin/qiankui" --version)"
check "macOS failed launchd load removes binary backups" "" "$(find "$work/mac-root/bin" -name 'qiankui.old*')"
check "macOS failed launchd load restarts previous service" 4242 "$(cat "$work/mac-loaded" 2>/dev/null)"

rm -f "$work/mac-loaded"
: >"$work/mac-fail-bootstrap"
rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v2-good" >"$work/output" 2>&1 || rc=$?
check "macOS upgrade while stopped fails when launchd bootstrap fails" 1 "$rc"
check "macOS failed upgrade while stopped restores v1 binary" "qiankui mac-v1" "$("$work/mac-root/bin/qiankui" --version)"
check "macOS failed upgrade while stopped keeps service stopped" 1 "$(test -e "$work/mac-loaded"; echo "$?")"

rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v2-good" >"$work/output" 2>&1 || rc=$?
check "macOS clean upgrade succeeds" 0 "$rc"
check "macOS clean upgrade puts v2 in place" "qiankui mac-v2-good" "$("$work/mac-root/bin/qiankui" --version)"
check "macOS clean upgrade removes backups" "" "$(find "$work/mac-root/bin" "$work/mac-root/ld" -name '*.old*')"
check "macOS clean upgrade releases install lock" 1 "$(test -e "$work/mac-root/run/install.lock"; echo "$?")"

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
