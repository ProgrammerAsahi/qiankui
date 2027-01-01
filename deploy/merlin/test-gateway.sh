#!/bin/sh
# Tests the process handling and the rule order of qiankui-merlin.sh. Needs neither root
# nor iptables: iptables, ipset, and ip are replaced by functions that record their
# arguments. How a kernel treats the rules is covered by test-netns.sh.
#
#   test-gateway.sh
set -u

here=$(cd "$(dirname "$0")" && pwd)
gateway=$here/qiankui-merlin.sh
TEST_SH=${QK_TEST_SH:-sh}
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

mkdir -p "$work/jffs" "$work/sets"
: >"$work/jffs/config.toml"
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"

# The gateway reads this file after it has set PATH.
cat >"$work/conf" <<CONF
if [ -n "\${QK_TEST_BIN_DIR:-}" ]; then
    PATH="\$QK_TEST_BIN_DIR:\$PATH"
    export PATH
fi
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
            elif [ -e "$work/strict-partial-src" ] || [ -e "$work/strict-partial-proto" ] || [ -e "$work/strict-complete" ] || [ -e "$work/strict-extra-rule" ]; then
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
            elif [ -e "$work/strict-extra-rule" ]; then
                echo '-A QIANKUI_STRICT -m set --match-set qiankui_bypass dst -j RETURN'
                echo '-A QIANKUI_STRICT -m set --match-set qiankui_cn dst -j RETURN'
                echo '-A QIANKUI_STRICT -s 192.168.50.20/32 -p tcp -j REJECT --reject-with tcp-reset'
                echo '-A QIANKUI_STRICT -s 192.168.50.20/32 -j REJECT --reject-with icmp-port-unreachable'
                echo '-A QIANKUI_STRICT -s 192.168.50.64/27 -p tcp -j REJECT --reject-with tcp-reset'
                echo '-A QIANKUI_STRICT -s 192.168.50.64/27 -j REJECT --reject-with icmp-port-unreachable'
                echo '-A QIANKUI_STRICT -s 192.168.50.99/32 -p tcp -j REJECT --reject-with tcp-reset'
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
    case "\$1" in
        list)
            [ -f "$work/sets/\$3" ]
            return
            ;;
        test)
            [ -e "$work/alive" ]
            return
            ;;
        save)
            [ -f "$work/sets/\$2" ] || return 1
            cat "$work/sets/\$2"
            return 0
            ;;
    esac
    record ipset "\$@"
    case "\$1" in
        -exist)
            shift
            case "\$1" in
                create)
                    [ -f "$work/sets/\$2" ] || : >"$work/sets/\$2"
                    ;;
                restore)
                    rs_cur=
                    rs_dropped=0
                    while IFS= read -r rs_line; do
                        case "\$rs_line" in
                            create\ *)
                                rs_cur=\$(printf '%s\n' "\$rs_line" | awk '{print \$2}')
                                : >"$work/sets/\$rs_cur"
                                ;;
                            add\ *)
                                rs_cur=\$(printf '%s\n' "\$rs_line" | awk '{print \$2}')
                                if [ -e "$work/drop-restore-entry" ] && [ "\$rs_cur" = qiankui_cn_new ] && [ "\$rs_dropped" = 0 ]; then
                                    rs_dropped=1
                                    continue
                                fi
                                printf '%s\n' "\$rs_line" >>"$work/sets/\$rs_cur"
                                ;;
                        esac
                    done
                    ;;
                add)
                    : >"$work/sets/\$2"
                    ;;
            esac
            ;;
        create)
            : >"$work/sets/\$2"
            ;;
        destroy)
            [ -f "$work/sets/\$2" ] || return 1
            rm -f "$work/sets/\$2"
            ;;
        flush)
            [ -f "$work/sets/\$2" ] && : >"$work/sets/\$2"
            ;;
        swap)
            if [ -e "$work/busy-rollback-swap" ] && [ "\$2" = qiankui_cn_old ] && [ "\$3" = qiankui_cn ]; then
                return 1
            fi
            if [ -e "$work/fail-rename-and-swapback" ] && [ -e "$work/rename-failed-once" ] && [ "\$2" = qiankui_cn_new ] && [ "\$3" = qiankui_cn ]; then
                return 1
            fi
            [ -f "$work/sets/\$2" ] && [ -f "$work/sets/\$3" ] || return 1
            mv "$work/sets/\$2" "$work/sets/.swap.tmp"
            mv "$work/sets/\$3" "$work/sets/\$2"
            mv "$work/sets/.swap.tmp" "$work/sets/\$3"
            if [ -e "$work/cs-overlap-check" ] && [ "\$2" = qiankui_cn_new ] && [ "\$3" = qiankui_cn ]; then
                if ! mkdir "$work/in-cs" 2>/dev/null; then
                    echo OVERLAP >>"$work/cs-overlap"
                fi
                echo "enter \$\$" >>"$work/cs-trace"
                sleep 1
                rmdir "$work/in-cs" 2>/dev/null || true
            fi
            if [ -e "$work/signal-during-rollback" ] && [ "\$2" = qiankui_cn_old ] && [ "\$3" = qiankui_cn ]; then
                echo signal-during-rollback-stub >>"$work/stub-hits"
                command kill -TERM "\$\$" 2>/dev/null || true
            fi
            ;;
        rename)
            if [ -e "$work/fail-rename" ] || [ -e "$work/fail-rename-and-swapback" ]; then
                : >"$work/rename-failed-once"
                return 1
            fi
            [ -f "$work/sets/\$2" ] || return 1
            mv "$work/sets/\$2" "$work/sets/\$3"
            if [ -e "$work/kill-before-hup" ] && [ "\$3" = qiankui_cn_old ]; then
                echo kill-before-hup-stub >>"$work/stub-hits"
                kb_pid=\$(cat "$work/run/qiankui.pid" 2>/dev/null)
                [ -z "\$kb_pid" ] || command kill -9 "\$kb_pid" 2>/dev/null || true
                sleep 0.2
            fi
            ;;
    esac
    return 0
}
if [ -e "$work/fail-sed-restore" ]; then
    sed() {
        echo sed-stub >>"$work/stub-hits"
        case "\$*" in
            *'add qiankui_cn_new '*)
                # Emit a truncated prefix and exit 0 (like BusyBox sed on silent ENOSPC) so
                # the post-write line-count verification is genuinely exercised.
                printf 'add qiankui_cn_new 114.114.0.0/16\n'
                return 0
                ;;
            *) command sed "\$@" ;;
        esac
    }
fi
if [ -e "$work/fail-write-rejected" ]; then
    mv() {
        for _mv_arg in "\$@"; do
            case "\$_mv_arg" in
                */reload-rejected)
                    echo fail-write-rejected-stub >>"$work/stub-hits"
                    return 1
                    ;;
            esac
        done
        command mv "\$@"
    }
fi
if [ -e "$work/conf-run-dir" ]; then
    QK_RUN=\$(cat "$work/conf-run-dir")
fi
if [ -e "$work/fail-kill-hup" ]; then
    kill() {
        if [ "\${1:-}" = -HUP ]; then
            echo kill-hup-stub >>"$work/stub-hits"
            return 1
        fi
        command kill "\$@"
    }
fi
conntrack() { record conntrack "\$@"; }
logger() { :; }
ip() {
    case "\$*" in
        '-6 addr show'*) [ ! -e "$work/lan-ipv6" ] || echo 'inet6 2001:db8::1/64' ;;
        '-4 -o addr show'*)
            if [ -e "$work/fail-ip-addr" ]; then
                echo fail-ip-addr-stub >>"$work/stub-hits"
                return 1
            fi
            echo '1: br0 inet 192.168.50.1/24 scope global br0'
            ;;
        'rule del'*) return 1 ;;
    esac
}
CONF

run() {
    : >"$work/calls"
    env QK_CONF="$work/conf" QK_DIR="$work/jffs" QK_RUN="${run_dir:-$work/run}" QK_RELAY_IPS="${relay_ips-20.40.60.80}" \
        QK_COMMIT_SECS="${commit_secs:-300}" QK_DISABLE_FLOCK="${disable_flock:-0}" \
        ${strict_src+"QK_STRICT_SRC=$strict_src"} \
        ${tcp_dports+"QK_TCP_DPORTS=$tcp_dports"} \
        "$TEST_SH" "$gateway" "$@" >"$work/output" 2>&1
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
# matches a packet from 192.168.50.20/32 to a foreign address. The switch counts as armed.
strict_verdict() {
    rules '-A QIANKUI_STRICT_NEW ' | awk -v protocol="$1" '
        {
            matches = 1
            for (i = 1; i < NF; i++) {
                if ($i == "--match-set") matches = matches && $(i + 1) == "qiankui_alive"
                if ($i == "-s") matches = matches && $(i + 1) == "192.168.50.20/32"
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
for case_flag in strict-partial-src strict-partial-proto strict-extra-rule strict-wrong-lan strict-behind-accept; do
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
strict_src='192.168.50.20 192.168.50.20/32 192.168.50.65/27 192.168.50.64/27'
relay_ips='20.40.60.80 invalid'
expect_failure apply
check "canonicalized and deduplicated strict guard on br0 is not rebuilt unnecessarily" "" \
    "$(rules '-I FORWARD .*STRICT')"
rm -f "$work/strict-complete"
unset relay_ips

expect_success apply
check "the strict chain normalizes host bits, deduplicates sources, and refuses everything else" \
    "-t filter -N QIANKUI_STRICT_NEW
-t filter -A QIANKUI_STRICT_NEW -m set --match-set qiankui_bypass dst -j RETURN
-t filter -A QIANKUI_STRICT_NEW -m set --match-set qiankui_cn dst -j RETURN
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.20/32 -p tcp -j REJECT --reject-with tcp-reset
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.20/32 -j REJECT --reject-with icmp-port-unreachable
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.64/27 -p tcp -j REJECT --reject-with tcp-reset
-t filter -A QIANKUI_STRICT_NEW -s 192.168.50.64/27 -j REJECT --reject-with icmp-port-unreachable
-t filter -I FORWARD -i br0 -j QIANKUI_STRICT_NEW
-t filter -E QIANKUI_STRICT_NEW QIANKUI_STRICT" \
    "$(rules '-[NAIE] .*QIANKUI_STRICT')"
strict_src='192.168.50.20 192.168.50.64/27'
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
        if [ -r "$work/disk-digest" ]; then
            printf 'Rules digest: %s\n' "\$(cat "$work/disk-digest")"
        fi
        ;;
    *"config show")
        echo "config show \$*" >>"$work/calls"
        ;;
    --version) echo "qiankui candidate" ;;
    *run)
        if command -v python3 >/dev/null 2>&1; then
            exec python3 -c '
import os, signal, sys, time
work, status = sys.argv[1], sys.argv[2]
gen, attempts, no_files = [1], [0], [0]
def write_status(ok):
    tmp = status + ".tmp"
    digest_path = os.path.join(work, "loaded-digest")
    digest_line = ""
    if os.path.exists(digest_path):
        with open(digest_path) as dfh:
            dval = dfh.read().strip()
        if dval:
            digest_line = f"rules_digest = \\"{dval}\\"\n"
    with open(tmp, "w") as fh:
        fh.write(
            f"pid = {os.getpid()}\n"
            f"running = true\n"
            f"rules_generation = {gen[0]}\n"
            f"rules_reload_attempts = {attempts[0]}\n"
            f"rules_reload_ok = {str(ok).lower()}\n"
            f"{digest_line}"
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
        disk_digest = os.path.join(work, "disk-digest")
        if os.path.exists(disk_digest):
            with open(disk_digest) as dfh:
                dval = dfh.read().strip()
            with open(os.path.join(work, "loaded-digest"), "w") as lfh:
                lfh.write(dval + "\n")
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
printf '114.114.0.0/16\n223.5.5.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "reload rolls back kernel set on client rejection" 1 \
    "$(grep -c 'client rejected the rule reload.*kernel set was restored' "$work/output")"
check "rollback restored the previous kernel set contents" 1 \
    "$(grep -c '114.114.0.0/16' "$work/sets/qiankui_cn")"
check "rollback removed the rejected entry from kernel set" 0 \
    "$(grep -c '223.5.5.0/24' "$work/sets/qiankui_cn")"
check "rollback records the reload-rejected latch" 1 \
    "$([ -f "$work/run/reload-rejected" ] && echo 1 || echo 0)"
check "status reports the rejection latch" 1 \
    "$(run status >/dev/null 2>&1; grep -c 'Reload: rejected by pid' "$work/output")"
check "apply after rejection preserves rolled-back kernel set" 0 \
    "$(expect_success apply >/dev/null 2>&1; grep -c '223.5.5.0/24' "$work/sets/qiankui_cn")"
check "apply after rejection warns that current set is kept" 1 \
    "$(grep -c 'rejected the on-disk rules' "$work/output")"
check "rejection keeps the generation" "rules_generation = 2" "$(grep '^rules_generation' "$work/run/status.toml")"
check "rejection never reports success" 0 "$(grep -c 'lists reloaded' "$work/output")"

# R3 P2-2a: same PID advances generation externally -> apply clears latch and loads new set.
sed 's/^rules_generation = 2$/rules_generation = 3/' "$work/run/status.toml" >"$work/run/status.toml.tmp" && mv -f "$work/run/status.toml.tmp" "$work/run/status.toml"
expect_success apply
check "apply clears stale rejection latch once client advances generation" 0 \
    "$([ -f "$work/run/reload-rejected" ] && echo 1 || echo 0)"
check "apply loads updated domestic set after generation advances" 1 \
    "$(grep -c '223.5.5.0/24' "$work/sets/qiankui_cn")"
sed 's/^rules_generation = 3$/rules_generation = 2/' "$work/run/status.toml" >"$work/run/status.toml.tmp" && mv -f "$work/run/status.toml.tmp" "$work/run/status.toml"
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply

# R3 P2-6: TERM arriving mid-rollback must be shielded so rollback completes cleanly.
rm -f "$work/stub-hits"
: >"$work/signal-during-rollback"
printf '114.114.0.0/16\n223.5.5.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "signal-during-rollback stub was invoked" 1 "$(grep -c '^signal-during-rollback-stub$' "$work/stub-hits")"
check "shielded rollback still restores old set" 0 "$(grep -c '223.5.5.0/24' "$work/sets/qiankui_cn")"
check "shielded rollback destroys qiankui_cn_old and clears pending" 0 \
    "$([ -f "$work/sets/qiankui_cn_old" ] || [ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
check "shielded rollback still writes reload-rejected" 1 \
    "$([ -f "$work/run/reload-rejected" ] && echo 1 || echo 0)"
rm -f "$work/signal-during-rollback" "$work/run/reload-rejected"
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply

# Timeout -> pending reconciliation, preserved across apply, then Case 4 retry succeeds.
: >"$work/ignore-reload"
printf '114.114.0.0/16\n1.0.1.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "an old rejection does not count as a new reply" 1 \
    "$(grep -c 'did not confirm a new rules generation' "$work/output")"
check "timeout preserves qiankui_cn_old snapshot" 1 \
    "$([ -f "$work/sets/qiankui_cn_old" ] && echo 1 || echo 0)"
check "timeout preserves reload-pending file" 1 \
    "$([ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
check "status reports pending reconciliation" 1 \
    "$(run status >/dev/null 2>&1; grep -c 'Reload: pending reconciliation' "$work/output")"
# Watchdog while alive and still pending stays quiet and keeps snapshot.
expect_success watchdog
check "watchdog is quiet while pending reload has no reply yet" "" "$(cat "$work/output")"
check "watchdog preserves snapshot while still pending" 1 \
    "$([ -f "$work/sets/qiankui_cn_old" ] && echo 1 || echo 0)"
# Apply while pending keeps snapshot and skips clobbering qiankui_cn.
printf '114.114.0.0/16\n8.8.8.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_success apply
check "apply during pending preserves qiankui_cn_old" 1 \
    "$([ -f "$work/sets/qiankui_cn_old" ] && echo 1 || echo 0)"
check "apply during pending skips overwriting qiankui_cn" 0 \
    "$(grep -c '8.8.8.0/24' "$work/sets/qiankui_cn")"
rm -f "$work/reject-reload" "$work/ignore-reload"
: >"$work/no-check"
printf '114.114.0.0/16\n1.0.1.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_success reload
check "reload can confirm recovery without the check subcommand" 1 \
    "$(grep -c 'lists reloaded (rules generation 3)' "$work/output")"
check "reload skips an unsupported check subcommand" "" "$(grep '^check ' "$work/calls")"
check "confirmed retry cleans qiankui_cn_old and reload-pending" 0 \
    "$([ -f "$work/sets/qiankui_cn_old" ] || [ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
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

echo
echo "== P1-01/P1-02/P2-07 hardening tests =="
# Watchdog reconciles late accept (even with rules_reload_ok=false from a later failed HUP).
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply
: >"$work/ignore-reload"
printf '114.114.0.0/16\n1.0.2.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
sed -e 's/^rules_generation = 4$/rules_generation = 5/' -e 's/^rules_reload_attempts = .*/rules_reload_attempts = 99/' -e 's/^rules_reload_ok = .*/rules_reload_ok = false/' "$work/run/status.toml" >"$work/run/status.toml.tmp" && mv -f "$work/run/status.toml.tmp" "$work/run/status.toml"
expect_success watchdog
check "watchdog reconciles late acceptance on generation advancement" 1 \
    "$(grep -c 'reconciled late rule reload (rules generation 5)' "$work/output")"
check "late acceptance removes snapshot and pending" 0 \
    "$([ -f "$work/sets/qiankui_cn_old" ] || [ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
check "late acceptance keeps the new kernel set" 1 \
    "$(grep -c '1.0.2.0/24' "$work/sets/qiankui_cn")"

# Watchdog reconciles late rejection while client is alive + busy rollback swap retry.
printf '114.114.0.0/16\n1.0.3.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
sed -e 's/^rules_reload_attempts = 99$/rules_reload_attempts = 100/' -e 's/^rules_reload_ok = .*/rules_reload_ok = false/' "$work/run/status.toml" >"$work/run/status.toml.tmp" && mv -f "$work/run/status.toml.tmp" "$work/run/status.toml"
: >"$work/busy-rollback-swap"
expect_success watchdog
check "busy rollback swap keeps snapshot and pending for next tick" 1 \
    "$([ -f "$work/sets/qiankui_cn_old" ] && [ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
rm -f "$work/busy-rollback-swap"
expect_success watchdog
check "watchdog completes late rejection rollback on next tick" 1 \
    "$(grep -c 'reconciled late rule reload rejection; restored previous kernel set' "$work/output")"
check "late rejection restored old kernel set (1.0.2.0/24)" 1 \
    "$(grep -c '1.0.2.0/24' "$work/sets/qiankui_cn")"
check "late rejection removed rejected entry (1.0.3.0/24)" 0 \
    "$(grep -c '1.0.3.0/24' "$work/sets/qiankui_cn")"
expect_success apply
check "apply after late rejection rollback still keeps old kernel set" 0 \
    "$(grep -c '1.0.3.0/24' "$work/sets/qiankui_cn")"
rm -f "$work/ignore-reload" "$work/run/reload-rejected"

# Signal failure with SAME PID alive -> rolls back kernel set; if immediate rollback ALSO
# fails (busy swap), watchdog rolls back directly on next tick (P1-5: need-rollback phase).
rm -f "$work/run/reload-rejected" "$work/stub-hits"
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply
: >"$work/fail-kill-hup"
printf '114.114.0.0/16\n1.0.4.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "fail-kill-hup stub was invoked" 1 "$(grep -c '^kill-hup-stub$' "$work/stub-hits")"
check "signal failure on live PID rolls back kernel set" 1 \
    "$(grep -c 'could not signal the running client; the kernel set was restored' "$work/output")"
check "signal failure rollback removed 1.0.4.0/24" 0 \
    "$(grep -c '1.0.4.0/24' "$work/sets/qiankui_cn")"
rm -f "$work/run/reload-rejected"

: >"$work/busy-rollback-swap"
printf '114.114.0.0/16\n1.0.4.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "signal failure + busy rollback preserves _old and pending" 1 \
    "$([ -f "$work/sets/qiankui_cn_old" ] && [ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
rm -f "$work/fail-kill-hup" "$work/busy-rollback-swap"
expect_success watchdog
check "watchdog rolls back undelivered HUP immediately on next tick" 1 \
    "$(grep -c 'reconciled undelivered rule reload; restored previous kernel set' "$work/output")"
check "undelivered HUP watchdog rollback removed 1.0.4.0/24" 0 \
    "$(grep -c '1.0.4.0/24' "$work/sets/qiankui_cn")"
check "undelivered HUP watchdog rollback cleared pending and wrote rejected" 1 \
    "$([ ! -f "$work/run/reload-pending" ] && [ -f "$work/run/reload-rejected" ] && echo 1 || echo 0)"
rm -f "$work/run/reload-rejected"

# Signal failure Branch B: client dies right before kill -HUP -> commits NEW set.
rm -f "$work/stub-hits"
: >"$work/kill-before-hup"
printf '114.114.0.0/16\n1.0.12.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "kill-before-hup stub was invoked" 1 "$(grep -c '^kill-before-hup-stub$' "$work/stub-hits")"
check "client exit before HUP commits updated kernel set" 1 \
    "$(grep -c 'client exited during reload; kept the updated kernel set' "$work/output")"
check "client exit before HUP kept 1.0.12.0/24 in kernel set" 1 \
    "$(grep -c '1.0.12.0/24' "$work/sets/qiankui_cn")"
check "client exit before HUP cleaned snapshot and pending" 0 \
    "$([ -f "$work/sets/qiankui_cn_old" ] || [ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
rm -f "$work/kill-before-hup"
# Restart fresh mock daemon (in-memory attempts=0 matches status.toml) for remaining reload tests.
rm -f "$work/run/status.toml"
"$work/jffs/slot-a/qiankui" run >/dev/null 2>&1 &
echo $! >"$work/run/qiankui.pid"
for delay in 0 1 1; do
    [ "$delay" -eq 0 ] || sleep "$delay"
    [ ! -r "$work/run/status.toml" ] || break
done

# P1-6: Case 4 retry refuses to load DIFFERENT rules C while B is pending (preventing a
# late B generation from confirming C), while same-content B retry defers rejection and
# preserves earliest snapshot A.
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply
: >"$work/ignore-reload"
printf '114.114.0.0/16\n1.0.10.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
rm -f "$work/ignore-reload"
printf '114.114.0.0/16\n1.0.11.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "Case 4 refuses overwriting pending B with different rules C" 1 \
    "$(grep -c 'pending for different rules' "$work/output")"
check "Case 4 refusal kept B (1.0.10.0/24) and did not swap C (1.0.11.0/24)" 1 \
    "$([ "$(grep -c '1.0.10.0/24' "$work/sets/qiankui_cn")" -eq 1 ] && [ "$(grep -c '1.0.11.0/24' "$work/sets/qiankui_cn")" -eq 0 ] && echo 1 || echo 0)"
# Same-content retry for B while B is pending: delayed rejection waits 5s & keeps snapshot A.
: >"$work/reject-reload"
printf '114.114.0.0/16\n1.0.10.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "Case 4 same-content retry defers rejection instead of prematurely rolling back" 1 \
    "$(grep -c 'reported a rejection during retry reload.*preserved for reconciliation' "$work/output")"
check "Case 4 same-content retry preserves earliest qiankui_cn_old (without 1.0.10.0/24)" 0 \
    "$(grep -c '1.0.10.0/24' "$work/sets/qiankui_cn_old")"
expect_success watchdog
check "watchdog restores earliest pre-retry set after deferred retry rejection" 0 \
    "$(grep -c '1.0.10.0/24' "$work/sets/qiankui_cn")"
rm -f "$work/reject-reload" "$work/run/reload-rejected"

# P1-6 digest verification on late confirmation & PID change while pending.
dig_a=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
dig_b=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
dig_c=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
printf '%s\n' "$dig_a" >"$work/loaded-digest"
printf '%s\n' "$dig_a" >"$work/disk-digest"
kill -9 "$(daemon_pid)" 2>/dev/null || true
rm -f "$work/run/status.toml"
"$work/jffs/slot-a/qiankui" run >/dev/null 2>&1 &
echo $! >"$work/run/qiankui.pid"
for delay in 0 1 1; do
    [ "$delay" -eq 0 ] || sleep "$delay"
    [ ! -r "$work/run/status.toml" ] || break
done
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply
: >"$work/ignore-reload"
printf '114.114.0.0/16\n1.0.13.0/24\n' >"$work/jffs/domestic-cidrs.txt"
printf '%s\n' "$dig_b" >"$work/disk-digest"
expect_failure reload
# Restart client with a NEW PID that loaded OLD digest A -> watchdog must restore A, not commit B!
kill -9 "$(daemon_pid)" 2>/dev/null || true
rm -f "$work/run/status.toml"
printf '%s\n' "$dig_a" >"$work/loaded-digest"
"$work/jffs/slot-a/qiankui" run >/dev/null 2>&1 &
echo $! >"$work/run/qiankui.pid"
for delay in 0 1 1; do
    [ "$delay" -eq 0 ] || sleep "$delay"
    [ ! -r "$work/run/status.toml" ] || break
done
expect_success watchdog
check "watchdog restores previous kernel set when restarted PID loaded old digest A" 0 \
    "$(grep -c '1.0.13.0/24' "$work/sets/qiankui_cn")"
rm -f "$work/run/reload-rejected"
# Now pending B, restarted PID loads NEW on-disk digest C -> watchdog resyncs kernel set to C!
printf '114.114.0.0/16\n1.0.13.0/24\n' >"$work/jffs/domestic-cidrs.txt"
printf '%s\n' "$dig_b" >"$work/disk-digest"
expect_failure reload
kill -9 "$(daemon_pid)" 2>/dev/null || true
rm -f "$work/run/status.toml"
printf '114.114.0.0/16\n1.0.14.0/24\n' >"$work/jffs/domestic-cidrs.txt"
printf '%s\n' "$dig_c" >"$work/disk-digest"
printf '%s\n' "$dig_c" >"$work/loaded-digest"
"$work/jffs/slot-a/qiankui" run >/dev/null 2>&1 &
echo $! >"$work/run/qiankui.pid"
for delay in 0 1 1; do
    [ "$delay" -eq 0 ] || sleep "$delay"
    [ ! -r "$work/run/status.toml" ] || break
done
expect_success watchdog
check "watchdog resyncs kernel set to C when restarted PID loaded current digest C" 1 \
    "$(grep -c '1.0.14.0/24' "$work/sets/qiankui_cn")"
check "restarted PID resync removed stale B entry and cleaned pending" 1 \
    "$([ "$(grep -c '1.0.13.0/24' "$work/sets/qiankui_cn")" -eq 0 ] && [ ! -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
rm -f "$work/ignore-reload" "$work/disk-digest" "$work/loaded-digest"

# P1-7: if writing reload-rejected fails (e.g. /tmp full), rollback does NOT destroy
# snapshot/pending; once space recovers, apply reconciles rollback AND keeps old set!
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply
rm -f "$work/stub-hits"
: >"$work/reject-reload"
: >"$work/fail-write-rejected"
printf '114.114.0.0/16\n1.0.15.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "fail-write-rejected stub was invoked" 1 "$(grep -c '^fail-write-rejected-stub$' "$work/stub-hits")"
check "failed reload-rejected write preserves _old and pending" 1 \
    "$([ -f "$work/sets/qiankui_cn_old" ] && [ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
rm -f "$work/fail-write-rejected"
expect_success apply
check "apply after /tmp recovery reconciles rollback and does not load rejected 1.0.15.0/24" 0 \
    "$(grep -c '1.0.15.0/24' "$work/sets/qiankui_cn")"
check "apply after /tmp recovery persisted reload-rejected latch and cleaned pending" 1 \
    "$([ -f "$work/run/reload-rejected" ] && [ ! -f "$work/run/reload-pending" ] && [ ! -f "$work/sets/qiankui_cn_old" ] && echo 1 || echo 0)"
rm -f "$work/reject-reload" "$work/run/reload-rejected"

# P1-5: ipset rename failure -> clean swap-back; rename + swap-back failure -> rescued AND
# immediately rolled back by a single watchdog tick (not stuck waiting for unsent HUP).
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply
: >"$work/fail-rename"
printf '114.114.0.0/16\n1.0.5.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "rename failure restores kernel set and clears pending" 1 \
    "$(grep -c 'snapshot rename failed); the kernel set was restored' "$work/output")"
check "rename failure restored old set" 0 "$(grep -c '1.0.5.0/24' "$work/sets/qiankui_cn")"
check "rename failure cleaned pending file" 0 "$([ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
rm -f "$work/fail-rename" "$work/rename-failed-once"

: >"$work/fail-rename-and-swapback"
printf '114.114.0.0/16\n1.0.6.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "double rename+swapback failure preserves _new and pending" 1 \
    "$([ -f "$work/sets/qiankui_cn_new" ] && [ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
rm -f "$work/fail-rename-and-swapback" "$work/rename-failed-once"
expect_success watchdog
check "watchdog rescues _new and rolls back undelivered reload in one tick" 1 \
    "$(grep -c 'reconciled undelivered rule reload; restored previous kernel set' "$work/output")"
check "undelivered rename+swapback rollback restored old set without 1.0.6.0/24" 0 \
    "$(grep -c '1.0.6.0/24' "$work/sets/qiankui_cn")"
check "undelivered rename+swapback rollback cleaned _new, _old, and pending" 0 \
    "$([ -f "$work/sets/qiankui_cn_new" ] || [ -f "$work/sets/qiankui_cn_old" ] || [ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
expect_success remove
check "remove cleans _old, pending, and rejected state" 0 \
    "$([ -f "$work/sets/qiankui_cn_old" ] || [ -f "$work/run/reload-pending" ] || [ -f "$work/run/reload-rejected" ] && echo 1 || echo 0)"

# Watchdog with pending reload + stopped marker reconciles without restarting daemon.
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply
: >"$work/ignore-reload"
printf '114.114.0.0/16\n1.0.7.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
expect_success stop
expect_success watchdog
check "watchdog reconciles pending reload after stop without restarting" 1 \
    "$(grep -c 'reconciled pending reload after client exit' "$work/output")"
check "daemon stays stopped when STOP_FILE exists" 0 \
    "$([ -f "$work/run/qiankui.pid" ] && echo 1 || echo 0)"
check "pending cleared after stop reconciliation" 0 \
    "$([ -f "$work/run/reload-pending" ] || [ -f "$work/sets/qiankui_cn_old" ] && echo 1 || echo 0)"
rm -f "$work/ignore-reload"

# P1-02 & P2-6: truncated .restore (sed exits 0!) and dropped ipset entry abort before swap.
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply
rm -f "$work/stub-hits"
: >"$work/fail-sed-restore"
printf '114.114.0.0/16\n1.0.8.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_failure reload
check "fail-sed-restore stub was invoked" 1 "$(grep -c '^sed-stub$' "$work/stub-hits")"
check "truncated .restore (exit 0) never runs ipset restore" "" "$(grep '^ipset -exist restore' "$work/calls")"
check "truncated .restore (exit 0) never runs ipset swap" "" "$(grep '^ipset swap' "$work/calls")"
check "truncated .restore leaves existing qiankui_cn intact" 0 \
    "$(grep -c '1.0.8.0/24' "$work/sets/qiankui_cn")"
rm -f "$work/fail-sed-restore"

: >"$work/drop-restore-entry"
expect_failure reload
check "cardinality mismatch after ipset restore aborts before swap" "" \
    "$(grep '^ipset swap' "$work/calls")"
check "cardinality mismatch leaves existing qiankui_cn intact" 0 \
    "$(grep -c '1.0.8.0/24' "$work/sets/qiankui_cn")"
rm -f "$work/drop-restore-entry"

# P2-3: ip -4 -o addr show failure must abort load_bypass_set instead of installing partial set.
rm -f "$work/stub-hits"
: >"$work/fail-ip-addr"
expect_failure apply
check "fail-ip-addr stub was invoked" 1 "$(grep -c '^fail-ip-addr-stub$' "$work/stub-hits")"
check "failed ip addr show never swaps qiankui_bypass" "" \
    "$(grep '^ipset swap qiankui_bypass_new qiankui_bypass$' "$work/calls")"
rm -f "$work/fail-ip-addr"

# Interrupted pair-commit marker (including P1-3 same-inode hard-link backup) recovered before reload.
printf 'old.example\n' >"$work/jffs/direct-domains.txt"
ln "$work/jffs/direct-domains.txt" "$work/jffs/.direct-domains.txt.prev"
printf '114.114.0.0/16\n' >"$work/jffs/.direct-cidrs.txt.776"
printf 'existed .direct-domains.txt.776 .direct-cidrs.txt.776\n' >"$work/jffs/.qiankui-pair-commit"
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success reload
check "reload recovers same-inode hard-link pair backup (crash point 1)" "old.example" \
    "$(cat "$work/jffs/direct-domains.txt")"

printf 'old.example\n' >"$work/jffs/.direct-domains.txt.prev"
printf 'new.example\n' >"$work/jffs/direct-domains.txt"
printf '114.114.0.0/16\n' >"$work/jffs/.direct-cidrs.txt.777"
printf 'existed .direct-domains.txt.777 .direct-cidrs.txt.777\n' >"$work/jffs/.qiankui-pair-commit"
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success reload
check "reload recovers interrupted update-rules pair commit" "old.example" \
    "$(cat "$work/jffs/direct-domains.txt")"
check "reload cleans pair-commit marker and staged files" 0 \
    "$([ -e "$work/jffs/.qiankui-pair-commit" ] || [ -e "$work/jffs/.direct-cidrs.txt.777" ] && echo 1 || echo 0)"

# P1-7 & R3 P2-2b: start_daemon keeps reload-rejected if resync fails, and clears it once
# resync succeeds.
echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
expect_success apply
printf '999999 2\n' >"$work/run/reload-rejected"
printf 'not-a-cidr\n' >"$work/jffs/domestic-cidrs.txt"
expect_success start
check "start keeps reload-rejected when kernel resync fails" 1 \
    "$([ -f "$work/run/reload-rejected" ] && echo 1 || echo 0)"
expect_success stop
printf '114.114.0.0/16\n1.0.9.0/24\n' >"$work/jffs/domestic-cidrs.txt"
expect_success start
check "start clears stale reload-rejected and resyncs qiankui_cn" 1 \
    "$(grep -c '1.0.9.0/24' "$work/sets/qiankui_cn")"
check "start removed stale reload-rejected" 0 \
    "$([ -f "$work/run/reload-rejected" ] && echo 1 || echo 0)"

# P3-01, P1-4, P2-1 & P2-6: QK_RUN validation, mkdir fallback mutual exclusion, and real
# watchdog lock timeout with pending reconciliation.
expect_success stop
ln -s "$work/run" "$work/run-link"
run_dir="$work/run-link"
expect_failure apply
check "symlink QK_RUN is rejected immediately" 1 "$(grep -c 'must not be a symbolic link' "$work/output")"
unset run_dir
rm -f "$work/run-link"

mkdir -p "$work/run-ro"
chmod 500 "$work/run-ro"
run_dir="$work/run-ro"
expect_failure apply
check "unwritable QK_RUN is rejected immediately" 1 "$(grep -c 'is not writable' "$work/output")"
chmod 700 "$work/run-ro"
rm -rf "$work/run-ro"
unset run_dir

# P2-1: qiankui.conf QK_RUN overrides env QK_RUN (same precedence as update-rules.sh).
mkdir -p "$work/run-env" "$work/run-conf"
echo "$work/run-conf" >"$work/conf-run-dir"
run_dir="$work/run-env"
expect_success apply
check "qiankui.conf QK_RUN overrides env QK_RUN" 1 \
    "$([ -e "$work/run-conf/lock" ] && [ ! -e "$work/run-env/lock" ] && echo 1 || echo 0)"
rm -rf "$work/run-conf" "$work/run-env" "$work/conf-run-dir"
unset run_dir

disable_flock=1
mkdir -p "$work/run/lock.d"
expect_success apply
check "mkdir fallback reclaims stale empty-PID lock after 3 checks" 1 \
    "$(grep -c 'rules applied' "$work/output")"

# P2-6: watchdog lock timeout actually enters lock_within (real pending reload present!).
cp "$work/sets/qiankui_cn" "$work/sets/qiankui_cn_old"
printf '999999 1 0 0 0 await-reply 0000 - -\n' >"$work/run/reload-pending"
mkdir -p "$work/run/lock.d"
echo "$$" >"$work/run/lock.d/pid"
expect_success watchdog
check "watchdog lock timeout does not delete live holder lock" 1 \
    "$([ -d "$work/run/lock.d" ] && [ "$(cat "$work/run/lock.d/pid")" = "$$" ] && echo 1 || echo 0)"
check "watchdog lock timeout leaves pending reload untouched while locked" 1 \
    "$([ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"
rm -rf "$work/run/lock.d"
expect_success watchdog
check "watchdog reconciles pending reload once lock is released" 0 \
    "$([ -f "$work/run/reload-pending" ] && echo 1 || echo 0)"

# P1-4: two concurrent waiters racing on dead-PID and empty-PID locks under mkdir fallback
# must never enter the critical section simultaneously.
: >"$work/cs-overlap-check"
for stale_kind in dead-pid empty-pid; do
    rm -rf "$work/run/lock.d" "$work/in-cs" "$work/cs-overlap" "$work/cs-trace"
    mkdir -p "$work/run/lock.d"
    [ "$stale_kind" != dead-pid ] || echo 999999 >"$work/run/lock.d/pid"
    (
        env QK_CONF="$work/conf" QK_DIR="$work/jffs" QK_RUN="$work/run" QK_RELAY_IPS="20.40.60.80" \
            QK_COMMIT_SECS="300" QK_DISABLE_FLOCK="1" "$TEST_SH" "$gateway" apply
    ) >"$work/out.a" 2>&1 &
    pid_a=$!
    (
        env QK_CONF="$work/conf" QK_DIR="$work/jffs" QK_RUN="$work/run" QK_RELAY_IPS="20.40.60.80" \
            QK_COMMIT_SECS="300" QK_DISABLE_FLOCK="1" "$TEST_SH" "$gateway" apply
    ) >"$work/out.b" 2>&1 &
    pid_b=$!
    rc_a=0; wait "$pid_a" || rc_a=$?
    rc_b=0; wait "$pid_b" || rc_b=$?
    check "two gateway waiters reclaim $stale_kind lock cleanly" "0 0" "$rc_a $rc_b"
    check "two gateway waiters on $stale_kind lock have zero overlap" "0 2" \
        "$([ -e "$work/cs-overlap" ] && echo 1 || echo 0) $(grep -c '^enter ' "$work/cs-trace" 2>/dev/null || echo 0)"
done
rm -f "$work/cs-overlap-check" "$work/out.a" "$work/out.b" "$work/cs-overlap" "$work/cs-trace"
unset disable_flock

echo 114.114.0.0/16 >"$work/jffs/domestic-cidrs.txt"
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
