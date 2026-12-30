#!/bin/sh
# Test probe-m0.sh with isolated command lookups and kernel capability fixtures.
set -u

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/qiankui-probe.XXXXXXXX") || exit 1
trap 'rm -rf "${work:?}"' EXIT
trap 'exit 1' HUP INT TERM

mkdir -p "$work/bin" "$work/proc/net" || exit 1
# Replace only the system lookup roots in a copy. The restricted PATH also lets
# the absence test work on hosts with a real ipset installed.
sed -e 's|^PATH=.*|PATH=$QK_TEST_PROBE/bin|' \
    -e 's|/proc/|$QK_TEST_PROBE/proc/|g' \
    -e 's|/lib/modules/|$QK_TEST_PROBE/modules/|g' \
    "$here/probe-m0.sh" >"$work/probe.sh" || exit 1
for tool in awk cut date dd df find grep head od sed sort tr uname; do
    path=$(command -v "$tool") || exit 1
    ln -s "$path" "$work/bin/$tool" || exit 1
done
printf 'processor : 0\n' >"$work/proc/cpuinfo"
printf 'MemAvailable: 524288 kB\n' >"$work/proc/meminfo"
printf 'REDIRECT\nREJECT\nTPROXY\n' >"$work/proc/net/ip_tables_targets"
printf 'socket\nset\nmultiport\n' >"$work/proc/net/ip_tables_matches"
cat >"$work/stub" <<'STUB'
#!/bin/sh
case ${0##*/}:$* in
    'ipset:help') printf 'hash:net\nswap\n'; exit 0 ;;
    'ipset:--version') echo 'ipset fixture'; exit 0 ;;
    'iptables:--version') echo 'iptables fixture'; exit 0 ;;
    'iptables:-w -t nat -S PREROUTING' | 'iptables:-t nat -S PREROUTING' | 'iptables:-t mangle -S') exit 0 ;;
esac
printf '%s %s\n' "${0##*/}" "$*" >>"$QK_TEST_PROBE/writes"
exit 1
STUB
chmod +x "$work/stub" || exit 1
for tool in ipset iptables modprobe; do
    ln -s "$work/stub" "$work/bin/$tool" || exit 1
done

failures=0
run_probe() {
    : >"$work/writes"
    status=0
    QK_TEST_PROBE="$work" sh "$work/probe.sh" >"$work/output" 2>&1 || status=$?
}

check() {
    if [ "$2" = "$3" ]; then
        printf 'ok    %s\n' "$1"
    else
        printf 'FAIL  %s: expected "%s", got "%s"\n' "$1" "$2" "$3"
        cat "$work/output"
        failures=$((failures + 1))
    fi
}

run_probe
check "required capabilities present exits 0" 0 "$status"
check "required capabilities present reports 0 FAIL" 0 "$(grep -c '^FAIL ' "$work/output")"
check "default probe makes zero writes" "" "$(cat "$work/writes")"

rm "$work/bin/ipset" || exit 1
run_probe
check "missing ipset exits 1" 1 "$status"
check "missing ipset is reported as a failure" 1 "$(grep -c '^FAIL *ipset *not found' "$work/output")"
ln -s "$work/stub" "$work/bin/ipset" || exit 1

printf 'socket\nset\n' >"$work/proc/net/ip_tables_matches"
run_probe
check "missing multiport exits 0" 0 "$status"
check "missing multiport warns how to set QK_TCP_DPORTS" 1 \
    "$(grep -c '^WARN .*multiport.*QK_TCP_DPORTS=""' "$work/output")"

[ "$failures" -eq 0 ] || exit 1
echo "All checks passed"
