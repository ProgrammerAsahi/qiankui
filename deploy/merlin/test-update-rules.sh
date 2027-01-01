#!/bin/sh
# Tests update-rules.sh with local fixtures only: no network access, no root, and nothing
# outside a temporary directory is changed.
#
#   sh deploy/merlin/test-update-rules.sh
#
set -u

LC_ALL=C
export LC_ALL

script_dir=$(cd "$(dirname "$0")" && pwd) || exit 1
UPDATE=$script_dir/update-rules.sh
TEST_SH=${QK_TEST_SH:-sh}
work=$(mktemp -d "${TMPDIR:-/tmp}/qiankui-test.XXXXXX") || exit 1
dummy=

cleanup() {
    [ -z "$dummy" ] || kill -9 "$dummy" 2>/dev/null
    rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

passed=0
failed=0

# check <description> <command...>
check() {
    description=$1
    shift
    if "$@"; then
        passed=$((passed + 1))
        echo "ok: $description"
    else
        failed=$((failed + 1))
        echo "FAILED: $description" >&2
        sed 's/^/    /' "$work/log" >&2
    fi
}

# Runs the script. Its own temporary files go to $work/tmp, and settings of this machine
# are never read.
update() {
    test_path="$work/bin:${QK_TEST_BIN_DIR:+$QK_TEST_BIN_DIR:}$PATH"
    QK_RULES_DIR='' QK_CONF="$work/qiankui.conf" QK_RUN="${run_dir:-$work/run}" \
        QK_DISABLE_FLOCK="${disable_flock:-0}" TMPDIR="$work/tmp" \
        PATH="$test_path" "$TEST_SH" "$UPDATE" "$@" >"$work/log" 2>&1
}

refused() {
    ! update "$@"
}

logged() {
    grep -qF -- "$1" "$work/log"
}

# same <file> <expected line>...
same() {
    same_file=$1
    shift
    printf '%s\n' "$@" >"$work/expected"
    diff "$work/expected" "$same_file" >>"$work/log" 2>&1
}

untouched() {
    same "$rules/direct-domains.txt" old.example &&
        same "$rules/direct-cidrs.txt" 192.0.2.0/24
}

# Whether neither the rules directory nor the temporary directory has leftovers.
no_leftovers() {
    [ "$(ls -A "$rules" | tr '\n' ' ')" = "direct-cidrs.txt direct-domains.txt " ] &&
        [ -z "$(ls -A "$work/tmp")" ]
}

reset_rules() {
    rm -rf "$rules"
    mkdir -p "$rules"
    echo old.example >"$rules/direct-domains.txt"
    echo 192.0.2.0/24 >"$rules/direct-cidrs.txt"
}

rules=$work/rules
mkdir -p "$work/tmp" "$work/bin"
reset_rules

# Stands in for the network: serves $work/response (stdout or -o), or fails without it.
cat >"$work/bin/curl" <<'STUB'
#!/bin/sh
echo curl-stub >>"$(dirname "$0")/../stub-hits"
response=$(dirname "$0")/../response
output=
while [ $# -gt 0 ]; do
    [ "$1" != -o ] || output=$2
    shift
done
if [ -e "$(dirname "$0")/../curl-oversize" ]; then
    # Stream > 32 MiB in 64 KiB chunks; cap_stream must stop us early via SIGPIPE.
    dd if=/dev/zero bs=65536 count=520 2>/dev/null | tr '\0' 'a'
    exit 0
fi
[ -f "$response" ] || exit 22
if [ -n "$output" ] && [ "$output" != - ]; then
    cat "$response" >"$output"
else
    cat "$response"
fi
STUB
chmod +x "$work/bin/curl"

echo "== Domain formats"
cat >"$work/domains" <<'LIST'
# A comment, followed by a blank line

server=/dnsmasq.example/114.114.114.114
server=/port.example/114.114.114.114#5353
server=/first.example/second.example/114.114.114.114
plain.example
  PLAIN.Example   # the same name again
domain:suffix.example
full:Exact.Example
exact.example.
xn--fiqs8s
_under-score.example
LIST
printf 'windows.example\r\n' >>"$work/domains"
check "domain list is accepted" update --rules-dir "$rules" --domains-file "$work/domains" \
    --min-domains 5
check "names are normalized, sorted, and unique" same "$rules/direct-domains.txt" \
    _under-score.example dnsmasq.example exact.example first.example full:exact.example \
    plain.example port.example second.example suffix.example windows.example xn--fiqs8s
check "the list without a source is left alone" same "$rules/direct-cidrs.txt" 192.0.2.0/24
check "no temporary files remain" no_leftovers

echo "== IPv4 formats"
cat >"$work/delegated" <<'LIST'
# An APNIC file
2|apnic|20240101|7|19830613|20231229|+1000
apnic|*|ipv4|*|5|summary
apnic|*|ipv6|*|1|summary
apnic|CN|asn|4134|1|20020801|allocated
apnic|JP|ipv4|1.0.16.0|4096|20110412|allocated
apnic|CN|ipv4|1.0.1.0|256|20110414|allocated
apnic|CN|ipv4|1.0.2.0|768|20110414|allocated
apnic|CN|ipv4|1.0.8.0|2048|20110412|allocated
apnic|CN|ipv4|223.255.255.0|256|20110412|assigned
apnic|CN|ipv6|2001:250::|35|20000426|allocated
LIST
check "APNIC file is accepted" update --rules-dir "$rules" --cidrs-file "$work/delegated" \
    --min-cidrs 5
check "counts become exact networks" same "$rules/direct-cidrs.txt" \
    1.0.1.0/24 1.0.2.0/23 1.0.4.0/24 1.0.8.0/21 223.255.255.0/24

# 1.0.1.0 is not aligned to 1024 addresses, and 7 is not a power of two.
printf '%s\n' 'apnic|CN|ipv4|1.0.1.0|1024|20110414|allocated' \
    'apnic|CN|ipv4|9.0.0.0|7|20110414|allocated' >"$work/delegated"
check "unaligned ranges are accepted" update --rules-dir "$rules" \
    --cidrs-file "$work/delegated" --min-cidrs 1
check "unaligned ranges are split exactly" same "$rules/direct-cidrs.txt" \
    1.0.1.0/24 1.0.2.0/23 1.0.4.0/24 9.0.0.0/30 9.0.0.4/31 9.0.0.6/32

cat >"$work/cidrs" <<'LIST'
# Plain networks
1.0.1.0/24

1.0.1.0/24   # the same network again
223.0.0.0/8
2001:250::/35
114.114.114.114
LIST
check "plain list is accepted" update --rules-dir "$rules" --cidrs-file "$work/cidrs" \
    --min-cidrs 3
check "networks are unique and IPv4 only" same "$rules/direct-cidrs.txt" \
    1.0.1.0/24 114.114.114.114/32 223.0.0.0/8

echo "== Refusals"
reset_rules
printf 'one.example\ntwo.example\n' >"$work/good-domains"
printf '1.0.1.0/24\n1.0.2.0/24\n' >"$work/good-cidrs"
check "default domain minimum" refused --rules-dir "$rules" --domains-file "$work/good-domains"
check "default minimum is 1000 domains" logged "expected at least 1000"
check "default IPv4 minimum" refused --rules-dir "$rules" --cidrs-file "$work/good-cidrs"
check "default minimum is 100 networks" logged "expected at least 100;"
check "a short IPv4 list also holds back a good domain list" refused --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2 \
    --cidrs-file "$work/good-cidrs" --min-cidrs 3
check "files are untouched after short lists" untouched

printf '<!DOCTYPE html>\n<html><body>502 Bad Gateway</body></html>\n' >"$work/response"
check "HTML instead of domains" refused --rules-dir "$rules" --min-domains 1 \
    --domains-url https://lists.example/domains
check "HTML is named as the reason" logged "HTML"
check "HTML instead of networks" refused --rules-dir "$rules" --min-cidrs 1 \
    --cidrs-url https://lists.example/cidrs
rm "$work/response"
check "failed download" refused --rules-dir "$rules" --min-domains 1 \
    --domains-url https://lists.example/domains
check "missing local file" refused --rules-dir "$rules" --min-domains 1 \
    --domains-file "$work/missing"

for line in 'two words' 'bad..example' '-dash.example' '.dot.example' '1.2.3.4' \
    'name.0x7f' 'server=/cut.exam' 'server=/#/1.1.1.1' 'regexp:^a' "$(printf '%064d' 0).example"; do
    printf 'good.example\n%s\n' "$line" >"$work/bad"
    check "invalid domain line: $line" refused --rules-dir "$rules" --min-domains 1 \
        --domains-file "$work/bad"
    check "it is reported with its number" logged "line 2 "
done
for line in 1.0.1.1/24 1.0.1.0/33 1.0.1.0/ 0.0.0.0/0 1.0.1/24 256.0.0.0/8 01.0.0.0/8 \
    1.0.1.0/24/1 example.cn 'apnic|CN|ipv4|1.0.1.0|25' \
    'apnic|CN|ipv4|1.0.1.0|0|20110414|allocated' \
    'apnic|CN|ipv4|255.255.255.0|512|20110414|allocated' 'a|b|c'; do
    printf '1.0.1.0/24\n%s\n' "$line" >"$work/bad"
    check "invalid IPv4 line: $line" refused --rules-dir "$rules" --min-cidrs 1 \
        --cidrs-file "$work/bad"
    check "it is reported with its number" logged "line 2 "
done

awk 'BEGIN { for (i = 0; i < 90000; i++) printf "%050d.example\n", i }' >"$work/large"
check "a list over 4 MiB" refused --rules-dir "$rules" --domains-file "$work/large"
check "its size is named as the reason" logged "exceed the limit"
check "files are untouched after every refusal" untouched
check "no temporary files remain" no_leftovers

echo "== Download"
printf 'server=/remote.example/114.114.114.114\n' >"$work/response"
check "a downloaded list is accepted" update --rules-dir "$rules" --min-domains 1 \
    --domains-url https://lists.example/domains
check "it is installed" same "$rules/direct-domains.txt" remote.example

echo "== Dry run"
reset_rules
check "dry run succeeds" update --dry-run --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2 \
    --cidrs-file "$work/good-cidrs" --min-cidrs 2
check "it reports the domain count" logged "domains list: 2 entries"
check "it reports the network count" logged "cidrs list: 2 entries"
check "it changes nothing" untouched
check "no temporary files remain" no_leftovers
check "dry run still refuses short lists" refused --dry-run --rules-dir "$rules" \
    --domains-file "$work/good-domains"
check "dry run without a rules directory" update --dry-run --rules-dir "$work/absent" \
    --domains-file "$work/good-domains" --min-domains 2
check "it does not create the directory" [ ! -e "$work/absent" ]

echo "== Settings"
echo "QK_RULES_DIR='$work/from-conf'" >"$work/qiankui.conf"
check "qiankui.conf is read" update --domains-file "$work/good-domains" --min-domains 2
check "qiankui.conf selects the directory" [ -f "$work/from-conf/direct-domains.txt" ]
rm "$work/qiankui.conf"
check "a source is required" refused --rules-dir "$rules"
check "unknown options are refused" refused --rules-dir "$rules" --bogus
check "--help succeeds" update --help
check "--help lists the options" logged "--min-domains <N>"

echo "== SIGHUP"
# Non-interactive POSIX shells cannot trap SIGHUP if the caller started with SIGHUP
# ignored (for example under nohup or a background runner). Use python3 when present so
# the dummy process can install a real SIGHUP handler unconditionally, and bound its
# lifetime so the test can never hang on failure.
if command -v python3 >/dev/null 2>&1; then
    python3 -c '
import os, signal, sys, time
work = sys.argv[1]
def on_hup(_signum, _frame):
    with open(os.path.join(work, "signal"), "w") as fh:
        fh.write("HUP\n")
    sys.exit(0)
signal.signal(signal.SIGHUP, on_hup)
with open(os.path.join(work, "ready"), "w") as fh:
    fh.write("ready\n")
deadline = time.monotonic() + 30.0
while time.monotonic() < deadline:
    time.sleep(0.1)
' "$work" &
else
    sh -c '
        trap "echo HUP >\"$1/signal\"; exit 0" HUP
        echo ready >"$1/ready"
        i=0
        while [ "$i" -lt 30 ]; do
            i=$((i + 1))
            sleep 1
        done
    ' dummy "$work" &
fi
dummy=$!
# wait_for <file>: up to ten seconds
wait_for() {
    tries=0
    until [ -s "$1" ]; do
        tries=$((tries + 1))
        [ "$tries" -le 10 ] || return 1
        sleep 1
    done
}
check "dummy process is ready" wait_for "$work/ready"
echo "$dummy" >"$work/pid"
check "dry run with a PID file" update --dry-run --rules-dir "$rules" --pid-file "$work/pid" \
    --domains-file "$work/good-domains" --min-domains 2
check "refused update with a PID file" refused --rules-dir "$rules" --pid-file "$work/pid" \
    --domains-file "$work/good-domains"
sleep 2
check "neither of them sends a signal" [ ! -e "$work/signal" ]
check "update with a PID file" update --rules-dir "$rules" --pid-file "$work/pid" \
    --domains-file "$work/good-domains" --min-domains 2
check "SIGHUP arrives" wait_for "$work/signal"
if [ ! -s "$work/signal" ]; then
    kill "$dummy" 2>/dev/null || true
fi
wait "$dummy" 2>/dev/null || true
dummy=
check "a dead process is not an error" update --rules-dir "$rules" --pid-file "$work/pid" \
    --domains-file "$work/good-domains" --min-domains 2
check "a missing PID file is not an error" update --rules-dir "$rules" \
    --pid-file "$work/no-pid" --domains-file "$work/good-domains" --min-domains 2

echo "== P1-03 streaming caps & pre-sort limits"
reset_rules
rm -f "$work/stub-hits"
# Local file > 32 MiB rejected before copying into TMPDIR.
dd if=/dev/zero of="$work/huge-local" bs=65536 count=513 2>/dev/null
check "local file over 32 MiB is refused" refused --rules-dir "$rules" --min-domains 1 \
    --domains-file "$work/huge-local"
check "local oversize names too large" logged "source is too large"
check "no temporary files remain after local oversize" no_leftovers
rm -f "$work/huge-local"

# Symlink to valid local file works via wc -c file_size.
ln -s "$work/good-domains" "$work/domains-link"
check "symlink local file is accepted" update --rules-dir "$rules" --min-domains 2 \
    --domains-file "$work/domains-link"
rm -f "$work/domains-link"

# Streaming oversize curl (no Content-Length) aborts cleanly without filling TMPDIR.
reset_rules
rm -f "$work/stub-hits"
: >"$work/curl-oversize"
check "streaming oversize curl is refused" refused --rules-dir "$rules" --min-domains 1 \
    --domains-url https://lists.example/huge
check "curl stub was actually called" grep -q '^curl-stub$' "$work/stub-hits"
check "streaming oversize curl names too large" logged "source is too large"
check "no temporary files remain after streaming curl oversize" no_leftovers
rm -f "$work/curl-oversize"

# Streaming oversize wget (when curl is absent) aborts cleanly.
# Inject via $QK_CONF shell function so BusyBox ash (CONFIG_FEATURE_SH_STANDALONE)
# invokes the stub instead of its built-in wget applet.
cat >"$work/qiankui.conf" <<STUB
wget() {
    echo wget-stub >>"$work/stub-hits"
    dd if=/dev/zero bs=65536 count=520 2>/dev/null | tr '\0' 'b'
}
STUB
rm -f "$work/stub-hits"
check "streaming oversize wget is refused" sh -c '
    ! QK_RULES_DIR="" QK_CONF="$1/qiankui.conf" QK_RUN="$1/run" QK_DISABLE_CURL=1 TMPDIR="$1/tmp" \
        PATH="$1/bin:${QK_TEST_BIN_DIR:+$QK_TEST_BIN_DIR:}$PATH" "$2" "$3" \
        --rules-dir "$4" --min-domains 1 \
        --domains-url https://lists.example/huge >"$1/log" 2>&1
' _ "$work" "$TEST_SH" "$UPDATE" "$rules"
rm -f "$work/qiankui.conf"
check "wget stub was actually called" grep -q '^wget-stub$' "$work/stub-hits"
check "streaming oversize wget names too large" logged "source is too large"
check "no temporary files remain after streaming wget oversize" no_leftovers

# Sequential downloads: 1st succeeds, 2nd fails -> never reuses stale dl.rc = 0.
cat >"$work/bin/curl" <<'STUB'
#!/bin/sh
echo curl-seq-stub >>"$(dirname "$0")/../stub-hits"
case "$*" in
    *good-seq*) printf 'a.example\nb.example\n' ;;
    *) exit 22 ;;
esac
STUB
chmod +x "$work/bin/curl"
check "second failing download does not inherit first dl.rc" refused --rules-dir "$rules" \
    --domains-url https://lists.example/good-seq --min-domains 2 \
    --cidrs-url https://lists.example/bad-seq --min-cidrs 1
check "files untouched when second download fails" untouched

# Restore normal curl stub for any subsequent checks.
cat >"$work/bin/curl" <<'STUB'
#!/bin/sh
echo curl-stub >>"$(dirname "$0")/../stub-hits"
response=$(dirname "$0")/../response
[ -f "$response" ] || exit 22
cat "$response"
STUB
chmod +x "$work/bin/curl"

# Pre-sort parser cap: > 8 MiB raw duplicate domains rejected mid-parse before sort -u.
awk 'BEGIN { for (i = 0; i < 160000; i++) printf "%050d.example\n", i % 100 }' >"$work/dup-huge"
check "pre-sort > 8 MiB duplicate expansion is refused mid-parse" refused --rules-dir "$rules" \
    --domains-file "$work/dup-huge" --min-domains 1
check "pre-sort cap reports exceed the limit" logged "exceed the limit"
check "no temporary files remain after pre-sort refusal" no_leftovers
rm -f "$work/dup-huge"

echo "== P2-07 unchanged skip, paired commit rollback & 3-point crash recovery"
reset_rules
check "initial pair install succeeds" update --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2 \
    --cidrs-file "$work/good-cidrs" --min-cidrs 2
check "unchanged rerun skips flash write" update --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2 \
    --cidrs-file "$work/good-cidrs" --min-cidrs 2
check "unchanged rerun logs already up to date" logged "already up to date"
check "no leftovers after unchanged rerun" no_leftovers

# Paired commit rollback when 2nd mv (direct-cidrs.txt) fails.
# Inject via $QK_CONF shell function so BusyBox standalone ash cannot bypass the stub.
reset_rules
rm -f "$work/stub-hits"
cat >"$work/qiankui.conf" <<STUB
mv() {
    echo mv-stub >>"$work/stub-hits"
    for arg in "\$@"; do
        case "\$arg" in
            */direct-cidrs.txt)
                if [ -e "$work/fail-mv-cidrs" ]; then
                    return 1
                fi
                ;;
            */direct-domains.txt)
                if [ -e "$work/fail-mv-restore" ] && [ "\${2:-}" = "$rules/.direct-domains.txt.prev" ]; then
                    return 1
                fi
                ;;
        esac
    done
    command mv "\$@"
}
STUB
: >"$work/fail-mv-cidrs"
check "paired commit fails cleanly when 2nd mv fails" refused --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2 \
    --cidrs-file "$work/good-cidrs" --min-cidrs 2
check "mv stub was actually called" grep -q '^mv-stub$' "$work/stub-hits"
check "2nd mv failure rolls back direct-domains.txt" untouched
check "2nd mv rollback leaves no leftovers" no_leftovers

# R3 P2-3: 2nd mv fails AND restore mv fails -> backup & marker preserved for recovery.
: >"$work/fail-mv-restore"
check "double mv failure refuses and keeps backup+marker" refused --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2 \
    --cidrs-file "$work/good-cidrs" --min-cidrs 2
check "backup and marker preserved when restore mv fails" sh -c \
    '[ -f "$1/.direct-domains.txt.prev" ] && [ -f "$1/.qiankui-pair-commit" ]' _ "$rules"
rm -f "$work/fail-mv-cidrs" "$work/fail-mv-restore" "$work/qiankui.conf"

# Crash recovery at all 3 crash points:
# Point 1: crashed BEFORE 1st mv (old files still in place, staged + marker + backup present).
reset_rules
printf 'old.example\n' >"$rules/.direct-domains.txt.prev"
printf 'one.example\ntwo.example\n' >"$rules/.direct-domains.txt.111"
printf '1.0.1.0/24\n1.0.2.0/24\n' >"$rules/.direct-cidrs.txt.111"
printf 'existed .direct-domains.txt.111 .direct-cidrs.txt.111\n' >"$rules/.qiankui-pair-commit"
check "crash point 1 (before 1st mv) recovers and installs cleanly" update --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2 \
    --cidrs-file "$work/good-cidrs" --min-cidrs 2
check "crash point 1 leaves new domains" same "$rules/direct-domains.txt" one.example two.example
check "crash point 1 leaves new cidrs" same "$rules/direct-cidrs.txt" 1.0.1.0/24 1.0.2.0/24
check "crash point 1 leaves no leftovers" no_leftovers

# Point 2: crashed BETWEEN 1st and 2nd mv (new domains in place, staged cidrs STILL present).
# Updating ONLY cidrs to an invalid/short list must still roll back domains to old.example BEFORE failing?
# Test valid recovery with identical good-domains to prove recovery happens BEFORE cmp -s!
reset_rules
printf 'old.example\n' >"$rules/.direct-domains.txt.prev"
printf 'one.example\ntwo.example\n' >"$rules/direct-domains.txt"
printf '1.0.1.0/24\n1.0.2.0/24\n' >"$rules/.direct-cidrs.txt.222"
printf 'existed .direct-domains.txt.222 .direct-cidrs.txt.222\n' >"$rules/.qiankui-pair-commit"
printf 'keep.example\n' >"$work/keep-domains"
check "crash point 2 (between 1st and 2nd mv) rolls back before cmp and installs cleanly" update \
    --rules-dir "$rules" --cidrs-file "$work/good-cidrs" --min-cidrs 2
check "crash point 2 restored old.example before single-file cidr install" \
    same "$rules/direct-domains.txt" old.example
check "crash point 2 leaves no leftovers" no_leftovers

# Point 3: crashed AFTER BOTH mvs (new domains & new cidrs in place, staged cidrs GONE, marker remains).
reset_rules
printf 'old.example\n' >"$rules/.direct-domains.txt.prev"
printf 'one.example\ntwo.example\n' >"$rules/direct-domains.txt"
printf '1.0.1.0/24\n1.0.2.0/24\n' >"$rules/direct-cidrs.txt"
printf 'existed .direct-domains.txt.333 .direct-cidrs.txt.333\n' >"$rules/.qiankui-pair-commit"
printf 'stray\n' >"$rules/.direct-domains.txt.99999"
check "crash point 3 (after both mvs) cleans marker without reverting domains" update \
    --rules-dir "$rules" --cidrs-file "$work/good-cidrs" --min-cidrs 2
check "crash point 3 preserved committed new domains" \
    same "$rules/direct-domains.txt" one.example two.example
check "crash point 3 cleaned marker, backup, and stray staged file" no_leftovers

# Malformed/empty pair-commit marker is cleaned safely without deleting direct-domains.txt.
: >"$rules/.qiankui-pair-commit"
check "empty pair-commit marker is cleaned safely" update --rules-dir "$rules" \
    --cidrs-file "$work/good-cidrs" --min-cidrs 2
check "empty marker did not harm direct-domains.txt" \
    same "$rules/direct-domains.txt" one.example two.example
check "empty marker left no leftovers" no_leftovers

echo "== P1-5 / P3-01 / R3 P2-7 locking & QK_RUN validation"
ln -s "$work/run" "$work/run-link"
run_dir="$work/run-link"
check "symlink QK_RUN is refused" refused --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2
check "symlink QK_RUN reports error" logged "must not be a symbolic link"
rm -f "$work/run-link"
unset run_dir

mkdir -p "$work/run-ro"
chmod 500 "$work/run-ro"
run_dir="$work/run-ro"
check "unwritable QK_RUN is refused immediately" refused --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2
check "unwritable QK_RUN reports error" logged "is not writable"
chmod 700 "$work/run-ro"
rm -rf "$work/run-ro"
unset run_dir

# mkdir fallback: empty PID reclaimed after 3 checks, live holder not deleted on timeout.
disable_flock=1
mkdir -p "$work/run/update-rules.lock.d"
check "mkdir fallback reclaims stale empty-PID update lock" update --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2
mkdir -p "$work/run/update-rules.lock.d"
echo "$$" >"$work/run/update-rules.lock.d/pid"
check "concurrent update times out cleanly against live holder" refused --rules-dir "$rules" \
    --domains-file "$work/good-domains" --min-domains 2
check "timeout reports another update in progress" logged "already in progress"
check "timeout never deletes another live holder lock" sh -c \
    '[ -d "$1/run/update-rules.lock.d" ] && [ "$(cat "$1/run/update-rules.lock.d/pid")" = "$2" ]' \
    _ "$work" "$$"
rm -rf "$work/run/update-rules.lock.d"
unset disable_flock

echo
echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
