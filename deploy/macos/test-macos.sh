#!/bin/sh
# Exercise the macOS installer in an isolated tree with launchd doubles.
set -u

here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/qiankui-macos.XXXXXXXX") || exit 1
trap 'rm -rf "${work:?}"' EXIT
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

path_exists() {
    if [ -e "$1" ]; then echo 0; else echo 1; fi
}

files_equal() {
    if cmp -s "$1" "$2"; then echo 0; else echo 1; fi
}

if [ "$(uname -s)" = Darwin ]; then
    /usr/bin/plutil -lint "$here/com.qiankui.client.plist" || exit 1
fi

mkdir -p "$work/jffs/slot-a"
: >"$work/jffs/config.toml"
cat >"$work/jffs/slot-a/qiankui" <<SCRIPT
#!/bin/sh
case "\$*" in
    --version) echo "qiankui test" ;;
    --help) [ -e "$work/no-check" ] || echo "  check  Validate rules" ;;
    *check)
        echo "check \$*" >>"$work/calls"
        if [ -e "$work/fail-check" ]; then
            echo "Error: corrupt rule file"
            exit 1
        fi
        ;;
    *"config show") echo "legacy config show" >>"$work/calls" ;;
    *) exit 1 ;;
esac
SCRIPT
chmod +x "$work/jffs/slot-a/qiankui"
echo
echo "== macOS restart preflight =="
# Run an isolated copy with launchctl and platform identity stubbed out.
touch "$work/macos.plist"
sed -e "s|^BINARY=.*|BINARY='$work/jffs/slot-a/qiankui'|" \
    -e "s|^CONFIG_DIR=.*|CONFIG_DIR='$work/jffs'|" \
    -e "s|^PLIST=.*|PLIST='$work/macos.plist'|" \
    -e '/^command=/,$d' "$here/qiankui-macos.sh" >"$work/macos.sh"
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
check "macOS restart leaves the launchd service running" 1 "$(path_exists "$work/launchctl")"
rm -f "$work/fail-check"

: >"$work/no-check"
: >"$work/calls"
cat >"$work/macos-legacy.sh" <<SCRIPT
$(sed -e "s|^BINARY=.*|BINARY='$work/jffs/slot-a/qiankui'|" \
    -e "s|^CONFIG_DIR=.*|CONFIG_DIR='$work/jffs'|" \
    -e "s|^PLIST=.*|PLIST='$work/macos.plist'|" \
    -e '/^command=/,$d' "$here/qiankui-macos.sh")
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
    -e "s|^TEMPLATE=.*|TEMPLATE='$here/com.qiankui.client.plist'|" \
    -e '/^command=/,$d' "$here/qiankui-macos.sh" >"$work/macos-install.sh"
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
barrier() {
    [ "\$(cat "$work/mac-block" 2>/dev/null)" = "\$1" ] || return 0
    rm -f "$work/mac-block"
    echo "\$\$" >"$work/mac-ready.tmp"
    mv "$work/mac-ready.tmp" "$work/mac-ready"
    remaining=15
    until [ -e "$work/mac-release" ]; do
        [ "\$remaining" -gt 0 ] || return 1
        remaining=\$((remaining - 1))
        command sleep 1
    done
}
sleep() {
    if [ "\$1" = 1 ]; then
        barrier lock_stale
    fi
    [ "\$1" = 2 ] || command sleep "\$@"
}
launchctl() {
    case \$1 in
        print)
            if [ -f "$work/mac-stopping" ]; then
                left=\$(cat "$work/mac-stopping" 2>/dev/null)
                if [ "\${left:-0}" -gt 0 ]; then
                    echo "\$((left - 1))" >"$work/mac-stopping"
                    echo "pid = 4242"
                    return 0
                fi
                rm -f "$work/mac-stopping" "$work/mac-loaded" "$work/mac-job"
                return 1
            fi
            if [ -f "$work/mac-loaded" ]; then
                echo "pid = \$(cat "$work/mac-loaded")"
            else
                [ -f "$work/mac-job" ]
            fi
            ;;
        enable) return 0 ;;
        bootout)
            if [ -f "$work/mac-async-bootout" ]; then
                rm -f "$work/mac-async-bootout"
                echo 2 >"$work/mac-stopping"
            else
                rm -f "$work/mac-loaded" "$work/mac-job" "$work/mac-stopping"
            fi
            barrier bootout
            ;;
        bootstrap)
            "$work/mac-root/bin/qiankui" --version >"$work/mac-launched"
            if [ -f "$work/mac-fail-bootstrap" ]; then
                rm -f "$work/mac-fail-bootstrap"
                return 1
            fi
            rm -f "$work/mac-stopping"
            if [ -f "$work/mac-unhealthy" ]; then
                rm -f "$work/mac-unhealthy"
                : >"$work/mac-job"
            else
                echo 4242 >"$work/mac-loaded"
            fi
            barrier bootstrap
            ;;
    esac
}
cmd_install "\$@"
SCRIPT

: >"$work/mac-root/bin/qiankui.new.999999"
rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v2-bad" --config "$work/mac-cfg.toml" >"$work/output" 2>&1 || rc=$?
check "macOS rejected first install fails" 1 "$rc"
check "macOS rejected first install leaves no config.toml" 1 "$(path_exists "$work/mac-root/etc/config.toml")"
check "macOS rejected first install cleans staged config" "" "$(find "$work/mac-root/etc" -name 'config.toml.new*')"
check "macOS rejected first install leaves no binary" 1 "$(path_exists "$work/mac-root/bin/qiankui")"
check "macOS rejected first install preserves other PID staged file" 0 "$(path_exists "$work/mac-root/bin/qiankui.new.999999")"
check "macOS rejected first install cleans only its own staged binary" "$work/mac-root/bin/qiankui.new.999999" "$(find "$work/mac-root/bin" -name 'qiankui.new*')"
rm -f "$work/mac-root/bin/qiankui.new.999999"

: >"$work/mac-fail-plist-chown"
rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v1" --config "$work/mac-cfg.toml" >"$work/output" 2>&1 || rc=$?
check "macOS first install fails if plist chown fails" 1 "$rc"
check "macOS failed plist staging leaves no plist" 1 "$(path_exists "$work/mac-root/ld/com.qiankui.client.plist")"
check "macOS failed plist staging cleans plist.new" "" "$(find "$work/mac-root/ld" -name '*.plist.new*')"
check "macOS failed plist staging cleans staged binary" "" "$(find "$work/mac-root/bin" -name 'qiankui.new*')"
check "macOS failed plist staging cleans staged config" "" "$(find "$work/mac-root/etc" -name 'config.toml.new*')"
check "macOS failed plist staging leaves no binary" 1 "$(path_exists "$work/mac-root/bin/qiankui")"
check "macOS failed plist staging leaves no config" 1 "$(path_exists "$work/mac-root/etc/config.toml")"

mkdir -p "$work/mac-root/run/install.lock"
echo "$$" >"$work/mac-root/run/install.lock/pid"
rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v1" --config "$work/mac-cfg.toml" >"$work/output" 2>&1 || rc=$?
check "macOS concurrent install is rejected while lock is active" 1 "$rc"
check "macOS concurrent install leaves no binary" 1 "$(path_exists "$work/mac-root/bin/qiankui")"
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
check "macOS failed upgrade while stopped keeps service stopped" 1 "$(path_exists "$work/mac-loaded")"

rc=0
sh "$work/macos-install.sh" --binary "$work/mac-v2-good" >"$work/output" 2>&1 || rc=$?
check "macOS clean upgrade succeeds" 0 "$rc"
check "macOS clean upgrade puts v2 in place" "qiankui mac-v2-good" "$("$work/mac-root/bin/qiankui" --version)"
check "macOS clean upgrade removes backups" "" "$(find "$work/mac-root/bin" "$work/mac-root/ld" -name '*.old*')"
check "macOS clean upgrade releases install lock" 1 "$(path_exists "$work/mac-root/run/install.lock")"

root=$work/mac-root
plist=$root/ld/com.qiankui.client.plist
config=$root/etc/config.toml

wait_pid_bounded() {
    target_pid=$1
    limit=$2
    waited=0
    while kill -0 "$target_pid" 2>/dev/null; do
        if [ "$waited" -ge "$limit" ]; then
            kill -TERM "$target_pid" 2>/dev/null || :
            kill -KILL "$target_pid" 2>/dev/null || :
            wait "$target_pid" 2>/dev/null || :
            return 124
        fi
        sleep 1
        waited=$((waited + 1))
    done
    wait "$target_pid"
}

run_install() {
    install_rc=0
    if command -v python3 >/dev/null 2>&1; then
        QK_LOCK_GRACE_SECS=1 python3 -c '
import os, signal, sys
for sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(sig, signal.SIG_DFL)
os.execv("/bin/sh", ["/bin/sh", *sys.argv[1:]])
' "$work/macos-install.sh" "$@" >"$work/output" 2>&1 &
    else
        QK_LOCK_GRACE_SECS=1 sh "$work/macos-install.sh" "$@" >"$work/output" 2>&1 &
    fi
    install_pid=$!
    wait_pid_bounded "$install_pid" 30 || install_rc=$?
}

run_contender_bounded() {
    contender_rc=0
    QK_LOCK_GRACE_SECS=1 sh "$work/macos-install.sh" --binary "$work/mac-v2-good" >"$work/contender" 2>&1 &
    contender_pid=$!
    wait_pid_bounded "$contender_pid" 15 || contender_rc=$?
    echo "$contender_rc" >"$work/contender-status"
}

echo "== L5 / N1: interrupted installation =="
for interruption in 'bootout INT running' 'bootout TERM async-stopping' 'bootstrap TERM stopped' 'bootstrap HUP fresh-config'; do
    # shellcheck disable=SC2086
    set -- $interruption
    phase=$1 signal=$2 original_state=$3
    cp "$work/mac-v1" "$root/bin/qiankui"
    echo 'original plist' >"$plist"
    cp "$plist" "$work/original.plist"
    cp "$config" "$work/original.toml"
    if [ "$original_state" = fresh-config ]; then
        rm -f "$config"
    fi
    rm -f "$work/mac-loaded" "$work/mac-ready" "$work/mac-release" "$work/mac-stopping" "$work/mac-async-bootout" "$work/mac-launched"
    if [ "$original_state" = running ] || [ "$original_state" = async-stopping ]; then
        echo 4242 >"$work/mac-loaded"
    fi
    if [ "$original_state" = async-stopping ]; then
        : >"$work/mac-async-bootout"
    fi
    echo "$phase" >"$work/mac-block"
    (
        remaining=15
        until [ -s "$work/mac-ready" ]; do
            [ "$remaining" -gt 0 ] || exit 1
            remaining=$((remaining - 1))
            sleep 1
        done
        installer=$(cat "$work/mac-ready")
        run_contender_bounded
        kill -s "$signal" "$installer" || exit 1
        : >"$work/mac-release"
    ) &
    driver=$!
    run_install --binary "$work/mac-v2-good" --config "$work/mac-cfg.toml"
    wait_pid_bounded "$driver" 20 || exit 1
    case $signal in
        HUP) expected=129 ;;
        INT) expected=130 ;;
        TERM) expected=143 ;;
    esac
    label="$phase/$original_state"
    check "$label exits on $signal" "$expected" "$install_rc"
    check "$label rejects a second live installer" 1 "$(cat "$work/contender-status")"
    check "$label explains lock contention" 1 "$(grep -c 'another install is already running' "$work/contender")"
    check "$label restores the original binary" 'qiankui mac-v1' "$("$root/bin/qiankui" --version)"
    if [ "$original_state" = fresh-config ]; then
        check "$label removes a newly committed config" 1 "$(path_exists "$config")"
    else
        check "$label preserves the original config" 0 "$(files_equal "$work/original.toml" "$config")"
    fi
    check "$label restores the original plist" 0 "$(files_equal "$work/original.plist" "$plist")"
    case $original_state in running | async-stopping) expected=4242 ;; *) expected= ;; esac
    check "$label restores the original service state" "$expected" "$(cat "$work/mac-loaded" 2>/dev/null)"
    if [ "$original_state" = async-stopping ]; then
        check "$label settles pending bootout before restarting" 1 "$(path_exists "$work/mac-stopping")"
        check "$label restarts the restored v1 binary" 'qiankui mac-v1' "$(cat "$work/mac-launched" 2>/dev/null)"
    fi
    check "$label cleans backups and staging files" "" "$(find "$root" \( -name '*.old.*' -o -name '*.new.*' \))"
    check "$label releases the install lock" "" "$(find "$root/run" -name 'install.lock*')"
    run_install --binary "$work/mac-v2-good" --config "$work/mac-cfg.toml"
    check "$label permits a follow-up install" 0 "$install_rc"
    # Isolate cases even if the script under test leaked its transaction.
    find "$root" -name '*.old.*' -exec rm -f {} \;
done

echo "== L6 / N2: interrupted lock acquisition and recovery =="
for stale in empty corrupt reaper-dead reaper-empty; do
    lock=$root/run/install.lock
    mkdir "$lock" || exit 1
    case $stale in
        empty) : >"$lock/pid" ;;
        corrupt) echo invalid >"$lock/pid" ;;
        reaper-*)
            echo 999999 >"$lock/pid"
            mkdir "$lock.reap" || exit 1
            if [ "$stale" = reaper-dead ]; then
                echo 999999 >"$lock.reap/pid"
            fi
            ;;
    esac
    run_install --binary "$work/mac-v2-good"
    check "$stale lock recovers and install succeeds" 0 "$install_rc"
    check "$stale recovery leaves no lock directories" "" "$(find "$root/run" -name 'install.lock*')"
    rm -rf "$lock" "$lock.reap"
done

# Interrupted contending recovery: installer A is paused mid-recovery of a stale empty
# lock while contender B competes; A is killed with TERM, cleans its reaper/candidate
# state, and a subsequent installer C succeeds cleanly.
lock=$root/run/install.lock
mkdir "$lock" || exit 1
: >"$lock/pid"
rm -f "$work/mac-ready" "$work/mac-release" "$work/contender-status" "$work/contender"
echo lock_stale >"$work/mac-block"
(
    remaining=15
    until [ -s "$work/mac-ready" ]; do
        [ "$remaining" -gt 0 ] || exit 1
        remaining=$((remaining - 1))
        sleep 1
    done
    installer=$(cat "$work/mac-ready")
    run_contender_bounded
    kill -s TERM "$installer" || exit 1
    : >"$work/mac-release"
) &
driver=$!
run_install --binary "$work/mac-v2-good"
wait_pid_bounded "$driver" 20 || exit 1
check "interrupted contending recovery exits on TERM" 143 "$install_rc"
check "contending installer is rejected during stale-lock recovery" 1 "$(cat "$work/contender-status")"
check "contending installer reports lock contention" 1 "$(grep -c 'another install is already running' "$work/contender")"
check "interrupted recovery cleans reaper and candidate dirs" "" "$(find "$root/run" -name 'install.lock.reap*')"
run_install --binary "$work/mac-v2-good"
check "follow-up install recovers after interrupted contending recovery" 0 "$install_rc"
check "follow-up install leaves no lock directories" "" "$(find "$root/run" -name 'install.lock*')"

echo "== Opus #7: bootstrap succeeds but the client dies =="
cp "$work/mac-v1" "$root/bin/qiankui"
echo 4242 >"$work/mac-loaded"
: >"$work/mac-unhealthy"
run_install --binary "$work/mac-v2-good"
check "a client that exits after bootstrap fails install" 1 "$install_rc"
check "the health check reports the failed start" 1 "$(grep -c 'did not keep running' "$work/output")"
check "a failed health check restores v1" 'qiankui mac-v1' "$("$root/bin/qiankui" --version)"
check "a failed health check restarts the previous service" 4242 "$(cat "$work/mac-loaded" 2>/dev/null)"
check "the rollback bootstrap launches the restored binary" 'qiankui mac-v1' "$(cat "$work/mac-launched")"

if [ "$failures" -gt 0 ]; then
    echo "$failures checks failed"
    exit 1
fi
echo "All checks passed"
