#!/bin/sh
# Runs the qiankui client as a LaunchDaemon on an always-on Mac.
#
#   install [--binary <path>] [--config <path>]
#              Copy the given files into place, check them, and start the service
#   uninstall  Stop the service and remove it; the binary, configuration, and logs stay
#   start      Start the service
#   stop       Stop the service until the next `start` or restart of the Mac
#   restart    Stop and start the service, for example after a change of config.toml
#   reload     Load changed address and domain lists without a restart (SIGHUP)
#   check [--probe-relays]
#              Check config.toml and its rule files; optionally test the relays as well
#   status     Show the launchd job and the status of the client
#
# Every command except `status` needs sudo. An existing config.toml is never replaced.
#
# In "A && B || die", die is meant to run when either command fails.
# shellcheck disable=SC2015
set -u

PATH=/usr/bin:/bin:/usr/sbin:/sbin
export PATH

# These paths also appear in com.qiankui.client.plist.
LABEL=com.qiankui.client
BINARY=/usr/local/bin/qiankui
CONFIG_DIR=/usr/local/etc/qiankui
CONFIG=$CONFIG_DIR/config.toml
STATUS_DIR=/usr/local/var/run/qiankui
STATUS_FILE=$STATUS_DIR/status.toml
LOG_DIR=/usr/local/var/log/qiankui

PLIST=/Library/LaunchDaemons/$LABEL.plist
SERVICE=system/$LABEL
TEMPLATE=$(cd "$(dirname "$0")" 2>/dev/null && pwd)/$LABEL.plist

say() {
    echo "qiankui: $*"
}

die() {
    say "error: $*" >&2
    exit 1
}

usage() {
    echo "Usage: $0 <command>"
    sed -n 's/^#   /  /p' "$0"
}

require_root() {
    [ "$(id -u)" = 0 ] || die "this command needs root; run it with sudo"
}

is_loaded() {
    launchctl print "$SERVICE" >/dev/null 2>&1
}

# Prints the PID, or nothing while the client is not running.
service_pid() {
    launchctl print "$SERVICE" 2>/dev/null |
        awk '$1 == "pid" && $2 == "=" { print $3; exit }'
}

supports_offline_check() {
    "$1" --help 2>/dev/null | grep -q '^[[:space:]]*check[[:space:]]'
}

# Everything that has to be right before launchd may start the client. The check runs the
# same code as a start, so it also covers missing token, certificate, and rule files.
# Optional arguments let install validate staged files before replacing active ones.
validate_files() {
    check_bin=${1:-$BINARY}
    check_cfg=${2:-$CONFIG}
    if [ ! -f "$check_bin" ] || [ ! -x "$check_bin" ]; then
        say "error: $check_bin is missing; run: $0 install --binary <path>" >&2
        return 1
    fi
    if ! "$check_bin" --version >/dev/null 2>&1; then
        say "error: $check_bin does not run on this Mac" >&2
        return 1
    fi
    if [ ! -f "$check_cfg" ]; then
        say "error: $check_cfg is missing; start from deploy/examples/mac-gateway.toml" >&2
        return 1
    fi
    if supports_offline_check "$check_bin"; then
        if ! problem=$("$check_bin" --config "$check_cfg" check 2>&1); then
            say "error: $check_cfg was rejected: $problem" >&2
            return 1
        fi
    else
        if ! problem=$("$check_bin" --config "$check_cfg" config show 2>&1); then
            say "error: $check_cfg was rejected: $problem" >&2
            return 1
        fi
    fi
    return 0
}

check_files() {
    validate_files "$BINARY" "$CONFIG" || exit 1
}

# launchd keeps the job for a moment after bootout returns, and refuses to load it again
# until it is gone.
unload_service() {
    is_loaded || return 0
    launchctl bootout "$SERVICE" 2>/dev/null
    unload_tries=0
    while is_loaded; do
        unload_tries=$((unload_tries + 1))
        if [ "$unload_tries" -ge 30 ]; then
            say "error: $SERVICE does not stop" >&2
            return 1
        fi
        sleep 1
    done
    return 0
}

unload() {
    unload_service || exit 1
}

load_service() {
    launchctl enable "$SERVICE"
    if ! launchctl bootstrap system "$PLIST"; then
        say "error: launchd could not load $PLIST" >&2
        return 1
    fi
    sleep 2
    pid=$(service_pid)
    if [ -z "$pid" ]; then
        say "error: the client did not keep running; see $LOG_DIR/stderr.log" >&2
        return 1
    fi
    say "running with PID $pid"
    return 0
}

load() {
    load_service || exit 1
}

stage_binary() {
    if [ ! -f "$1" ]; then
        say "error: $1 is not a file" >&2
        return 1
    fi
    if ! "$1" --version >/dev/null 2>&1; then
        say "error: $1 does not run on this Mac" >&2
        return 1
    fi
    if [ -e "$BINARY" ] && cmp -s "$1" "$BINARY"; then
        candidate_binary=$BINARY
        staged_binary=0
        return 0
    fi
    if ! mkdir -p "$(dirname "$BINARY")"; then
        say "error: cannot create $(dirname "$BINARY")" >&2
        return 1
    fi
    rm -f "$BINARY_NEW"
    if ! { cp "$1" "$BINARY_NEW" && chown root:wheel "$BINARY_NEW" && chmod 755 "$BINARY_NEW"; }; then
        rm -f "$BINARY_NEW"
        say "error: could not stage $BINARY" >&2
        return 1
    fi
    candidate_binary=$BINARY_NEW
    staged_binary=1
    return 0
}

stage_config() {
    if [ ! -f "$1" ]; then
        say "error: $1 is not a file" >&2
        return 1
    fi
    if [ -e "$CONFIG" ]; then
        if cmp -s "$1" "$CONFIG"; then
            candidate_config=$CONFIG
            staged_config=0
            return 0
        fi
        say "error: $CONFIG already exists and differs from $1; edit it, or move it away first" >&2
        return 1
    fi
    # Created without access for others, since it may contain tokens.
    rm -f "$CONFIG_NEW"
    if ! { (umask 077 && cp "$1" "$CONFIG_NEW") && chmod 600 "$CONFIG_NEW"; }; then
        rm -f "$CONFIG_NEW"
        say "error: could not stage $CONFIG" >&2
        return 1
    fi
    candidate_config=$CONFIG_NEW
    staged_config=1
    return 0
}

cleanup_install_files() {
    [ -n "${BINARY_NEW:-}" ] && rm -f "$BINARY_NEW"
    [ -n "${CONFIG_NEW:-}" ] && rm -f "$CONFIG_NEW"
    [ -n "${PLIST_NEW:-}" ] && rm -f "$PLIST_NEW"
    [ -n "${BINARY_OLD:-}" ] && [ "${keep_binary_backup:-0}" = 0 ] && rm -f "$BINARY_OLD"
    [ -n "${PLIST_OLD:-}" ] && [ "${keep_plist_backup:-0}" = 0 ] && rm -f "$PLIST_OLD"
}

release_lock_dir() {
    rm -f "$1/pid" && rmdir "$1"
}

on_install_exit() {
    trap '' HUP INT TERM
    if [ "$install_in_progress" = 1 ]; then
        rollback_install
    fi
    cleanup_install_files
    if [ "$lock_held" = 1 ]; then
        release_lock_dir "$LOCK_DIR"
    fi
    if [ "$reap_held" = 1 ]; then
        release_lock_dir "$REAP_DIR"
    fi
    rmdir "$lock_candidate" 2>/dev/null || :
}

lock_owner() {
    owner=$(cat "$1/pid" 2>/dev/null)
    case $owner in
        '' | 0* | *[!0-9]* | ???????????*) return 1 ;;
    esac
}

lock_stale() {
    if lock_owner "$1"; then
        ! kill -0 "$owner" 2>/dev/null
        return
    fi

    # An owner may still be publishing its PID. Give it a bounded grace period, then
    # require the directory itself to be old enough before reclaiming it.
    waited=0
    while [ "$waited" -lt "$lock_grace" ]; do
        sleep 1
        if lock_owner "$1"; then
            ! kill -0 "$owner" 2>/dev/null
            return
        fi
        waited=$((waited + 1))
    done
    modified=$(stat -c '%Y' "$1" 2>/dev/null || stat -f '%m' "$1" 2>/dev/null) || return 1
    now=$(date +%s) || return 1
    [ "$((now - modified))" -ge "$lock_grace" ]
}

claim_lock_dir() {
    if ! mkdir "$1" 2>/dev/null; then
        lock_stale "$1" && release_lock_dir "$1" && mkdir "$1" 2>/dev/null || return 1
    fi
    # Record ownership before publishing the PID so the exit trap can clean up on error.
    case $1 in
        "$LOCK_DIR") lock_held=1 ;;
        "$REAP_DIR") reap_held=1 ;;
    esac
    printf '%s\n' "$$" >"$1/pid"
}

acquire_install_lock() {
    LOCK_DIR=$STATUS_DIR/install.lock
    REAP_DIR=$STATUS_DIR/install.lock.reap
    lock_candidate=$REAP_DIR.$$
    lock_grace=${QK_LOCK_GRACE_SECS:-2}
    case $lock_grace in
        '' | 0* | *[!0-9]* | ???*) die "QK_LOCK_GRACE_SECS must be between 1 and 99" ;;
    esac
    lock_held=0
    reap_held=0
    trap 'on_install_exit' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    # Publish a PID-specific directory before scanning. A contender can proceed only
    # while every other published candidate is dead. Two overlapping scans cannot
    # both pass, and an interrupted candidate can be identified without a PID file.
    mkdir "$lock_candidate" 2>/dev/null || die "could not register install lock candidate"
    for candidate in "$REAP_DIR".*; do
        [ "$candidate" != "$lock_candidate" ] || continue
        candidate_pid=${candidate##*.}
        case $candidate_pid in '' | 0* | *[!0-9]*) continue ;; esac
        if kill -0 "$candidate_pid" 2>/dev/null; then
            die "another install is already running ($LOCK_DIR)"
        fi
        rmdir "$candidate" 2>/dev/null || :
    done

    claim_lock_dir "$REAP_DIR" && claim_lock_dir "$LOCK_DIR" ||
        die "another install is already running ($LOCK_DIR)"
    release_lock_dir "$REAP_DIR" || die "could not release $REAP_DIR"
    reap_held=0
    rmdir "$lock_candidate" || die "could not release $lock_candidate"
}

rollback_install() {
    if [ "$installed_new_plist" = 1 ] || [ "$bootout_started" = 1 ]; then
        unload_service || say "warning: could not stop the service during rollback" >&2
    fi
    if [ "$installed_new_plist" = 1 ]; then
        if [ "$have_old_plist" = 1 ]; then
            mv -f "$PLIST_OLD" "$PLIST" || {
                keep_plist_backup=1
                say "warning: could not restore $PLIST from $PLIST_OLD" >&2
            }
        else
            rm -f "$PLIST"
        fi
    fi
    if [ "$installed_new_binary" = 1 ]; then
        if [ "$have_old_binary" = 1 ]; then
            mv -f "$BINARY_OLD" "$BINARY" || {
                keep_binary_backup=1
                say "warning: could not restore $BINARY from $BINARY_OLD" >&2
            }
        else
            rm -f "$BINARY"
        fi
    fi
    if [ "$installed_new_config" = 1 ]; then
        rm -f "$CONFIG"
    fi
    if [ "$was_loaded" = 1 ] && ! is_loaded; then
        load_service >/dev/null 2>&1 || say "warning: previous service did not restart after rollback" >&2
    fi
}

cmd_install() {
    install_in_progress=0
    new_binary=
    new_config=
    while [ $# -gt 0 ]; do
        [ $# -ge 2 ] || die "$1 needs a value"
        case $1 in
            --binary) new_binary=$2 ;;
            --config) new_config=$2 ;;
            *) die "unknown option $1" ;;
        esac
        shift 2
    done
    [ -f "$TEMPLATE" ] || die "$TEMPLATE is missing"
    plutil -lint -s "$TEMPLATE" || die "$TEMPLATE is not a valid property list"

    if [ ! -d "$CONFIG_DIR" ]; then
        mkdir -p "$CONFIG_DIR" && chmod 700 "$CONFIG_DIR" || die "cannot create $CONFIG_DIR"
    fi
    mkdir -p "$STATUS_DIR" "$LOG_DIR" || die "cannot create $STATUS_DIR and $LOG_DIR"
    acquire_install_lock

    BINARY_NEW=$BINARY.new.$$
    CONFIG_NEW=$CONFIG.new.$$
    BINARY_OLD=$BINARY.old.$$
    PLIST_NEW=$PLIST.new.$$
    PLIST_OLD=$PLIST.old.$$

    candidate_binary=$BINARY
    candidate_config=$CONFIG
    staged_binary=0
    staged_config=0
    # Validate and back up files before changing the committed installation.
    if [ -n "$new_config" ]; then
        stage_config "$new_config" || exit 1
    fi
    if [ -n "$new_binary" ]; then
        stage_binary "$new_binary" || exit 1
    fi
    validate_files "$candidate_binary" "$candidate_config" || exit 1

    rm -f "$PLIST_NEW"
    cp "$TEMPLATE" "$PLIST_NEW" && chown root:wheel "$PLIST_NEW" && chmod 644 "$PLIST_NEW" ||
        die "could not stage $PLIST"

    installed_new_config=0
    installed_new_binary=0
    installed_new_plist=0
    bootout_started=0
    have_old_binary=0
    have_old_plist=0
    was_loaded=0

    if [ -f "$PLIST" ]; then
        rm -f "$PLIST_OLD"
        cp -p "$PLIST" "$PLIST_OLD" || die "could not back up $PLIST"
        have_old_plist=1
    fi
    if [ "$staged_binary" = 1 ] && [ -f "$BINARY" ]; then
        rm -f "$BINARY_OLD"
        cp -p "$BINARY" "$BINARY_OLD" || die "could not back up $BINARY"
        have_old_binary=1
    fi
    if is_loaded; then
        was_loaded=1
    fi

    install_in_progress=1
    # Mark each replacement before mv so a signal just after the rename still rolls back.
    if [ "$staged_config" = 1 ]; then
        installed_new_config=1
        mv -f "$CONFIG_NEW" "$CONFIG" || die "could not install $CONFIG"
        say "installed $CONFIG"
    fi
    if [ "$staged_binary" = 1 ]; then
        installed_new_binary=1
        # Renaming avoids modifying the executable that the old process still uses.
        mv -f "$BINARY_NEW" "$BINARY" || die "could not install $BINARY"
        say "installed $BINARY"
    fi

    bootout_started=1
    unload_service || exit 1
    installed_new_plist=1
    # launchd ignores property lists that other users could change.
    mv -f "$PLIST_NEW" "$PLIST" || die "could not install $PLIST"
    load_service || exit 1
    install_in_progress=0
}

cmd_uninstall() {
    unload
    rm -f "$PLIST" "$STATUS_FILE" || die "could not remove $PLIST"
    say "service removed; $BINARY, $CONFIG_DIR, and $LOG_DIR were kept"
}

cmd_start() {
    [ -f "$PLIST" ] || die "the service is not installed; run: $0 install"
    if [ -n "$(service_pid)" ]; then
        say "already running"
        return 0
    fi
    check_files
    unload
    load
}

cmd_stop() {
    unload
    say "stopped"
}

# Checked first, so that a broken configuration does not end a running client.
cmd_restart() {
    [ -f "$PLIST" ] || die "the service is not installed; run: $0 install"
    check_files
    unload
    load
}

cmd_reload() {
    [ -n "$(service_pid)" ] || die "the client is not running"
    launchctl kill SIGHUP "$SERVICE" || die "could not send SIGHUP"
    say "lists are being reloaded; see \"status\" for the result"
}

cmd_check() {
    [ -x "$BINARY" ] || die "$BINARY is missing; run: $0 install --binary <path>"
    "$BINARY" --config "$CONFIG" check "$@"
}

cmd_status() {
    if ! is_loaded; then
        echo "Service: not loaded"
        return 1
    fi
    pid=$(service_pid)
    if [ -z "$pid" ]; then
        echo "Service: loaded, but not running; see $LOG_DIR/stderr.log"
        return 1
    fi
    echo "Service: running with PID $pid"
    echo
    if [ -e "$STATUS_FILE" ] && [ ! -r "$STATUS_FILE" ]; then
        echo "Run this command with sudo to see the status of the client."
        return 0
    fi
    "$BINARY" --status-file "$STATUS_FILE" status
}

command=${1:-}
[ $# -eq 0 ] || shift
case $command in
    install | uninstall | start | stop | restart | reload | check | status)
        [ "$(uname -s)" = Darwin ] || die "this script is for macOS"
        [ "$command" = status ] || require_root
        "cmd_$command" "$@"
        ;;
    help | -h | --help) usage ;;
    *)
        usage >&2
        exit 2
        ;;
esac
