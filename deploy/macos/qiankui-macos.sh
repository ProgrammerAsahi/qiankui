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
    validate_files "${1:-$BINARY}" "${2:-$CONFIG}" || exit 1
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
    if ! { cp "$1" "$BINARY.new" && chown root:wheel "$BINARY.new" && chmod 755 "$BINARY.new"; }; then
        rm -f "$BINARY.new"
        say "error: could not stage $BINARY" >&2
        return 1
    fi
    candidate_binary=$BINARY.new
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
    if ! (umask 077 && cp "$1" "$CONFIG.new"); then
        rm -f "$CONFIG.new"
        say "error: could not stage $CONFIG" >&2
        return 1
    fi
    candidate_config=$CONFIG.new
    staged_config=1
    return 0
}

cleanup_staged() {
    [ "${staged_binary:-0}" = 1 ] && rm -f "$BINARY.new"
    [ "${staged_config:-0}" = 1 ] && rm -f "$CONFIG.new"
}

rollback_install() {
    if [ "${have_old_binary:-0}" = 1 ] && [ -f "$BINARY.old" ]; then
        mv -f "$BINARY.old" "$BINARY" || say "warning: could not restore $BINARY from $BINARY.old" >&2
    elif [ "${installed_new_binary:-0}" = 1 ]; then
        rm -f "$BINARY"
    fi
    if [ "${installed_new_config:-0}" = 1 ]; then
        rm -f "$CONFIG"
    fi
    if [ "${have_old_plist:-0}" = 1 ] && [ -f "$PLIST.old" ]; then
        mv -f "$PLIST.old" "$PLIST" || say "warning: could not restore $PLIST from $PLIST.old" >&2
        unload_service 2>/dev/null || :
        load_service >/dev/null 2>&1 || say "warning: previous service did not restart after rollback" >&2
    elif [ "${installed_new_plist:-0}" = 1 ]; then
        unload_service 2>/dev/null || :
        rm -f "$PLIST"
    fi
}

cmd_install() {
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

    candidate_binary=$BINARY
    candidate_config=$CONFIG
    staged_binary=0
    staged_config=0
    # Validate staged files before replacing active ones so a refused config changes nothing.
    if [ -n "$new_config" ]; then
        stage_config "$new_config" || {
            cleanup_staged
            exit 1
        }
    fi
    if [ -n "$new_binary" ]; then
        stage_binary "$new_binary" || {
            cleanup_staged
            exit 1
        }
    fi
    if ! validate_files "$candidate_binary" "$candidate_config"; then
        cleanup_staged
        exit 1
    fi

    installed_new_config=0
    installed_new_binary=0
    have_old_binary=0
    installed_new_plist=0
    have_old_plist=0
    if [ "$staged_config" = 1 ]; then
        mv -f "$CONFIG.new" "$CONFIG" || {
            cleanup_staged
            die "could not install $CONFIG"
        }
        staged_config=0
        installed_new_config=1
        say "installed $CONFIG"
    fi
    if [ "$staged_binary" = 1 ]; then
        if [ -f "$BINARY" ]; then
            cp -p "$BINARY" "$BINARY.old" || {
                cleanup_staged
                [ "$installed_new_config" = 1 ] && rm -f "$CONFIG"
                die "could not back up $BINARY"
            }
            have_old_binary=1
        fi
        # Renamed into place, because macOS kills programs whose file changes while they run.
        mv -f "$BINARY.new" "$BINARY" || {
            cleanup_staged
            rm -f "$BINARY.old"
            [ "$installed_new_config" = 1 ] && rm -f "$CONFIG"
            die "could not install $BINARY"
        }
        staged_binary=0
        installed_new_binary=1
        say "installed $BINARY"
    fi

    if ! unload_service; then
        rollback_install
        exit 1
    fi
    if [ -f "$PLIST" ]; then
        cp -p "$PLIST" "$PLIST.old" || {
            rollback_install
            die "could not back up $PLIST"
        }
        have_old_plist=1
    fi
    # launchd ignores property lists that other users could change.
    if ! { cp "$TEMPLATE" "$PLIST" && chown root:wheel "$PLIST" && chmod 644 "$PLIST"; }; then
        rollback_install
        die "could not install $PLIST"
    fi
    installed_new_plist=1
    if ! load_service; then
        rollback_install
        exit 1
    fi
    rm -f "$BINARY.old" "$PLIST.old"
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
