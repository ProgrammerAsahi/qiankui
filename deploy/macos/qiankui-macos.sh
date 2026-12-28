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
check_files() {
    [ -f "$BINARY" ] && [ -x "$BINARY" ] ||
        die "$BINARY is missing; run: $0 install --binary <path>"
    "$BINARY" --version >/dev/null 2>&1 || die "$BINARY does not run on this Mac"
    [ -f "$CONFIG" ] ||
        die "$CONFIG is missing; start from deploy/examples/mac-gateway.toml"
    if supports_offline_check "$BINARY"; then
        problem=$("$BINARY" --config "$CONFIG" check 2>&1) ||
            die "$CONFIG was rejected: $problem"
    else
        problem=$("$BINARY" --config "$CONFIG" config show 2>&1) ||
            die "$CONFIG was rejected: $problem"
    fi
}

# launchd keeps the job for a moment after bootout returns, and refuses to load it again
# until it is gone.
unload() {
    is_loaded || return 0
    launchctl bootout "$SERVICE" 2>/dev/null
    unload_tries=0
    while is_loaded; do
        unload_tries=$((unload_tries + 1))
        [ "$unload_tries" -lt 30 ] || die "$SERVICE does not stop"
        sleep 1
    done
}

load() {
    launchctl enable "$SERVICE"
    launchctl bootstrap system "$PLIST" || die "launchd could not load $PLIST"
    sleep 2
    pid=$(service_pid)
    [ -n "$pid" ] || die "the client did not keep running; see $LOG_DIR/stderr.log"
    say "running with PID $pid"
}

install_binary() {
    [ -f "$1" ] || die "$1 is not a file"
    "$1" --version >/dev/null 2>&1 || die "$1 does not run on this Mac"
    ! cmp -s "$1" "$BINARY" || return 0
    mkdir -p "$(dirname "$BINARY")" || die "cannot create $(dirname "$BINARY")"
    # Renamed into place, because macOS kills programs whose file changes while they run.
    cp "$1" "$BINARY.new" && chown root:wheel "$BINARY.new" && chmod 755 "$BINARY.new" &&
        mv -f "$BINARY.new" "$BINARY" || {
        rm -f "$BINARY.new"
        die "could not install $BINARY"
    }
    say "installed $BINARY"
}

install_config() {
    [ -f "$1" ] || die "$1 is not a file"
    if [ -e "$CONFIG" ]; then
        ! cmp -s "$1" "$CONFIG" || return 0
        die "$CONFIG already exists and differs from $1; edit it, or move it away first"
    fi
    # Created without access for others, since it may contain tokens.
    (umask 077 && cp "$1" "$CONFIG") || die "could not install $CONFIG"
    say "installed $CONFIG"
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
    # Before the binary, so that a refused configuration changes nothing.
    [ -z "$new_config" ] || install_config "$new_config"
    [ -z "$new_binary" ] || install_binary "$new_binary"
    check_files

    unload
    # launchd ignores property lists that other users could change.
    cp "$TEMPLATE" "$PLIST" && chown root:wheel "$PLIST" && chmod 644 "$PLIST" ||
        die "could not install $PLIST"
    load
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
