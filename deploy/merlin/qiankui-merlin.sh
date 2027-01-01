#!/bin/sh
# Transparent gateway for Asuswrt-Merlin and similar Linux routers: firewall rules with a
# kernel-side dead man's switch, a small process manager, and A/B upgrades.
#
#   apply              Create or refresh the ipsets and firewall rules (idempotent)
#   remove             Remove everything that `apply` created
#   heartbeat          Renew the dead man's switch; run by the health monitor only
#   check [options]    Check config.toml and its rule files with the installed binary;
#                      --probe-relays also tests the relays
#   status             Show rules, switch, process, and slots
#   start|stop|restart Manage the qiankui process
#   watchdog           Start the process again if it died; run by cron every minute, and
#                      quiet after `stop`
#   reload             Load changed address and domain lists without a restart
#   upgrade <new-bin>  Install into the inactive slot, start it, and wait for `commit`
#   commit             Keep the upgraded binary
#   rollback           Return to the previous binary now
#
# Interception only happens while the ipset `qiankui_alive` has entries. They expire on
# their own, so a crashed, hung, or disconnected qiankui gives the LAN its ordinary
# connection back without any process having to clean up. Only the devices listed in
# QK_STRICT_SRC never get a direct connection to foreign addresses, with or without a
# heartbeat: the local proxy is their only way there. With valid strict sources, apply
# installs the IPv4 guard before loading interception sets. A missing or invalid domestic
# list or invalid relay addresses make strict apply fail with the guard in place. If no
# domestic set was already loaded, the guard starts with an empty one.
#
# This script never touches the OUTPUT chain or the configuration of dnsmasq. Its rules
# cover IPv4 only, so `apply` refuses to run while the LAN has global IPv6 addresses.
#
# In "A && B || die", die is meant to run when either command fails.
# shellcheck disable=SC2015
set -u

PATH=/sbin:/usr/sbin:/bin:/usr/bin:$PATH
export PATH

# ----- Settings: put overrides into $QK_DIR/qiankui.conf -----
#
# The ports must match `listen` in config.toml: "0.0.0.0:7892" for the transparent inbound
# and "0.0.0.0:5354" for [dns]. Redirected packets never arrive on 127.0.0.1.

: "${QK_DIR:=/jffs/addons/qiankui}"
: "${QK_CONF:=$QK_DIR/qiankui.conf}"
if [ -r "$QK_CONF" ]; then
    # shellcheck source=/dev/null
    . "$QK_CONF"
fi
: "${QK_RUN:=/tmp/qiankui}"                  # Runtime state; RAM-backed on routers
: "${QK_CONFIG:=$QK_DIR/config.toml}"        # Client configuration
: "${QK_CN_FILE:=$QK_DIR/domestic-cidrs.txt}" # Addresses that always stay direct
: "${QK_LAN_IF:=br0}"
: "${QK_MODE:=redirect}"                     # redirect or tproxy
: "${QK_TCP_PORT:=7892}"                     # Port of the redirect or tproxy inbound
: "${QK_DNS_PORT:=5354}"                     # Port of [dns] listen
# TCP ports to intercept, separated by commas. The relays refuse every port that is not in
# their --ports, so this must be a subset of it. A range such as 8000:8100 counts as two of
# the 15 ports that iptables accepts. Set to "", it intercepts every port.
: "${QK_TCP_DPORTS=80,443}"
: "${QK_RELAY_IPS:=}"                        # Relay IPv4 addresses, separated by spaces
: "${QK_BYPASS_NETS:=}"                      # More IPv4 networks that stay direct
: "${QK_STRICT_SRC:=}"                       # LAN IPv4 addresses without direct foreign traffic
: "${QK_ALLOW_IPV6:=0}"                      # 1 accepts that LAN IPv6 bypasses every rule
: "${QK_ALIVE_TIMEOUT:=15}"                  # Seconds without a heartbeat until fail-open
: "${QK_COMMIT_SECS:=300}"                   # Seconds to confirm an upgrade
: "${QK_TPROXY_MARK:=0x1000000}"             # One mark bit that nothing else uses
: "${QK_TPROXY_TABLE:=251}"                  # Unused routing table for tproxy mode

SET_ALIVE=qiankui_alive
SET_CN=qiankui_cn
SET_CN_OLD=${SET_CN}_old
SET_BYPASS=qiankui_bypass
CHAINS='QIANKUI_TCP QIANKUI_DNS QIANKUI_UDP'
STRICT_CHAIN=QIANKUI_STRICT
TABLES='nat mangle filter'
# Private, loopback, link-local, multicast, and other addresses that are never public.
RESERVED_NETS='0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12
192.0.0.0/24 192.0.2.0/24 192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24
203.0.113.0/24 224.0.0.0/4 240.0.0.0/4'

SELF=$(cd "$(dirname "$0")" 2>/dev/null && pwd)/$(basename "$0")
PID_FILE=$QK_RUN/qiankui.pid
STATUS_FILE=$QK_RUN/status.toml
TIMER_FILE=$QK_RUN/rollback-timer.pid
CURRENT_FILE=$QK_DIR/current
PENDING_FILE=$QK_DIR/pending
# Written by `stop` for the watchdog. A reboot clears it together with $QK_RUN.
STOP_FILE=$QK_RUN/stopped
RELOAD_PENDING_FILE=$QK_RUN/reload-pending
RELOAD_REJECTED_FILE=$QK_RUN/reload-rejected
LOCK=$QK_RUN/lock
LOCK_HELD=0
RELOAD_STILL_PENDING=0
LOAD_DOMESTIC_RC=0
LOAD_DOMESTIC_ERR=
REJ_PID=
REJ_GEN=
PEND_PID=
PEND_GEN=
PEND_ATT=
PEND_NF_TIME=
PEND_NF_COUNT=
PEND_PHASE=
PEND_CN_FP=
PEND_TARGET_DIGEST=
PEND_OLD_DIGEST=

say() {
    echo "qiankui: $*"
    if [ ! -t 1 ] && command -v logger >/dev/null 2>&1; then
        logger -t qiankui "$*" 2>/dev/null
    fi
    return 0
}

die() {
    say "error: $*" >&2
    exit 1
}

# ----- Validation and locking -----

is_number() {
    case $1 in
        '' | *[!0-9]*) return 1 ;;
    esac
}

check_port() {
    if ! is_number "$2" || [ "$2" -lt 1 ] || [ "$2" -gt 65535 ]; then
        die "$1 must be a port number"
    fi
}

# One entry of a port list. iptables would read a leading zero as octal.
is_listed_port() {
    case $1 in
        '' | *[!0-9]* | 0?* | ??????*) return 1 ;;
    esac
    [ "$1" -le 65535 ]
}

# Checked before any rule is touched: iptables would only refuse the list after the old rules
# are gone.
check_tcp_dports() {
    [ -n "$QK_TCP_DPORTS" ] || return 0
    port_slots=0
    port_list=$QK_TCP_DPORTS,
    while [ -n "$port_list" ]; do
        port_item=${port_list%%,*}
        port_list=${port_list#*,}
        port_first=${port_item%%:*}
        port_last=${port_item#*:}
        if ! is_listed_port "$port_first" || ! is_listed_port "$port_last" ||
            [ "$port_first" -gt "$port_last" ]; then
            die "QK_TCP_DPORTS must look like 80,443 or 80,8000:8100, but has the entry" \
                "\"$port_item\""
        fi
        port_slots=$((port_slots + 1))
        case $port_item in
            *:*) port_slots=$((port_slots + 1)) ;;
        esac
    done
    [ "$port_slots" -le 15 ] ||
        die "QK_TCP_DPORTS needs $port_slots ports, but iptables accepts 15; a range counts as 2"
}

check_settings() {
    case $QK_LAN_IF in
        '' | *[!A-Za-z0-9._-]*) die "QK_LAN_IF is not an interface name" ;;
    esac
    case $QK_MODE in
        redirect | tproxy) ;;
        *) die "QK_MODE must be redirect or tproxy" ;;
    esac
    check_port QK_TCP_PORT "$QK_TCP_PORT"
    check_port QK_DNS_PORT "$QK_DNS_PORT"
    is_number "$QK_ALIVE_TIMEOUT" && [ "$QK_ALIVE_TIMEOUT" -ge 1 ] ||
        die "QK_ALIVE_TIMEOUT must be a number of seconds"
    is_number "$QK_COMMIT_SECS" && [ "$QK_COMMIT_SECS" -ge 1 ] ||
        die "QK_COMMIT_SECS must be a number of seconds"
}

# Every entry has to become a rule: one that was skipped would leave its device open.
check_strict_sources() {
    case $QK_STRICT_SRC in
        *:*) die "QK_STRICT_SRC cannot contain IPv6 addresses; the rules cover IPv4 only" ;;
    esac
    [ -z "$QK_STRICT_SRC" ] || normalize_strict_sources >/dev/null ||
        die "QK_STRICT_SRC contains something that is not an IPv4 address or network"
}

dir_owned_by_me() {
    dom_me=$(id -u 2>/dev/null) || return 1
    dom_info=$(ls -ldn "$1" 2>/dev/null) || return 1
    # shellcheck disable=SC2086
    set -- $dom_info
    case ${1:-} in
        d*) ;;
        *) return 1 ;;
    esac
    [ "${3:-}" = "$dom_me" ]
}

file_inode() {
    fi_info=$(ls -idn "$1" 2>/dev/null) || return 1
    # shellcheck disable=SC2086
    set -- $fi_info
    is_number "${1:-}" || return 1
    echo "$1"
}

make_run_dir() {
    [ ! -L "$QK_RUN" ] || die "$QK_RUN must not be a symbolic link"
    if [ ! -e "$QK_RUN" ]; then
        (umask 077 && mkdir -p "$QK_RUN") || die "cannot create $QK_RUN"
    fi
    [ ! -L "$QK_RUN" ] && [ -d "$QK_RUN" ] || die "$QK_RUN is not a directory"
    dir_owned_by_me "$QK_RUN" || die "$QK_RUN is not owned by the current user"
    [ -w "$QK_RUN" ] || die "$QK_RUN is not writable"
}

resolve_flock() {
    [ "${QK_DISABLE_FLOCK:-0}" != 1 ] || return 1
    (PATH=/sbin:/usr/sbin:/bin:/usr/bin:/opt/bin; command -v flock) 2>/dev/null
}

restore_signal_traps() {
    if [ "$LOCK_HELD" = 1 ]; then
        trap 'exit 1' HUP INT TERM
    else
        trap - HUP INT TERM
    fi
}

unlock() {
    rm -f "$LOCK.pid.$$"
    [ "$LOCK_HELD" = 1 ] || return 0
    if [ "$(cat "$LOCK.d/pid" 2>/dev/null)" = "$$" ]; then
        rel_dir=$LOCK.rel.$$
        rm -rf "$rel_dir"
        if mv "$LOCK.d" "$rel_dir" 2>/dev/null; then
            rm -rf "$rel_dir"
        else
            rm -rf "$LOCK.d"
        fi
    fi
    LOCK_HELD=0
}

# claim_stale_pid_file <lock_dir> <pid_tmp> <expected_inode> <dead|empty>
# Serializes stale-lock takeover using atomic link(2) EEXIST per-inode claim slots and
# atomic rename of pid, avoiding any rm -rf on a shared lock directory path.
claim_stale_pid_file() {
    csp_dir=$1
    csp_tmp=$2
    csp_ino=$3
    csp_mode=$4
    csp_k=0
    while [ "$csp_k" -lt 64 ]; do
        csp_slot=$csp_dir/claim.$csp_ino.$csp_k
        if ln "$csp_tmp" "$csp_slot" 2>/dev/null; then
            csp_cur_ino=$(file_inode "$csp_dir/pid") || return 1
            [ "$csp_cur_ino" = "$csp_ino" ] || return 1
            csp_cur_owner=$(cat "$csp_dir/pid" 2>/dev/null)
            if [ "$csp_mode" = dead ]; then
                is_number "$csp_cur_owner" && [ "$csp_cur_owner" -ge 1 ] &&
                    ! kill -0 "$csp_cur_owner" 2>/dev/null || return 1
            else
                if is_number "$csp_cur_owner" && [ "$csp_cur_owner" -ge 1 ]; then
                    return 1
                fi
            fi
            csp_next=$csp_dir/pid.next.$$
            rm -f "$csp_next"
            if ln "$csp_tmp" "$csp_next" 2>/dev/null && mv -f "$csp_next" "$csp_dir/pid"; then
                return 0
            fi
            rm -f "$csp_next"
            return 1
        fi
        [ -f "$csp_slot" ] || return 1
        csp_claimer=$(cat "$csp_slot" 2>/dev/null)
        if is_number "$csp_claimer" && [ "$csp_claimer" -ge 1 ] &&
            ! kill -0 "$csp_claimer" 2>/dev/null; then
            csp_k=$((csp_k + 1))
            continue
        fi
        return 1
    done
    return 1
}

# Serializes every command that changes something. Background processes must close
# descriptor 9, or they would keep holding the lock.
lock() {
    lock_within 60 || die "another command is still running"
}

# lock_within <tries, one second apart>
lock_within() {
    make_run_dir
    lock_tries=0
    if flock_bin=$(resolve_flock); then
        exec 9>"$LOCK" || die "cannot open $LOCK"
        until "$flock_bin" -n 9; do
            lock_tries=$((lock_tries + 1))
            [ "$lock_tries" -lt "$1" ] || return 1
            sleep 1
        done
        return 0
    fi
    lock_tmp=$LOCK.pid.$$
    rm -f "$lock_tmp"
    printf '%s\n' "$$" >"$lock_tmp" || die "cannot write lock pid temp file $lock_tmp"
    trap unlock EXIT
    trap 'exit 1' HUP INT TERM
    empty_pid_tries=0
    while :; do
        if mkdir "$LOCK.d" 2>/dev/null; then
            if ln "$lock_tmp" "$LOCK.d/pid" 2>/dev/null; then
                rm -f "$lock_tmp"
                LOCK_HELD=1
                return 0
            fi
        fi
        if [ ! -e "$LOCK.d" ]; then
            continue
        fi
        [ -d "$LOCK.d" ] || {
            rm -f "$lock_tmp"
            die "cannot create lock $LOCK.d"
        }
        lock_owner=$(cat "$LOCK.d/pid" 2>/dev/null)
        lock_tries=$((lock_tries + 1))
        if is_number "$lock_owner" && [ "$lock_owner" -ge 1 ]; then
            empty_pid_tries=0
            if ! kill -0 "$lock_owner" 2>/dev/null; then
                lock_ino=$(file_inode "$LOCK.d/pid") || lock_ino=
                if [ -n "$lock_ino" ] &&
                    claim_stale_pid_file "$LOCK.d" "$lock_tmp" "$lock_ino" dead; then
                    rm -f "$lock_tmp"
                    LOCK_HELD=1
                    return 0
                fi
            fi
        else
            # Reclaim an empty/malformed PID only after three consecutive 1-second checks,
            # so a brand-new holder linking its PID is never preempted.
            empty_pid_tries=$((empty_pid_tries + 1))
            if [ "$empty_pid_tries" -ge 3 ]; then
                lock_owner=$(cat "$LOCK.d/pid" 2>/dev/null)
                if ! is_number "$lock_owner" || [ "$lock_owner" -lt 1 ]; then
                    if [ ! -e "$LOCK.d/pid" ]; then
                        if ln "$lock_tmp" "$LOCK.d/pid" 2>/dev/null; then
                            rm -f "$lock_tmp"
                            LOCK_HELD=1
                            return 0
                        fi
                    else
                        lock_ino=$(file_inode "$LOCK.d/pid") || lock_ino=
                        if [ -n "$lock_ino" ] &&
                            claim_stale_pid_file "$LOCK.d" "$lock_tmp" "$lock_ino" empty; then
                            rm -f "$lock_tmp"
                            LOCK_HELD=1
                            return 0
                        fi
                    fi
                fi
                empty_pid_tries=0
            fi
        fi
        if [ "$lock_tries" -ge "$1" ]; then
            rm -f "$lock_tmp"
            return 1
        fi
        sleep 1
    done
}

# ----- Firewall -----

# Old iptables releases have no -w option.
IPT_WAIT=
detect_iptables() {
    command -v iptables >/dev/null 2>&1 || die "iptables was not found"
    command -v ipset >/dev/null 2>&1 || die "ipset was not found"
    if iptables -w -t nat -S PREROUTING >/dev/null 2>&1; then
        IPT_WAIT=-w
    fi
}

ipt() {
    # shellcheck disable=SC2086
    iptables $IPT_WAIT "$@"
}

# Broadcom's flow cache forwards known flows without asking netfilter again. Flushing it
# makes them pass the new rules; conntrack entries stay.
flush_flow_cache() {
    for fc_tool in /bin/fc /sbin/fc /usr/bin/fc /usr/sbin/fc \
        /bin/fcctl /sbin/fcctl /usr/bin/fcctl /usr/sbin/fcctl; do
        if [ -x "$fc_tool" ]; then
            "$fc_tool" flush >/dev/null 2>&1
            return 0
        fi
    done
}

set_exists() {
    ipset list -n "$1" >/dev/null 2>&1
}

set_size() {
    ipset save "$1" 2>/dev/null | grep -c '^add '
}

is_alive() {
    ipset test "$SET_ALIVE" 1.0.0.1 >/dev/null 2>&1 &&
        ipset test "$SET_ALIVE" 129.0.0.1 >/dev/null 2>&1
}

# Prints canonical, deduplicated IPv4 CIDR entries (a.b.c.d/prefix, host bits cleared,
# bare IP normalized to /32) with comments and IPv6 entries removed. Fails if any other
# line is not a valid IPv4 address or /1..32 network.
read_networks() {
    awk '
        BEGIN { split("128 64 32 16 8 4 2", bit_step, " ") }
        { sub(/#.*/, ""); gsub(/[ \t\r]/, "") }
        $0 == "" || /^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(\/[0-9]+)?$/ { next }
        {
            count = split($0, parts, "/")
            octets = split(parts[1], octet, ".")
            good = count <= 2 && octets == 4
            for (i = 1; i <= octets; i++)
                good = good && octet[i] ~ /^[0-9]+$/ && octet[i] + 0 <= 255
            prefix = 32
            # A /0 would send everything past the rules.
            if (count == 2) {
                good = good && parts[2] ~ /^[0-9]+$/ && parts[2] + 0 >= 1 && parts[2] + 0 <= 32
                prefix = parts[2] + 0
            }
            if (!good) { bad = NR; exit 1 }
            rem = prefix
            for (i = 1; i <= 4; i++) {
                v = octet[i] + 0
                if (rem >= 8) {
                    masked[i] = v
                    rem -= 8
                } else if (rem <= 0) {
                    masked[i] = 0
                } else {
                    step = bit_step[rem]
                    masked[i] = int(v / step) * step
                    rem = 0
                }
            }
            key = masked[1] "." masked[2] "." masked[3] "." masked[4] "/" prefix
            if (!(key in seen)) {
                seen[key] = 1
                print key
            }
        }
        END { if (bad) { print "line " bad " is not a network" > "/dev/stderr"; exit 1 } }
    ' "$1"
}

# Prints canonical, deduplicated strict IPv4 sources from QK_STRICT_SRC (first-seen order).
normalize_strict_sources() {
    [ -n "$QK_STRICT_SRC" ] || return 0
    # shellcheck disable=SC2086
    printf '%s\n' $QK_STRICT_SRC | read_networks -
}

# Counts canonical networks directly through a pipe without relying on an intermediate
# /tmp file, capturing read_networks'\'' exit status cleanly in POSIX sh.
count_networks() {
    count_rc_file=$QK_RUN/count-net.$$.rc
    rm -f "$count_rc_file"
    count_val=$(
        (
            rc=0
            read_networks "$1" || rc=$?
            printf '%d\n' "$rc" >"$count_rc_file"
        ) | wc -l
    ) || {
        rm -f "$count_rc_file"
        return 1
    }
    count_rc=$(cat "$count_rc_file" 2>/dev/null)
    rm -f "$count_rc_file"
    [ "$count_rc" = 0 ] || return 1
    echo $((count_val))
}

stream_fingerprint() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum | awk '{ print $1 }'
    elif command -v shasum >/dev/null 2>&1; then
        shasum -a 256 | awk '{ print $1 }'
    else
        cksum | awk '{ print $1 ":" $2 }'
    fi
}

# Prints a deterministic fingerprint of the canonical sorted IPv4 CIDR set in <file>.
cn_fingerprint() {
    [ -r "$1" ] || return 1
    cf_rc_file=$QK_RUN/cn-fp.$$.rc
    rm -f "$cf_rc_file"
    cf_val=$(
        (
            rc=0
            read_networks "$1" || rc=$?
            printf '%d\n' "$rc" >"$cf_rc_file"
        ) | LC_ALL=C sort | stream_fingerprint
    ) || {
        rm -f "$cf_rc_file"
        return 1
    }
    cf_rc=$(cat "$cf_rc_file" 2>/dev/null)
    rm -f "$cf_rc_file"
    [ "$cf_rc" = 0 ] && [ -n "$cf_val" ] || return 1
    echo "$cf_val"
}

# replace_set <name> <file with canonical networks> <expected count> [snapshot_name]
# Swaps in a complete new set, or changes nothing.
# Returns 0 on success; 1 on pre-swap failure; 2 if snapshot rename failed and rollback
# succeeded; 3 if snapshot rename AND rollback both failed (leaving <name>_new intact).
replace_set() {
    rs_name=$1
    rs_file=$2
    rs_expected=$3
    rs_snapshot=${4:-}

    is_number "$rs_expected" && [ "$rs_expected" -ge 1 ] || return 1
    ipset destroy "${rs_name}_new" 2>/dev/null
    if ! {
        printf 'create %s_new hash:net family inet hashsize 1024 maxelem 262144\n' "$rs_name" &&
            sed "s/^/add ${rs_name}_new /" "$rs_file"
    } >"$rs_file.restore"; then
        rm -f "$rs_file.restore"
        return 1
    fi
    rs_lines=$(wc -l <"$rs_file.restore" 2>/dev/null) || rs_lines=0
    if ! is_number "$rs_lines" || [ "$rs_lines" -ne $((rs_expected + 1)) ]; then
        rm -f "$rs_file.restore"
        return 1
    fi
    if ! ipset -exist restore <"$rs_file.restore"; then
        ipset destroy "${rs_name}_new" 2>/dev/null
        rm -f "$rs_file.restore"
        return 1
    fi
    rm -f "$rs_file.restore"
    rs_loaded=$(set_size "${rs_name}_new")
    if ! is_number "$rs_loaded" || [ "$rs_loaded" -ne "$rs_expected" ]; then
        ipset destroy "${rs_name}_new" 2>/dev/null
        return 1
    fi
    if ! ipset -exist create "$rs_name" hash:net family inet hashsize 1024 maxelem 262144 ||
        ! ipset swap "${rs_name}_new" "$rs_name"; then
        ipset destroy "${rs_name}_new" 2>/dev/null
        return 1
    fi
    if [ -n "$rs_snapshot" ]; then
        ipset destroy "$rs_snapshot" 2>/dev/null
        if ! ipset rename "${rs_name}_new" "$rs_snapshot"; then
            if ipset swap "${rs_name}_new" "$rs_name"; then
                flush_flow_cache
                ipset destroy "${rs_name}_new" 2>/dev/null
                return 2
            fi
            # Swap-back failed too: keep <name>_new as the only remaining copy of old set.
            return 3
        fi
        return 0
    fi
    ipset destroy "${rs_name}_new" 2>/dev/null
    return 0
}

# load_domestic_set [required|strict-apply|reload-staged]
# Sets LOAD_DOMESTIC_RC to 0, 1, 2, or 3 when mode is reload-staged.
load_domestic_set() {
    LOAD_DOMESTIC_RC=0
    cn_list=$QK_RUN/domestic.$$
    cn_problem=
    cn_mode=${1:-}
    cn_snapshot=
    [ "$cn_mode" != reload-staged ] || cn_snapshot=$SET_CN_OLD

    if [ ! -r "$QK_CN_FILE" ]; then
        cn_problem="$QK_CN_FILE is missing"
    elif ! read_networks "$QK_CN_FILE" >"$cn_list"; then
        cn_problem="$QK_CN_FILE is invalid"
    elif ! cn_expected=$(count_networks "$QK_CN_FILE"); then
        cn_problem="$QK_CN_FILE could not be counted"
    else
        cn_new=$(wc -l <"$cn_list" 2>/dev/null) || cn_new=0
        cn_old=0
        ! set_exists "$SET_CN" || cn_old=$(set_size "$SET_CN")
        if ! is_number "$cn_new" || [ "$cn_new" -ne "$cn_expected" ]; then
            cn_problem="$QK_CN_FILE staging file was truncated ($cn_new of $cn_expected networks)"
        elif [ "$cn_new" -lt 1 ]; then
            cn_problem="$QK_CN_FILE has no IPv4 networks"
        elif [ "$cn_old" -ge 100 ] && [ "$cn_new" -lt $((cn_old / 2)) ]; then
            cn_problem="$QK_CN_FILE shrank from $cn_old to $cn_new networks"
        else
            replace_set "$SET_CN" "$cn_list" "$cn_expected" "$cn_snapshot"
            LOAD_DOMESTIC_RC=$?
            if [ "$LOAD_DOMESTIC_RC" -ne 0 ]; then
                cn_problem="$QK_CN_FILE could not be loaded"
            fi
        fi
    fi
    rm -f "$cn_list"
    [ -n "$cn_problem" ] || return 0
    case $cn_mode in
        reload-staged | reload-retry-helper)
            LOAD_DOMESTIC_ERR=$cn_problem
            return 1
            ;;
        required) die "$cn_problem; client rules were not reloaded" ;;
        strict-apply) die "$cn_problem; interception was not changed and $STRICT_CHAIN remains in place" ;;
    esac
    set_exists "$SET_CN" || die "$cn_problem"
    say "warning: $cn_problem; keeping the $(set_size "$SET_CN") networks in use" >&2
}

own_addresses() {
    oa_raw=$(ip -4 -o addr show "$@" 2>/dev/null) || return 1
    printf '%s\n' "$oa_raw" |
        awk '{ for (i = 1; i < NF; i++) if ($i == "inet") { sub(/\/.*/, "", $(i + 1)); print $(i + 1) } }'
}

# Print valid individual relay IPv4 addresses, returning failure if any entry is invalid.
# Strict recovery can use the valid entries even when the full configuration is rejected.
read_relay_ips() {
    printf '%s\n' "$QK_RELAY_IPS" | awk '
        {
            for (i = 1; i <= NF; i++) {
                good = split($i, octet, ".") == 4
                for (j = 1; j <= 4; j++)
                    good = good && octet[j] ~ /^[0-9]+$/ && octet[j] <= 255
                if (good) printf "%d.%d.%d.%d\n", octet[1], octet[2], octet[3], octet[4]
                else bad = 1
            }
        }
        END { exit bad }
    '
}

lan_networks() {
    ln_raw=$(ip -4 -o addr show dev "$QK_LAN_IF" 2>/dev/null) || return 1
    printf '%s\n' "$ln_raw" |
        awk '{ for (i = 1; i < NF; i++) if ($i == "inet" && $(i + 1) !~ /\/0+$/) print $(i + 1) }'
}

# load_bypass_set <validated relay addresses> [fallback]
load_bypass_set() {
    bypass_list=$QK_RUN/bypass.$$
    rm -f "$bypass_list" "$bypass_list.raw"
    # Collect interface addresses first so any `ip` failure aborts immediately instead of
    # being masked by a downstream pipe, then verify the raw file byte length before parsing.
    bypass_lan=$(lan_networks) || return 1
    bypass_own=$(own_addresses) || return 1
    bypass_raw_content=$(
        # shellcheck disable=SC2086
        printf '%s\n' $RESERVED_NETS $1
        [ -z "$bypass_lan" ] || printf '%s\n' "$bypass_lan"
        [ -z "$bypass_own" ] || printf '%s\n' "$bypass_own"
        if [ "${2:-}" != fallback ] && [ -n "$QK_BYPASS_NETS" ]; then
            # shellcheck disable=SC2086
            printf '%s\n' $QK_BYPASS_NETS
        fi
    ) || return 1
    bypass_raw_expected=$(($(printf '%s\n' "$bypass_raw_content" | wc -c)))
    if ! printf '%s\n' "$bypass_raw_content" >"$bypass_list.raw"; then
        rm -f "$bypass_list" "$bypass_list.raw"
        return 1
    fi
    bypass_raw_written=$(($(wc -c <"$bypass_list.raw" 2>/dev/null || echo 0)))
    if [ "$bypass_raw_written" -ne "$bypass_raw_expected" ]; then
        rm -f "$bypass_list" "$bypass_list.raw"
        return 1
    fi
    if read_networks "$bypass_list.raw" >"$bypass_list" &&
        bypass_expected=$(count_networks "$bypass_list.raw") &&
        bypass_lines=$(($(wc -l <"$bypass_list" 2>/dev/null || echo 0))) &&
        [ "$bypass_lines" -eq "$bypass_expected" ] &&
        replace_set "$SET_BYPASS" "$bypass_list" "$bypass_expected"; then
        rm -f "$bypass_list" "$bypass_list.raw"
        return 0
    fi
    rm -f "$bypass_list" "$bypass_list.raw"
    return 1
}

# delete_chain <table> <chain>: also deletes the jumps to it.
delete_chain() {
    ipt -t "$1" -S 2>/dev/null | sed -n "s/^-A \(.* -j $2\) *$/\1/p" |
        while read -r rule; do
            # shellcheck disable=SC2086
            ipt -t "$1" -D $rule
        done
    ipt -t "$1" -F "$2" 2>/dev/null
    ipt -t "$1" -X "$2" 2>/dev/null
}

# Deletes the interception, including leftovers of other settings.
remove_rules() {
    for table in $TABLES; do
        for chain in $CHAINS; do
            delete_chain "$table" "$chain"
        done
    done
    if command -v ip >/dev/null 2>&1; then
        while ip rule del fwmark "$QK_TPROXY_MARK/$QK_TPROXY_MARK" lookup "$QK_TPROXY_TABLE" \
            2>/dev/null; do :; done
        if [ "$QK_MODE" = tproxy ]; then
            ip route flush table "$QK_TPROXY_TABLE" 2>/dev/null
        fi
    fi
    return 0
}

# new_chain <table> <chain>: creates a chain that does nothing without a heartbeat.
new_chain() {
    ipt -t "$1" -N "$2" &&
        ipt -t "$1" -A "$2" -m set ! --match-set "$SET_ALIVE" dst -j RETURN
}

# bypass <table> <chain>: leaves local, relay, and domestic destinations alone.
bypass() {
    ipt -t "$1" -A "$2" -m set --match-set "$SET_BYPASS" dst -j RETURN &&
        ipt -t "$1" -A "$2" -m set --match-set "$SET_CN" dst -j RETURN
}

# intercept_tcp <table> <chain> <target and its options>
intercept_tcp() {
    tcp_table=$1
    tcp_chain=$2
    shift 2
    if [ -n "$QK_TCP_DPORTS" ]; then
        ipt -t "$tcp_table" -A "$tcp_chain" -p tcp -m multiport --dports "$QK_TCP_DPORTS" -j "$@"
    else
        ipt -t "$tcp_table" -A "$tcp_chain" -p tcp -j "$@"
    fi
}

add_dns_rules() {
    new_chain nat QIANKUI_DNS || return 1
    # Devices usually ask the router itself, whose address is in the bypass set.
    dns_own=$(own_addresses dev "$QK_LAN_IF") || return 1
    for address in $dns_own; do
        for protocol in udp tcp; do
            ipt -t nat -A QIANKUI_DNS -d "$address" -p "$protocol" --dport 53 \
                -j REDIRECT --to-ports "$QK_DNS_PORT" || return 1
        done
    done
    ipt -t nat -A QIANKUI_DNS -m set --match-set "$SET_BYPASS" dst -j RETURN || return 1
    for protocol in udp tcp; do
        ipt -t nat -A QIANKUI_DNS -p "$protocol" --dport 53 \
            -j REDIRECT --to-ports "$QK_DNS_PORT" || return 1
    done
}

add_tcp_rules() {
    if [ "$QK_MODE" = redirect ]; then
        new_chain nat QIANKUI_TCP && bypass nat QIANKUI_TCP &&
            intercept_tcp nat QIANKUI_TCP REDIRECT --to-ports "$QK_TCP_PORT"
        return
    fi
    ipt -t mangle -N QIANKUI_TCP || return 1
    # Packets of intercepted connections belong to a local socket. They keep reaching it
    # while the switch is off for a moment, as they do in redirect mode.
    ipt -t mangle -A QIANKUI_TCP -p tcp -m socket --transparent \
        -j MARK --set-xmark "$QK_TPROXY_MARK/$QK_TPROXY_MARK" 2>/dev/null &&
        ipt -t mangle -A QIANKUI_TCP -m mark --mark "$QK_TPROXY_MARK/$QK_TPROXY_MARK" -j RETURN ||
        say "warning: no socket match; intercepted connections break when the switch goes off" >&2
    ipt -t mangle -A QIANKUI_TCP -m set ! --match-set "$SET_ALIVE" dst -j RETURN || return 1
    # A connection that left directly while the switch was off has a translated source.
    # Its other end knows nothing of the client, so taking it over now would reset it.
    ipt -t mangle -A QIANKUI_TCP -m conntrack --ctstate SNAT -j RETURN 2>/dev/null ||
        say "warning: no conntrack match; direct connections break when the switch goes on" >&2
    bypass mangle QIANKUI_TCP &&
        # The mangle table comes first, so leave DNS to QIANKUI_DNS.
        ipt -t mangle -A QIANKUI_TCP -p tcp --dport 53 -j RETURN &&
        intercept_tcp mangle QIANKUI_TCP TPROXY --on-port "$QK_TCP_PORT" \
            --tproxy-mark "$QK_TPROXY_MARK/$QK_TPROXY_MARK" &&
        ip route replace local 0.0.0.0/0 dev lo table "$QK_TPROXY_TABLE" &&
        ip rule add fwmark "$QK_TPROXY_MARK/$QK_TPROXY_MARK" lookup "$QK_TPROXY_TABLE"
}

# Applications fall back from QUIC to TCP at once when it is rejected.
add_udp_rules() {
    new_chain filter QIANKUI_UDP && bypass filter QIANKUI_UDP &&
        ipt -t filter -A QIANKUI_UDP -p udp --dport 443 \
            -j REJECT --reject-with icmp-port-unreachable
}

# Devices that must only ever appear in one region get no direct connection to foreign
# addresses. Intercepted traffic goes to a local socket and never passes FORWARD, so whatever
# arrives here would leave directly. That must not depend on the heartbeat, which only says
# that the client runs and not that the interception is in place. The new chain takes effect
# before the old one goes away, so there is no moment in which they could slip through.
apply_strict_rules() {
    if [ -z "$QK_STRICT_SRC" ]; then
        remove_strict_rules
        return 0
    fi
    strict_new=${STRICT_CHAIN}_NEW
    strict_old=${STRICT_CHAIN}_TMP
    # An interrupted apply may leave a temporary chain hooked. Keep the first
    # hooked replacement in place while preparing the next one.
    strict_hooks=$(ipt -t filter -S FORWARD) || return 1
    strict_active=$(printf '%s\n' "$strict_hooks" |
        sed -n "s/^-A FORWARD .* -j \(${STRICT_CHAIN}_NEW\|${STRICT_CHAIN}_TMP\) *$/\1/p" |
        head -n 1)
    if [ "$strict_active" = "$strict_new" ]; then
        strict_new=${STRICT_CHAIN}_TMP
        strict_old=${STRICT_CHAIN}_NEW
    fi
    delete_chain filter "$strict_new"
    if fill_strict_chain "$strict_new" &&
        ipt -t filter -I FORWARD -i "$QK_LAN_IF" -j "$strict_new"; then
        delete_chain filter "$STRICT_CHAIN"
        delete_chain filter "$strict_old"
        ipt -t filter -E "$strict_new" "$STRICT_CHAIN"
        return
    fi
    delete_chain filter "$strict_new"
    return 1
}

remove_strict_rules() {
    for strict_chain in "$STRICT_CHAIN" "${STRICT_CHAIN}_NEW" "${STRICT_CHAIN}_TMP"; do
        delete_chain filter "$strict_chain"
    done
}

fill_strict_chain() {
    strict_sources=$(normalize_strict_sources) || return 1
    [ -n "$strict_sources" ] || return 1
    ipt -t filter -N "$1" && bypass filter "$1" || return 1
    for source in $strict_sources; do
        ipt -t filter -A "$1" -s "$source" -p tcp -j REJECT --reject-with tcp-reset &&
            ipt -t filter -A "$1" -s "$source" \
                -j REJECT --reject-with icmp-port-unreachable || return 1
    done
}

# The jumps come last, so packets only ever see complete chains.
add_jumps() {
    tcp_table=nat
    [ "$QK_MODE" = redirect ] || tcp_table=mangle
    ipt -t "$tcp_table" -I PREROUTING -i "$QK_LAN_IF" -p tcp -j QIANKUI_TCP &&
        ipt -t nat -I PREROUTING -i "$QK_LAN_IF" -p tcp --dport 53 -j QIANKUI_DNS &&
        ipt -t nat -I PREROUTING -i "$QK_LAN_IF" -p udp --dport 53 -j QIANKUI_DNS &&
        # The kernel only accepts REJECT in INPUT, FORWARD, and OUTPUT.
        ipt -t filter -I FORWARD -i "$QK_LAN_IF" -p udp --dport 443 -j QIANKUI_UDP
}

# Ensures only the sets referenced by QIANKUI_STRICT exist, without touching SET_ALIVE or
# replacing already-loaded sets of an active interception setup.
ensure_strict_sets() {
    if ! set_exists "$SET_BYPASS"; then
        valid_relay_addresses=$(read_relay_ips) || :
        load_bypass_set "$valid_relay_addresses" fallback || return 1
    fi
    set_exists "$SET_CN" ||
        ipset -exist create "$SET_CN" hash:net family inet hashsize 1024 maxelem 262144
}

# Succeeds only when FORWARD jumps on QK_LAN_IF (ahead of any non-Qiankui rule that
# could preempt it) to a strict chain that holds both bypass RETURN rules and both
# required REJECT rules for every currently configured QK_STRICT_SRC entry (with no
# missing or stale sources).
strict_guard_intact() {
    strict_hooks=$(ipt -t filter -S FORWARD 2>/dev/null) || return 1
    strict_hooked=$(printf '%s\n' "$strict_hooks" | awk -v c="$STRICT_CHAIN" -v lan="$QK_LAN_IF" '
        $1 == "-A" && $2 == "FORWARD" {
            target = ""; in_if = ""
            for (i = 3; i < NF; i++) {
                if ($i == "-i") in_if = $(i + 1)
                else if ($i == "-j") target = $(i + 1)
            }
            if (in_if == lan && (target == c || target == c "_NEW" || target == c "_TMP")) {
                print target
                exit 0
            }
            # Only Qiankui'\''s own UDP/443 or strict chains may precede the strict hook;
            # any other rule (such as a firmware LAN ACCEPT rule) could shadow it.
            if (target != "QIANKUI_UDP" && target != c && target != c "_NEW" && target != c "_TMP") {
                exit 1
            }
        }
        END { exit 1 }
    ')
    [ -n "$strict_hooked" ] || return 1
    strict_rules=$(ipt -t filter -S "$strict_hooked" 2>/dev/null) || return 1
    printf '%s\n' "$strict_rules" | awk \
        -v c="$strict_hooked" \
        -v bypass="$SET_BYPASS" \
        -v cn="$SET_CN" \
        -v sources="$QK_STRICT_SRC" '
        function norm(addr,    parts, count, octet, octets, prefix, rem, i, v, step, masked) {
            count = split(addr, parts, "/")
            octets = split(parts[1], octet, ".")
            if (count > 2 || octets != 4) return ""
            for (i = 1; i <= 4; i++) {
                if (octet[i] !~ /^[0-9]+$/ || octet[i] + 0 > 255) return ""
            }
            prefix = 32
            if (count == 2) {
                if (parts[2] !~ /^[0-9]+$/ || parts[2] + 0 < 1 || parts[2] + 0 > 32) return ""
                prefix = parts[2] + 0
            }
            rem = prefix
            for (i = 1; i <= 4; i++) {
                v = octet[i] + 0
                if (rem >= 8) {
                    masked[i] = v
                    rem -= 8
                } else if (rem <= 0) {
                    masked[i] = 0
                } else {
                    step = bit_step[rem]
                    masked[i] = int(v / step) * step
                    rem = 0
                }
            }
            return masked[1] "." masked[2] "." masked[3] "." masked[4] "/" prefix
        }
        BEGIN {
            split("128 64 32 16 8 4 2", bit_step, " ")
            n = split(sources, raw, /[[:space:]]+/)
            want_count = 0
            for (i = 1; i <= n; i++) {
                if (raw[i] != "") {
                    key = norm(raw[i])
                    if (key == "") exit 1
                    if (!(key in want)) {
                        want[key] = 1
                        want_count++
                    }
                }
            }
            if (want_count == 0) exit 1
        }
        $1 == "-A" && $2 == c {
            set_name = ""; set_dir = ""; src = ""; proto = ""; target = ""; reject_with = ""
            for (i = 3; i <= NF; i++) {
                if ($i == "--match-set" && i + 2 <= NF) { set_name = $(i + 1); set_dir = $(i + 2); i += 2 }
                else if ($i == "-s" && i + 1 <= NF) { src = norm($(i + 1)); i++ }
                else if ($i == "-p" && i + 1 <= NF) { proto = $(i + 1); i++ }
                else if ($i == "-j" && i + 1 <= NF) { target = $(i + 1); i++ }
                else if ($i == "--reject-with" && i + 1 <= NF) { reject_with = $(i + 1); i++ }
            }
            if (target == "RETURN" && set_dir == "dst") {
                if (set_name == bypass) has_bypass = 1
                else if (set_name == cn) has_cn = 1
            } else if (target == "REJECT" && src != "") {
                reject_total++
                if (proto == "tcp" && reject_with == "tcp-reset") {
                    tcp_reject[src] = 1
                } else if (proto == "" && reject_with == "icmp-port-unreachable") {
                    other_reject[src] = 1
                }
            }
        }
        END {
            if (!has_bypass || !has_cn) exit 1
            if (reject_total != want_count * 2) exit 1
            for (key in want) {
                if (!(key in tcp_reject) || !(key in other_reject)) exit 1
            }
            exit 0
        }
    '
}

# Restores QIANKUI_STRICT if QK_STRICT_SRC is set and the strict guard is missing or emptied
# (for example after the firmware flushed iptables before firewall-start ran apply).
# Sets STRICT_GUARD_RESTORED=1 when it had to install the guard, 0 otherwise.
restore_strict_guard_if_missing() {
    STRICT_GUARD_RESTORED=0
    [ -n "$QK_STRICT_SRC" ] || return 0
    if strict_guard_intact; then
        return 0
    fi
    check_strict_sources
    ensure_strict_sets && apply_strict_rules || return 1
    flush_flow_cache
    STRICT_GUARD_RESTORED=1
    return 0
}

# The rules are IPv4-only: with IPv6 on the LAN, devices would silently go around them.
check_lan_ipv6() {
    [ "$QK_ALLOW_IPV6" != 1 ] || return 0
    [ -n "$(ip -6 addr show dev "$QK_LAN_IF" scope global 2>/dev/null)" ] || return 0
    if ! restore_strict_guard_if_missing; then
        die "$QK_LAN_IF has a global IPv6 address, and LAN traffic over IPv6 would bypass these" \
            "IPv4-only rules; failed to restore $STRICT_CHAIN for QK_STRICT_SRC. Disable IPv6 on" \
            "the LAN, or set QK_ALLOW_IPV6=1 in $QK_CONF to accept the bypass"
    fi
    if [ "$STRICT_GUARD_RESTORED" = 1 ]; then
        die "$QK_LAN_IF has a global IPv6 address, and LAN traffic over IPv6 would bypass these" \
            "IPv4-only rules; interception was not changed, but $STRICT_CHAIN was restored for" \
            "QK_STRICT_SRC. Disable IPv6 on the LAN, or set QK_ALLOW_IPV6=1 in $QK_CONF to" \
            "accept the bypass"
    fi
    die "$QK_LAN_IF has a global IPv6 address, and LAN traffic over IPv6 would bypass these" \
        "IPv4-only rules; nothing was changed. Disable IPv6 on the LAN, or set" \
        "QK_ALLOW_IPV6=1 in $QK_CONF to accept the bypass"
}

# Including our mark in reverse-path lookups sends the LAN source to the local route.
check_tproxy_src_valid_mark() {
    [ "$QK_MODE" = tproxy ] || return 0
    for mark_scope in all "$QK_LAN_IF"; do
        mark_sysctl=/proc/sys/net/ipv4/conf/$mark_scope/src_valid_mark
        [ -r "$mark_sysctl" ] || continue
        mark_value=$(cat "$mark_sysctl" 2>/dev/null) || continue
        [ "$mark_value" = 1 ] || continue
        if ! restore_strict_guard_if_missing; then
            die "net.ipv4.conf.$mark_scope.src_valid_mark=1 conflicts with TPROXY routing table" \
                "$QK_TPROXY_TABLE; failed to restore $STRICT_CHAIN for QK_STRICT_SRC. Use" \
                "QK_MODE=redirect or disable src_valid_mark."
        fi
        if [ "$STRICT_GUARD_RESTORED" = 1 ]; then
            die "net.ipv4.conf.$mark_scope.src_valid_mark=1 conflicts with TPROXY routing table" \
                "$QK_TPROXY_TABLE; interception was not changed, but $STRICT_CHAIN was restored" \
                "for QK_STRICT_SRC. Use QK_MODE=redirect or disable src_valid_mark."
        fi
        die "net.ipv4.conf.$mark_scope.src_valid_mark=1 conflicts with TPROXY routing table" \
            "$QK_TPROXY_TABLE; nothing was changed. Use QK_MODE=redirect or disable src_valid_mark."
    done
}

# A set keeps the timeout it was created with, and one that rules refer to cannot be
# destroyed. Swapping in an empty one works; the next heartbeat fills it.
renew_alive_set() {
    ipset destroy "${SET_ALIVE}_new" 2>/dev/null
    ipset create "${SET_ALIVE}_new" hash:net family inet timeout "$QK_ALIVE_TIMEOUT" || return 1
    if set_exists "$SET_ALIVE" && ipset swap "${SET_ALIVE}_new" "$SET_ALIVE"; then
        ipset destroy "${SET_ALIVE}_new"
        return 0
    fi
    ipset destroy "${SET_ALIVE}_new"
    return 1
}

load_sets() {
    skip_cn=${1:-0}
    relay_addresses=$(read_relay_ips) || die "QK_RELAY_IPS must contain only IPv4 addresses"
    if [ -n "$QK_STRICT_SRC" ] && [ "$skip_cn" != 1 ]; then
        load_domestic_set strict-apply
    fi
    load_bypass_set "$relay_addresses" || die "could not load the bypass set; check QK_BYPASS_NETS"
    if [ -z "$QK_STRICT_SRC" ] && [ "$skip_cn" != 1 ]; then
        load_domestic_set
    fi
    # The match has to exist before the first rule refers to it. Only a heartbeat
    # fills the set and turns interception on.
    ipset -exist create "$SET_ALIVE" hash:net family inet timeout "$QK_ALIVE_TIMEOUT" 2>/dev/null ||
        renew_alive_set ||
        die "ipset hash:net with timeouts is not supported here"
}

cmd_apply() {
    check_tproxy_src_valid_mark
    check_lan_ipv6
    check_strict_sources
    [ -n "$QK_RELAY_IPS" ] ||
        say "warning: QK_RELAY_IPS is empty; LAN devices cannot reach the relay directly" >&2
    reconcile_pending_reload watchdog
    apply_skip_cn=0
    apply_clear_stale_rejected=0
    if [ "$RELOAD_STILL_PENDING" = 1 ] && set_exists "$SET_CN"; then
        apply_skip_cn=1
        say "warning: rule reload reconciliation is pending; keeping current $SET_CN" >&2
    elif reload_rejected_check active && set_exists "$SET_CN"; then
        apply_skip_cn=1
        say "warning: client pid $REJ_PID rejected the on-disk rules (generation $REJ_GEN); keeping current $SET_CN" >&2
    elif [ -f "$RELOAD_REJECTED_FILE" ]; then
        apply_clear_stale_rejected=1
    fi
    STRICT_GUARD_RESTORED=0
    if [ -n "$QK_STRICT_SRC" ]; then
        restore_strict_guard_if_missing ||
            die "could not install the rules for QK_STRICT_SRC; interception was not changed"
    fi
    load_sets "$apply_skip_cn"
    if [ "$apply_clear_stale_rejected" = 1 ] && [ "$apply_skip_cn" = 0 ]; then
        rm -f "$RELOAD_REJECTED_FILE"
    fi
    if [ -n "$QK_STRICT_SRC" ]; then
        if [ "$STRICT_GUARD_RESTORED" != 1 ]; then
            apply_strict_rules ||
                die "could not install the rules for QK_STRICT_SRC; interception was not changed"
        fi
    else
        remove_strict_rules
    fi
    remove_rules
    if add_dns_rules && add_tcp_rules && add_udp_rules && add_jumps; then
        flush_flow_cache
        say "rules applied ($QK_MODE on $QK_LAN_IF, $(set_size "$SET_CN") domestic networks)"
        return 0
    fi
    remove_rules
    flush_flow_cache
    if [ -n "$QK_STRICT_SRC" ]; then
        die "could not install the interception rules and removed them; traffic is direct, except" \
            "that QK_STRICT_SRC cannot reach foreign addresses until apply succeeds"
    fi
    die "could not install the interception rules and removed them; traffic is direct"
}

cmd_remove() {
    reconcile_pending_reload cleanup
    rm -f "$RELOAD_REJECTED_FILE"
    remove_rules
    remove_strict_rules
    for set in "$SET_ALIVE" "$SET_CN" "$SET_BYPASS"; do
        ipset destroy "${set}_new" 2>/dev/null
        ipset destroy "${set}_old" 2>/dev/null
        ! set_exists "$set" || ipset destroy "$set" || say "warning: ipset $set is in use" >&2
    done
    flush_flow_cache
    say "rules removed"
}

# reachable_listener <tcp|udp> <port>: whether something listens on the port at an address
# that redirected IPv4 packets can reach, that is, anywhere but on loopback.
reachable_listener() {
    if command -v netstat >/dev/null 2>&1; then
        case $1 in
            tcp) netstat -lnt 2>/dev/null ;;
            udp) netstat -lnu 2>/dev/null ;;
        esac | awk -v kind="$1" -v port=":$2" '
            index($1, kind) == 1 {
                split_at = length($4) - length(port)
                if (split_at < 1 || substr($4, split_at + 1) != port) next
                host = substr($4, 1, split_at)
                gsub(/[][]/, "", host)
                sub(/^::ffff:/, "", host)
                if (host == "::" || (host ~ /^[0-9]+[.][0-9.]+$/ && host !~ /^127[.]/)) found = 1
            }
            END { exit !found }
        ' && return 0
    fi
    # Without netstat, or if it shortened a long address. The kernel prints addresses as
    # little-endian words, so the first byte of an IPv4 address comes last. State 0A is
    # LISTEN, and 07 is a UDP socket without a peer.
    listen_state=0A
    [ "$1" = tcp ] || listen_state=07
    cat "/proc/net/$1" "/proc/net/${1}6" 2>/dev/null |
        awk -v port=":$(printf '%04X' "$2")" -v state="$listen_state" '
            $4 == state && substr($2, length($2) - 4) == port {
                host = substr($2, 1, length($2) - 5)
                sub(/^0000000000000000FFFF0000/, "", host)
                if (host ~ /^0+$/ || (length(host) == 8 && host !~ /7F$/)) found = 1
            }
            END { exit !found }
        '
}

# Prints what is missing before traffic can be redirected; fails if anything is.
check_listeners() {
    listeners_ok=0
    for listener in "tcp $QK_TCP_PORT" "udp $QK_DNS_PORT" "tcp $QK_DNS_PORT"; do
        # shellcheck disable=SC2086
        if ! reachable_listener $listener; then
            echo "nothing listens on $listener beyond loopback; compare config.toml and $QK_CONF"
            listeners_ok=1
        fi
    done
    return "$listeners_ok"
}

# Runs every few seconds without the lock, so it must stay small and quick. Errors are not
# logged here, since they would repeat every few seconds; `status` shows them.
cmd_heartbeat() {
    was_alive=1
    if ! is_alive; then
        was_alive=0
        # Redirecting to a port that nobody serves would cut the LAN off.
        check_listeners >&2 || exit 1
    fi
    for half in 0.0.0.0/1 128.0.0.0/1; do
        ipset -exist add "$SET_ALIVE" "$half" timeout "$QK_ALIVE_TIMEOUT" 2>/dev/null ||
            { echo "ipset $SET_ALIVE is missing; run apply first" >&2 && exit 1; }
    done
    if [ "$was_alive" = 0 ]; then
        flush_flow_cache
        say "interception is active"
    fi
}

fail_open_now() {
    if set_exists "$SET_ALIVE"; then
        ipset flush "$SET_ALIVE"
        flush_flow_cache
    fi
}

# Conntrack sends a client that keeps its source port to the old destination, so queries
# would go on to a port that is closed now.
forget_dns_flows() {
    if command -v conntrack >/dev/null 2>&1; then
        conntrack -D -p udp --dport 53 >/dev/null 2>&1
    fi
    return 0
}

# ----- Process -----

# Whether the PID in file $1 runs a command line that contains $2.
is_running() {
    [ -r "$1" ] || return 1
    read -r running_pid <"$1" || return 1
    is_number "$running_pid" && [ -r "/proc/$running_pid/cmdline" ] || return 1
    tr '\0' ' ' <"/proc/$running_pid/cmdline" 2>/dev/null | grep -qF -- "$2"
}

daemon_running() {
    is_running "$PID_FILE" "$QK_DIR/slot-"
}

current_slot() {
    current=$(cat "$CURRENT_FILE" 2>/dev/null)
    case $current in
        a | b) echo "$current" ;;
        *) return 1 ;;
    esac
}

# Atomic, so a power loss leaves the old or the new content.
write_state() {
    echo "$2" >"$1.tmp" && mv "$1.tmp" "$1" && sync
}

# Restores <backup> onto <target> atomically without consuming <backup>, so recovery can
# be re-run idempotently after any crash and handles same-inode hard links on GNU mv.
restore_backup_idempotent() {
    rbi_backup=$1
    rbi_target=$2
    rbi_tmp=$2.restore.$$
    [ -f "$rbi_backup" ] || return 1
    if [ -f "$rbi_target" ]; then
        rbi_bi=$(file_inode "$rbi_backup") || rbi_bi=
        rbi_ti=$(file_inode "$rbi_target") || rbi_ti=
        if [ -n "$rbi_bi" ] && [ "$rbi_bi" = "$rbi_ti" ]; then
            return 0
        fi
    fi
    rm -f "$rbi_tmp"
    if ! ln -f "$rbi_backup" "$rbi_tmp" 2>/dev/null; then
        { cat "$rbi_backup" >"$rbi_tmp" && chmod 644 "$rbi_tmp" && sync; } || {
            rm -f "$rbi_tmp"
            return 1
        }
    fi
    if ! mv -f "$rbi_tmp" "$rbi_target"; then
        rm -f "$rbi_tmp"
        return 1
    fi
    sync
    return 0
}

# Recovers an interrupted paired rule commit left by update-rules.sh in <rules_dir>.
# Only reverts direct-domains.txt when the staged CIDRs file still exists (meaning the
# second mv never happened); if restore fails, preserves backup and marker and returns 1.
recover_interrupted_rules_pair() {
    rp_dir=$1
    rp_marker=$rp_dir/.qiankui-pair-commit
    rp_backup=$rp_dir/.direct-domains.txt.prev
    [ -f "$rp_marker" ] || return 0
    rp_state='' rp_dom='' rp_cid='' rp_extra=''
    read -r rp_state rp_dom rp_cid rp_extra <"$rp_marker" 2>/dev/null || true
    rp_valid=1
    case $rp_state in
        existed | absent) ;;
        *) rp_valid=0 ;;
    esac
    case $rp_dom in
        .direct-domains.txt.[0-9]*)
            case ${rp_dom#.direct-domains.txt.} in
                '' | *[!0-9]*) rp_valid=0 ;;
            esac
            ;;
        *) rp_valid=0 ;;
    esac
    case $rp_cid in
        .direct-cidrs.txt.[0-9]*)
            case ${rp_cid#.direct-cidrs.txt.} in
                '' | *[!0-9]*) rp_valid=0 ;;
            esac
            ;;
        *) rp_valid=0 ;;
    esac
    [ -z "$rp_extra" ] || rp_valid=0
    if [ "$rp_valid" != 1 ]; then
        rm -f "$rp_backup" "$rp_marker"
        say "warning: removed malformed pair-commit marker in $rp_dir" >&2
        return 0
    fi
    if [ -e "$rp_dir/$rp_cid" ]; then
        if [ "$rp_state" = existed ]; then
            if ! restore_backup_idempotent "$rp_backup" "$rp_dir/direct-domains.txt"; then
                say "warning: could not restore $rp_dir/direct-domains.txt from interrupted update" >&2
                return 1
            fi
        else
            if ! rm -f "$rp_dir/direct-domains.txt"; then
                say "warning: could not remove partial $rp_dir/direct-domains.txt from interrupted update" >&2
                return 1
            fi
            sync
        fi
        rm -f "$rp_dir/$rp_cid" "$rp_dir/$rp_dom"
        rm -f "$rp_backup" "$rp_marker"
        sync
        say "recovered interrupted rule update in $rp_dir"
    else
        rm -f "$rp_dir/$rp_dom" "$rp_backup" "$rp_marker"
        sync
        say "cleaned completed rule update marker in $rp_dir"
    fi
    return 0
}

start_daemon() {
    rm -f "$STOP_FILE"
    ! daemon_running || return 0
    slot=$(current_slot) || die "nothing is installed; run: $0 upgrade <binary>"
    recover_interrupted_rules_pair "$(dirname "$QK_CN_FILE")" || true
    # HUP is ignored only until the client installs its own handler for it.
    (
        trap '' HUP
        cd /
        exec "$QK_DIR/slot-$slot/qiankui" --config "$QK_CONFIG" \
            --status-file "$STATUS_FILE" run
    ) </dev/null >"$QK_RUN/qiankui.log" 2>&1 9>&- &
    echo $! >"$PID_FILE"
    sleep 2
    if daemon_running; then
        say "started slot $slot"
        if [ -f "$RELOAD_REJECTED_FILE" ]; then
            if ! command -v ipset >/dev/null 2>&1 || ! set_exists "$SET_CN"; then
                rm -f "$RELOAD_REJECTED_FILE"
            elif load_domestic_set reload-retry-helper; then
                flush_flow_cache
                rm -f "$RELOAD_REJECTED_FILE"
            else
                say "warning: could not resync $SET_CN after start ($LOAD_DOMESTIC_ERR); keeping $RELOAD_REJECTED_FILE" >&2
            fi
        fi
        return 0
    fi
    say "slot $slot did not start: $(tail -n 1 "$QK_RUN/qiankui.log")" >&2
    return 1
}

stop_daemon() {
    fail_open_now
    if daemon_running; then
        kill "$running_pid" 2>/dev/null
        stop_tries=0
        while daemon_running; do
            stop_tries=$((stop_tries + 1))
            [ "$stop_tries" -ne 10 ] || kill -9 "$running_pid" 2>/dev/null
            [ "$stop_tries" -lt 15 ] || die "process $running_pid does not stop"
            sleep 1
        done
        # A last heartbeat may have arrived in between.
        fail_open_now
        say "stopped"
    fi
    forget_dns_flows
    rm -f "$PID_FILE"
}

cmd_stop() {
    : >"$STOP_FILE" || say "warning: cannot write $STOP_FILE; the watchdog will undo this" >&2
    stop_daemon
}

# For cron: silent unless the process died or a timed-out rule reload finishes
# reconciling. It does not see a hung process, but that sends no heartbeat, so the LAN
# is direct.
cmd_watchdog() {
    [ -f "$RELOAD_PENDING_FILE" ] || watchdog_needed || return 0
    # Another command is at work, perhaps starting the process. Look again next time.
    lock_within 5 || return 0
    reconcile_pending_reload watchdog
    watchdog_needed || return 0
    say "the client died; starting it again (last output:" \
        "$(tail -n 1 "$QK_RUN/qiankui.log" 2>/dev/null))"
    cmd_start
}

watchdog_needed() {
    [ ! -e "$STOP_FILE" ] && current_slot >/dev/null && ! daemon_running
}

cmd_start() {
    if [ -f "$PENDING_FILE" ] && ! timer_running; then
        say "the last upgrade was never committed; returning to the previous binary"
        restore_previous
        stop_daemon
    fi
    start_daemon
}

# Read the reload fields, latest no-file acknowledgement, and rules digest from one
# atomic snapshot for the running process. No-file acknowledgements leave the generation
# unchanged; legacy snapshots without rules_digest print "-".
reload_status() {
    [ -r "$STATUS_FILE" ] || return 1
    awk -v pid="$1" '
        BEGIN { digest = "-" }
        /^\[/ { section = $0 }
        !section && $1 == "pid" && $2 == "=" { snapshot_pid = $3 }
        !section && $1 == "running" && $2 == "=" { running = $3 }
        !section && $1 == "rules_generation" && $2 == "=" { generation = $3 }
        !section && $1 == "rules_reload_attempts" && $2 == "=" { attempts = $3 }
        !section && $1 == "rules_reload_ok" && $2 == "=" { ok = $3 }
        !section && $1 == "rules_digest" && $2 == "=" {
            d = $3
            gsub(/^"|"$/, "", d)
            if (d ~ /^[0-9a-f]+$/ && length(d) == 64) digest = d
        }
        section == "[[recent_events]]" && $1 == "at_unix" && $2 == "=" { event_time = $3 }
        section == "[[recent_events]]" && $0 == "message = \"SIGHUP: no rule files to reload\"" {
            if (event_time != no_files_time) no_files_count = 0
            no_files_time = event_time
            no_files_count++
        }
        END {
            if (snapshot_pid != pid || running != "true" ||
                generation !~ /^[1-9][0-9]*$/ || attempts !~ /^[0-9]+$/ ||
                (ok != "true" && ok != "false")) exit 1
            printf "%s %s %s %.0f %d %s\n", generation, attempts, ok, no_files_time, no_files_count, digest
        }' "$STATUS_FILE"
}

supports_offline_check() {
    "$1" --help 2>/dev/null | grep -q '^[[:space:]]*check[[:space:]]'
}

extract_check_digest() {
    awk '
        /^Rules digest: [0-9a-f]+$/ && length($3) == 64 { print $3; found = 1; exit 0 }
        END { if (!found) print "-" }
    '
}

probe_disk_rules_digest() {
    if [ -n "${1:-}" ] && [ -x "$1" ] && supports_offline_check "$1"; then
        pdrd_out=$("$1" --config "$QK_CONFIG" check 2>/dev/null) || return 1
        printf '%s\n' "$pdrd_out" | extract_check_digest
        return 0
    fi
    echo "-"
    return 0
}

is_valid_digest_token() {
    [ "$1" = "-" ] && return 0
    [ "${#1}" -eq 64 ] || return 1
    case $1 in
        *[!0-9a-f]*) return 1 ;;
    esac
}

is_valid_fp_token() {
    [ -n "$1" ] || return 1
    case $1 in
        *[!0-9a-fA-F:]*) return 1 ;;
    esac
}

write_run_state() {
    printf '%s\n' "$2" >"$1.tmp" && mv -f "$1.tmp" "$1" || {
        rm -f "$1.tmp"
        return 1
    }
}

# Read-only inspection of RELOAD_REJECTED_FILE.
# Usage: reload_rejected_check active|stale
# Sets REJ_PID and REJ_GEN when the file parses cleanly.
reload_rejected_check() {
    REJ_PID=
    REJ_GEN=
    [ -f "$RELOAD_REJECTED_FILE" ] || return 1
    read -r REJ_PID REJ_GEN <"$RELOAD_REJECTED_FILE" 2>/dev/null || return 1
    is_number "$REJ_PID" && is_number "$REJ_GEN" || return 1
    if ! daemon_running || [ "$running_pid" != "$REJ_PID" ]; then
        [ "$1" = stale ]
        return
    fi
    if cur_rej_status=$(reload_status "$REJ_PID"); then
        read -r cur_rej_gen _ _ _ _ _ <<EOF
$cur_rej_status
EOF
        if [ "$cur_rej_gen" -gt "$REJ_GEN" ]; then
            [ "$1" = stale ]
            return
        fi
    fi
    [ "$1" = active ]
}

commit_reload_pending() {
    if command -v ipset >/dev/null 2>&1; then
        ipset destroy "$SET_CN_OLD" 2>/dev/null || true
    fi
    rm -f "$RELOAD_PENDING_FILE" "$RELOAD_REJECTED_FILE"
}

# rollback_reload_pending <client_pid> <generation> [latch|no-latch]
# Shielded from HUP/INT/TERM. Persists reload-rejected BEFORE swapping or removing
# recovery state so a full /tmp cannot leave an unprotected rollback for a later apply.
rollback_reload_pending() {
    rb_pid=$1
    rb_gen=$2
    rb_latch=${3:-latch}
    command -v ipset >/dev/null 2>&1 || return 1
    set_exists "$SET_CN_OLD" && set_exists "$SET_CN" || return 1
    trap '' HUP INT TERM
    if [ "$rb_latch" != no-latch ]; then
        if ! write_run_state "$RELOAD_REJECTED_FILE" "$rb_pid $rb_gen"; then
            restore_signal_traps
            say "warning: could not write $RELOAD_REJECTED_FILE; preserving $SET_CN_OLD for reconciliation" >&2
            return 1
        fi
    fi
    if ! ipset swap "$SET_CN_OLD" "$SET_CN"; then
        restore_signal_traps
        return 1
    fi
    flush_flow_cache
    ipset destroy "$SET_CN_OLD" 2>/dev/null || true
    rm -f "$RELOAD_PENDING_FILE"
    if [ "$rb_latch" = no-latch ]; then
        rm -f "$RELOAD_REJECTED_FILE"
    fi
    restore_signal_traps
    return 0
}

# Checks whether `after` confirms or rejects relative to `prev_*`.
# Prints: confirmed | confirmed-no-files | rejected | pending
classify_reload_reply() {
    cr_prev_gen=$1
    cr_prev_att=$2
    cr_prev_nf_time=$3
    cr_prev_nf_count=$4
    cr_gen=$5
    cr_att=$6
    cr_nf_time=$7
    cr_nf_count=$8

    # Generation advancement always wins (a later SIGHUP might have failed after this
    # reload already moved the client onto a newer table).
    if [ "$cr_gen" -gt "$cr_prev_gen" ]; then
        echo confirmed
        return 0
    fi
    if [ "$cr_att" -eq "$cr_prev_att" ] && [ "$cr_nf_count" -gt 0 ] &&
        { [ "$cr_nf_time" -ne "$cr_prev_nf_time" ] ||
            [ "$cr_nf_count" -gt "$cr_prev_nf_count" ]; }; then
        echo confirmed-no-files
        return 0
    fi
    if [ "$cr_att" -gt "$cr_prev_att" ]; then
        echo rejected
        return 0
    fi
    echo pending
}

# reconcile_pending_reload <reload|watchdog|cleanup>
# Sets RELOAD_STILL_PENDING=1 when a valid pending reload remains unresolved (and
# populates PEND_* baseline variables for Case 4 retry).
reconcile_pending_reload() {
    RELOAD_STILL_PENDING=0
    PEND_PID='' PEND_GEN='' PEND_ATT='' PEND_NF_TIME='' PEND_NF_COUNT=''
    PEND_PHASE='' PEND_CN_FP='' PEND_TARGET_DIGEST='' PEND_OLD_DIGEST=''
    [ -f "$RELOAD_PENDING_FILE" ] || return 0
    if [ "$1" = cleanup ]; then
        commit_reload_pending
        return 0
    fi
    pend_extra=''
    read -r PEND_PID PEND_GEN PEND_ATT PEND_NF_TIME PEND_NF_COUNT PEND_PHASE \
        PEND_CN_FP PEND_TARGET_DIGEST PEND_OLD_DIGEST pend_extra \
        <"$RELOAD_PENDING_FILE" 2>/dev/null || true
    pend_valid=1
    is_number "$PEND_PID" && is_number "$PEND_GEN" && is_number "$PEND_ATT" &&
        is_number "$PEND_NF_TIME" && is_number "$PEND_NF_COUNT" || pend_valid=0
    case $PEND_PHASE in
        need-rollback | await-reply) ;;
        *) pend_valid=0 ;;
    esac
    is_valid_fp_token "$PEND_CN_FP" && is_valid_digest_token "$PEND_TARGET_DIGEST" &&
        is_valid_digest_token "$PEND_OLD_DIGEST" && [ -z "$pend_extra" ] || pend_valid=0
    if [ "$pend_valid" != 1 ]; then
        rm -f "$RELOAD_PENDING_FILE"
        say "warning: removed malformed $RELOAD_PENDING_FILE" >&2
        return 0
    fi
    if ! command -v ipset >/dev/null 2>&1; then
        RELOAD_STILL_PENDING=1
        return 0
    fi
    # If an earlier rename AND swap-back failed, the old set may still sit in _new.
    if ! set_exists "$SET_CN_OLD"; then
        if set_exists "${SET_CN}_new"; then
            if ! ipset rename "${SET_CN}_new" "$SET_CN_OLD"; then
                say "warning: previous kernel set still resides in ${SET_CN}_new; keeping reload pending" >&2
                RELOAD_STILL_PENDING=1
                return 0
            fi
        else
            rm -f "$RELOAD_PENDING_FILE"
            say "warning: snapshot $SET_CN_OLD is missing; cleared $RELOAD_PENDING_FILE" >&2
            return 0
        fi
    fi
    if ! daemon_running; then
        commit_reload_pending
        say "reconciled pending reload after client exit; kept updated kernel set"
        return 0
    fi
    rec_slot=$(current_slot) || rec_slot=
    rec_client=
    [ -z "$rec_slot" ] || rec_client=$QK_DIR/slot-$rec_slot/qiankui
    if [ "$running_pid" != "$PEND_PID" ]; then
        new_after=$(reload_status "$running_pid") || {
            RELOAD_STILL_PENDING=1
            return 0
        }
        read -r new_gen _ _ _ _ new_digest <<EOF
$new_after
EOF
        if [ "$PEND_TARGET_DIGEST" != "-" ] && [ "$new_digest" != "-" ]; then
            if [ "$new_digest" = "$PEND_TARGET_DIGEST" ]; then
                commit_reload_pending
                say "reconciled pending reload after client restart (pid $running_pid loaded matching rules)"
                return 0
            fi
            if [ "$new_digest" = "$PEND_OLD_DIGEST" ]; then
                disk_digest=$(probe_disk_rules_digest "$rec_client") || disk_digest=
                rb_mode=latch
                [ "$disk_digest" != "$new_digest" ] || rb_mode=no-latch
                if rollback_reload_pending "$running_pid" "$new_gen" "$rb_mode"; then
                    say "reconciled pending reload after client restart (pid $running_pid loaded previous rules); restored previous kernel set"
                    return 0
                fi
                say "warning: rollback after client restart failed; preserving $SET_CN_OLD for next retry" >&2
                RELOAD_STILL_PENDING=1
                return 0
            fi
            disk_digest=$(probe_disk_rules_digest "$rec_client") || disk_digest=
            if [ "$disk_digest" = "$new_digest" ]; then
                if load_domestic_set reload-retry-helper; then
                    flush_flow_cache
                    commit_reload_pending
                    say "reconciled pending reload after client restart (pid $running_pid); resynced kernel set to current rules"
                    return 0
                fi
                say "warning: could not resync kernel set after client restart ($LOAD_DOMESTIC_ERR); keeping reload pending" >&2
                RELOAD_STILL_PENDING=1
                return 0
            fi
            say "warning: restarted client pid $running_pid loaded rules digest $new_digest matching neither pending nor on-disk rules; keeping reload pending" >&2
            RELOAD_STILL_PENDING=1
            return 0
        fi
        # Legacy client without rules_digest: verify on-disk CIDR fingerprint matches what
        # is in qiankui_cn, or resync qiankui_cn from disk before committing.
        cur_cn_fp=$(cn_fingerprint "$QK_CN_FILE") || cur_cn_fp=
        if [ -n "$cur_cn_fp" ] && [ "$cur_cn_fp" = "$PEND_CN_FP" ]; then
            commit_reload_pending
            say "reconciled pending reload after client restart; kept updated kernel set"
            return 0
        fi
        if load_domestic_set reload-retry-helper; then
            flush_flow_cache
            commit_reload_pending
            say "reconciled pending reload after client restart; resynced kernel set to on-disk rules"
            return 0
        fi
        say "warning: could not resync kernel set after client restart ($LOAD_DOMESTIC_ERR); keeping reload pending" >&2
        RELOAD_STILL_PENDING=1
        return 0
    fi

    # Same live PID. If SIGHUP was never delivered (rename+swap-back failed or kill -HUP
    # failed), roll back directly instead of waiting indefinitely for a reply.
    if [ "$PEND_PHASE" = need-rollback ]; then
        if rec_after=$(reload_status "$PEND_PID"); then
            read -r rec_gen _ _ _ _ rec_digest <<EOF
$rec_after
EOF
            if [ "$rec_gen" -gt "$PEND_GEN" ] &&
                { [ "$PEND_TARGET_DIGEST" = "-" ] || [ "$rec_digest" = "$PEND_TARGET_DIGEST" ]; }; then
                commit_reload_pending
                say "reconciled pending reload (rules generation $rec_gen)"
                return 0
            fi
        fi
        if rollback_reload_pending "$PEND_PID" "$PEND_GEN"; then
            say "reconciled undelivered rule reload; restored previous kernel set"
        else
            say "warning: undelivered reload rollback failed; preserving $SET_CN_OLD for next retry" >&2
            RELOAD_STILL_PENDING=1
        fi
        return 0
    fi

    rec_after=$(reload_status "$PEND_PID") || {
        RELOAD_STILL_PENDING=1
        return 0
    }
    read -r rec_gen rec_att _ rec_nf_time rec_nf_count rec_digest <<EOF
$rec_after
EOF
    rec_state=$(classify_reload_reply \
        "$PEND_GEN" "$PEND_ATT" "$PEND_NF_TIME" "$PEND_NF_COUNT" \
        "$rec_gen" "$rec_att" "$rec_nf_time" "$rec_nf_count")
    case $rec_state in
        confirmed)
            if [ "$PEND_TARGET_DIGEST" != "-" ] && [ "$rec_digest" != "-" ] &&
                [ "$rec_digest" != "$PEND_TARGET_DIGEST" ]; then
                if [ "$rec_digest" = "$PEND_OLD_DIGEST" ]; then
                    if rollback_reload_pending "$PEND_PID" "$rec_gen"; then
                        say "reconciled late rule reload that kept previous rules; restored previous kernel set"
                    else
                        say "warning: late reload rollback failed; preserving $SET_CN_OLD for next retry" >&2
                        RELOAD_STILL_PENDING=1
                    fi
                    return 0
                fi
                disk_digest=$(probe_disk_rules_digest "$rec_client") || disk_digest=
                if [ "$disk_digest" = "$rec_digest" ] && load_domestic_set reload-retry-helper; then
                    flush_flow_cache
                    commit_reload_pending
                    say "reconciled late rule reload (resynced kernel set to rules generation $rec_gen)"
                    return 0
                fi
                say "warning: client rules generation $rec_gen loaded digest $rec_digest instead of pending $PEND_TARGET_DIGEST; keeping reload pending" >&2
                RELOAD_STILL_PENDING=1
                return 0
            fi
            commit_reload_pending
            say "reconciled late rule reload (rules generation $rec_gen)"
            ;;
        confirmed-no-files)
            commit_reload_pending
            say "reconciled late rule reload; client has no rule files to reload"
            ;;
        rejected)
            if rollback_reload_pending "$PEND_PID" "$rec_gen"; then
                say "reconciled late rule reload rejection; restored previous kernel set"
            else
                say "warning: late reload rollback failed; preserving $SET_CN_OLD for next retry" >&2
                RELOAD_STILL_PENDING=1
            fi
            ;;
        pending)
            RELOAD_STILL_PENDING=1
            ;;
    esac
    return 0
}

cmd_reload() {
    recover_interrupted_rules_pair "$(dirname "$QK_CN_FILE")" ||
        die "could not recover interrupted rule update; the kernel set was left unchanged"
    reconcile_pending_reload reload
    if ! daemon_running; then
        load_domestic_set required
        flush_flow_cache
        rm -f "$RELOAD_REJECTED_FILE"
        return 0
    fi
    reload_pid=$running_pid
    slot=$(current_slot) || die "could not find the installed client for reload"
    client=$QK_DIR/slot-$slot/qiankui
    # Older binaries may not offer an offline check.
    target_digest=-
    if supports_offline_check "$client"; then
        if ! check_out=$("$client" --config "$QK_CONFIG" check 2>&1); then
            die "client pre-check failed; run \"$0 check\" for details. The kernel set was left unchanged"
        fi
        target_digest=$(printf '%s\n' "$check_out" | extract_check_digest)
    fi
    cur_cn_fp=$(cn_fingerprint "$QK_CN_FILE") ||
        die "$QK_CN_FILE is missing or invalid; client rules were not reloaded"
    was_retry=0
    if [ "$RELOAD_STILL_PENDING" = 1 ]; then
        if ! set_exists "$SET_CN_OLD"; then
            die "previous kernel snapshot is locked in ${SET_CN}_new; refusing to overwrite it"
        fi
        if [ "$PEND_PID" != "$reload_pid" ]; then
            die "previous rule reload for pid $PEND_PID could not be reconciled against running pid $reload_pid; previous kernel snapshot remains preserved"
        fi
        if [ "$PEND_PHASE" = need-rollback ]; then
            die "previous rule reload requires rollback before loading new rules; previous kernel snapshot remains preserved"
        fi
        if [ "$cur_cn_fp" != "$PEND_CN_FP" ] || [ "$target_digest" != "$PEND_TARGET_DIGEST" ]; then
            die "a previous rule reload is still pending for different rules; wait for client reconciliation before loading new rules"
        fi
        was_retry=1
        previous_generation=$PEND_GEN
        previous_attempts=$PEND_ATT
        previous_no_files_time=$PEND_NF_TIME
        previous_no_files_count=$PEND_NF_COUNT
    else
        before=$(reload_status "$reload_pid") ||
            die "the running client has no usable rule reload status at $STATUS_FILE; the kernel set was left unchanged"
        read -r previous_generation previous_attempts _ previous_no_files_time previous_no_files_count previous_digest <<EOF
$before
EOF
        # Persist need-rollback BEFORE swapping so rename+swap-back or HUP failures are
        # immediately recoverable by watchdog even if /tmp fills up afterward.
        write_run_state "$RELOAD_PENDING_FILE" \
            "$reload_pid $previous_generation $previous_attempts $previous_no_files_time $previous_no_files_count need-rollback $cur_cn_fp $target_digest $previous_digest" ||
            die "cannot write $RELOAD_PENDING_FILE; the kernel set was left unchanged"
    fi

    # Shield swap -> rename -> flush -> SIGHUP from HUP/INT/TERM so the kernel and pending
    # state cannot be torn apart before the signal is sent.
    trap '' HUP INT TERM
    if [ "$was_retry" = 0 ]; then
        if ! load_domestic_set reload-staged; then
            load_rc=$LOAD_DOMESTIC_RC
            if [ "$load_rc" -ne 3 ]; then
                rm -f "$RELOAD_PENDING_FILE"
            fi
            restore_signal_traps
            if [ "$load_rc" -eq 2 ]; then
                die "$LOAD_DOMESTIC_ERR (snapshot rename failed); the kernel set was restored"
            elif [ "$load_rc" -eq 3 ]; then
                die "$LOAD_DOMESTIC_ERR (snapshot rename and rollback both failed); old set preserved in ${SET_CN}_new"
            fi
            die "$LOAD_DOMESTIC_ERR; client rules were not reloaded"
        fi
    fi
    flush_flow_cache

    sig_state=ok
    if ! daemon_running || [ "$running_pid" != "$reload_pid" ]; then
        sig_state=gone
    elif ! kill -HUP "$reload_pid" 2>/dev/null; then
        if daemon_running && [ "$running_pid" = "$reload_pid" ]; then
            sig_state=failed-alive
        else
            sig_state=gone
        fi
    fi
    if [ "$sig_state" = ok ] && [ "$was_retry" = 0 ]; then
        write_run_state "$RELOAD_PENDING_FILE" \
            "$reload_pid $previous_generation $previous_attempts $previous_no_files_time $previous_no_files_count await-reply $cur_cn_fp $target_digest $previous_digest" ||
            say "warning: could not advance $RELOAD_PENDING_FILE to await-reply" >&2
    fi
    restore_signal_traps

    if [ "$sig_state" = gone ]; then
        if ! daemon_running; then
            commit_reload_pending
            die "client exited during reload; kept the updated kernel set so the next start loads the same list"
        fi
        reconcile_pending_reload reload
        die "client restarted during reload (pid $reload_pid -> $running_pid); reconciled against new process"
    elif [ "$sig_state" = failed-alive ]; then
        if [ "$was_retry" = 1 ]; then
            die "could not signal the running client during retry reload; $SET_CN_OLD preserved for reconciliation"
        fi
        if rollback_reload_pending "$reload_pid" "$previous_generation"; then
            die "could not signal the running client; the kernel set was restored"
        fi
        die "could not signal the running client and could not restore the kernel set; $SET_CN_OLD preserved for reconciliation"
    fi

    saw_retry_reject=0
    for delay in 0 1 1 1 1 1; do
        [ "$delay" -eq 0 ] || sleep "$delay"
        after=$(reload_status "$reload_pid") || continue
        read -r generation attempts _ no_files_time no_files_count after_digest <<EOF
$after
EOF
        reply=$(classify_reload_reply \
            "$previous_generation" "$previous_attempts" "$previous_no_files_time" "$previous_no_files_count" \
            "$generation" "$attempts" "$no_files_time" "$no_files_count")
        case $reply in
            confirmed-no-files)
                commit_reload_pending
                say "kernel set updated; client has no rule files to reload"
                return 0
                ;;
            confirmed)
                if [ "$target_digest" != "-" ] && [ "$after_digest" != "-" ] &&
                    [ "$after_digest" != "$target_digest" ]; then
                    continue
                fi
                commit_reload_pending
                say "lists reloaded (rules generation $generation)"
                return 0
                ;;
            rejected)
                if [ "$was_retry" = 1 ]; then
                    # A delayed rejection from the earlier SIGHUP may arrive before this
                    # retry is processed; wait out the 5-second window before deferring.
                    saw_retry_reject=1
                    continue
                fi
                if rollback_reload_pending "$reload_pid" "$generation"; then
                    die "client rejected the rule reload and kept its previous routing table; the kernel set was restored. See \"$0 status\""
                fi
                die "client rejected the rule reload and kernel rollback failed; $SET_CN_OLD preserved for reconciliation. See \"$0 status\""
                ;;
        esac
    done
    if [ "$saw_retry_reject" = 1 ]; then
        die "client reported a rejection during retry reload without confirming a new generation within 5 seconds; previous kernel set preserved for reconciliation. See \"$0 status\""
    fi
    die "client did not confirm a new rules generation within 5 seconds; previous kernel set preserved for reconciliation. See \"$0 status\""
}

# ----- Upgrades -----

timer_running() {
    is_running "$TIMER_FILE" "$(basename "$SELF")"
}

# Returns to the previous slot after QK_COMMIT_SECS unless the upgrade is committed.
start_timer() {
    (
        sleeper=
        trap '[ -z "$sleeper" ] || kill "$sleeper" 2>/dev/null; exit 0' TERM
        trap '' HUP
        sleep "$QK_COMMIT_SECS" &
        sleeper=$!
        wait "$sleeper"
        exec sh "$SELF" auto-rollback "$1"
    ) </dev/null >/dev/null 2>&1 9>&- &
    echo $! >"$TIMER_FILE"
}

stop_timer() {
    if timer_running && [ "$running_pid" != $$ ]; then
        kill "$running_pid" 2>/dev/null
    fi
    rm -f "$TIMER_FILE"
}

# Selects the slot recorded by the pending upgrade. The file reads "<previous> <token>".
restore_previous() {
    read -r previous _ <"$PENDING_FILE" || die "$PENDING_FILE is unreadable"
    write_state "$CURRENT_FILE" "$previous" && rm -f "$PENDING_FILE" ||
        die "cannot write to $QK_DIR"
}

cmd_upgrade() {
    new_binary=${1:-}
    [ -f "$new_binary" ] || die "usage: $0 upgrade <new-bin>"
    [ ! -f "$PENDING_FILE" ] || die "an upgrade is pending; run commit or rollback first"
    previous=$(current_slot) || previous=
    target=a
    [ "$previous" != a ] || target=b

    # The inactive slot is replaced only by a complete, working binary.
    staged=$QK_DIR/slot-$target/qiankui.new
    mkdir -p "$QK_DIR/slot-$target" && cp "$new_binary" "$staged" && chmod 755 "$staged" || {
        rm -f "$staged"
        die "could not copy the binary; is $QK_DIR full?"
    }
    version=$("$staged" --version 2>/dev/null) || {
        rm -f "$staged"
        die "$new_binary does not run on this device"
    }
    set -- config show
    if supports_offline_check "$staged"; then
        set -- check
    fi
    if ! "$staged" --config "$QK_CONFIG" "$@" >"$QK_RUN/check.log" 2>&1; then
        rm -f "$staged"
        die "the new binary rejects $QK_CONFIG: $(cat "$QK_RUN/check.log")"
    fi
    mv "$staged" "$QK_DIR/slot-$target/qiankui" && sync || die "cannot write to $QK_DIR"

    if [ -z "$previous" ]; then
        write_state "$CURRENT_FILE" "$target" || die "cannot write to $QK_DIR"
        say "installed $version in slot $target"
        start_daemon
        return
    fi
    token=$$-$(date +%s)
    write_state "$PENDING_FILE" "$previous $token" || die "cannot write to $QK_DIR"
    # Armed first, so that nothing below can leave a broken upgrade in place.
    start_timer "$token"
    write_state "$CURRENT_FILE" "$target" || die "cannot write to $QK_DIR"
    stop_daemon
    if ! start_daemon; then
        do_rollback
        die "$version did not start; slot $previous is active again"
    fi
    say "running $version from slot $target"
    say "check that everything works, then run: $0 commit"
    say "without it, slot $previous returns in $QK_COMMIT_SECS seconds"
}

cmd_commit() {
    [ -f "$PENDING_FILE" ] || die "no upgrade is pending"
    daemon_running || die "the upgraded client is not running; run rollback instead"
    rm -f "$PENDING_FILE" && sync
    stop_timer
    say "slot $(current_slot) is permanent now"
}

do_rollback() {
    stop_timer
    if [ -f "$PENDING_FILE" ]; then
        restore_previous
    else
        case $(current_slot) in
            a) other=b ;;
            b) other=a ;;
            *) die "nothing is installed" ;;
        esac
        [ -x "$QK_DIR/slot-$other/qiankui" ] || die "there is no previous binary"
        write_state "$CURRENT_FILE" "$other" || die "cannot write to $QK_DIR"
    fi
    stop_daemon
    start_daemon || die "slot $(current_slot) did not start; traffic is direct"
    say "rolled back to slot $(current_slot)"
}

cmd_auto_rollback() {
    read -r _ pending_token 2>/dev/null <"$PENDING_FILE" || return 0
    [ "$pending_token" = "$1" ] || return 0
    say "the upgrade was not committed in time"
    if [ -e "$STOP_FILE" ]; then
        stop_timer
        restore_previous
        say "slot $(current_slot) is active again, but stays stopped"
        return
    fi
    do_rollback
}

# ----- Status -----

cmd_check() {
    slot=$(current_slot) || die "nothing is installed; run: $0 upgrade <binary>"
    "$QK_DIR/slot-$slot/qiankui" --config "$QK_CONFIG" check "$@"
}

cmd_status() {
    if is_alive; then
        echo "Interception: active"
    else
        echo "Interception: off, traffic is direct (no heartbeat)"
    fi
    if listener_problems=$(check_listeners); then
        echo "Listeners: ready"
    else
        echo "Listeners: $listener_problems"
    fi
    for chain in $CHAINS; do
        found=missing
        for table in $TABLES; do
            ! ipt -t "$table" -S 2>/dev/null | grep -q -- "-j $chain *$" || found="in $table"
        done
        echo "Chain $chain: $found"
    done
    if [ -n "$QK_STRICT_SRC" ]; then
        found=missing
        ! ipt -t filter -S FORWARD 2>/dev/null | grep -q -- "-j $STRICT_CHAIN *$" || found="in filter"
        echo "Chain $STRICT_CHAIN: $found"
    fi
    for set in "$SET_CN" "$SET_BYPASS"; do
        if set_exists "$set"; then
            echo "Set $set: $(set_size "$set") networks"
        else
            echo "Set $set: missing"
        fi
    done
    slot=$(current_slot) || slot=none
    if daemon_running; then
        echo "Process: $running_pid, slot $slot"
    else
        stopped=
        [ ! -e "$STOP_FILE" ] || stopped=", stopped on purpose"
        echo "Process: not running, slot $slot$stopped"
    fi
    if [ -f "$PENDING_FILE" ]; then
        echo "Upgrade: waiting for commit"
    fi
    if [ -f "$RELOAD_PENDING_FILE" ]; then
        echo "Reload: pending reconciliation"
    elif reload_rejected_check active; then
        echo "Reload: rejected by pid $REJ_PID (generation $REJ_GEN; keeping previous kernel set)"
    elif reload_rejected_check stale && daemon_running; then
        echo "Reload: previous rejection predates current process (run reload or apply to sync)"
    fi
    if [ "$slot" != none ] && [ -f "$STATUS_FILE" ]; then
        echo
        "$QK_DIR/slot-$slot/qiankui" --status-file "$STATUS_FILE" status
    fi
    return 0
}

usage() {
    echo "Usage: $0 <command>"
    sed -n 's/^#   /  /p' "$SELF"
}

command=${1:-}
[ $# -eq 0 ] || shift
case $command in
    apply | remove | reload)
        check_settings
        [ "$command" != apply ] || check_tcp_dports
        detect_iptables
        lock
        "cmd_$command"
        ;;
    heartbeat) cmd_heartbeat ;;
    check)
        check_settings
        check_tcp_dports
        cmd_check "$@"
        ;;
    status)
        detect_iptables
        cmd_status
        ;;
    start | commit)
        check_settings
        lock
        "cmd_$command"
        ;;
    stop)
        lock
        cmd_stop
        ;;
    watchdog)
        check_settings
        cmd_watchdog
        ;;
    restart)
        check_settings
        lock
        stop_daemon
        cmd_start
        ;;
    rollback)
        check_settings
        lock
        do_rollback
        ;;
    upgrade)
        check_settings
        lock
        cmd_upgrade "$@"
        ;;
    auto-rollback)
        lock
        cmd_auto_rollback "${1:-}"
        ;;
    help | -h | --help) usage ;;
    *)
        usage >&2
        exit 2
        ;;
esac
