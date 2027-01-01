#!/bin/sh
# Builds direct-domains.txt and direct-cidrs.txt for `qiankui` from public or local lists.
#
#   --rules-dir <dir>      Where to install the lists; default /jffs/addons/qiankui/rules
#                          (or set QK_RULES_DIR in the environment or in qiankui.conf)
#   --domains-url <url>    Download the domain list with curl or wget
#   --domains-file <path>  Read the domain list from a local file instead
#   --cidrs-url <url>      Download the IPv4 list with curl or wget
#   --cidrs-file <path>    Read the IPv4 list from a local file instead
#   --min-domains <N>      Refuse a domain list with fewer entries; default 1000
#   --min-cidrs <N>        Refuse an IPv4 list with fewer entries; default 100
#   --pid-file <path>      Send SIGHUP to the client with this PID after the update
#   --dry-run              Check and count everything, but install nothing
#   --help                 Show this help
#
# Domain lists contain dnsmasq lines (server=/example.cn/114.114.114.114) or one name per
# line, optionally with a `domain:` or `full:` prefix. IPv4 lists are an APNIC "delegated"
# file, of which the CN records are used, or contain one network per line (1.0.1.0/24).
# IPv6 networks are ignored. Any other line that is not understood rejects the whole list.
#
# At least one source is required; a list without a source is left alone. Nothing is
# installed unless every given list is complete and valid, so a failed run always leaves
# the previous files in place.
#
# In "A && B || die", die is meant to run when either command fails.
# shellcheck disable=SC2015
set -u

# Appended, since cron jobs on routers start with a very short PATH.
PATH=$PATH:/sbin:/usr/sbin:/bin:/usr/bin:/opt/bin
LC_ALL=C
export PATH LC_ALL

MAX_SOURCE_BYTES=33554432 # 32 MiB
MAX_PARSED_BYTES=8388608  # 8 MiB pre-dedup cap before sort -u
MAX_PARSED_LINES=500000   # 500k pre-dedup lines cap before sort -u
MAX_RULE_BYTES=4194304    # 4 MiB, the limit of qiankui for a rule file

say() {
    echo "update-rules: $*"
}

die() {
    say "error: $*" >&2
    exit 1
}

usage() {
    echo "Usage: $0 [options]"
    sed -n 's/^#   /  /p' "$0"
}

is_number() {
    case $1 in
        '' | *[!0-9]*) return 1 ;;
    esac
}

# ----- Options -----

# The environment beats qiankui.conf for QK_RULES_DIR, and --rules-dir beats both.
# QK_RUN follows qiankui-merlin.sh (qiankui.conf overrides the environment) so both
# scripts always share the same lock directory under the same configuration.
env_rules_dir=${QK_RULES_DIR:-}
: "${QK_DIR:=/jffs/addons/qiankui}"
: "${QK_CONF:=$QK_DIR/qiankui.conf}"
if [ -r "$QK_CONF" ]; then
    # shellcheck source=/dev/null
    . "$QK_CONF"
fi
rules_dir=${env_rules_dir:-${QK_RULES_DIR:-$QK_DIR/rules}}
run_dir=${QK_RUN:-/tmp/qiankui}

domains_url='' domains_file='' cidrs_url='' cidrs_file='' pid_file=''
min_domains=1000
min_cidrs=100
dry_run=0

while [ $# -gt 0 ]; do
    option=$1
    case $option in
        --help | -h)
            usage
            exit 0
            ;;
        --dry-run)
            dry_run=1
            shift
            continue
            ;;
        --rules-dir | --domains-url | --domains-file | --cidrs-url | --cidrs-file | \
            --min-domains | --min-cidrs | --pid-file) ;;
        *) die "unknown option $option; see --help" ;;
    esac
    [ $# -ge 2 ] && [ -n "$2" ] || die "$option needs a value"
    case $option in
        --rules-dir) rules_dir=$2 ;;
        --domains-url) domains_url=$2 ;;
        --domains-file) domains_file=$2 ;;
        --cidrs-url) cidrs_url=$2 ;;
        --cidrs-file) cidrs_file=$2 ;;
        --min-domains) min_domains=$2 ;;
        --min-cidrs) min_cidrs=$2 ;;
        --pid-file) pid_file=$2 ;;
    esac
    shift 2
done

# check_minimum <option> <value>
check_minimum() {
    case $2 in
        '' | 0* | *[!0-9]* | ????????*) die "$1 must be a whole number from 1 to 9999999" ;;
    esac
}
check_minimum --min-domains "$min_domains"
check_minimum --min-cidrs "$min_cidrs"
[ -z "$domains_url" ] || [ -z "$domains_file" ] ||
    die "use either --domains-url or --domains-file"
[ -z "$cidrs_url" ] || [ -z "$cidrs_file" ] || die "use either --cidrs-url or --cidrs-file"
[ -n "$domains_url$domains_file$cidrs_url$cidrs_file" ] ||
    die "no source given; see --help"

# ----- Locking and temporary files -----

# Downloads stay out of the rules directory, which usually is a small flash partition.
work_dir=
staged_domains_name=.direct-domains.txt.$$
staged_cidrs_name=.direct-cidrs.txt.$$
staged_domains=$rules_dir/$staged_domains_name
staged_cidrs=$rules_dir/$staged_cidrs_name
pair_backup=$rules_dir/.direct-domains.txt.prev
pair_marker=$rules_dir/.qiankui-pair-commit

update_lock=$run_dir/update-rules.lock
merlin_lock=$run_dir/lock
update_lock_held=0
merlin_lock_held=0
update_fd_open=0
merlin_fd_open=0
commit_state=idle
pair_owned=0
pair_prior_state=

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
    [ ! -L "$run_dir" ] || die "$run_dir must not be a symbolic link"
    if [ ! -e "$run_dir" ]; then
        (umask 077 && mkdir -p "$run_dir") || die "cannot create $run_dir"
    fi
    [ ! -L "$run_dir" ] && [ -d "$run_dir" ] || die "$run_dir is not a directory"
    dir_owned_by_me "$run_dir" || die "$run_dir is not owned by the current user"
    [ -w "$run_dir" ] || die "$run_dir is not writable"
}

resolve_flock() {
    [ "${QK_DISABLE_FLOCK:-0}" != 1 ] || return 1
    (PATH=/sbin:/usr/sbin:/bin:/usr/bin:/opt/bin; command -v flock) 2>/dev/null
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

# acquire_dir_lock <lock_base> <timeout_secs>
acquire_dir_lock() {
    adl_dir=$1.d
    adl_tmp=$1.pid.$$
    adl_timeout=$2
    adl_tries=0
    adl_empty=0
    rm -f "$adl_tmp"
    printf '%s\n' "$$" >"$adl_tmp" || die "cannot write lock pid temp file $adl_tmp"
    while :; do
        if mkdir "$adl_dir" 2>/dev/null; then
            if ln "$adl_tmp" "$adl_dir/pid" 2>/dev/null; then
                rm -f "$adl_tmp"
                return 0
            fi
            # Another waiter raced on our empty directory before pid was linked; retry.
        fi
        if [ ! -e "$adl_dir" ]; then
            continue
        fi
        [ -d "$adl_dir" ] || {
            rm -f "$adl_tmp"
            die "cannot create lock $adl_dir"
        }
        adl_owner=$(cat "$adl_dir/pid" 2>/dev/null)
        adl_tries=$((adl_tries + 1))
        if is_number "$adl_owner" && [ "$adl_owner" -ge 1 ]; then
            adl_empty=0
            if ! kill -0 "$adl_owner" 2>/dev/null; then
                adl_ino=$(file_inode "$adl_dir/pid") || adl_ino=
                if [ -n "$adl_ino" ] &&
                    claim_stale_pid_file "$adl_dir" "$adl_tmp" "$adl_ino" dead; then
                    rm -f "$adl_tmp"
                    return 0
                fi
            fi
        else
            adl_empty=$((adl_empty + 1))
            if [ "$adl_empty" -ge 3 ]; then
                adl_owner=$(cat "$adl_dir/pid" 2>/dev/null)
                if ! is_number "$adl_owner" || [ "$adl_owner" -lt 1 ]; then
                    if [ ! -e "$adl_dir/pid" ]; then
                        if ln "$adl_tmp" "$adl_dir/pid" 2>/dev/null; then
                            rm -f "$adl_tmp"
                            return 0
                        fi
                    else
                        adl_ino=$(file_inode "$adl_dir/pid") || adl_ino=
                        if [ -n "$adl_ino" ] &&
                            claim_stale_pid_file "$adl_dir" "$adl_tmp" "$adl_ino" empty; then
                            rm -f "$adl_tmp"
                            return 0
                        fi
                    fi
                fi
                adl_empty=0
            fi
        fi
        if [ "$adl_tries" -ge "$adl_timeout" ]; then
            rm -f "$adl_tmp"
            return 1
        fi
        sleep 1
    done
}

release_dir_lock() {
    rdl_dir=$1.d
    [ "$(cat "$rdl_dir/pid" 2>/dev/null)" = "$$" ] || return 0
    rdl_rel=$1.rel.$$
    rm -rf "$rdl_rel"
    if mv "$rdl_dir" "$rdl_rel" 2>/dev/null; then
        rm -rf "$rdl_rel"
    else
        rm -rf "$rdl_dir"
    fi
}

lock_update() {
    make_run_dir
    if flock_bin=$(resolve_flock); then
        exec 8>"$update_lock" || die "cannot open $update_lock"
        update_fd_open=1
        lu_tries=0
        until "$flock_bin" -n 8; do
            lu_tries=$((lu_tries + 1))
            [ "$lu_tries" -lt 5 ] || die "another update-rules run is already in progress"
            sleep 1
        done
        return 0
    fi
    acquire_dir_lock "$update_lock" 5 ||
        die "another update-rules run is already in progress"
    update_lock_held=1
}

lock_merlin() {
    make_run_dir
    if flock_bin=$(resolve_flock); then
        exec 9>"$merlin_lock" || die "cannot open $merlin_lock"
        merlin_fd_open=1
        lm_tries=0
        until "$flock_bin" -n 9; do
            lm_tries=$((lm_tries + 1))
            [ "$lm_tries" -lt 60 ] || die "another qiankui command is still holding $merlin_lock"
            sleep 1
        done
        return 0
    fi
    acquire_dir_lock "$merlin_lock" 60 ||
        die "another qiankui command is still holding $merlin_lock"
    merlin_lock_held=1
}

unlock_merlin() {
    if [ "$merlin_lock_held" = 1 ]; then
        release_dir_lock "$merlin_lock"
        merlin_lock_held=0
    elif [ "$merlin_fd_open" = 1 ]; then
        exec 9>&-
        merlin_fd_open=0
    fi
}

unlock_update() {
    if [ "$update_lock_held" = 1 ]; then
        release_dir_lock "$update_lock"
        update_lock_held=0
    elif [ "$update_fd_open" = 1 ]; then
        exec 8>&-
        update_fd_open=0
    fi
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

restore_pair_domains() {
    if [ "$pair_prior_state" = existed ]; then
        restore_backup_idempotent "$pair_backup" "$rules_dir/direct-domains.txt" || return 1
    else
        rm -f "$rules_dir/direct-domains.txt" || return 1
    fi
    return 0
}

cleanup() {
    if [ "$pair_owned" = 1 ] && [ "$commit_state" = domains_moved ]; then
        if restore_pair_domains; then
            rm -f "$staged_cidrs" "$staged_domains" "$pair_backup" "$pair_marker"
            sync
            commit_state=rolled_back
            pair_owned=0
        else
            commit_state=rollback_failed
            say "error: could not restore $rules_dir/direct-domains.txt during cleanup; backup kept" >&2
        fi
    fi
    [ -z "$work_dir" ] || rm -rf "$work_dir"
    if [ "$dry_run" != 1 ]; then
        rm -f "$rules_dir/direct-domains.txt.restore.$$"
        if [ "$commit_state" = rollback_failed ]; then
            # Preserve staged_cidrs alongside backup and marker so the next recovery sees
            # that the second mv never completed and restores direct-domains.txt.
            rm -f "$staged_domains"
        else
            rm -f "$staged_domains" "$staged_cidrs"
        fi
        if [ "$pair_owned" = 1 ] && [ "$commit_state" != domains_moved ] &&
            [ "$commit_state" != rollback_failed ]; then
            rm -f "$pair_backup" "$pair_marker"
        fi
    fi
    rm -f "$update_lock.pid.$$" "$merlin_lock.pid.$$"
    unlock_merlin
    unlock_update
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

[ "$dry_run" = 1 ] || lock_update

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/qiankui-rules.XXXXXX") ||
    die "cannot create a temporary directory"

# ----- Sources -----

file_size() {
    echo $(($(wc -c <"$1")))
}

require_head_bytes() {
    head -c 1 </dev/null >/dev/null 2>&1 ||
        die "head -c is required to enforce streaming download size limits"
}

# cap_stream <max_bytes> <output_file>: writes at most max_bytes + 1 bytes so an
# oversize source stops early without filling /tmp.
cap_stream() {
    head -c $(($1 + 1)) >"$2"
}

# download <url> <output file>
download() {
    dl_rc_file=$work_dir/dl.rc
    rm -f "$dl_rc_file" "$2"
    if [ "${QK_DISABLE_CURL:-0}" != 1 ] && command -v curl >/dev/null 2>&1; then
        # A redirect must not turn an encrypted download into a plain one.
        case $1 in
            https://*) redirects='=https' ;;
            *) redirects='=http,https' ;;
        esac
        (
            dl_rc=0
            curl -fsSL --proto '=http,https' --proto-redir "$redirects" --connect-timeout 20 \
                --max-time 300 --max-filesize "$MAX_SOURCE_BYTES" "$1" || dl_rc=$?
            printf '%d\n' "$dl_rc" >"$dl_rc_file"
        ) | cap_stream "$MAX_SOURCE_BYTES" "$2"
        cap_rc=$?
    elif command -v wget >/dev/null 2>&1; then
        (
            dl_rc=0
            wget -q -T 30 -O - "$1" || dl_rc=$?
            printf '%d\n' "$dl_rc" >"$dl_rc_file"
        ) | cap_stream "$MAX_SOURCE_BYTES" "$2"
        cap_rc=$?
    else
        die "neither curl nor wget was found"
    fi
    if [ -f "$2" ] && [ "$(file_size "$2")" -gt "$MAX_SOURCE_BYTES" ]; then
        return 2
    fi
    [ "$cap_rc" -eq 0 ] || return 1
    [ -s "$dl_rc_file" ] || return 1
    dl_rc=$(cat "$dl_rc_file" 2>/dev/null)
    [ "$dl_rc" = 0 ] && [ -f "$2" ]
}

# fetch <what> <url or empty> <file or empty> <output file>
fetch() {
    require_head_bytes
    if [ -n "$2" ]; then
        case $2 in
            http://* | https://*) ;;
            *) die "$1 list: the URL must start with https:// or http://" ;;
        esac
        download "$2" "$4"
        fetch_rc=$?
        [ "$fetch_rc" -ne 2 ] || die "$1 list: the source is too large"
        [ "$fetch_rc" -eq 0 ] || die "$1 list: could not download $2"
    else
        [ -f "$3" ] && [ -r "$3" ] || die "$1 list: could not read $3"
        [ "$(file_size "$3")" -le "$MAX_SOURCE_BYTES" ] ||
            die "$1 list: the source is too large"
        cap_stream "$MAX_SOURCE_BYTES" "$4" <"$3" || die "$1 list: could not read $3"
    fi
    [ "$(file_size "$4")" -le "$MAX_SOURCE_BYTES" ] || die "$1 list: the source is too large"
    case $(awk 'NF { print substr($1, 1, 1); exit }' "$4") in
        '<') die "$1 list: the source is an HTML or XML page, not a list" ;;
    esac
}

# ----- Parsers: print one normalized rule per line, or fail at the first bad line -----

# Accepts exactly the names that qiankui accepts, so the result always loads.
parse_domains() {
    awk -v max_bytes="$MAX_PARSED_BYTES" -v max_lines="$MAX_PARSED_LINES" -v stats_file="$2" '
        function reject() {
            text = substr($0, 1, 60)
            gsub(/[^ -~]/, "?", text)
            print "line " NR " is not a domain rule: " text > "/dev/stderr"
            bad = 1
            exit 1
        }
        function emit(prefix, name,    labels, count, i, line) {
            sub(/[.]$/, "", name)
            count = split(name, labels, ".")
            if (count < 1 || length(name) > 253) reject()
            for (i = 1; i <= count; i++)
                if (length(labels[i]) > 63 || labels[i] !~ /^[a-z0-9_-]+$/ ||
                    labels[i] ~ /^-/ || labels[i] ~ /-$/) reject()
            # Resolvers may read a numeric last label as part of an IPv4 address.
            if (labels[count] ~ /^[0-9]+$/ || labels[count] ~ /^0x[0-9a-f]*$/) reject()
            line = prefix name
            out_lines++
            out_bytes += length(line) + 1
            if (out_lines > max_lines || out_bytes > max_bytes) {
                print "parsed domain entries exceed the limit before sorting" > "/dev/stderr"
                bad = 1
                exit 1
            }
            print line
        }
        {
            sub(/#.*/, "")
            gsub(/^[ \t\r]+|[ \t\r]+$/, "")
            $0 = tolower($0)
        }
        $0 == "" { next }
        /^server=\// {
            # server=/first.example/second.example/<DNS server>
            fields = split($0, field, "/")
            if (fields < 3) reject()
            for (at = 2; at < fields; at++) emit("", field[at])
            next
        }
        /^domain:/ { emit("", substr($0, 8)); next }
        /^full:/ { emit("full:", substr($0, 6)); next }
        { emit("", $0) }
        END {
            if (bad) exit 1
            printf "%d %d\n", out_lines + 0, out_bytes + 0 > stats_file
            if (close(stats_file) != 0) exit 1
        }
    ' "$1"
}

parse_cidrs() {
    awk -v max_bytes="$MAX_PARSED_BYTES" -v max_lines="$MAX_PARSED_LINES" -v stats_file="$2" '
        function reject() {
            text = substr($0, 1, 60)
            gsub(/[^ -~]/, "?", text)
            print "line " NR " is not an IPv4 network: " text > "/dev/stderr"
            bad = 1
            exit 1
        }
        # The address as a number, or -1.
        function parse_ip(text,    octet, i, value) {
            if (split(text, octet, ".") != 4) return -1
            value = 0
            for (i = 1; i <= 4; i++) {
                if (octet[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || octet[i] + 0 > 255) return -1
                value = value * 256 + octet[i]
            }
            return value
        }
        function emit(ip, prefix,    line) {
            # Single octets, because some versions of awk only print 31-bit integers.
            line = int(ip / 16777216) "." int(ip / 65536) % 256 "." int(ip / 256) % 256 \
                "." ip % 256 "/" prefix
            out_lines++
            out_bytes += length(line) + 1
            if (out_lines > max_lines || out_bytes > max_bytes) {
                print "parsed IPv4 entries exceed the limit before sorting" > "/dev/stderr"
                bad = 1
                exit 1
            }
            print line
        }
        # Splits any range into the largest aligned blocks.
        function emit_range(ip, count,    size, prefix) {
            while (count > 0) {
                size = 1
                prefix = 32
                while (prefix > 1 && ip % (size * 2) == 0 && size * 2 <= count) {
                    size *= 2
                    prefix--
                }
                emit(ip, prefix)
                ip += size
                count -= size
            }
        }
        BEGIN {
            pow2[0] = 1
            for (p = 1; p <= 31; p++) pow2[p] = pow2[p - 1] * 2
        }
        {
            sub(/#.*/, "")
            gsub(/^[ \t\r]+|[ \t\r]+$/, "")
        }
        $0 == "" { next }
        /[|]/ {
            # registry|country|type|start|count|date|status
            fields = split($0, field, "|")
            if (field[1] == "apnic" && field[2] == "CN" && field[3] == "ipv4") {
                start = parse_ip(field[4])
                if (fields < 7 || start < 0 || field[5] !~ /^[1-9][0-9]*$/ ||
                    length(field[5]) > 10 || start + field[5] > 4294967296) reject()
                emit_range(start, field[5] + 0)
            } else if (field[1] != "apnic" &&
                !(field[1] ~ /^[0-9.]+$/ && field[2] == "apnic")) {
                reject()
            }
            next
        }
        /^[0-9A-Fa-f:.]*:[0-9A-Fa-f:.]*(\/[0-9]+)?$/ { ignored++; next }
        {
            parts = split($0, part, "/")
            prefix = 32
            if (parts == 2) {
                # A /0 would send everything past the relay.
                if (part[2] !~ /^[1-9][0-9]?$/ || part[2] + 0 > 32) reject()
                prefix = part[2] + 0
            }
            start = parse_ip(part[1])
            if (parts > 2 || start < 0 || start % pow2[32 - prefix] != 0) reject()
            emit(start, prefix)
        }
        END {
            if (bad) exit 1
            if (ignored) print "ignored " ignored " IPv6 networks" > "/dev/stderr"
            printf "%d %d\n", out_lines + 0, out_bytes + 0 > stats_file
            if (close(stats_file) != 0) exit 1
        }
    ' "$1"
}

# build <what> <parser> <url> <file> <minimum>: leaves the checked list in $work_dir/<what>.
build() {
    list=$work_dir/$1
    fetch "$1" "$3" "$4" "$list.source"
    rm -f "$list.parsed" "$list.parse.err" "$list.parse.stats"
    if ! "$2" "$list.source" "$list.parse.stats" >"$list.parsed" 2>"$list.parse.err"; then
        parse_err=$(cat "$list.parse.err" 2>/dev/null)
        [ -z "$parse_err" ] || printf '%s\n' "$parse_err" >&2
        die "$1 list: the source is invalid; nothing was changed"
    fi
    if [ -s "$list.parse.err" ]; then
        cat "$list.parse.err" >&2
    fi
    # BusyBox awk ignores stdout fflush() ENOSPC errors; verify exact line and byte counts
    # against the parser's recorded totals before deleting the source or sorting.
    exp_lines='' exp_bytes='' exp_extra=''
    read -r exp_lines exp_bytes exp_extra <"$list.parse.stats" 2>/dev/null || true
    if ! is_number "$exp_lines" || ! is_number "$exp_bytes" || [ -n "$exp_extra" ]; then
        die "$1 list: parser did not record output size; nothing was changed"
    fi
    got_lines=$(($(wc -l <"$list.parsed" 2>/dev/null || echo -1)))
    got_bytes=$(file_size "$list.parsed" 2>/dev/null || echo -1)
    if [ "$got_lines" -ne "$exp_lines" ] || [ "$got_bytes" -ne "$exp_bytes" ]; then
        die "$1 list: parsed output was truncated ($got_lines/$exp_lines lines, $got_bytes/$exp_bytes bytes); nothing was changed"
    fi
    rm -f "$list.source" "$list.parse.err" "$list.parse.stats"
    if sort -T "$work_dir" </dev/null >/dev/null 2>&1; then
        sort -u -T "$work_dir" "$list.parsed" >"$list" || die "$1 list: could not sort the entries"
    else
        sort -u "$list.parsed" >"$list" || die "$1 list: could not sort the entries"
    fi
    rm -f "$list.parsed"
    count=$(($(wc -l <"$list")))
    [ "$count" -ge "$5" ] ||
        die "$1 list: only $count entries, expected at least $5; nothing was changed"
    size=$(file_size "$list")
    [ "$size" -le "$MAX_RULE_BYTES" ] ||
        die "$1 list: $size bytes exceed the limit of $MAX_RULE_BYTES; nothing was changed"
    say "$1 list: $count entries, $size bytes"
}

# stage <what> <staged file>: copies a list next to its destination.
stage() {
    stage_expected=$(file_size "$work_dir/$1") || die "could not read staged $1 list"
    cat "$work_dir/$1" >"$2" && chmod 644 "$2" &&
        [ "$(file_size "$2")" -eq "$stage_expected" ] ||
        die "could not write to $rules_dir; nothing was changed"
}

# Recovers an interrupted paired commit under the shared install lock before cmp -s.
recover_interrupted_pair() {
    [ -f "$pair_marker" ] || return 0
    rp_state='' rp_dom='' rp_cid='' rp_extra=''
    read -r rp_state rp_dom rp_cid rp_extra <"$pair_marker" 2>/dev/null || true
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
        rm -f "$pair_backup" "$pair_marker"
        say "warning: removed malformed pair-commit marker" >&2
        return 0
    fi
    if [ -e "$rules_dir/$rp_cid" ]; then
        if [ "$rp_state" = existed ]; then
            restore_backup_idempotent "$pair_backup" "$rules_dir/direct-domains.txt" ||
                die "could not restore $rules_dir/direct-domains.txt from interrupted update"
        else
            rm -f "$rules_dir/direct-domains.txt" ||
                die "could not remove partial $rules_dir/direct-domains.txt from interrupted update"
            sync
        fi
        # Remove staged CIDRs before backup/marker so a crash mid-cleanup still sees the
        # already-restored pair as finished rather than missing a backup.
        rm -f "$rules_dir/$rp_cid" "$rules_dir/$rp_dom"
        rm -f "$pair_backup" "$pair_marker"
        sync
        say "recovered interrupted rule update in $rules_dir"
    else
        rm -f "$rules_dir/$rp_dom" "$pair_backup" "$pair_marker"
        sync
        say "cleaned completed rule update marker in $rules_dir"
    fi
}

# Cleans stray .direct-*.txt.<pid> and .restore.<pid> files from crashes under inner lock.
clean_stray_staged() {
    for stray in "$rules_dir"/.direct-domains.txt.[0-9]* "$rules_dir"/.direct-cidrs.txt.[0-9]* \
        "$rules_dir"/direct-domains.txt.restore.[0-9]*; do
        [ -e "$stray" ] || continue
        stray_base=$(basename "$stray")
        case $stray_base in
            "$staged_domains_name" | "$staged_cidrs_name") continue ;;
            .direct-domains.txt.*)
                case ${stray_base#.direct-domains.txt.} in
                    '' | *[!0-9]*) continue ;;
                esac
                ;;
            .direct-cidrs.txt.*)
                case ${stray_base#.direct-cidrs.txt.} in
                    '' | *[!0-9]*) continue ;;
                esac
                ;;
            direct-domains.txt.restore.*)
                case ${stray_base#direct-domains.txt.restore.} in
                    '' | *[!0-9]*) continue ;;
                esac
                ;;
            *) continue ;;
        esac
        rm -f "$stray"
    done
}

notify() {
    pid=
    [ ! -r "$pid_file" ] || read -r pid <"$pid_file"
    case $pid in
        '' | 0* | 1 | *[!0-9]*) pid= ;;
    esac
    if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
        say "no running process in $pid_file; the lists apply from the next start"
        return 0
    fi
    kill -HUP "$pid" || die "the lists are installed, but process $pid was not notified"
    say "sent SIGHUP to process $pid"
}

# ----- Main -----

with_domains=$domains_url$domains_file
with_cidrs=$cidrs_url$cidrs_file
[ -z "$with_domains" ] ||
    build domains parse_domains "$domains_url" "$domains_file" "$min_domains"
[ -z "$with_cidrs" ] || build cidrs parse_cidrs "$cidrs_url" "$cidrs_file" "$min_cidrs"

if [ "$dry_run" = 1 ]; then
    say "dry run: nothing was installed"
    exit 0
fi

mkdir -p "$rules_dir" || die "cannot create $rules_dir"
lock_merlin
recover_interrupted_pair
clean_stray_staged

domains_changed=0
cidrs_changed=0
if [ -n "$with_domains" ]; then
    if [ ! -f "$rules_dir/direct-domains.txt" ] ||
        ! cmp -s "$work_dir/domains" "$rules_dir/direct-domains.txt"; then
        domains_changed=1
    fi
fi
if [ -n "$with_cidrs" ]; then
    if [ ! -f "$rules_dir/direct-cidrs.txt" ] ||
        ! cmp -s "$work_dir/cidrs" "$rules_dir/direct-cidrs.txt"; then
        cidrs_changed=1
    fi
fi

if [ "$domains_changed" = 0 ] && [ "$cidrs_changed" = 0 ]; then
    unlock_merlin
    say "lists are already up to date in $rules_dir"
    [ -z "$pid_file" ] || notify
    exit 0
fi

[ "$domains_changed" = 0 ] || stage domains "$staged_domains"
[ "$cidrs_changed" = 0 ] || stage cidrs "$staged_cidrs"

if [ "$domains_changed" = 1 ] && [ "$cidrs_changed" = 1 ]; then
    pair_owned=1
    commit_state=preparing
    if [ -f "$rules_dir/direct-domains.txt" ]; then
        pair_prior_state=existed
        ln -f "$rules_dir/direct-domains.txt" "$pair_backup" 2>/dev/null ||
            { cat "$rules_dir/direct-domains.txt" >"$pair_backup" && chmod 644 "$pair_backup"; } ||
            die "could not create rollback backup in $rules_dir; nothing was changed"
    else
        pair_prior_state=absent
    fi
    printf '%s %s %s\n' "$pair_prior_state" "$staged_domains_name" "$staged_cidrs_name" \
        >"$pair_marker" || die "could not write commit marker in $rules_dir; nothing was changed"
    # The data, backup, and marker have to be on disk before either rename happens.
    sync
    trap '' HUP INT TERM
    if ! mv -f "$staged_domains" "$rules_dir/direct-domains.txt"; then
        rm -f "$pair_backup" "$pair_marker"
        pair_owned=0
        trap 'exit 1' HUP INT TERM
        die "could not replace $rules_dir/direct-domains.txt; nothing was changed"
    fi
    commit_state=domains_moved
    if ! mv -f "$staged_cidrs" "$rules_dir/direct-cidrs.txt"; then
        if restore_pair_domains; then
            commit_state=rolled_back
            rm -f "$staged_cidrs" "$pair_backup" "$pair_marker"
            sync
            pair_owned=0
            trap 'exit 1' HUP INT TERM
            die "could not replace $rules_dir/direct-cidrs.txt; restored previous $rules_dir/direct-domains.txt"
        fi
        commit_state=rollback_failed
        trap 'exit 1' HUP INT TERM
        die "could not replace $rules_dir/direct-cidrs.txt and could not restore $rules_dir/direct-domains.txt; backup kept for recovery"
    fi
    commit_state=committed
    rm -f "$pair_backup" "$pair_marker"
    sync
    pair_owned=0
    trap 'exit 1' HUP INT TERM
else
    # The data has to be on the disk before the name points to it.
    sync
    [ "$domains_changed" = 0 ] || mv -f "$staged_domains" "$rules_dir/direct-domains.txt" ||
        die "could not replace $rules_dir/direct-domains.txt; nothing was changed"
    [ "$cidrs_changed" = 0 ] || mv -f "$staged_cidrs" "$rules_dir/direct-cidrs.txt" ||
        die "could not replace $rules_dir/direct-cidrs.txt; nothing was changed"
    sync
fi

unlock_merlin
say "installed in $rules_dir"
[ -z "$pid_file" ] || notify
