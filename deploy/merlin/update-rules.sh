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

# ----- Options -----

# The environment beats qiankui.conf, and --rules-dir beats both.
env_rules_dir=${QK_RULES_DIR:-}
: "${QK_DIR:=/jffs/addons/qiankui}"
: "${QK_CONF:=$QK_DIR/qiankui.conf}"
if [ -r "$QK_CONF" ]; then
    # shellcheck source=/dev/null
    . "$QK_CONF"
fi
rules_dir=${env_rules_dir:-${QK_RULES_DIR:-$QK_DIR/rules}}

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

# ----- Temporary files -----

# Downloads stay out of the rules directory, which usually is a small flash partition.
work_dir=
staged_domains=$rules_dir/.direct-domains.txt.$$
staged_cidrs=$rules_dir/.direct-cidrs.txt.$$

cleanup() {
    [ -z "$work_dir" ] || rm -rf "$work_dir"
    [ "$dry_run" = 1 ] || rm -f "$staged_domains" "$staged_cidrs"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

work_dir=$(mktemp -d "${TMPDIR:-/tmp}/qiankui-rules.XXXXXX") ||
    die "cannot create a temporary directory"

# ----- Sources -----

file_size() {
    echo $(($(wc -c <"$1")))
}

# download <url> <output file>
download() {
    if command -v curl >/dev/null 2>&1; then
        # A redirect must not turn an encrypted download into a plain one.
        case $1 in
            https://*) redirects='=https' ;;
            *) redirects='=http,https' ;;
        esac
        curl -fsSL --proto '=http,https' --proto-redir "$redirects" --connect-timeout 20 \
            --max-time 300 --max-filesize "$MAX_SOURCE_BYTES" -o "$2" "$1"
    elif command -v wget >/dev/null 2>&1; then
        wget -q -T 30 -O "$2" "$1"
    else
        die "neither curl nor wget was found"
    fi
}

# fetch <what> <url or empty> <file or empty> <output file>
fetch() {
    if [ -n "$2" ]; then
        case $2 in
            http://* | https://*) ;;
            *) die "$1 list: the URL must start with https:// or http://" ;;
        esac
        download "$2" "$4" && [ -f "$4" ] || die "$1 list: could not download $2"
    else
        [ -f "$3" ] && cat "$3" >"$4" || die "$1 list: could not read $3"
    fi
    [ "$(file_size "$4")" -le "$MAX_SOURCE_BYTES" ] || die "$1 list: the source is too large"
    case $(awk 'NF { print substr($1, 1, 1); exit }' "$4") in
        '<') die "$1 list: the source is an HTML or XML page, not a list" ;;
    esac
}

# ----- Parsers: print one normalized rule per line, or fail at the first bad line -----

# Accepts exactly the names that qiankui accepts, so the result always loads.
parse_domains() {
    awk '
        function reject() {
            text = substr($0, 1, 60)
            gsub(/[^ -~]/, "?", text)
            print "line " NR " is not a domain rule: " text > "/dev/stderr"
            bad = 1
            exit 1
        }
        function emit(prefix, name,    labels, count, i) {
            sub(/[.]$/, "", name)
            count = split(name, labels, ".")
            if (count < 1 || length(name) > 253) reject()
            for (i = 1; i <= count; i++)
                if (length(labels[i]) > 63 || labels[i] !~ /^[a-z0-9_-]+$/ ||
                    labels[i] ~ /^-/ || labels[i] ~ /-$/) reject()
            # Resolvers may read a numeric last label as part of an IPv4 address.
            if (labels[count] ~ /^[0-9]+$/ || labels[count] ~ /^0x[0-9a-f]*$/) reject()
            print prefix name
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
        END { if (bad) exit 1 }
    ' "$1"
}

parse_cidrs() {
    awk '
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
        function emit(ip, prefix) {
            # Single octets, because some versions of awk only print 31-bit integers.
            print int(ip / 16777216) "." int(ip / 65536) % 256 "." int(ip / 256) % 256 \
                "." ip % 256 "/" prefix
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
            if (parts > 2 || start < 0 || start % (2 ^ (32 - prefix)) != 0) reject()
            emit(start, prefix)
        }
        END {
            if (bad) exit 1
            if (ignored) print "ignored " ignored " IPv6 networks" > "/dev/stderr"
        }
    ' "$1"
}

# build <what> <parser> <url> <file> <minimum>: leaves the checked list in $work_dir/<what>.
build() {
    list=$work_dir/$1
    fetch "$1" "$3" "$4" "$list.source"
    "$2" "$list.source" >"$list.parsed" ||
        die "$1 list: the source is invalid; nothing was changed"
    rm -f "$list.source"
    sort -u "$list.parsed" >"$list" || die "$1 list: could not sort the entries"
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
    cat "$work_dir/$1" >"$2" && chmod 644 "$2" ||
        die "could not write to $rules_dir; nothing was changed"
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
[ -z "$with_domains" ] || stage domains "$staged_domains"
[ -z "$with_cidrs" ] || stage cidrs "$staged_cidrs"
# The data has to be on the disk before the names point to it.
sync
[ -z "$with_domains" ] || mv -f "$staged_domains" "$rules_dir/direct-domains.txt" ||
    die "could not replace $rules_dir/direct-domains.txt; nothing was changed"
[ -z "$with_cidrs" ] || mv -f "$staged_cidrs" "$rules_dir/direct-cidrs.txt" ||
    die "could not replace $rules_dir/direct-cidrs.txt"
say "installed in $rules_dir"
[ -z "$pid_file" ] || notify
