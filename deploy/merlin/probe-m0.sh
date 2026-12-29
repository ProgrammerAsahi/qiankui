#!/bin/sh
# Reports whether a router can run the Qiankui transparent gateway.
#
#   probe-m0.sh [--active] [static-binary]
#
# By default nothing is changed: no module is loaded, no rule or set is created.
#   --active        Also create, swap, and destroy two temporary, unused ipsets
#   static-binary   Also run "<static-binary> --version" to prove that it works here
#
# The output contains no addresses, names, or keys, so it can be shared.
set -u

PATH=/sbin:/usr/sbin:/bin:/usr/bin:$PATH
export PATH

active=0
binary=
for argument in "$@"; do
    case $argument in
        --active) active=1 ;;
        -h | --help)
            sed -n '2,/^set /s/^# \{0,1\}//p' "$0"
            exit 0
            ;;
        -*)
            echo "unknown option: $argument" >&2
            exit 2
            ;;
        *) binary=$argument ;;
    esac
done

missing=0
warnings=0

# row <OK|WARN|FAIL|INFO> <check> <details>
row() {
    printf '%-5s %-22s %s\n' "$1" "$2" "$3"
    case $1 in
        FAIL) missing=$((missing + 1)) ;;
        WARN) warnings=$((warnings + 1)) ;;
    esac
}

have() {
    command -v "$1" >/dev/null 2>&1
}

# hex <file> <offset> <count>: prints bytes as lowercase hex without separators.
hex() {
    if have od; then
        dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null | od -An -tx1 | tr -d ' \n'
    elif have hexdump; then
        dd if="$1" bs=1 skip="$2" count="$3" 2>/dev/null | hexdump -v -e '1/1 "%02x"'
    fi
}

# Describes the ABI of an executable, and the Rust target that matches it.
describe_elf() {
    if [ "$(hex "$1" 0 4)" != 7f454c46 ]; then
        echo "unknown"
        return
    fi
    elf_class=$(hex "$1" 4 1)
    elf_order=$(hex "$1" 5 1)
    elf_machine=$(hex "$1" 18 2)
    case $elf_class-$elf_order-$elf_machine in
        02-01-b700) echo "aarch64 (aarch64-unknown-linux-musl)" ;;
        01-01-2800)
            # e_flags at offset 36; 0x400 marks the hard-float ABI. Soft-float binaries run
            # on both kinds.
            case $(hex "$1" 37 1) in
                ?4 | ?5 | ?6 | ?7 | ?c | ?d | ?e | ?f)
                    echo "arm hard-float (build for armv7-unknown-linux-musleabihf)"
                    ;;
                *) echo "arm soft-float or unmarked (build for armv7-unknown-linux-musleabi)" ;;
            esac
            ;;
        02-01-3e00) echo "x86_64 (x86_64-unknown-linux-musl)" ;;
        01-01-0800) echo "mipsel (no prebuilt binary)" ;;
        01-02-0008) echo "mips (no prebuilt binary)" ;;
        *) echo "class $elf_class, byte order $elf_order, machine $elf_machine" ;;
    esac
}

# Whether the running kernel has a netfilter extension: registered, built in, or
# available as a module that iptables loads on demand.
# kernel_has <registered name> <proc file> <module file pattern> <config option>
module_dir=/lib/modules/$(uname -r)
kernel_has() {
    if grep -qx "$1" "/proc/net/$2" 2>/dev/null; then
        echo "active"
    elif [ -d "$module_dir" ] && [ -n "$(find "$module_dir/" -name "$3" 2>/dev/null)" ]; then
        echo "module available"
    elif [ -r /proc/config.gz ] && zcat /proc/config.gz 2>/dev/null | grep -q "^$4=[ym]"; then
        echo "in kernel config"
    else
        return 1
    fi
}

# check_extension <OK if found, else this level> <label> <arguments of kernel_has...>
check_extension() {
    level=$1
    label=$2
    shift 2
    if state=$(kernel_has "$@"); then
        row OK "$label" "$state"
    else
        row "$level" "$label" "not found"
    fi
}

setting() {
    if have nvram; then
        nvram get "$1" 2>/dev/null
    fi
}

echo "Qiankui gateway probe"
echo

# ----- System -----
row INFO "firmware" "$(setting productid) $(setting buildno) $(setting extendno)"
row INFO "kernel" "$(uname -s) $(uname -r) $(uname -m)"
row INFO "cpus" "$(grep -c '^processor' /proc/cpuinfo 2>/dev/null)"
# A 64-bit kernel often runs 32-bit programs, so look at a program and not at uname.
userland=
for program in /bin/busybox /bin/sh; do
    if [ -r "$program" ]; then
        userland=$program
        break
    fi
done
if [ -n "$userland" ]; then
    row INFO "userland" "$(describe_elf "$userland")"
    if have file; then
        row INFO "file $userland" "$(file -L "$userland" 2>/dev/null | cut -d: -f2- | cut -c1-100)"
    fi
fi
memory=$(awk '/^MemAvailable:/ { a = $2 } /^MemFree:/ { f = $2 } END { print int((a ? a : f) / 1024) }' \
    /proc/meminfo 2>/dev/null)
if [ "${memory:-0}" -ge 64 ]; then
    row OK "free memory" "$memory MiB"
else
    row WARN "free memory" "${memory:-?} MiB; 64 MiB or more are recommended"
fi

# check_space <directory> <MiB>
check_space() {
    if [ ! -d "$1" ]; then
        row WARN "$1" "missing"
        return
    fi
    free=$(df -k "$1" 2>/dev/null | awk 'NR > 1 { value = $(NF - 2) } END { print int(value / 1024) }')
    if [ "${free:-0}" -ge "$2" ]; then
        row OK "$1 free space" "$free MiB"
    else
        row WARN "$1 free space" "${free:-?} MiB; $2 MiB or more are recommended"
    fi
}
check_space /jffs 20
check_space /tmp 20
if [ "$(setting jffs2_scripts)" = 1 ]; then
    row OK "custom scripts" "enabled"
elif have nvram; then
    row WARN "custom scripts" "disabled; enable JFFS custom scripts to start at boot"
fi

if [ -n "$binary" ]; then
    row INFO "binary" "$(describe_elf "$binary")"
    if output=$("$binary" --version 2>&1); then
        row OK "binary runs" "$output"
    else
        row FAIL "binary runs" "$(echo "$output" | head -n 1)"
    fi
fi

# update-rules.sh calculates with IPv4 addresses, which do not fit into 31 bits.
if [ "$(awk 'BEGIN { print (3000000000 % 1 == 0) ? "ok" : "bad" }' 2>/dev/null)" = ok ] &&
    [ "$(awk 'BEGIN { print (3000000001 % 256 == 1 && 4294967295 % (2 ^ 31) == 2147483647) ? "ok" : "bad" }' \
        2>/dev/null)" = ok ]; then
    row OK "awk arithmetic" "32-bit addresses are exact"
else
    row FAIL "awk arithmetic" "awk cannot calculate with 32-bit addresses"
fi

# ----- Netfilter -----
if have iptables; then
    if iptables -w -t nat -S PREROUTING >/dev/null 2>&1; then
        row OK "iptables" "$(iptables --version 2>/dev/null), supports -w"
    elif iptables -t nat -S PREROUTING >/dev/null 2>&1; then
        row OK "iptables" "$(iptables --version 2>/dev/null), without -w"
    else
        row FAIL "iptables" "cannot read the nat table; run this as root"
    fi
else
    row FAIL "iptables" "not found"
fi
check_extension FAIL "target REDIRECT" REDIRECT ip_tables_targets '*REDIRECT.ko*' \
    CONFIG_NETFILTER_XT_TARGET_REDIRECT
check_extension FAIL "target REJECT" REJECT ip_tables_targets 'ipt_REJECT.ko*' \
    CONFIG_IP_NF_TARGET_REJECT
check_extension WARN "target TPROXY" TPROXY ip_tables_targets 'xt_TPROXY.ko*' \
    CONFIG_NETFILTER_XT_TARGET_TPROXY
check_extension WARN "match socket" socket ip_tables_matches 'xt_socket.ko*' \
    CONFIG_NETFILTER_XT_MATCH_SOCKET
check_extension FAIL "match set" set ip_tables_matches 'xt_set.ko*' CONFIG_NETFILTER_XT_SET
multiport_missing=0
if state=$(kernel_has multiport ip_tables_matches 'xt_multiport.ko*' CONFIG_NETFILTER_XT_MATCH_MULTIPORT); then
    row OK "match multiport" "$state"
else
    multiport_missing=1
    row WARN "match multiport" \
        'not found (required by default QK_TCP_DPORTS=80,443; set QK_TCP_DPORTS="" to intercept all TCP ports)'
fi

if have ipset; then
    help=$(ipset help 2>/dev/null)
    row OK "ipset" "$(ipset --version 2>/dev/null | head -n 1)"
    if echo "$help" | grep -q 'hash:net'; then
        row OK "ipset hash:net" "supported by the tool"
    else
        row FAIL "ipset hash:net" "not supported by the tool"
    fi
    if echo "$help" | grep -qi 'swap'; then
        row OK "ipset swap" "supported by the tool"
    else
        row FAIL "ipset swap" "not supported by the tool"
    fi
    if [ "$active" = 1 ]; then
        first=qkprobe_a_$$
        second=qkprobe_b_$$
        if {
            ipset create "$first" hash:net timeout 15 &&
                ipset add "$first" 128.0.0.0/1 timeout 5 &&
                ipset test "$first" 192.0.2.1 &&
                ipset create "$second" hash:net timeout 15 &&
                ipset swap "$first" "$second" &&
                ipset test "$second" 192.0.2.1
        } >/dev/null 2>&1; then
            row OK "ipset in the kernel" "timeout, /1 networks, and swap work"
        else
            row FAIL "ipset in the kernel" "timeout, /1 networks, or swap failed"
        fi
        ipset destroy "$first" 2>/dev/null
        ipset destroy "$second" 2>/dev/null
        # Heartbeats renew entries that still exist, which must restart their timeout.
        if {
            ipset create "$first" hash:net timeout 15 &&
                ipset add "$first" 128.0.0.0/1 timeout 2 &&
                ipset -exist add "$first" 128.0.0.0/1 timeout 30 &&
                sleep 3 &&
                ipset test "$first" 192.0.2.1
        } >/dev/null 2>&1; then
            row OK "ipset renewal" "adding an entry again restarts its timeout"
        else
            row FAIL "ipset renewal" "entries expire although they are added again"
        fi
        ipset destroy "$first" 2>/dev/null
    else
        row INFO "ipset in the kernel" "not tested; add --active to test it"
    fi
else
    row FAIL "ipset" "not found"
fi

# Marks of other features must not overlap with QK_TPROXY_MARK.
if have iptables; then
    marks=$(iptables -t mangle -S 2>/dev/null |
        grep -o -- '--\(set-x\{0,1\}mark\|or-mark\|mark\) [0-9a-fx/]*' | awk '{ print $2 }' | sort -u |
        tr '\n' ' ')
    row INFO "marks in mangle" "${marks:-none}"
fi
if have ip; then
    marks=$(ip rule show 2>/dev/null | sed -n 's/.*fwmark \([^ ]*\).*/\1/p' | sort -u | tr '\n' ' ')
    row INFO "marks in ip rule" "${marks:-none}"
fi

# ----- Acceleration and other features -----
accelerator=
for tool in fc fcctl; do
    for directory in /bin /sbin /usr/bin /usr/sbin; do
        if [ -z "$accelerator" ] && [ -x "$directory/$tool" ]; then
            accelerator=$directory/$tool
        fi
    done
done
if [ -n "$accelerator" ]; then
    state=$("$accelerator" status 2>/dev/null | grep -i 'acceleration\|flow.*learning' | head -n 3 |
        tr -s ' \t\n' ' ')
    row INFO "flow cache" "$accelerator: ${state:-present, state unknown}"
elif [ -n "$(setting ctf_disable)" ]; then
    row WARN "flow cache" "CTF, ctf_disable=$(setting ctf_disable); CTF can bypass the rules"
else
    row INFO "flow cache" "no Broadcom flow cache found"
fi
if have nvram; then
    if [ "$(setting ntp_ready)" = 1 ]; then
        row OK "clock" "synchronized by NTP"
    else
        row WARN "clock" "not synchronized; TLS certificates cannot be verified"
    fi
    row INFO "QoS" "qos_enable=$(setting qos_enable) qos_type=$(setting qos_type)"
    row INFO "DNS Director" "dnsfilter_enable_x=$(setting dnsfilter_enable_x)"
    row INFO "operation mode" "sw_mode=$(setting sw_mode) (1 is router)"
    row INFO "IPv6 service" "ipv6_service=$(setting ipv6_service)"
elif [ "$(date +%Y)" -ge 2025 ]; then
    row OK "clock" "$(date -u '+%Y-%m-%d %H:%M UTC')"
else
    row WARN "clock" "looks wrong; TLS certificates cannot be verified"
fi
lan_if=$(setting lan_ifname)
lan_if=${lan_if:-br0}
if ! have ip; then
    row WARN "LAN IPv6" "not tested, ip was not found; IPv6 is not intercepted"
elif [ -n "$(ip -6 addr show dev "$lan_if" scope global 2>/dev/null)" ]; then
    row WARN "LAN IPv6" "$lan_if has a global address, and IPv6 bypasses the rules; disable it"
else
    row OK "LAN IPv6" "$lan_if has no global address"
fi

echo
if [ "$missing" -gt 0 ]; then
    echo "Result: NOT SUPPORTED ($missing required features are missing, $warnings warnings)"
    exit 1
fi
notes=
if [ "$active" != 1 ]; then
    notes='ipset kernel/renewal not tested — re-run with --active'
fi
if [ "$multiport_missing" = 1 ]; then
    notes="${notes:+$notes; }set QK_TCP_DPORTS=\"\" (no multiport for default 80,443)"
fi
if [ -n "$notes" ]; then
    echo "Result: SUPPORTED ($warnings warnings; $notes)"
else
    echo "Result: SUPPORTED ($warnings warnings)"
fi
