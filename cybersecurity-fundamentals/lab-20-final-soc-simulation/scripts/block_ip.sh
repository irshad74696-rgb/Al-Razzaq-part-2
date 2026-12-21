#!/usr/bin/env bash
# Block one IP address at the firewall, log it, and raise an IP_BLOCKED alert.
#
#   sudo block_ip.sh <IP_ADDRESS> <REASON> [--dry-run]
#
# Rules go in a dedicated SOC_BLOCK chain that is jumped to from the top of
# INPUT and FORWARD. That keeps SOC blocks apart from UFW / fail2ban rules,
# makes "what have we blocked?" one command, and lets unblock_ip.sh remove
# exactly one rule:
#
#   sudo iptables -L SOC_BLOCK -n --line-numbers
#
# Safety: refuses invalid addresses, anything in the allowlist (loopback, the
# SOC host's own addresses, $SOC_HOME/config/allowlist.txt), and never adds the
# same rule twice. Exit codes: 0 blocked (or already blocked), 1 usage/invalid,
# 2 allowlisted, 3 firewall error.
set -uo pipefail

SOC_HOME="${SOC_HOME:-/opt/soc}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="${SOC_HOME}/logs/blocked_ips.log"
ALLOWLIST="${SOC_ALLOWLIST:-${SOC_HOME}/config/allowlist.txt}"
CHAIN="SOC_BLOCK"
DRY_RUN="${SOC_DRY_RUN:-0}"

IP_ADDRESS="${1:-}"
REASON="${2:-manual}"
[[ "${3:-}" == "--dry-run" ]] && DRY_RUN=1
TIMESTAMP=$(date '+%Y-%m-%d %H:%M:%S')

log() {
    mkdir -p "$(dirname "$LOG_FILE")"
    printf '%s %s ip=%s reason="%s"%s\n' "$TIMESTAMP" "$1" "$IP_ADDRESS" "$REASON" "${2:-}" >> "$LOG_FILE"
}

alert() {
    python3 "${SCRIPT_DIR}/send_alert.py" "$@" >/dev/null 2>&1 || true
}

if [[ -z "$IP_ADDRESS" ]]; then
    echo "Usage: $0 <IP_ADDRESS> <REASON> [--dry-run]" >&2
    exit 1
fi

# Reason goes into an iptables comment and a log line: keep it tame.
REASON="$(printf '%s' "$REASON" | tr -c 'A-Za-z0-9_.:/ -' '_' | cut -c1-200)"

# --- 1. validate -------------------------------------------------------------
valid_ipv4() {
    local ip="$1" octet
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    for octet in "${BASH_REMATCH[@]:1}"; do
        [[ "$octet" =~ ^0[0-9] ]] && return 1     # 010 is octal to some tools
        (( octet <= 255 )) || return 1
    done
}
valid_ipv6() {
    [[ "$1" == *:* ]] && python3 -c 'import ipaddress,sys; ipaddress.IPv6Address(sys.argv[1])' "$1" 2>/dev/null
}

if valid_ipv4 "$IP_ADDRESS"; then
    IPT=iptables
elif valid_ipv6 "$IP_ADDRESS"; then
    IPT=ip6tables
else
    echo "Error: '$IP_ADDRESS' is not a valid IPv4 or IPv6 address" >&2
    log "REJECTED_INVALID"
    exit 1
fi
if [[ "$IP_ADDRESS" == "0.0.0.0" || "$IP_ADDRESS" == "255.255.255.255" || "$IP_ADDRESS" == "::" ]]; then
    echo "Error: refusing to block $IP_ADDRESS" >&2
    exit 1
fi

# --- 2. allowlist ------------------------------------------------------------
read -r -a own_ips <<< "$(hostname -I 2>/dev/null || true)"
if python3 - "$IP_ADDRESS" "$ALLOWLIST" "${own_ips[@]}" <<'PY'
import ipaddress, sys
ip = ipaddress.ip_address(sys.argv[1])
nets = ["127.0.0.0/8", "::1/128"] + sys.argv[3:]
try:
    nets += [l.split("#")[0].strip() for l in open(sys.argv[2])]
except OSError:
    pass
for n in filter(None, nets):
    try:
        net = ipaddress.ip_network(n, strict=False)
    except ValueError:
        continue
    if net.version == ip.version and ip in net:
        sys.exit(0)
sys.exit(1)
PY
then
    echo "Not blocking $IP_ADDRESS: it is allowlisted (loopback, this host, or $ALLOWLIST)" >&2
    log "SKIPPED_ALLOWLISTED"
    exit 2
fi

# --- 3. firewall -------------------------------------------------------------
if [[ "$DRY_RUN" == "1" ]]; then
    echo "[dry-run] would run: $IPT -I $CHAIN 1 -s $IP_ADDRESS -j DROP (reason: $REASON)"
    log "DRY_RUN"
    exit 0
fi
if [[ $EUID -ne 0 ]]; then
    echo "Error: iptables needs root. Run: sudo $0 $IP_ADDRESS \"$REASON\"" >&2
    log "FAILED" " error=not_root"
    alert BLOCK_FAILED "could not block $IP_ADDRESS ($REASON): not root"
    exit 3
fi

ensure_chain() {
    $IPT -N "$CHAIN" 2>/dev/null || true
    local parent
    for parent in INPUT FORWARD; do
        $IPT -C "$parent" -j "$CHAIN" 2>/dev/null || $IPT -I "$parent" 1 -j "$CHAIN"
    done
}

if ! ensure_chain; then
    log "FAILED" " error=chain"
    alert BLOCK_FAILED "could not create $CHAIN chain for $IP_ADDRESS"
    exit 3
fi

# "iptables -C" only matches a rule exactly, comment included, so it never
# finds an earlier block (each has its own timestamp comment). Look by source.
[[ $IPT == iptables ]] && want="$IP_ADDRESS/32" || want="$IP_ADDRESS/128"
if $IPT -S "$CHAIN" 2>/dev/null | grep -qF -- "-s $want "; then
    echo "IP $IP_ADDRESS is already blocked"
    log "ALREADY_BLOCKED"
    exit 0
fi

if ! $IPT -I "$CHAIN" 1 -s "$IP_ADDRESS" -m comment --comment "soc: ${REASON:0:200} ${TIMESTAMP}" -j DROP; then
    echo "Error: $IPT refused the rule for $IP_ADDRESS" >&2
    log "FAILED" " error=iptables"
    alert BLOCK_FAILED "iptables refused the rule for $IP_ADDRESS ($REASON)"
    exit 3
fi

log "BLOCKED" " tool=$IPT chain=$CHAIN"
alert IP_BLOCKED "$IP_ADDRESS blocked for: $REASON"
echo "IP $IP_ADDRESS blocked for: $REASON"
