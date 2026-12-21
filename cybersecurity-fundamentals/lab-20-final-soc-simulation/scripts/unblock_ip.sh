#!/usr/bin/env bash
# Remove a block added by block_ip.sh (false positive, or the incident is over).
#
#   sudo unblock_ip.sh <IP_ADDRESS> [REASON]
#   sudo unblock_ip.sh --list
set -uo pipefail

SOC_HOME="${SOC_HOME:-/opt/soc}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="${SOC_HOME}/logs/blocked_ips.log"
CHAIN="SOC_BLOCK"

if [[ "${1:-}" == "--list" ]]; then
    iptables -L "$CHAIN" -n -v --line-numbers 2>/dev/null || echo "(no IPv4 $CHAIN chain)"
    ip6tables -L "$CHAIN" -n -v --line-numbers 2>/dev/null || true
    exit 0
fi

IP_ADDRESS="${1:-}"
REASON="${2:-manual unblock}"
if [[ -z "$IP_ADDRESS" ]]; then
    echo "Usage: $0 <IP_ADDRESS> [REASON] | --list" >&2
    exit 1
fi
[[ "$IP_ADDRESS" == *:* ]] && IPT=ip6tables || IPT=iptables
if [[ $EUID -ne 0 ]]; then
    echo "Error: needs root" >&2
    exit 3
fi

removed=0
# A rule may carry any comment, so delete by line number, highest first.
while read -r num; do
    $IPT -D "$CHAIN" "$num" && removed=$((removed + 1))
done < <($IPT -L "$CHAIN" -n --line-numbers 2>/dev/null \
         | awk -v ip="$IP_ADDRESS" '$2=="DROP" && ($5==ip || $5==ip"/32" || $4==ip || $4==ip"/128") {print $1}' | sort -rn)

TS=$(date '+%Y-%m-%d %H:%M:%S')
if (( removed > 0 )); then
    printf '%s UNBLOCKED ip=%s reason="%s" rules=%d\n' "$TS" "$IP_ADDRESS" "$REASON" "$removed" >> "$LOG_FILE"
    python3 "${SCRIPT_DIR}/send_alert.py" IP_UNBLOCKED "$IP_ADDRESS unblocked: $REASON" >/dev/null 2>&1 || true
    echo "Removed $removed rule(s) for $IP_ADDRESS"
else
    echo "No $CHAIN rule found for $IP_ADDRESS"
fi
