#!/usr/bin/env bash
# End-to-end SOC exercise with real traffic, real sensors and a real firewall.
#
#   sudo ./lab_demo.sh --apply [--weak-account] [--keep]
#   sudo ./lab_demo.sh --cleanup
#
# Run setup_soc.sh --apply first. Then this script:
#   1. builds a small lab network: bridge soc-br0 (192.168.77.1, the SOC host)
#      and two "attacker" network namespaces with internet-style addresses,
#      203.0.113.50 and 198.51.100.23 (documentation ranges, never real hosts)
#   2. makes sure rsyslog and sshd are running, starts a tiny web server on
#      192.168.77.1:8080 and a Suricata instance listening on soc-br0
#   3. attacker 1 guesses SSH passwords (and, with --weak-account, finally
#      gets in to a throwaway account "socdemo"); attacker 2 port-scans and
#      sends a web-shell request
#   4. runs log_analyzer.py and response_engine.py --once, proves the blocks
#      work by retrying from the attackers, and prints the evidence
#   5. if fail2ban is installed, attacker 3 (192.0.2.77) shows fail2ban's
#      own ban after 3 tries
#
# Everything it creates is removed by --cleanup (or at the end, unless --keep).
# Your own address is never involved: the attackers live in namespaces.
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOC_HOME="${SOC_HOME:-/opt/soc}"
export SOC_HOME
SOC_SCRIPTS="$SOC_HOME/scripts"
[[ -x "$SOC_SCRIPTS/log_analyzer.py" ]] || SOC_SCRIPTS="$SCRIPT_DIR"
BR=soc-br0; HOST_IP=192.168.77.1
declare -A ATTACKERS=([soc-att1]=203.0.113.50 [soc-att2]=198.51.100.23 [soc-att3]=192.0.2.77)
RUN_DIR=/run/soc-demo
APPLY=0; WEAK=0; KEEP=0; CLEANUP=0

for a in "$@"; do
    case "$a" in
        --apply) APPLY=1 ;; --weak-account) WEAK=1 ;; --keep) KEEP=1 ;; --cleanup) CLEANUP=1 ;;
        -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
        *) echo "unknown option: $a" >&2; exit 1 ;;
    esac
done
[[ $EUID -eq 0 ]] || { echo "needs root (network namespaces, iptables)" >&2; exit 1; }

step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

cleanup() {
    step "Cleanup"
    for pidfile in "$RUN_DIR"/*.pid; do
        [[ -f "$pidfile" ]] && kill "$(cat "$pidfile")" 2>/dev/null; rm -f "$pidfile"
    done
    for ns in "${!ATTACKERS[@]}"; do
        ip netns del "$ns" 2>/dev/null
        ip link del "veth-$ns" 2>/dev/null
        "$SOC_SCRIPTS/unblock_ip.sh" "${ATTACKERS[$ns]}" "demo cleanup" >/dev/null 2>&1
        fail2ban-client set sshd unbanip "${ATTACKERS[$ns]}" >/dev/null 2>&1
    done
    ip link del "$BR" 2>/dev/null
    if id socdemo >/dev/null 2>&1 && [[ -f "$RUN_DIR/created-socdemo" ]]; then
        userdel -r socdemo 2>/dev/null; echo "removed account socdemo"
    fi
    rm -rf "$RUN_DIR"
    echo "lab network removed (logs, alerts and reports in $SOC_HOME are kept)"
}

if [[ $CLEANUP == 1 ]]; then cleanup; exit 0; fi
if [[ $APPLY == 0 ]]; then
    sed -n '2,24p' "$0"; echo; echo "Add --apply to run it."; exit 0
fi
mkdir -p "$RUN_DIR" "$SOC_HOME"/{logs,alerts,reports}

# ------------------------------------------------------------- network
step "1. Lab network"
ip link add "$BR" type bridge 2>/dev/null
ip addr replace "$HOST_IP/24" dev "$BR"
ip link set "$BR" up
for ns in "${!ATTACKERS[@]}"; do
    aip="${ATTACKERS[$ns]}"
    ip netns add "$ns" 2>/dev/null
    ip link add "veth-$ns" type veth peer name eth0 netns "$ns" 2>/dev/null
    ip link set "veth-$ns" master "$BR" up
    ip -n "$ns" addr replace "$aip/32" dev eth0
    ip -n "$ns" link set lo up
    ip -n "$ns" link set eth0 up
    ip -n "$ns" route replace "$HOST_IP/32" dev eth0
    ip -n "$ns" route replace default via "$HOST_IP" dev eth0 onlink 2>/dev/null
    ip route replace "$aip/32" dev "$BR"
    echo "   attacker $ns = $aip"
done
sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf."$BR".rp_filter=0

# ------------------------------------------------------------ services
step "2. Sensors and services"
if ! pgrep -x rsyslogd >/dev/null; then
    rsyslogd && echo "   started rsyslogd"
fi
if ! pgrep -x sshd >/dev/null; then
    mkdir -p /run/sshd; ssh-keygen -A >/dev/null
    /usr/sbin/sshd && echo "   started sshd"
fi
SSH_PORT="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}')"; SSH_PORT="${SSH_PORT:-22}"
mkdir -p "$RUN_DIR/www/uploads"; echo "<h1>SOC lab web server</h1>" > "$RUN_DIR/www/index.html"
(cd "$RUN_DIR/www" && exec python3 -m http.server 8080 --bind "$HOST_IP" >"$RUN_DIR/http.log" 2>&1) &
echo $! > "$RUN_DIR/http.pid"
suricata -c /etc/suricata/suricata.yaml --af-packet="$BR" -l "$SOC_HOME/logs" \
         --pidfile "$RUN_DIR/suricata.pid" -D >/dev/null 2>&1
for _ in $(seq 1 60); do
    grep -qi "engine started" "$SOC_HOME/logs/suricata.log" 2>/dev/null && break; sleep 1
done
echo "   suricata on $BR (pid $(cat "$RUN_DIR/suricata.pid" 2>/dev/null)), web server on $HOST_IP:8080, sshd on port $SSH_PORT"
if pgrep -f fail2ban-server >/dev/null; then
    F2B_WAS_RUNNING=1
    echo "   fail2ban is running: it may ban attacker 1 after 3 tries (that is fine, see README)"
else
    F2B_WAS_RUNNING=0
fi

if [[ $WEAK == 1 ]] && ! id socdemo >/dev/null 2>&1; then
    useradd -m -s /bin/bash socdemo && echo 'socdemo:Winter2026!' | chpasswd
    touch "$RUN_DIR/created-socdemo"
    echo "   created throwaway account socdemo with a weak password (removed at cleanup)"
fi

# ------------------------------------------------------------- attacks
step "3. Attacks"
echo "-- attacker 1 (203.0.113.50): SSH password guessing"
extra=()
[[ $WEAK == 1 ]] && extra=(--success 'socdemo:Winter2026!')
ip netns exec soc-att1 "$SCRIPT_DIR/simulate_attacks.sh" "$HOST_IP" --ssh 6 --ssh-port "$SSH_PORT" "${extra[@]}"
echo "-- attacker 2 (198.51.100.23): port scan, then a web shell request"
ip netns exec soc-att2 "$SCRIPT_DIR/simulate_attacks.sh" "$HOST_IP" --scan --web 8080
sleep 3   # let rsyslog and Suricata flush

# ------------------------------------------------------- detect / respond
step "4. Detection"
python3 "$SOC_SCRIPTS/log_analyzer.py"
cp "$SOC_HOME/reports/analysis_report.json" "$SOC_HOME/reports/last_demo_report.json"

step "5. Automated response"
python3 "$SOC_SCRIPTS/response_engine.py" --once

step "6. Proof the blocks hold"
for ns in soc-att1 soc-att2; do
    if ip netns exec "$ns" curl -s -o /dev/null --max-time 3 "http://$HOST_IP:8080/"; then
        echo "   $ns (${ATTACKERS[$ns]}) can STILL reach the web server"
    else
        echo "   $ns (${ATTACKERS[$ns]}) is cut off (web request timed out)"
    fi
done
iptables -L SOC_BLOCK -n -v --line-numbers   # packet counters show the dropped retries

if command -v fail2ban-client >/dev/null; then
    step "7. fail2ban, the faster first layer (attacker 3, 192.0.2.77)"
    if [[ $F2B_WAS_RUNNING == 0 ]]; then
        mkdir -p /run/fail2ban
        fail2ban-client start >/dev/null 2>&1; sleep 2
    fi
    ip netns exec soc-att3 "$SCRIPT_DIR/simulate_attacks.sh" "$HOST_IP" --ssh 5 --ssh-port "$SSH_PORT"
    sleep 2
    fail2ban-client status sshd
    [[ $F2B_WAS_RUNNING == 0 ]] && fail2ban-client stop >/dev/null 2>&1
fi

step "Evidence"
echo "-- $SOC_HOME/logs/blocked_ips.log";      tail -n 5 "$SOC_HOME/logs/blocked_ips.log"
echo "-- $SOC_HOME/alerts/all_alerts.log";     tail -n 8 "$SOC_HOME/alerts/all_alerts.log"
echo "-- $SOC_HOME/logs/response_actions.log"; tail -n 8 "$SOC_HOME/logs/response_actions.log"
echo "-- playbooks";                            python3 "$SOC_SCRIPTS/playbook_tracker.py" list | tail -n 5

if [[ $KEEP == 0 ]]; then cleanup; else echo; echo "Kept the lab network. Remove it with: sudo $0 --cleanup"; fi
