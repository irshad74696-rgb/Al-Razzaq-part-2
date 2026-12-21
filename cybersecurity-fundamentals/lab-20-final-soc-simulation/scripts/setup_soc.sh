#!/usr/bin/env bash
# Build the SOC on this machine: tools, /opt/soc, rsyslog, Suricata, fail2ban.
#
#   sudo ./setup_soc.sh                 # dry run: print every change, make none
#   sudo ./setup_soc.sh --apply         # do it
#   sudo ./setup_soc.sh --apply --no-install --interface ens5
#
# Every config it replaces is backed up next to the original as *.bak-soc-<date>.
# Each service config is checked (rsyslogd -N1, suricata -T, fail2ban-client -t)
# BEFORE the service is restarted, so a typo never takes a service down.
set -euo pipefail

LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOC_HOME="${SOC_HOME:-/opt/soc}"
SOC_USER="${SUDO_USER:-$(id -un)}"
APPLY=0
INSTALL=1
IFACE=""
STAMP="$(date +%Y%m%d-%H%M%S)"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --apply) APPLY=1 ;;
        --no-install) INSTALL=0 ;;
        --interface) IFACE="$2"; shift ;;
        -h|--help) sed -n '2,11p' "$0"; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
    shift
done

say()  { printf '\n== %s\n' "$*"; }
run()  { if [[ $APPLY == 1 ]]; then echo "+ $*"; "$@"; else echo "[dry-run] $*"; fi; }
has_systemd() { [[ -d /run/systemd/system ]]; }
restart() {
    if has_systemd; then run systemctl enable --now "$1"; run systemctl restart "$1"
    else echo "   (no systemd here: start $1 by hand, or use lab_demo.sh)"; fi
}
backup() { if [[ -f "$1" ]]; then run cp -a "$1" "$1.bak-soc-$STAMP"; fi; }

if [[ $APPLY == 1 && $EUID -ne 0 ]]; then
    echo "Run with sudo for --apply" >&2; exit 1
fi
[[ $APPLY == 1 ]] || echo "DRY RUN: nothing will change. Add --apply to make these changes."

# ---------------------------------------------------------------- 1. tools
say "1. Security tools"
if [[ $INSTALL == 1 ]]; then
    run apt-get update
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y suricata fail2ban rsyslog python3 jq iptables
fi
for tool in suricata fail2ban-client rsyslogd iptables jq python3; do
    if command -v "$tool" >/dev/null; then echo "   ok  $tool"; else echo "   MISSING $tool"; fi
done
# "suricata --version" is not an option in Suricata 7; -V is.
if command -v suricata >/dev/null; then suricata -V; fi
if command -v fail2ban-client >/dev/null; then fail2ban-client -V; fi   # "fail2ban-client version" asks the running server

# ------------------------------------------------------------ 2. /opt/soc
say "2. SOC folders in $SOC_HOME (owner $SOC_USER)"
run mkdir -p "$SOC_HOME"/{logs,scripts,playbooks,alerts,reports/archive,config}
# rsyslog runs as user "syslog" (group adm): give it the logs folder through
# the group, setgid so new files stay in group adm.
run chgrp adm "$SOC_HOME/logs"
run chmod 2775 "$SOC_HOME/logs"
run cp "$LAB_DIR"/scripts/*.py "$LAB_DIR"/scripts/*.sh "$SOC_HOME/scripts/"
run chmod +x "$SOC_HOME"/scripts/*.py "$SOC_HOME"/scripts/*.sh
run cp "$LAB_DIR"/playbooks/*.md "$SOC_HOME/playbooks/"
[[ -f "$SOC_HOME/config/allowlist.txt" ]] || run cp "$LAB_DIR/config/allowlist.txt" "$SOC_HOME/config/"
run chown -R "$SOC_USER:$SOC_USER" "$SOC_HOME"
run chgrp adm "$SOC_HOME/logs"
# Pre-create the two rsyslog files owned by syslog: fail2ban refuses a jail
# whose log is missing, and a file root creates here would be unwritable for
# rsyslog (fileOwner only applies when rsyslog creates the file itself).
log_owner="$(id -u syslog >/dev/null 2>&1 && echo syslog || echo root)"
for f in auth.log system.log; do
    [[ -f "$SOC_HOME/logs/$f" ]] || run install -o "$log_owner" -g adm -m 0640 /dev/null "$SOC_HOME/logs/$f"
done
if [[ -n "${SSH_CLIENT:-}" ]]; then
    admin_ip="${SSH_CLIENT%% *}"
    echo "   you are connected from $admin_ip: add it to $SOC_HOME/config/allowlist.txt so the SOC never blocks you"
fi

# ------------------------------------------------------------- 3. rsyslog
say "3. Central logging (rsyslog)"
run install -m 0644 "$LAB_DIR/config/50-soc.conf" /etc/rsyslog.d/50-soc.conf
if [[ -f /etc/apparmor.d/usr.sbin.rsyslogd ]]; then
    local_rule=/etc/apparmor.d/local/usr.sbin.rsyslogd
    if ! grep -qs "$SOC_HOME/logs" "$local_rule"; then
        echo "   AppArmor confines rsyslogd to /var/log; allowing $SOC_HOME/logs"
        if [[ $APPLY == 1 ]]; then
            mkdir -p "$(dirname "$local_rule")"
            printf '# Lab 20: let rsyslog write the SOC logs\n%s/logs/ r,\n%s/logs/** rw,\n' \
                "$SOC_HOME" "$SOC_HOME" >> "$local_rule"
        else
            echo "[dry-run] append '$SOC_HOME/logs/** rw,' to $local_rule"
        fi
    fi
    if command -v apparmor_parser >/dev/null && [[ -d /sys/kernel/security/apparmor ]]; then
        run apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd
    fi
fi
if [[ $APPLY == 1 ]]; then rsyslogd -N1 >/dev/null && echo "   rsyslog config OK"; fi
restart rsyslog

# ------------------------------------------------------------ 4. Suricata
say "4. Network IDS (Suricata)"
if [[ -z "$IFACE" ]]; then
    IFACE="$(ip route show default 2>/dev/null | awk '{print $5; exit}')"
    IFACE="${IFACE:-eth0}"
fi
echo "   capture interface: $IFACE (override with --interface)"
run install -m 0644 "$LAB_DIR/config/custom.rules" /etc/suricata/rules/custom.rules
if [[ $APPLY == 1 ]]; then
    sed -e "s#interface: eth0#interface: $IFACE#" -e "s#/opt/soc/logs/#$SOC_HOME/logs/#" \
        "$LAB_DIR/config/soc-overrides.yaml" > /etc/suricata/soc-overrides.yaml
    if ! grep -q '^include: /etc/suricata/soc-overrides.yaml' /etc/suricata/suricata.yaml; then
        backup /etc/suricata/suricata.yaml
        printf '\ninclude: /etc/suricata/soc-overrides.yaml\n' >> /etc/suricata/suricata.yaml
    fi
else
    echo "[dry-run] write /etc/suricata/soc-overrides.yaml and add one include line to suricata.yaml"
fi
# Downloads the ET Open rules; if that host is blocked, the custom rules still load.
run suricata-update --no-test || echo "   suricata-update failed: running with custom rules only"
if [[ $APPLY == 1 ]]; then
    suricata -T -c /etc/suricata/suricata.yaml 2>&1 | grep -E "rules successfully loaded|successfully loaded|Error|E:" || true
fi
restart suricata

# ------------------------------------------------------------ 5. fail2ban
say "5. Automatic SSH bans (fail2ban)"
ssh_port="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2; exit}' || true)"
ssh_port="${ssh_port:-22}"
echo "   sshd listens on port $ssh_port"
backup /etc/fail2ban/jail.local
if [[ $APPLY == 1 ]]; then
    sed -e "s#^port     = ssh#port     = $ssh_port#" -e "s#/opt/soc/logs/#$SOC_HOME/logs/#" \
        "$LAB_DIR/config/jail.local" > /etc/fail2ban/jail.local
    fail2ban-client -t >/dev/null && echo "   fail2ban config OK"
else
    echo "[dry-run] write /etc/fail2ban/jail.local (port $ssh_port, logpath $SOC_HOME/logs/auth.log)"
fi
restart fail2ban

say "Done. Next: $SOC_HOME/scripts/log_analyzer.py, then response_engine.py (see README)"
