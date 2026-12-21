#!/usr/bin/env bash
# Generate attack traffic against a SOC host you own, to test detection.
#
#   simulate_attacks.sh TARGET [--ssh N] [--ssh-port P] [--success USER:PASS]
#                              [--scan] [--web PORT]
#
#   --ssh N            N failed SSH password logins (users: invalid_user, admin, root, ...)
#   --success U:P      then one login that WORKS, to test the escalation path
#   --scan             SYN scan of ports 1-200 (nmap if installed, else bash /dev/tcp)
#   --web PORT         a web-shell style request: GET /uploads/shell.php?cmd=id
#
# Only run this against machines you are allowed to attack. lab_demo.sh runs it
# from a separate network namespace, so the "attacker" has its own IP address
# and the block can be tested without locking yourself out.
set -uo pipefail

TARGET="${1:-}"; shift || true
SSH_TRIES=0; SSH_PORT=22; SUCCESS=""; SCAN=0; WEB_PORT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --ssh) SSH_TRIES="$2"; shift ;;
        --ssh-port) SSH_PORT="$2"; shift ;;
        --success) SUCCESS="$2"; shift ;;
        --scan) SCAN=1 ;;
        --web) WEB_PORT="$2"; shift ;;
        *) echo "unknown option: $1" >&2; exit 1 ;;
    esac
    shift
done
if [[ -z "$TARGET" ]]; then sed -n '2,13p' "$0"; exit 1; fi

SSH_OPTS=(-p "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
          -o ConnectTimeout=3 -o PreferredAuthentications=password -o PubkeyAuthentication=no
          -o NumberOfPasswordPrompts=1 -o LogLevel=ERROR)

if (( SSH_TRIES > 0 )); then
    users=(invalid_user admin root test oracle ubuntu)
    if ! command -v sshpass >/dev/null; then
        echo "sshpass not installed: using BatchMode (logs 'Invalid user', no password tries)"
    fi
    for ((i = 1; i <= SSH_TRIES; i++)); do
        u="${users[$(( (i - 1) % ${#users[@]} ))]}"
        if command -v sshpass >/dev/null; then
            sshpass -p "wrong-password-$i" ssh "${SSH_OPTS[@]}" "$u@$TARGET" true 2>/dev/null
        else
            ssh "${SSH_OPTS[@]}" -o BatchMode=yes "$u@$TARGET" true 2>/dev/null
        fi
        echo "ssh attempt $i as $u: exit $?"
        sleep 1
    done
fi

if [[ -n "$SUCCESS" ]]; then
    # shellcheck disable=SC2016  # $(id -un) runs on the target, not here
    if sshpass -p "${SUCCESS#*:}" ssh "${SSH_OPTS[@]}" "${SUCCESS%%:*}@$TARGET" 'echo "logged in as $(id -un)"'; then
        echo "guessed password worked for ${SUCCESS%%:*}"
    else
        echo "login as ${SUCCESS%%:*} failed (blocked already, or password auth is off)"
    fi
fi

if (( SCAN )); then
    if command -v nmap >/dev/null && [[ $EUID -eq 0 ]]; then
        nmap -sS -Pn -n -T4 --max-retries 0 -p 1-200 "$TARGET" | grep -E "open|Nmap done"
    else
        for port in $(seq 1 200); do
            timeout 0.3 bash -c "exec 3<>/dev/tcp/$TARGET/$port" 2>/dev/null && echo "open: $port"
        done
        echo "scan of 200 ports done"
    fi
fi

if [[ -n "$WEB_PORT" ]]; then
    code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 \
            "http://$TARGET:$WEB_PORT/uploads/shell.php?cmd=id")"
    echo "web shell request: HTTP ${code:-no answer}"
fi
