#!/usr/bin/env bash
# Run the whole lab in one go.
#
#   ./scripts/run_lab.sh            # safe: every step is a dry run, nothing is installed
#   sudo ./scripts/run_lab.sh --apply   # real: snapshot, security updates, full upgrade
#
# Python: uses $PYTHON if set, else ~/secauto-venv/bin/python if that venv
# exists, else python3. psutil is optional (it lets the disk check see every
# filesystem); everything else is the standard library.
set -uo pipefail

APPLY=0
[[ "${1:-}" == "--apply" ]] && APPLY=1

LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
S="$LAB/scripts"
if [[ -n "${PYTHON:-}" ]]; then PY="$PYTHON"
elif [[ -x "$HOME/secauto-venv/bin/python" ]]; then PY="$HOME/secauto-venv/bin/python"
else PY=python3; fi

if (( APPLY )) && (( EUID != 0 )); then
    echo "--apply installs packages: run it with sudo" >&2
    exit 1
fi
DRY=(--dry-run); (( APPLY )) && DRY=()
NOREFRESH=(); (( EUID != 0 )) && NOREFRESH=(--no-refresh)

step() { printf '\n==== %s ====\n' "$1"; }

step "Environment"
echo "host: $(hostname)  user: $(id -un)  mode: $( (( APPLY )) && echo APPLY || echo 'dry run')"
echo "python: $("$PY" --version 2>&1) ($PY), psutil: $("$PY" -c 'import psutil; print(psutil.__version__)' 2>/dev/null || echo 'not installed, disk check covers / only')"
echo "pwsh: $(pwsh --version 2>/dev/null || echo 'not installed')"

step "1. Security monitor (before patching)"
"$PY" "$S/system_monitor.py" "${NOREFRESH[@]}"

step "2. Security monitor on the sample auth log (a staged SSH brute force)"
"$PY" "$S/system_monitor.py" --no-refresh --hours 0 --auth-log "$LAB/samples/auth-sample.log"

step "3. Security-only updates (Bash + unattended-upgrade)"
"$S/security-update.sh" "${DRY[@]}"

step "4. Patch manager: snapshot, security updates, verify, report"
"$PY" "$S/patch_manager.py" --security-only "${DRY[@]}"

step "5. Full system update (Bash)"
"$S/system-update.sh" "${DRY[@]}"

step "6. Rollback plan from the newest snapshot (printed, not run)"
"$PY" "$S/patch_manager.py" --rollback-plan latest

step "7. Windows patch simulation (PowerShell)"
if command -v pwsh >/dev/null 2>&1; then
    pwsh -NoProfile -File "$S/windows-patch-sim.ps1" -SecurityOnly -Seed 19 -NoDelay
else
    echo "pwsh not installed: sudo snap install powershell --classic"
fi

step "8. Security monitor (after)"
"$PY" "$S/system_monitor.py" "${NOREFRESH[@]}"

step "9. Scheduled jobs"
crontab -l 2>/dev/null | grep -E 'system-update|security-update|system_monitor|patch_manager' \
    || echo "No lab jobs in this user's crontab yet. See $LAB/cron/crontab.example"
