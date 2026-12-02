#!/usr/bin/env bash
# common.sh: helpers shared by system-update.sh and security-update.sh.
# Sourced, never run directly.
#
# Environment overrides (all optional, mainly for testing):
#   LOG_FILE_OVERRIDE=path      write the log here instead of /var/log/...
#   LOCK_FILE=path              lock shared by both scripts (default /run/lock/security-automation.lock)
#   LOCK_WAIT=seconds           how long to wait for the other script to finish (default 1800)
#   REBOOT_REQUIRED_FILE=path   flag file to check (default /var/run/reboot-required)
#   SECAUTO_ALLOW_NONROOT=1     skip the root check (the test suite uses fake apt tools)

# apt must never stop and ask a question when cron runs it at 2 AM.
export DEBIAN_FRONTEND=noninteractive
APT_OPTS=(-q -y
          -o DPkg::Lock::Timeout=300
          -o Dpkg::Options::=--force-confdef
          -o Dpkg::Options::=--force-confold)

DRY_RUN=0
REBOOT_REQUIRED_FILE="${REBOOT_REQUIRED_FILE:-/var/run/reboot-required}"

# Use the requested log file if we can write to it, otherwise fall back to
# ~/.local/state/security-automation/ so a non-root dry run still logs.
pick_log_file() {
    local want="${LOG_FILE_OVERRIDE:-$1}"
    if [[ -e "$want" && -w "$want" ]] || [[ ! -e "$want" && -w "$(dirname "$want")" ]]; then
        LOG_FILE="$want"
    else
        LOG_FILE="${XDG_STATE_HOME:-$HOME/.local/state}/security-automation/$(basename "$want")"
        mkdir -p "$(dirname "$LOG_FILE")"
    fi
    touch "$LOG_FILE"
}

# log_message [LEVEL] text...   -> "[2026-12-02 02:00:01] [INFO] text" to console and log.
# The timestamp is taken per message: one taken at start-up would stamp a
# 20-minute upgrade's last line with the time it began.
log_message() {
    local level=INFO
    if [[ $# -gt 1 && "$1" =~ ^(INFO|WARN|ERROR)$ ]]; then level="$1"; shift; fi
    printf '[%s] [%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$level" "$*" | tee -a "$LOG_FILE"
}

# Run a command with its full output going to the log only (apt is chatty),
# and return the command's own exit status.
run_logged() {
    printf -- '--- $ %s\n' "$*" >> "$LOG_FILE"
    local rc=0
    "$@" >> "$LOG_FILE" 2>&1 || rc=$?
    printf -- '--- exit %d\n' "$rc" >> "$LOG_FILE"
    return "$rc"
}

is_root() { (( EUID == 0 )) || [[ "${SECAUTO_ALLOW_NONROOT:-0}" == 1 ]]; }

require_root_unless_dry_run() {
    if ! is_root && (( ! DRY_RUN )); then
        echo "error: installing packages needs root. Run with sudo, or add --dry-run to only look." >&2
        exit 1
    fi
}

# Both scripts take the same lock, so the 2 AM and 3 AM cron jobs can never
# run apt at the same time even if the first one is still going.
take_lock() {
    local lock="${LOCK_FILE:-/run/lock/security-automation.lock}"
    # A non-root dry run cannot open root's lock file; it installs nothing,
    # so a private lock is enough.
    if ! { exec 9>"$lock"; } 2>/dev/null; then
        lock="${TMPDIR:-/tmp}/security-automation.$EUID.lock"
        exec 9>"$lock"
    fi
    if ! flock -w "${LOCK_WAIT:-1800}" 9; then
        log_message ERROR "Another update run still holds $lock, giving up"
        exit 4
    fi
}

# Refresh the package lists. Skipped (with a warning) for a non-root dry run,
# because apt-get update needs root to write /var/lib/apt/lists.
refresh_package_lists() {
    if (( DRY_RUN )) && ! is_root; then
        log_message WARN "Dry run without root: using the package lists already on disk"
        return 0
    fi
    run_logged apt-get "${APT_OPTS[@]}" update
}

# Lines of "apt list --upgradable" that come from a -security pocket, e.g.
#   openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: ...]
# Matching the suite field (after the slash) avoids false hits on package
# names that happen to contain the word "security".
security_upgradable() {
    apt list --upgradable 2>/dev/null | grep -E '^[^/ ]+/[^ ]*-security' || true
}

check_reboot_required() {
    if [[ -f "$REBOOT_REQUIRED_FILE" ]]; then
        local pkgs=""
        if [[ -f "$REBOOT_REQUIRED_FILE.pkgs" ]]; then
            pkgs=$(sort -u "$REBOOT_REQUIRED_FILE.pkgs" | paste -sd ' ' -)
        fi
        log_message WARN "Reboot required${pkgs:+ (by: $pkgs)}. Not rebooting automatically: schedule it."
    else
        log_message "No reboot required"
    fi
}
