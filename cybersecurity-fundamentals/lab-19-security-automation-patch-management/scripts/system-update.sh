#!/usr/bin/env bash
# system-update.sh: refresh package lists, upgrade everything, clean up, and
# report whether a reboot is needed. Every step is logged with a timestamp.
#
#   sudo ./system-update.sh              # real run (what cron does)
#   ./system-update.sh --dry-run         # simulate: shows what would change, installs nothing
#   sudo ./system-update.sh --no-cleanup # skip autoremove/autoclean
#
# Log: /var/log/system-update.log (or ~/.local/state/security-automation/ if not writable)
# Exit codes: 0 ok, 1 usage/not root, 2 apt update failed, 3 upgrade failed, 4 lock busy
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$HERE/common.sh"

CLEANUP=1

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "${BASH_SOURCE[0]}"; }

update_package_lists() {
    log_message "Starting package list update..."
    if refresh_package_lists; then
        log_message "Package lists updated"
    else
        log_message ERROR "apt-get update failed (see $LOG_FILE). Check network and /etc/apt/sources.list*"
        return 1
    fi
}

upgrade_packages() {
    local plan count
    # "apt-get -s" simulates: every package it would install is one "Inst" line.
    plan=$(apt-get -s upgrade 2>/dev/null | grep '^Inst ' || true)
    count=$(grep -c '^Inst ' <<<"$plan" || true)
    if (( count == 0 )); then
        log_message "System is up to date, nothing to upgrade"
        return 0
    fi
    log_message "$count package(s) to upgrade: $(awk '{print $2}' <<<"$plan" | paste -sd ' ' - | cut -c1-400)"

    if (( DRY_RUN )); then
        log_message "Dry run: not installing anything"
        return 0
    fi
    log_message "Starting package upgrade..."
    if run_logged apt-get "${APT_OPTS[@]}" upgrade; then
        log_message "Upgrade completed: $count package(s)"
    else
        log_message ERROR "apt-get upgrade failed (see $LOG_FILE). Try: sudo dpkg --configure -a"
        return 1
    fi
    # Plain "upgrade" never adds or removes packages, so a new kernel that
    # needs a new package is held back. Say so instead of hiding it.
    local held
    held=$(apt-get -s upgrade 2>/dev/null | sed -n '/kept back:/,/^[0-9]/p' | sed '1d;$d' | xargs || true)
    if [[ -n "$held" ]]; then
        log_message WARN "Kept back (need new dependencies, use 'apt full-upgrade' by hand): $held"
    fi
}

cleanup_system() {
    if (( DRY_RUN )); then
        local n
        n=$(apt-get -s autoremove 2>/dev/null | grep -c '^Remv ' || true)
        log_message "Dry run: autoremove would remove $n package(s)"
        return 0
    fi
    log_message "Starting cleanup..."
    run_logged apt-get "${APT_OPTS[@]}" autoremove --purge || log_message WARN "autoremove failed"
    run_logged apt-get "${APT_OPTS[@]}" autoclean || log_message WARN "autoclean failed"
    log_message "System cleanup completed"
}

main() {
    while (( $# )); do
        case "$1" in
            --dry-run) DRY_RUN=1 ;;
            --no-cleanup) CLEANUP=0 ;;
            -h|--help) usage; exit 0 ;;
            *) echo "unknown option: $1" >&2; usage >&2; exit 1 ;;
        esac
        shift
    done

    require_root_unless_dry_run
    pick_log_file /var/log/system-update.log
    take_lock

    log_message "=== Starting automated system update$( (( DRY_RUN )) && echo ' (dry run)') on $(hostname) ==="
    update_package_lists || { log_message ERROR "=== Update aborted ==="; exit 2; }
    upgrade_packages     || { log_message ERROR "=== Update aborted ==="; exit 3; }
    (( CLEANUP )) && cleanup_system
    check_reboot_required
    log_message "=== Update completed ==="
}

main "$@"
