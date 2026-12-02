#!/usr/bin/env bash
# security-update.sh: find pending security updates and install only those,
# using unattended-upgrade, then confirm nothing security-related is left.
#
#   sudo ./security-update.sh            # real run (what cron does)
#   ./security-update.sh --dry-run       # list security updates, install nothing
#
# Log: /var/log/security-update.log (or ~/.local/state/security-automation/ if not writable)
# Exit codes: 0 ok, 1 usage/not root, 2 apt update failed, 3 install failed or
#             security updates still pending, 4 lock busy
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
source "$HERE/common.sh"

SECURITY_COUNT=0

usage() { awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "${BASH_SOURCE[0]}"; }

check_security_updates() {
    log_message "Checking for security updates..."
    if ! refresh_package_lists; then
        log_message ERROR "apt-get update failed (see $LOG_FILE)"
        return 1
    fi
    local list
    list=$(security_upgradable)
    SECURITY_COUNT=$(grep -c . <<<"$list" || true)
    if (( SECURITY_COUNT == 0 )); then
        log_message "No security updates pending"
        return 0
    fi
    log_message WARN "$SECURITY_COUNT security update(s) pending:"
    # "openssl/jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]"
    #   -> "  openssl 3.0.2-0ubuntu1.15 -> 3.0.2-0ubuntu1.18"
    while read -r name_suite new _arch _ _ old; do
        log_message "  ${name_suite%%/*} ${old%]} -> $new"
    done <<<"$list"
}

ensure_unattended_upgrades() {
    command -v unattended-upgrade >/dev/null 2>&1 && return 0
    if (( DRY_RUN )); then
        log_message WARN "unattended-upgrades is not installed (a real run installs it)"
        return 1
    fi
    log_message "Installing unattended-upgrades..."
    run_logged apt-get "${APT_OPTS[@]}" install unattended-upgrades
}

install_security_updates() {
    if (( SECURITY_COUNT == 0 )); then
        log_message "Nothing to install"
        return 0
    fi
    if ! ensure_unattended_upgrades; then
        (( DRY_RUN )) && return 0
        log_message ERROR "Could not install unattended-upgrades"
        return 1
    fi
    # The binary is "unattended-upgrade" (singular); the package has the "s".
    # By default it only takes packages from the -security pocket (see
    # Allowed-Origins in /etc/apt/apt.conf.d/50unattended-upgrades).
    if (( DRY_RUN )); then
        log_message "Dry run: asking unattended-upgrade what it would install..."
        run_logged unattended-upgrade --dry-run -v || log_message WARN "unattended-upgrade --dry-run reported a problem"
        log_message "Dry run: details in $LOG_FILE, nothing installed"
        return 0
    fi
    log_message "Installing security updates with unattended-upgrade..."
    if ! run_logged unattended-upgrade -v; then
        log_message ERROR "unattended-upgrade failed (see $LOG_FILE and /var/log/unattended-upgrades/)"
        return 1
    fi
    # Verify instead of trusting the exit code: count what is still pending.
    local left
    left=$(security_upgradable | grep -c . || true)
    if (( left > 0 )); then
        log_message WARN "$left security update(s) still pending (held, or need new dependencies):"
        security_upgradable | cut -d/ -f1 | while read -r p; do log_message WARN "  $p"; done
        return 1
    fi
    log_message "Installed $SECURITY_COUNT security update(s); none left pending"
}

main() {
    while (( $# )); do
        case "$1" in
            --dry-run) DRY_RUN=1 ;;
            -h|--help) usage; exit 0 ;;
            *) echo "unknown option: $1" >&2; usage >&2; exit 1 ;;
        esac
        shift
    done

    require_root_unless_dry_run
    pick_log_file /var/log/security-update.log
    take_lock

    log_message "=== Security update process started$( (( DRY_RUN )) && echo ' (dry run)') on $(hostname) ==="
    check_security_updates || { log_message ERROR "=== Aborted ==="; exit 2; }
    local rc=0
    install_security_updates || rc=3
    check_reboot_required
    log_message "=== Security update process completed$( (( rc )) && echo ' with problems') ==="
    exit "$rc"
}

main "$@"
