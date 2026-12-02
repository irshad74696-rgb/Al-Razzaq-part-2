# 2026-12-02 · Lab 19: Security automation and patch management

| | |
| --- | --- |
| **Track** | Cyber Security (foundations) |
| **Status** | Scripts written and tested in a cloud container: 26 tests pass (fake apt tools), plus dry runs and one real patch run against the container's own apt. PowerShell script and cron schedule not yet run; not yet run on my laptop |
| **Environment** | Lab: provided Ubuntu 22.04 cloud machine with Python 3.10 and PowerShell 7. Script testing: Ubuntu 24.04 container, Python 3.12 and 3.13 |
| **Lab folder** | [`cybersecurity-fundamentals/lab-19-security-automation-patch-management/`](../cybersecurity-fundamentals/lab-19-security-automation-patch-management/README.md) |

## What the lab covered

Bash scripts for a full system upgrade and for security-only updates, a Python monitor (failed logins, disk usage, pending updates) that writes JSON reports, a Python patch manager that snapshots the system before patching, a PowerShell simulation of a Windows Update cycle, and a cron schedule that runs them unattended.

## Commands used

```bash
python3 -m venv ~/secauto-venv && ~/secauto-venv/bin/pip install psutil
sudo snap install powershell --classic

./scripts/system-update.sh --dry-run
sudo ./scripts/security-update.sh
sudo ~/secauto-venv/bin/python scripts/system_monitor.py
sudo ~/secauto-venv/bin/python scripts/patch_manager.py --security-only
python3 scripts/patch_manager.py --rollback-plan latest
pwsh ./scripts/windows-patch-sim.ps1 -SecurityOnly -MinimumSeverity Important

sudo crontab -e          # lines from cron/crontab.example
sudo ./scripts/run_lab.sh --apply
```

Key lines from the real run:

```
[WARN] 71 security update(s) pending:
[INFO] Installed 71 security update(s); none left pending
Updates available: 16 (0 security)
[INFO] Upgrade completed: 16 package(s)
  [CRITICAL] failed_logins   30 failed login event(s) in whole log; top source 203.0.113.45 (24)
  [OK      ] system_updates  0 upgradable, 0 security
```

## What broke and how I fixed it

| Problem | Cause | Fix |
| --- | --- | --- |
| Every log line had the same time | The template takes the date once, at start-up | Timestamp per message |
| Scripts crashed for a normal user | Logging to `/var/log` at import time | Fallback to `~/.local/state/security-automation/` |
| Failed logins counted twice | sshd and pam_unix both log one wrong password; "Invalid user" and "Failed password for invalid user" are one guess | One pattern per event kind; an "Invalid user" line counts only if its sshd process logged no failure |
| A second non-root dry run said "lock busy" | It could not open root's lock file and reported that as busy | Private lock for non-root runs, which install nothing |
| 16 updates left after "all security updates installed" | Their security fix was already in; the newer versions were bug-fix releases from `-updates` | Not a bug: security-only means secure, not current. The weekly full upgrade covers them |
| Cron jobs in my own crontab would fail | apt needs root | Root's crontab; output to a log file |

## Key takeaway

Patching automatically is easy; patching automatically and safely is the work: a snapshot before changes, a lock between jobs, no interactive prompts, and checking what is still pending instead of trusting an exit code.
