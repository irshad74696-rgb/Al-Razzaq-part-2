# Lab 19: Security Automation and Patch Management

Unpatched software is one of the commonest ways into a system, and patching by hand is the first job that gets skipped on a busy day. This lab automates it end to end: scripts that update a Linux machine safely and leave a log behind, a monitor that reports what needs attention, a patch cycle that takes a snapshot before it touches anything, a Windows Update simulation in PowerShell, and a cron schedule that runs it all unattended.

| Part | Script | What it does |
| --- | --- | --- |
| Bash updates | [`system-update.sh`](scripts/system-update.sh), [`security-update.sh`](scripts/security-update.sh) | Full upgrade with cleanup; security-only updates through `unattended-upgrade`, verified afterwards |
| Python monitoring | [`system_monitor.py`](scripts/system_monitor.py) | Failed logins, disk usage and pending updates, graded OK / WARNING / CRITICAL, saved as JSON |
| Python patching | [`patch_manager.py`](scripts/patch_manager.py) | Snapshot, check, categorise, install, verify, report; prints a rollback plan on request |
| PowerShell | [`windows-patch-sim.ps1`](scripts/windows-patch-sim.ps1) | A Windows Update cycle with mock updates: filter, install with progress, failures, restart check, report |
| Scheduling | [`cron/crontab.example`](cron/crontab.example) | Daily security updates, weekly full upgrade and patch cycle, monitor every 6 hours |

[`run_lab.sh`](scripts/run_lab.sh) runs everything in order. It is a dry run unless you add `--apply`. **Output from a real `--apply` run:** [transcript](samples/run_lab-apply-output.txt), [monitor report on the sample auth log](samples/security_report_sample-auth-log.json), [patch report (dry run, 71 security updates planned)](samples/patch_report_dry-run.json), [patch report (real run)](samples/patch_report_real-run.json).

## Contents

1. [Files](#1-files)
2. [Setup](#2-setup)
3. [Quick start](#3-quick-start)
4. [Task 1: Bash update scripts](#4-task-1-bash-update-scripts)
5. [Task 2: Python monitor and patch manager](#5-task-2-python-monitor-and-patch-manager)
6. [Task 3: PowerShell patch simulation](#6-task-3-powershell-patch-simulation)
7. [Task 4: scheduling with cron](#7-task-4-scheduling-with-cron)
8. [What a real run showed](#8-what-a-real-run-showed)
9. [What I changed from the starting templates, and why](#9-what-i-changed-from-the-starting-templates-and-why)
10. [How I tested it](#10-how-i-tested-it)
11. [Troubleshooting](#11-troubleshooting)
12. [Takeaway](#12-takeaway)

## 1. Files

| File | What it does |
| --- | --- |
| [`scripts/common.sh`](scripts/common.sh) | Shared Bash helpers: log file choice, timestamped logging, the lock, root check, security-update filter, reboot check |
| [`scripts/system-update.sh`](scripts/system-update.sh) | `apt-get update`, `upgrade`, `autoremove`, `autoclean`, reboot check. `--dry-run`, `--no-cleanup` |
| [`scripts/security-update.sh`](scripts/security-update.sh) | Lists pending security updates with old and new versions, installs them with `unattended-upgrade`, then checks none are left. `--dry-run` |
| [`scripts/apt_utils.py`](scripts/apt_utils.py) | Shared Python helpers: parses `apt list --upgradable`, runs commands, logging with a fallback folder |
| [`scripts/system_monitor.py`](scripts/system_monitor.py) | The three checks and the JSON report; exit code 0/1/2 for OK/WARNING/CRITICAL |
| [`scripts/patch_manager.py`](scripts/patch_manager.py) | The patch cycle, snapshot retention, `--list-snapshots`, `--rollback-plan` |
| [`scripts/windows-patch-sim.ps1`](scripts/windows-patch-sim.ps1) | The PowerShell simulation |
| [`scripts/run_lab.sh`](scripts/run_lab.sh) | Every step in order |
| [`cron/crontab.example`](cron/crontab.example) | The schedule, with the reason for each choice |
| [`samples/auth-sample.log`](samples/auth-sample.log) | A day of auth log with a staged SSH brute force, key-only probes and two local password mistakes (documentation IP ranges only) |
| [`tests/`](tests/) | 29 tests, plus `fakeapt.py`, which stands in for apt, dpkg and unattended-upgrade |
| [`social/`](social/) | Post text and graphic for sharing the lab |

## 2. Setup

```bash
# psutil is optional (it lets the disk check see every filesystem, not just /).
# Ubuntu 23.04+ refuses "pip3 install" outside a virtual environment, so:
sudo apt install -y python3-venv unattended-upgrades
python3 -m venv ~/secauto-venv
~/secauto-venv/bin/pip install -r requirements.txt

# PowerShell 7: "apt install powershell" only works after adding Microsoft's
# repository; on my Ubuntu laptop the snap is simpler.
sudo snap install powershell --classic
```

On the lab's cloud machine everything is preinstalled and the lab's `pip3 install psutil` works as given.

## 3. Quick start

```bash
cd cybersecurity-fundamentals/lab-19-security-automation-patch-management

./scripts/run_lab.sh                      # look only: every step is a dry run
sudo ./scripts/run_lab.sh --apply         # really patch the machine

# or one at a time
./scripts/system-update.sh --dry-run
sudo ./scripts/security-update.sh
sudo ~/secauto-venv/bin/python scripts/system_monitor.py
sudo ~/secauto-venv/bin/python scripts/patch_manager.py --security-only
pwsh ./scripts/windows-patch-sim.ps1 -SecurityOnly
```

Without root the scripts still run in look-only mode and write their logs to `~/.local/state/security-automation/` instead of `/var/log/`.

## 4. Task 1: Bash update scripts

`system-update.sh` does the four steps the lab asks for, each logged with its own timestamp:

```
[2026-12-02 20:07:43] [INFO] === Starting automated system update on vm ===
[2026-12-02 20:07:45] [INFO] Package lists updated
[2026-12-02 20:07:47] [INFO] 16 package(s) to upgrade: systemd-sysv systemd-dev libpam-systemd libssl-dev ...
[2026-12-02 20:07:56] [INFO] Upgrade completed: 16 package(s)
[2026-12-02 20:08:00] [INFO] System cleanup completed
[2026-12-02 20:08:00] [INFO] No reboot required
```

`security-update.sh` finds security updates by the pocket they come from. In `apt list --upgradable` every line names its source, for example `openssl/jammy-updates,jammy-security`; a package is a security fix when one of those ends in `-security`. Matching only that field matters: a plain `grep security` would also catch a package that merely has "security" in its name.

It installs them with `unattended-upgrade` (the command is singular, the package plural), which by default only takes packages from the security pocket. Then it lists the upgradable security packages again: the script trusts what is left over, not the exit code.

Things that make them safe to leave to cron:

* **Non-interactive apt.** `DEBIAN_FRONTEND=noninteractive` plus `--force-confdef --force-confold`, so a changed config file never stops a 2 AM run with a question nobody will answer. My edited `sshd_config` is kept, not replaced.
* **Waiting for the dpkg lock** (`DPkg::Lock::Timeout=300`) instead of failing when the desktop's own updater is running.
* **One lock for both scripts** (`flock` on `/run/lock/security-automation.lock`), so the two jobs can never run apt at the same time.
* **Clear exit codes:** 0 ok, 1 not root, 2 package lists failed, 3 install failed, 4 lock busy.
* **No automatic reboot.** The script reports which packages want one (`/var/run/reboot-required.pkgs`) and leaves the timing to a person.

## 5. Task 2: Python monitor and patch manager

### `system_monitor.py`

| Check | How | Grading |
| --- | --- | --- |
| Failed logins | `/var/log/auth.log`, or the systemd journal on machines without it; looks back `--hours` (24 by default) | WARNING at 10 events, CRITICAL when one IP reaches 20 |
| Disk usage | Every real filesystem with psutil (skipping snap images, which are always 100% full), `/` without it | WARNING above 80%, CRITICAL above 90% |
| Updates | `apt list --upgradable`, security pocket, reboot flag | WARNING if any security update is pending or a reboot is needed |

Counting failed logins correctly took the most care. One wrong password over SSH writes two lines (`pam_unix ... authentication failure` and `Failed password for ...`), and one guess at a made-up user name writes `Invalid user bob` and `Failed password for invalid user bob`. Counting every matching line doubles the numbers. The monitor counts one pattern per kind of event, and counts an `Invalid user` line only when that same sshd process logged no `Failed` line, which is what happens when password login is switched off and attackers are just probing names.

On the sample log:

```
  [CRITICAL] failed_logins   30 failed login event(s) in whole log; top source 203.0.113.45 (24)
```

That is 24 password guesses from one address, 4 name probes from another, 1 mistyped `sudo` password and 1 failed `su`. The accepted key login is not counted. The JSON report is written with mode 640, because it holds user names and IP addresses.

### `patch_manager.py`

```
=== Patch cycle started (security only) ===
Snapshot: /var/backups/patch-manager/snapshots/snapshot_20261202_200738 (841 packages, 8 config paths)
Updates available: 16 (0 security)
...
  Result:            SUCCESS
```

1. **Snapshot first.** `dpkg --get-selections`, every installed version, the manual and held marks, and a tarball of the config that updates tend to touch (`/etc/apt`, `sshd_config`, `fstab`, `sudoers`, `ufw`, cron). A `manifest.json` records a SHA-256 for each file. If the snapshot fails, nothing is patched. The newest 5 snapshots are kept.
2. **Check and categorise:** security and regular updates, and which ones probably need a reboot (kernel, libc, systemd, OpenSSL).
3. **Install:** `unattended-upgrade` for `--security-only`, otherwise `apt-get upgrade`. `--dry-run` simulates both.
4. **Verify:** compare versions before and after, and list anything that was planned but is still pending. A run where packages were left behind is a failure, whatever the exit code said.
5. **Report:** JSON under `/var/backups/patch-manager/reports/`.

`--rollback-plan latest` compares the newest snapshot with the machine now and prints the `apt-get install --allow-downgrades pkg=old-version ...` line. It does not run it. A downgrade only works while the old package is still in the archive or in `/var/cache/apt/archives`, and it is a decision for a person.

## 6. Task 3: PowerShell patch simulation

Nine mock updates (cumulative, .NET, servicing stack, Edge, Defender, MSRT, a feature update, a driver, a fix), each with a made-up KB number, severity, size and restart flag. The script:

* filters with `-SecurityOnly` and `-MinimumSeverity Important`;
* installs **Critical first**, so the worst holes are closed if the maintenance window runs out half way;
* fails a share of installs (`-FailureRate`, 10% by default) with the classic `0x80070643` code, and lists them for the next window;
* needs a restart only if an update that was *actually installed* asks for one;
* writes a JSON report and exits 1 when anything failed, so a scheduler can notice.

`-Seed` makes a run repeatable. On a real Windows server the same steps would use the PSWindowsUpdate module or WSUS.

## 7. Task 4: scheduling with cron

The full schedule, with comments, is in [`cron/crontab.example`](cron/crontab.example). It differs from the lab's in a few ways:

| Lab's version | Mine | Why |
| --- | --- | --- |
| `crontab -e` (your own) | `sudo crontab -e` (root's) | Every job runs apt or reads `auth.log`. In a normal user's crontab they fail at 2 AM with nobody watching |
| Full upgrade daily at 2, security daily at 3 | Security daily at 3, full upgrade weekly | After a full upgrade there is nothing left for the 3 AM job to do |
| `/usr/bin/python3` | The venv's Python | psutil is installed in the venv |
| No output redirection | `>> /var/log/security-automation-cron.log 2>&1` | Otherwise cron tries to email the output, and without a mail server it is lost |
| Monitor every 6 h, default window | `--hours 6` | Each failed login is reported once, not in four reports in a row |

Check it ran: `sudo crontab -l`, then `grep CRON /var/log/syslog | tail` or, on machines without syslog (like my Ubuntu 25.10), `journalctl -u cron --since today`.

A laptop that is off at 3 AM misses the run, and cron does not catch up. A systemd timer with `Persistent=true` (see the systemd timers entry in the Lab Log) does.

## 8. What a real run showed

I ran `sudo ./scripts/run_lab.sh --apply` on an Ubuntu 24.04 machine that had not been updated for a while ([full transcript](samples/run_lab-apply-output.txt)):

* **Before:** 87 upgradable packages, 71 of them security fixes.
* `security-update.sh` installed all 71 in about two minutes and confirmed none were left.
* **16 packages were still upgradable afterwards, including `openssl` and `systemd`.** They had already had their security fix; the newer versions were ordinary bug-fix releases from the `-updates` pocket. "Security only" means exactly that: the machine is safe, but not current.
* `system-update.sh` installed those 16. The rollback plan from the snapshot taken between the two runs listed exactly those 16 packages.
* **After:** 0 upgradable.

## 9. What I changed from the starting templates, and why

| Template | Problem | Fix |
| --- | --- | --- |
| `DATE=$(date ...)` once at the top | Every line of a 20-minute upgrade gets the start time | Timestamp taken per message |
| `log_message` writes to `/var/log` | Fails for a normal user, so even a look-only run breaks | Falls back to `~/.local/state/security-automation/`; Python does the same |
| `logging.basicConfig(filename='/var/log/...')` at import | `PermissionError` before `--help` can print | Logging set up inside the program, with the fallback |
| `apt upgrade -y` | Can stop on a config-file question; fails if another apt is running | Non-interactive, keep my config, wait for the lock |
| `grep security` on the update list | Also matches package names containing "security" | Match the `-security` suite only |
| `unattended-upgrades` command | The command is `unattended-upgrade` | Fixed, and its result verified afterwards |
| Patch manager: snapshot, then patch | Nothing stops patching when the snapshot failed | No snapshot, no patching |
| User crontab, both update jobs daily | Fails without root; the second job is redundant | Root crontab, security daily, full weekly |

## 10. How I tested it

`tests/test_lab.py` (run with `python3 -m pytest -q tests/`) puts `tests/fakeapt.py` on the PATH as `apt`, `apt-get`, `apt-mark`, `dpkg`, `dpkg-query` and `unattended-upgrade`, with a small fake package database. The real scripts run unchanged against it, so the tests can check what actually changed: a security-only run updates `openssl` and `curl` but leaves `vim` alone, a dry run changes nothing, an `apt-get` failure stops the run with exit 2, a second run waits for the lock, a failed install is reported as a failure, and the rollback plan names the right versions.

Results, all in a cloud container (Ubuntu 24.04):

* All 26 non-PowerShell tests pass as a normal user on Python 3.12, and as root on Python 3.13 (where the one "refuses without root" test skips). shellcheck is clean.
* Real runs against the container's own apt: dry runs as root and as a normal user, then `run_lab.sh --apply` (section 8).
* **Not tested:** the PowerShell script. pwsh could not be installed in the container and my laptop was offline, so its 3 tests were skipped. Running `python3 -m pytest -q tests/` on the laptop with pwsh installed runs them.
* **Not yet run on my laptop:** the real update scripts, the cron schedule, and the failed-login check against its journal.

## 11. Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `error: installing packages needs root` | Use `sudo`, or `--dry-run` to only look |
| `Another update run still holds ...lock` | The other script (or a stuck one) is running. `sudo fuser /run/lock/security-automation.lock` shows which |
| `Could not get lock /var/lib/dpkg/lock-frontend` in the log | The desktop updater was running for more than 5 minutes; the next run will catch up |
| `dpkg was interrupted` | `sudo dpkg --configure -a`, then run again |
| Failed logins: `UNKNOWN ... run with sudo` | No `auth.log` (Ubuntu without rsyslog) and the journal needs root or the `adm` group |
| `externally-managed-environment` from pip | Use the venv from section 2 |
| Cron job never ran | `sudo crontab -l` (root's, not yours), `systemctl status cron`, absolute paths, script executable |
| `unattended-upgrade`: `No module named 'apt_pkg'` | `/usr/bin/python3` was pointed at a Python version without `python3-apt`. Put the alternative back to the system Python |

## 12. Takeaway

Automating patching is easy; automating it so it is safe to leave alone is the real work. That means a snapshot before anything changes, a lock so jobs cannot collide, no questions at 3 AM, checking what is still pending instead of trusting an exit code, and a log that shows what happened. The real run also showed the difference between "secure" and "current": security-only patching closed all 71 holes and still left 16 newer versions of packages like OpenSSL waiting.
