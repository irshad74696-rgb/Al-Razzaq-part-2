#!/usr/bin/env python3
"""System Security Monitor.

Three checks, each graded OK / WARNING / CRITICAL, plus a JSON report:

  * failed logins   sshd password/key failures, invalid-user probes, sudo and
                    su failures in the last N hours (auth.log or the journal)
  * disk usage      every real filesystem; > 80% warning, > 90% critical
  * system updates  pending updates, how many are security fixes, reboot flag

  sudo python3 system_monitor.py                 # full run, refreshes apt lists
  python3 system_monitor.py --no-refresh         # no root needed
  python3 system_monitor.py --auth-log samples/auth-sample.log --hours 0

Exit code is the worst status: 0 OK, 1 WARNING, 2 CRITICAL (Nagios style),
so cron or another tool can act on it.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shutil
import sys
from collections import Counter
from typing import Dict, Iterable, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apt_utils  # noqa: E402

try:
    import psutil  # optional: lets the disk check see every filesystem
except ImportError:  # pragma: no cover - depends on the machine
    psutil = None

STATUS_ORDER = {"OK": 0, "WARNING": 1, "CRITICAL": 2, "UNKNOWN": 1}

# What counts as a failed login. One pattern per kind of event, so a single
# password attempt is never counted twice (sshd and pam_unix both log it).
LOGIN_PATTERNS = [
    ("ssh_failed", re.compile(
        r"sshd(?:-session)?\[(?P<pid>\d+)\]: Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+)")),
    ("ssh_invalid_user", re.compile(
        r"sshd(?:-session)?\[(?P<pid>\d+)\]: Invalid user (?P<user>\S*) from (?P<ip>[0-9a-fA-F:.]+)")),
    ("sudo_failed", re.compile(
        r"sudo(?:\[\d+\])?:\s+(?P<user>\S+) : (?:\d+ )?incorrect password attempts?")),
    # su, login and the desktop login screen. sshd and sudo also write a
    # pam_unix "authentication failure" line, but they are counted above.
    ("local_failed", re.compile(
        r"pam_unix\((?:su|su-l|login|gdm-password)(?::auth)?\): authentication failure;.*?\buser=(?P<user>\S+)")),
]

ISO_TS = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")
CLASSIC_TS = re.compile(r"^([A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2})")


def parse_timestamp(line: str, now: datetime.datetime) -> Optional[datetime.datetime]:
    """Read the time at the start of a syslog line, in local time.

    Ubuntu 24.04+ writes ISO 8601 ("2026-12-02T02:14:07.123+05:00"); older
    releases write "Dec  2 02:14:07" with no year, so assume this year unless
    that lands in the future (a December line read in January).
    """
    m = ISO_TS.match(line)
    if m:
        return datetime.datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")
    m = CLASSIC_TS.match(line)
    if m:
        ts = datetime.datetime.strptime(f"{now.year} {m.group(1)}", "%Y %b %d %H:%M:%S")
        if ts > now + datetime.timedelta(days=1):
            ts = ts.replace(year=now.year - 1)
        return ts
    return None


def count_failed_logins(lines: Iterable[str], since: Optional[datetime.datetime],
                        now: datetime.datetime) -> Dict:
    """Count failed logins by kind, source IP and target user.

    With passwords on, one guess at a made-up name writes both "Invalid user
    bob from IP" and "Failed password for invalid user bob from IP". With
    keys only (PasswordAuthentication no) only the first line appears. So an
    "Invalid user" line counts only when the same sshd process logged no
    "Failed ..." line; otherwise every guess would be counted twice.
    """
    events = []           # (kind, user, ip, pid)
    failed_pids = set()
    for line in lines:
        for kind, pattern in LOGIN_PATTERNS:
            m = pattern.search(line)
            if not m:
                continue
            if since is not None:
                ts = parse_timestamp(line, now)
                if ts is not None and ts < since:
                    break
            g = m.groupdict()
            events.append((kind, g.get("user") or "?", g.get("ip"), g.get("pid")))
            if kind == "ssh_failed":
                failed_pids.add(g.get("pid"))
            break
    by_kind: Counter = Counter()
    by_ip: Counter = Counter()
    by_user: Counter = Counter()
    for kind, user, ip, pid in events:
        if kind == "ssh_invalid_user" and pid in failed_pids:
            continue
        by_kind[kind] += 1
        by_user[user] += 1
        if ip:
            by_ip[ip] += 1
    return {"total": sum(by_kind.values()), "by_kind": dict(by_kind),
            "top_ips": by_ip.most_common(5), "top_users": by_user.most_common(5)}


class SystemSecurityMonitor:
    def __init__(self, auth_log: Optional[str] = None, hours: float = 24, refresh: bool = True,
                 output_dir: str = "/tmp", login_warn: int = 10, login_crit_per_ip: int = 20,
                 disk_warn: float = 80, disk_crit: float = 90, log_file: Optional[str] = None):
        self.auth_log = auth_log
        self.hours = hours
        self.refresh = refresh
        self.output_dir = output_dir
        self.login_warn = login_warn
        self.login_crit_per_ip = login_crit_per_ip
        self.disk_warn = disk_warn
        self.disk_crit = disk_crit
        self.logger, self.log_path = apt_utils.setup_logging(
            "system_monitor", "/var/log/system-monitor.log", log_file)
        self.now = datetime.datetime.now()
        self.report = {
            "timestamp": self.now.isoformat(timespec="seconds"),
            "hostname": os.uname().nodename,
            "checks": {},
        }

    # ---- failed logins -------------------------------------------------
    def _auth_lines(self) -> tuple:
        """Return (lines, source). Prefer a log file; fall back to the journal."""
        candidates = [self.auth_log] if self.auth_log else ["/var/log/auth.log", "/var/log/secure"]
        for path in candidates:
            if path and os.path.exists(path):
                try:
                    with open(path, encoding="utf-8", errors="replace") as f:
                        return f.readlines(), path
                except PermissionError:
                    if self.auth_log:
                        raise
                    continue  # not root: try the journal instead
        if self.auth_log:
            raise FileNotFoundError(self.auth_log)
        # Ubuntu without rsyslog has no auth.log; facilities 4 (auth) and 10 (authpriv).
        since = f"-{int(self.hours * 3600)}s" if self.hours else "-7d"
        result = apt_utils.run(["journalctl", "--no-pager", "-q", "-o", "short-iso",
                                "--since", since, "SYSLOG_FACILITY=4", "SYSLOG_FACILITY=10"], timeout=120)
        if result.returncode != 0:
            raise RuntimeError(f"no auth.log and journalctl failed: {result.stderr.strip()[:200]}")
        return result.stdout.splitlines(), "journal (auth, authpriv)"

    def check_failed_logins(self):
        """Count failed login attempts in the last self.hours hours (0 = whole log)."""
        try:
            lines, source = self._auth_lines()
        except (OSError, RuntimeError) as exc:
            self.logger.warning("Failed-login check skipped: %s", exc)
            self.report["checks"]["failed_logins"] = {
                "status": "UNKNOWN", "message": f"could not read auth log ({exc}); run with sudo"}
            return
        since = self.now - datetime.timedelta(hours=self.hours) if self.hours else None
        result = count_failed_logins(lines, since, self.now)
        worst_ip = result["top_ips"][0][1] if result["top_ips"] else 0
        if worst_ip >= self.login_crit_per_ip:
            status = "CRITICAL"
        elif result["total"] >= self.login_warn:
            status = "WARNING"
        else:
            status = "OK"
        window = f"last {self.hours:g}h" if self.hours else "whole log"
        message = f"{result['total']} failed login event(s) in {window}"
        if result["top_ips"]:
            message += f"; top source {result['top_ips'][0][0]} ({worst_ip})"
        result.update({"status": status, "source": source, "window_hours": self.hours, "message": message})
        self.report["checks"]["failed_logins"] = result
        self.logger.info("failed_logins %s: %s", status, message)

    # ---- disk usage ----------------------------------------------------
    def _filesystems(self) -> List[str]:
        if psutil is None:
            return ["/"]
        seen, mounts = set(), []
        for part in psutil.disk_partitions(all=False):
            # Snap packages are read-only squashfs images that are always 100% full.
            if part.fstype in ("squashfs", "iso9660", "overlay") or part.device in seen:
                continue
            seen.add(part.device)
            mounts.append(part.mountpoint)
        return mounts or ["/"]

    def check_disk_usage(self):
        """Usage of every real filesystem: > disk_crit% critical, > disk_warn% warning."""
        disks, worst = [], "OK"
        for mount in self._filesystems():
            try:
                usage = shutil.disk_usage(mount)
            except OSError:
                continue
            percent = round(usage.used / usage.total * 100, 1) if usage.total else 0.0
            status = "CRITICAL" if percent > self.disk_crit else "WARNING" if percent > self.disk_warn else "OK"
            if STATUS_ORDER[status] > STATUS_ORDER[worst]:
                worst = status
            disks.append({"mount": mount, "percent": percent, "status": status,
                          "total_gb": round(usage.total / 1e9, 1), "free_gb": round(usage.free / 1e9, 1)})
        fullest = max(disks, key=lambda d: d["percent"]) if disks else None
        message = f"fullest: {fullest['mount']} at {fullest['percent']}%" if fullest else "no filesystems read"
        self.report["checks"]["disk_usage"] = {"status": worst, "filesystems": disks, "message": message,
                                               "thresholds": {"warning": self.disk_warn, "critical": self.disk_crit},
                                               "psutil": psutil is not None}
        self.logger.info("disk_usage %s: %s", worst, message)

    # ---- updates -------------------------------------------------------
    def check_system_updates(self):
        """Pending updates, how many are security fixes, and the reboot flag."""
        if self.refresh:
            apt_utils.refresh_package_lists(self.logger)
        packages = apt_utils.list_upgradable(self.logger)
        if packages is None:
            self.report["checks"]["system_updates"] = {"status": "UNKNOWN", "message": "apt list failed"}
            return
        security = [p["name"] for p in packages if p["security"]]
        reboot = apt_utils.reboot_required()
        status = "WARNING" if security or reboot["required"] else "OK"
        message = f"{len(packages)} upgradable, {len(security)} security"
        if reboot["required"]:
            message += "; reboot required"
        self.report["checks"]["system_updates"] = {
            "status": status, "upgradable": len(packages), "security": len(security),
            "security_packages": security, "reboot_required": reboot["required"],
            "reboot_packages": reboot["packages"], "lists_refreshed": self.refresh and apt_utils.is_root(),
            "message": message}
        self.logger.info("system_updates %s: %s", status, message)

    # ---- report --------------------------------------------------------
    def overall_status(self) -> str:
        statuses = [c["status"] for c in self.report["checks"].values()]
        return max(statuses, key=lambda s: STATUS_ORDER[s]) if statuses else "UNKNOWN"

    def generate_report(self) -> str:
        """Save the report as JSON, print a summary, log where it went."""
        self.report["overall_status"] = self.overall_status()
        os.makedirs(self.output_dir, exist_ok=True)
        stamp = self.now.strftime("%Y%m%d_%H%M%S")
        report_file = os.path.join(self.output_dir, f"security_report_{stamp}.json")
        with open(report_file, "w", encoding="utf-8") as f:
            json.dump(self.report, f, indent=2)
        os.chmod(report_file, 0o640)  # contains usernames and IPs

        print(f"\nSecurity report for {self.report['hostname']} at {self.report['timestamp']}")
        for name, check in self.report["checks"].items():
            print(f"  [{check['status']:<8}] {name:<15} {check.get('message', '')}")
        print(f"  Overall: {self.report['overall_status']}")
        print(f"Report saved to: {report_file}")
        print(f"Log: {self.log_path}")
        self.logger.info("Report %s written, overall %s", report_file, self.report["overall_status"])
        return report_file

    def run_all_checks(self) -> str:
        print("Running system security checks...")
        for check in (self.check_failed_logins, self.check_disk_usage, self.check_system_updates):
            try:
                check()
            except Exception as exc:  # one broken check must not stop the others
                self.logger.exception("%s crashed", check.__name__)
                self.report["checks"][check.__name__.replace("check_", "")] = {
                    "status": "UNKNOWN", "message": f"check crashed: {exc}"}
        return self.generate_report()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="System security monitor")
    parser.add_argument("--auth-log", help="read this file instead of /var/log/auth.log or the journal")
    parser.add_argument("--hours", type=float, default=24, help="look-back window for failed logins (0 = whole log)")
    parser.add_argument("--no-refresh", action="store_true", help="don't run apt-get update")
    parser.add_argument("--output-dir", default="/tmp", help="where the JSON report goes (default /tmp)")
    parser.add_argument("--log-file", help="log file (default /var/log/system-monitor.log)")
    parser.add_argument("--login-warn", type=int, default=10)
    parser.add_argument("--login-crit-per-ip", type=int, default=20)
    parser.add_argument("--disk-warn", type=float, default=80)
    parser.add_argument("--disk-crit", type=float, default=90)
    args = parser.parse_args(argv)
    try:
        monitor = SystemSecurityMonitor(
            auth_log=args.auth_log, hours=args.hours, refresh=not args.no_refresh,
            output_dir=args.output_dir, login_warn=args.login_warn,
            login_crit_per_ip=args.login_crit_per_ip, disk_warn=args.disk_warn,
            disk_crit=args.disk_crit, log_file=args.log_file)
        monitor.run_all_checks()
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 3
    return STATUS_ORDER[monitor.report["overall_status"]]


if __name__ == "__main__":
    sys.exit(main())
