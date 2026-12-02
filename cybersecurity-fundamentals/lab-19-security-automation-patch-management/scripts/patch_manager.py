#!/usr/bin/env python3
"""Automated Patch Management System.

One patch cycle: snapshot -> check -> categorise -> install -> verify -> report.

  sudo python3 patch_manager.py --security-only     # what the weekly cron job runs
  sudo python3 patch_manager.py                     # all updates
  python3 patch_manager.py --dry-run                # simulate, no root needed
  python3 patch_manager.py --list-snapshots
  python3 patch_manager.py --rollback-plan latest   # print downgrade commands, run nothing

The snapshot is taken before anything is installed, and the cycle stops if
the snapshot fails: no backup, no patching.

Exit codes: 0 success, 1 install failed or updates still pending, 2 snapshot
or update check failed, 3 usage error.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import shutil
import socket
import sys
import tarfile
from typing import Dict, List, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import apt_utils  # noqa: E402

# Config worth having a copy of before packages start replacing files.
CONFIG_PATHS = [
    "/etc/apt/sources.list", "/etc/apt/sources.list.d", "/etc/apt/apt.conf.d",
    "/etc/apt/preferences.d", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d",
    "/etc/fstab", "/etc/default/grub", "/etc/sudoers", "/etc/sudoers.d",
    "/etc/ufw", "/etc/crontab", "/etc/cron.d",
]


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(65536), b""):
            h.update(block)
    return h.hexdigest()


def read_versions(text: str) -> Dict[str, str]:
    """'pkg:arch<TAB>version' lines (dpkg-query output) -> {pkg: version}."""
    versions = {}
    for line in text.splitlines():
        if "\t" in line:
            name, version = line.split("\t", 1)
            if version.strip():
                versions[name.strip()] = version.strip()
    return versions


def installed_versions() -> Dict[str, str]:
    # Only packages that are actually installed ("ii"), not removed-but-configured ones.
    result = apt_utils.run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}\t${binary:Package}\t${Version}\n"])
    lines = [l.split("\t", 1)[1] for l in result.stdout.splitlines() if l.startswith("ii") and "\t" in l]
    return read_versions("\n".join(lines))


class PatchManager:
    def __init__(self, backup_dir: str = "/var/backups/patch-manager", dry_run: bool = False,
                 keep: int = 5, log_file: Optional[str] = None):
        self.dry_run = dry_run
        self.keep = keep
        self.logger, self.log_path = apt_utils.setup_logging(
            "patch_manager", "/var/log/patch-manager.log", log_file)
        # Without root, /var/backups is not writable: keep a dry run's files in the user's state dir.
        target = backup_dir if os.path.isdir(backup_dir) else (os.path.dirname(backup_dir.rstrip("/")) or "/")
        if not os.access(target, os.W_OK):
            backup_dir = os.path.join(apt_utils.STATE_DIR, "patch-manager")
        self.backup_dir = backup_dir
        self.snapshot_root = os.path.join(backup_dir, "snapshots")
        self.report_dir = os.path.join(backup_dir, "reports")
        for d in (self.snapshot_root, self.report_dir):
            os.makedirs(d, mode=0o750, exist_ok=True)

    def log(self, message: str, level: str = "info"):
        getattr(self.logger, level)(message)
        print(("" if level == "info" else level.upper() + ": ") + message)

    # ---- snapshot ------------------------------------------------------
    def create_system_snapshot(self) -> Optional[str]:
        """Package selections, exact versions, manual/held marks and a config tarball."""
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        path = os.path.join(self.snapshot_root, f"snapshot_{stamp}")
        n = 1
        while os.path.exists(path):  # two runs in the same second
            path = os.path.join(self.snapshot_root, f"snapshot_{stamp}_{n}")
            n += 1
        os.makedirs(path, mode=0o750)
        commands = {
            "package-selections.txt": ["dpkg", "--get-selections"],
            "package-versions.tsv": ["dpkg-query", "-W", "-f", "${binary:Package}\t${Version}\n"],
            "apt-manual.txt": ["apt-mark", "showmanual"],
            "apt-held.txt": ["apt-mark", "showhold"],
        }
        for filename, cmd in commands.items():
            result = apt_utils.run(cmd, timeout=300)
            if result.returncode != 0:
                self.log(f"Snapshot failed: {' '.join(cmd)}: {result.stderr.strip()[:200]}", "error")
                return None
            with open(os.path.join(path, filename), "w", encoding="utf-8") as f:
                f.write(result.stdout)

        saved, skipped = [], []
        with tarfile.open(os.path.join(path, "configs.tar.gz"), "w:gz") as tar:
            for cfg in CONFIG_PATHS:
                if not os.path.exists(cfg):
                    continue
                try:
                    tar.add(cfg)
                    saved.append(cfg)
                except PermissionError:  # /etc/sudoers etc. when not root
                    skipped.append(cfg)
        manifest = {
            "created": datetime.datetime.now().isoformat(timespec="seconds"),
            "hostname": socket.gethostname(),
            "configs_saved": saved,
            "configs_skipped_no_permission": skipped,
            "sha256": {f: sha256(os.path.join(path, f)) for f in sorted(os.listdir(path))},
        }
        with open(os.path.join(path, "manifest.json"), "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        packages = len(read_versions(open(os.path.join(path, "package-versions.tsv"), encoding="utf-8").read()))
        self.log(f"Snapshot: {path} ({packages} packages, {len(saved)} config paths"
                 + (f", {len(skipped)} unreadable without root" if skipped else "") + ")")
        self.prune_snapshots()
        return path

    def list_snapshots(self) -> List[str]:
        if not os.path.isdir(self.snapshot_root):
            return []
        return sorted(os.path.join(self.snapshot_root, d) for d in os.listdir(self.snapshot_root)
                      if d.startswith("snapshot_"))

    def prune_snapshots(self):
        old = self.list_snapshots()[:-self.keep] if self.keep > 0 else []
        for path in old:
            shutil.rmtree(path, ignore_errors=True)
            self.logger.info("Pruned old snapshot %s", path)

    # ---- check and categorise -----------------------------------------
    def check_available_updates(self) -> Optional[List[Dict]]:
        """apt-get update, then every upgradable package with a security flag."""
        if not apt_utils.refresh_package_lists(self.logger):
            return None
        packages = apt_utils.list_upgradable(self.logger)
        if packages is not None:
            self.log(f"Updates available: {len(packages)} ({sum(p['security'] for p in packages)} security)")
        return packages

    @staticmethod
    def categorize_updates(packages: List[Dict]) -> Dict:
        security = [p for p in packages if p["security"]]
        regular = [p for p in packages if not p["security"]]
        return {
            "security": security,
            "regular": regular,
            "reboot_likely": [p["name"] for p in packages if p["reboot_likely"]],
            "counts": {"total": len(packages), "security": len(security), "regular": len(regular)},
        }

    # ---- install -------------------------------------------------------
    def install_updates(self, security_only: bool) -> bool:
        if security_only:
            if shutil.which("unattended-upgrade") is None:
                if self.dry_run:
                    self.log("unattended-upgrades is not installed; a real run installs it", "warning")
                    return True
                self.log("Installing unattended-upgrades")
                r = apt_utils.run(["apt-get", *apt_utils.APT_OPTS, "install", "unattended-upgrades"])
                if r.returncode != 0:
                    self.log("Could not install unattended-upgrades", "error")
                    return False
            cmd = ["unattended-upgrade", "-v"] + (["--dry-run"] if self.dry_run else [])
        else:
            cmd = ["apt-get", *apt_utils.APT_OPTS] + (["-s"] if self.dry_run else []) + ["upgrade"]
        self.log(("Simulating: " if self.dry_run else "Running: ") + " ".join(cmd))
        result = apt_utils.run(cmd, timeout=3600)
        self.logger.info("Output of %s:\n%s%s", cmd[0], result.stdout[-20000:], result.stderr[-5000:])
        if result.returncode != 0:
            self.log(f"{cmd[0]} exited with {result.returncode}: {result.stderr.strip()[-300:]}", "error")
            return False
        return True

    # Kept for the lab's function name: security-only install.
    def install_security_updates(self) -> bool:
        return self.install_updates(security_only=True)

    # ---- report --------------------------------------------------------
    def generate_patch_report(self, updates_info: Dict, snapshot_path: Optional[str], success: bool,
                              security_only: bool = False, installed: Optional[List[Dict]] = None,
                              remaining: Optional[List[Dict]] = None) -> str:
        reboot = apt_utils.reboot_required()
        report = {
            "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
            "hostname": socket.gethostname(),
            "mode": "security-only" if security_only else "all",
            "dry_run": self.dry_run,
            "snapshot": snapshot_path,
            "success": success,
            "counts": updates_info["counts"],
            "planned": [{k: p[k] for k in ("name", "current_version", "new_version", "security")}
                        for p in (updates_info["security"] if security_only
                                  else updates_info["security"] + updates_info["regular"])],
            "installed": installed or [],
            "still_pending_security": [p["name"] for p in (remaining or []) if p["security"]],
            "still_pending_total": len(remaining or []),
            "reboot_required": reboot["required"],
            "reboot_packages": reboot["packages"],
            "log_file": self.log_path,
        }
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S_%f")
        path = os.path.join(self.report_dir, f"patch_report_{stamp}.json")
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)

        print("\n=== Patch report ===")
        print(f"  Mode:              {report['mode']}{' (dry run)' if self.dry_run else ''}")
        print(f"  Available:         {report['counts']['total']} ({report['counts']['security']} security)")
        print(f"  Planned:           {len(report['planned'])}")
        print(f"  Installed:         {len(report['installed'])}")
        print(f"  Security pending:  {len(report['still_pending_security'])}")
        print(f"  Reboot required:   {'yes' if report['reboot_required'] else 'no'}")
        print(f"  Result:            {'SUCCESS' if success else 'FAILED'}")
        print(f"  Snapshot:          {snapshot_path}")
        print(f"  Report:            {path}")
        self.logger.info("Patch report written to %s (success=%s)", path, success)
        return path

    # ---- the whole cycle ----------------------------------------------
    def run_patch_cycle(self, security_only: bool = False) -> int:
        self.log(f"=== Patch cycle started ({'security only' if security_only else 'all updates'}"
                 f"{', dry run' if self.dry_run else ''}) ===")
        snapshot = self.create_system_snapshot()
        if snapshot is None:
            self.log("No snapshot, so no patching. Stopping.", "error")
            return 2
        packages = self.check_available_updates()
        if packages is None:
            self.log("Could not get the list of updates. Stopping.", "error")
            return 2
        info = self.categorize_updates(packages)
        wanted = info["security"] if security_only else packages
        before = installed_versions()

        if not wanted:
            self.log("Nothing to install")
            success, remaining = True, packages
        else:
            success = self.install_updates(security_only)
            remaining = apt_utils.list_upgradable(self.logger) or []
            if not self.dry_run:
                # Verify, don't trust the exit code: what is still pending that we meant to install?
                pending = {p["name"] for p in remaining}
                missed = [p["name"] for p in wanted if p["name"] in pending]
                if missed:
                    self.log(f"{len(missed)} planned package(s) still pending: {' '.join(missed[:20])}", "warning")
                    success = False

        after = installed_versions()
        installed = [{"name": n, "from": before[n], "to": after[n]}
                     for n in sorted(after) if n in before and before[n] != after[n]]
        self.generate_patch_report(info, snapshot, success, security_only, installed, remaining)
        self.log(f"=== Patch cycle {'completed' if success else 'FAILED'} ===")
        return 0 if success else 1

    # ---- rollback ------------------------------------------------------
    def rollback_plan(self, snapshot: str) -> List[str]:
        """Commands that would put changed packages back to the snapshot's versions.

        Printed only, never run: a downgrade can only work while the old .deb
        is still in the archive or in /var/cache/apt/archives, and it should be
        a decision a person makes.
        """
        if snapshot == "latest":
            snaps = self.list_snapshots()
            if not snaps:
                raise FileNotFoundError("no snapshots yet")
            snapshot = snaps[-1]
        with open(os.path.join(snapshot, "package-versions.tsv"), encoding="utf-8") as f:
            then = read_versions(f.read())
        now = installed_versions()
        changed = sorted(n for n in then if n in now and now[n] != then[n])
        added = sorted(n for n in now if n not in then)
        cmds = []
        if changed:
            cmds.append("sudo apt-get install --allow-downgrades "
                        + " ".join(f"{n}={then[n]}" for n in changed))
        if added:
            cmds.append("# installed since the snapshot (remove only if you are sure): sudo apt-get remove "
                        + " ".join(added))
        print(f"Snapshot: {snapshot}")
        print(f"Changed since then: {len(changed)}, newly installed: {len(added)}")
        for c in cmds or ["# nothing to roll back"]:
            print(c)
        print("# Config files: sudo tar -xzf " + os.path.join(snapshot, "configs.tar.gz")
              + " -C / <path>   (restore only the file you need)")
        return cmds


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Automated Patch Management")
    parser.add_argument("--security-only", action="store_true", help="install security updates only")
    parser.add_argument("--dry-run", action="store_true", help="simulate; install nothing")
    parser.add_argument("--backup-dir", default="/var/backups/patch-manager")
    parser.add_argument("--keep", type=int, default=5, help="snapshots to keep (default 5)")
    parser.add_argument("--log-file", help="log file (default /var/log/patch-manager.log)")
    parser.add_argument("--list-snapshots", action="store_true")
    parser.add_argument("--rollback-plan", metavar="SNAPSHOT", help="snapshot folder or 'latest'")
    args = parser.parse_args(argv)

    if not (args.dry_run or args.list_snapshots or args.rollback_plan) and not apt_utils.is_root():
        print("error: patching needs root. Run with sudo, or add --dry-run to only look.", file=sys.stderr)
        return 3
    try:
        manager = PatchManager(args.backup_dir, dry_run=args.dry_run, keep=args.keep, log_file=args.log_file)
        if args.list_snapshots:
            for s in manager.list_snapshots():
                print(s)
            return 0
        if args.rollback_plan:
            manager.rollback_plan(args.rollback_plan)
            return 0
        return manager.run_patch_cycle(security_only=args.security_only)
    except KeyboardInterrupt:
        print("Interrupted", file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
