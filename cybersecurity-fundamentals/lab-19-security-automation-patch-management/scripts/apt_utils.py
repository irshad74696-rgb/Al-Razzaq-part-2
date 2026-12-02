"""Helpers shared by system_monitor.py and patch_manager.py.

Parsing apt's output, running commands, root checks, and logging that falls
back to a user-writable folder when /var/log is not writable.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
from typing import Dict, List, Optional

STATE_DIR = os.path.join(
    os.environ.get("XDG_STATE_HOME", os.path.expanduser("~/.local/state")), "security-automation"
)

# One line of "apt list --upgradable":
#   openssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.18 amd64 [upgradable from: 3.0.2-0ubuntu1.15]
UPGRADABLE_RE = re.compile(
    r"^(?P<name>[^/\s]+)/(?P<suites>\S+)\s+(?P<new>\S+)\s+(?P<arch>\S+)"
    r"\s+\[upgradable from:\s+(?P<old>[^\]]+)\]"
)

# Packages whose update usually means a reboot (or at least a service restart).
REBOOT_HINTS = re.compile(r"^(linux-(image|modules|headers)|libc6$|systemd$|dbus$|openssl$|libssl)")

APT_OPTS = ["-q", "-y", "-o", "DPkg::Lock::Timeout=300",
            "-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"]


def is_root() -> bool:
    return os.geteuid() == 0 or os.environ.get("SECAUTO_ALLOW_NONROOT") == "1"


def run(cmd: List[str], timeout: int = 1800) -> subprocess.CompletedProcess:
    """Run a command, capture its output, never raise on a non-zero exit."""
    try:
        # Built per call so it always reflects the current environment (PATH included).
        env = dict(os.environ, DEBIAN_FRONTEND="noninteractive", LC_ALL="C")
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except FileNotFoundError:
        return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: command not found")
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(cmd, 124, "", f"{cmd[0]}: timed out after {timeout}s")


def parse_upgradable(text: str) -> List[Dict]:
    """Turn "apt list --upgradable" output into a list of dicts."""
    packages = []
    for line in text.splitlines():
        m = UPGRADABLE_RE.match(line.strip())
        if not m:
            continue  # "Listing...", warnings, blank lines
        suites = m.group("suites").split(",")
        packages.append({
            "name": m.group("name"),
            "suites": suites,
            "current_version": m.group("old").strip(),
            "new_version": m.group("new"),
            "arch": m.group("arch"),
            "security": any(s.endswith("-security") for s in suites),
            "reboot_likely": bool(REBOOT_HINTS.match(m.group("name"))),
        })
    return packages


def refresh_package_lists(logger: logging.Logger) -> bool:
    """apt-get update. Needs root; without it we use the lists already on disk."""
    if not is_root():
        logger.warning("Not root: skipping apt-get update, using package lists already on disk")
        return True
    result = run(["apt-get", *APT_OPTS, "update"], timeout=600)
    if result.returncode != 0:
        logger.error("apt-get update failed: %s", (result.stderr or result.stdout).strip()[-500:])
        return False
    return True


def list_upgradable(logger: logging.Logger) -> Optional[List[Dict]]:
    result = run(["apt", "list", "--upgradable"], timeout=300)
    if result.returncode != 0:
        logger.error("apt list --upgradable failed: %s", result.stderr.strip()[-500:])
        return None
    return parse_upgradable(result.stdout)


def reboot_required(flag: str = "/var/run/reboot-required") -> Dict:
    flag = os.environ.get("REBOOT_REQUIRED_FILE", flag)
    pkgs: List[str] = []
    if os.path.exists(flag + ".pkgs"):
        with open(flag + ".pkgs", encoding="utf-8") as f:
            pkgs = sorted({p.strip() for p in f if p.strip()})
    return {"required": os.path.exists(flag), "packages": pkgs}


def setup_logging(name: str, wanted: str, override: Optional[str] = None) -> tuple:
    """Log to `wanted` (e.g. /var/log/x.log) if writable, else to STATE_DIR.

    The lab's version calls logging.basicConfig(filename='/var/log/...') at
    import time, which crashes with PermissionError for a normal user before
    the script can even print --help.
    """
    path = override or wanted
    directory = os.path.dirname(path) or "."
    writable = os.access(path, os.W_OK) if os.path.exists(path) else os.access(directory, os.W_OK)
    if not writable:
        os.makedirs(STATE_DIR, exist_ok=True)
        path = os.path.join(STATE_DIR, os.path.basename(path))
    logger = logging.getLogger(name)
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    handler = logging.FileHandler(path, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(asctime)s - %(levelname)s - %(message)s"))
    logger.addHandler(handler)
    return logger, path
