"""Shared helpers for the Lab 20 SOC scripts.

Every path comes from SOC_HOME (default /opt/soc), so the same scripts run
against the real SOC folder or a throwaway one in the tests.
"""

import ipaddress
import json
import os
import tempfile
from datetime import datetime, timezone

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def soc_home():
    return os.environ.get("SOC_HOME", "/opt/soc")


def soc_path(*parts):
    return os.path.join(soc_home(), *parts)


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def severity_at_least(severity, minimum):
    return SEVERITY_RANK.get(str(severity).lower(), 0) >= SEVERITY_RANK.get(str(minimum).lower(), 99)


def write_json_atomic(path, data):
    """Write JSON so a reader never sees half a file (the response engine
    polls the report while the analyzer may be writing it)."""
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp-", suffix=".json")
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh, indent=2, sort_keys=False)
            fh.write("\n")
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def append_line(path, line):
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a") as fh:
        fh.write(line.rstrip("\n") + "\n")


def load_allowlist(path=None):
    """Networks that must never be blocked: loopback, the SOC host itself,
    the admin's own address. One IP or CIDR per line, # for comments."""
    path = path or os.environ.get("SOC_ALLOWLIST") or soc_path("config", "allowlist.txt")
    nets = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
    try:
        with open(path) as fh:
            for raw in fh:
                item = raw.split("#", 1)[0].strip()
                if item:
                    try:
                        nets.append(ipaddress.ip_network(item, strict=False))
                    except ValueError:
                        pass
    except FileNotFoundError:
        pass
    return nets


def is_allowlisted(ip, nets=None):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for net in nets if nets is not None else load_allowlist():
        if addr.version == net.version and addr in net:
            return True
    return False


def valid_ip(ip):
    try:
        ipaddress.ip_address(ip)
        return True
    except (ValueError, TypeError):
        return False
