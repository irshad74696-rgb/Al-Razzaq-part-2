#!/usr/bin/env python3
"""SOC log analyzer: SSH brute force from the auth log, network alerts from
Suricata's EVE JSON, one report for the response engine.

    python3 log_analyzer.py                       # /opt/soc/logs -> /opt/soc/reports
    python3 log_analyzer.py --auth samples/auth-sample.log \
        --eve samples/suricata-eve-sample.json --out /tmp/report.json

The report is written atomically to reports/analysis_report.json.
"""

import argparse
import hashlib
import json
import os
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from soc_common import SEVERITY_RANK, now_iso, soc_path, valid_ip, write_json_atomic  # noqa: E402

# "Dec 21 18:40:01 host sshd[123]: msg"  (classic syslog)
CLASSIC = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d) \S+ (?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")
# "2026-12-21T18:40:01.123456+00:00 host sshd[123]: msg"  (rsyslog on Ubuntu 23.10+)
RFC3339 = re.compile(r"^(?P<ts>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:?\d\d)?) \S+ (?P<prog>[\w./-]+)(?:\[(?P<pid>\d+)\])?: (?P<msg>.*)$")

IP = r"(?P<ip>[0-9a-fA-F:.]+)"
FAILED = re.compile(r"Failed (?:password|publickey|keyboard-interactive/pam) for (?:invalid user )?(?P<user>\S*) from " + IP + r" port \d+")
REPEATED = re.compile(r"message repeated (?P<n>\d+) times: \[\s*(?P<inner>.*)\]")
INVALID = re.compile(r"Invalid user (?P<user>\S*) from " + IP)
ACCEPTED = re.compile(r"Accepted \S+ for (?P<user>\S+) from " + IP + r" port \d+")

PRIVILEGED_USERS = {"root", "admin", "administrator"}

# Custom rule SIDs (config/custom.rules) -> alert type, severity, MITRE, playbook
SID_MAP = {
    1000001: ("brute_force", "high", "T1110", "brute_force"),
    1000002: ("web_attack", "critical", "T1190", "web_attack"),
    1000003: ("port_scan", "medium", "T1046", "port_scan"),
}
SURICATA_PRIORITY = {1: "high", 2: "medium"}  # 3 and above -> low


def parse_timestamp(text, now=None):
    now = now or datetime.now()
    if text[:4].isdigit():
        ts = datetime.fromisoformat(text.replace("Z", "+00:00"))
        return ts.astimezone().replace(tzinfo=None) if ts.tzinfo else ts
    ts = datetime.strptime(f"{now.year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
    if ts - now > timedelta(days=1):  # December log read in January
        ts = ts.replace(year=now.year - 1)
    return ts


def alert_id(*parts):
    return "ALR-" + hashlib.sha1("|".join(str(p) for p in parts).encode()).hexdigest()[:12]


def max_in_window(times, seconds):
    """Largest number of events inside any sliding window of `seconds`."""
    best, start = 0, 0
    for end in range(len(times)):
        while (times[end] - times[start]).total_seconds() > seconds:
            start += 1
        best = max(best, end - start + 1)
    return best


class SOCAnalyzer:
    def __init__(self, threshold=5, window=300, report_path=None):
        self.alerts = []
        self.threshold = threshold
        self.window = window
        self.report_path = report_path or soc_path("reports", "analysis_report.json")
        self.sources = []

    # ---------------------------------------------------------------- auth
    def analyze_auth_logs(self, log_file):
        """Brute force = `threshold` failed attempts from one IP inside
        `window` seconds. Each failed password counts once: an invalid user's
        attempt writes both "Invalid user" and "Failed password", so the
        "Invalid user" line only counts for a session with no failure line
        (a key-only client, or ssh -o BatchMode=yes)."""
        info = {"source": "auth", "path": log_file, "exists": os.path.exists(log_file),
                "lines": 0, "ssh_lines": 0, "unparsed": 0}
        self.sources.append(info)
        if not info["exists"]:
            return []

        sessions = {}  # (ip, pid) -> {"fails": [...], "invalid": (time, user)}
        accepted = defaultdict(list)  # ip -> [(time, user)]
        with open(log_file, errors="replace") as fh:
            for line in fh:
                info["lines"] += 1
                m = RFC3339.match(line) or CLASSIC.match(line)
                if not m:
                    info["unparsed"] += 1
                    continue
                if not m.group("prog").startswith("sshd"):  # sshd, sshd-session (OpenSSH 9.8+)
                    continue
                info["ssh_lines"] += 1
                try:
                    when = parse_timestamp(m.group("ts"))
                except ValueError:
                    info["unparsed"] += 1
                    continue
                msg, repeat = m.group("msg"), 1
                rep = REPEATED.search(msg)
                if rep:
                    msg, repeat = rep.group("inner"), int(rep.group("n"))
                pid = m.group("pid") or "?"
                hit = FAILED.search(msg)
                if hit and valid_ip(hit.group("ip")):
                    s = sessions.setdefault((hit.group("ip"), pid), {"fails": [], "invalid": None})
                    s["fails"].extend([(when, hit.group("user"))] * repeat)
                    continue
                hit = INVALID.search(msg)
                if hit and valid_ip(hit.group("ip")):
                    s = sessions.setdefault((hit.group("ip"), pid), {"fails": [], "invalid": None})
                    s["invalid"] = s["invalid"] or (when, hit.group("user"))
                    continue
                hit = ACCEPTED.search(msg)
                if hit:
                    accepted[hit.group("ip")].append((when, hit.group("user")))

        attempts = defaultdict(list)  # ip -> [(time, user)]
        for (ip, _pid), s in sessions.items():
            attempts[ip].extend(s["fails"] if s["fails"] else [s["invalid"]])

        new = []
        for ip, events in attempts.items():
            events.sort()
            times = [t for t, _ in events]
            peak = max_in_window(times, self.window)
            if peak < self.threshold:
                continue
            users = sorted({u for _, u in events if u})
            reasons = []
            later_success = [(t, u) for t, u in accepted.get(ip, []) if t >= times[0]]
            if later_success:
                reasons.append("successful login from the attacking IP: "
                               + ", ".join(sorted({u for _, u in later_success})))
            if PRIVILEGED_USERS & set(users):
                reasons.append("privileged account targeted: " + ", ".join(sorted(PRIVILEGED_USERS & set(users))))
            alert = {
                "alert_id": alert_id("brute_force", "auth", ip, times[0].isoformat()),
                "alert_type": "brute_force",
                "severity": "critical" if later_success else "high",
                "source": "auth.log",
                "source_ip": ip,
                "description": f"{len(events)} failed SSH logins from {ip} "
                               f"({peak} within {self.window // 60} min)",
                "count": len(events),
                "peak_in_window": peak,
                "first_seen": times[0].isoformat(),
                "last_seen": times[-1].isoformat(),
                "targeted_users": users,
                "mitre": "T1110",
                "playbook": "brute_force",
                "escalate": bool(reasons),
                "escalation_reasons": reasons,
            }
            new.append(alert)
        self.alerts.extend(new)
        return new

    # ------------------------------------------------------------ suricata
    def analyze_suricata_logs(self, log_file):
        """EVE JSON is one object per line. Alerts are grouped by rule and
        source IP, so a scan that fires 40 times is one alert with count 40."""
        info = {"source": "suricata", "path": log_file, "exists": os.path.exists(log_file),
                "lines": 0, "alert_events": 0, "bad_json": 0}
        self.sources.append(info)
        if not info["exists"]:
            return []

        groups = {}
        with open(log_file, errors="replace") as fh:
            for line in fh:
                info["lines"] += 1
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:  # a line cut off mid-write
                    info["bad_json"] += 1
                    continue
                if event.get("event_type") != "alert":
                    continue
                info["alert_events"] += 1
                rule = event.get("alert", {})
                sid = rule.get("signature_id")
                src = event.get("src_ip", "")
                key = (sid, src)
                g = groups.get(key)
                if g is None:
                    g = groups[key] = {"events": 0, "first": event.get("timestamp"), "last": None,
                                       "dest_ips": set(), "dest_ports": set(), "uris": set(),
                                       "signature": rule.get("signature", ""),
                                       "category": rule.get("category", ""),
                                       "priority": rule.get("severity", 3)}
                g["events"] += 1
                g["last"] = event.get("timestamp")
                g["dest_ips"].add(event.get("dest_ip", ""))
                if event.get("dest_port") is not None:
                    g["dest_ports"].add(event["dest_port"])
                uri = (event.get("http") or {}).get("url")
                if uri and len(g["uris"]) < 5:
                    g["uris"].add(uri)

        new = []
        for (sid, src), g in groups.items():
            if sid in SID_MAP:
                atype, severity, mitre, playbook = SID_MAP[sid]
            else:
                atype, mitre, playbook = "network_alert", None, None
                severity = SURICATA_PRIORITY.get(g["priority"], "low")
            alert = {
                "alert_id": alert_id(atype, "suricata", sid, src, g["first"]),
                "alert_type": atype,
                "severity": severity,
                "source": "suricata",
                "source_ip": src,
                "description": f"{g['signature']} ({g['events']} event(s) from {src})",
                "signature": g["signature"],
                "signature_id": sid,
                "category": g["category"],
                "suricata_severity": g["priority"],
                "count": g["events"],
                "first_seen": g["first"],
                "last_seen": g["last"],
                "dest_ips": sorted(g["dest_ips"]),
                "dest_ports": sorted(g["dest_ports"])[:20],
                "mitre": mitre,
                "playbook": playbook,
                "escalate": False,
                "escalation_reasons": [],
            }
            if g["uris"]:
                alert["sample_uris"] = sorted(g["uris"])
            new.append(alert)
        self.alerts.extend(new)
        return new

    # -------------------------------------------------------------- report
    def correlate(self):
        """Mark alerts whose source IP was also seen by another sensor."""
        by_ip = defaultdict(set)
        for a in self.alerts:
            by_ip[a["source_ip"]].add(f"{a['source']}:{a['alert_type']}")
        for a in self.alerts:
            mine = f"{a['source']}:{a['alert_type']}"
            a["corroborated_by"] = sorted(by_ip[a["source_ip"]] - {mine})

    def generate_report(self):
        self.correlate()
        self.alerts.sort(key=lambda a: (-SEVERITY_RANK.get(a["severity"], 0), str(a["first_seen"])))
        by_severity = {s: 0 for s in ("critical", "high", "medium", "low")}
        by_type = defaultdict(int)
        by_ip = defaultdict(int)
        for a in self.alerts:
            by_severity[a["severity"]] = by_severity.get(a["severity"], 0) + 1
            by_type[a["alert_type"]] += 1
            by_ip[a["source_ip"]] += 1
        attackers = {a["source_ip"] for a in self.alerts if a["alert_type"] == "brute_force"}
        escalations = [a["alert_id"] for a in self.alerts if a["escalate"]]
        if len(attackers) >= 3:
            escalations.append(f"distributed brute force from {len(attackers)} source IPs")
        report = {
            "generated_at": now_iso(),
            "settings": {"brute_force_threshold": self.threshold, "window_seconds": self.window},
            "sources": self.sources,
            "total_alerts": len(self.alerts),
            "by_severity": by_severity,
            "by_type": dict(sorted(by_type.items())),
            "top_source_ips": sorted(by_ip.items(), key=lambda kv: -kv[1])[:10],
            "escalations": escalations,
            "alerts": self.alerts,
        }
        write_json_atomic(self.report_path, report)
        return report


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--auth", default=soc_path("logs", "auth.log"))
    p.add_argument("--eve", default=soc_path("logs", "suricata-eve.json"))
    p.add_argument("--out", default=soc_path("reports", "analysis_report.json"))
    p.add_argument("--threshold", type=int, default=5, help="failed logins (default 5)")
    p.add_argument("--window", type=int, default=300, help="seconds (default 300)")
    p.add_argument("--quiet", action="store_true")
    args = p.parse_args(argv)

    analyzer = SOCAnalyzer(args.threshold, args.window, args.out)
    analyzer.analyze_auth_logs(args.auth)
    analyzer.analyze_suricata_logs(args.eve)
    report = analyzer.generate_report()
    if not args.quiet:
        for src in report["sources"]:
            if not src["exists"]:
                print(f"warning: {src['path']} not found", file=sys.stderr)
        for a in report["alerts"]:
            flag = "  ESCALATE" if a["escalate"] else ""
            print(f"[{a['severity'].upper():8}] {a['alert_type']:13} {a['source_ip']:16} {a['description']}{flag}")
    sev = ", ".join(f"{k} {v}" for k, v in report["by_severity"].items() if v)
    print(f"Analysis complete: {report.get('total_alerts', 0)} alerts generated"
          + (f" ({sev})" if sev else "") + f" -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
