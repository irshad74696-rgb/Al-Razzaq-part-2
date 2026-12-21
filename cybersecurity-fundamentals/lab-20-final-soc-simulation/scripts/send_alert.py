#!/usr/bin/env python3
"""Record a SOC alert: one JSON file per alert plus a line in all_alerts.log.

    python3 send_alert.py IP_BLOCKED "203.0.113.50 blocked: brute_force"
    python3 send_alert.py INTRUSION_DETECTED "web shell request" --severity critical

If SOC_WEBHOOK_URL is set (a Slack / Teams / Discord incoming webhook), the
alert is also posted there. A webhook failure is logged, never fatal: the
alert on disk is the record.
"""

import argparse
import json
import os
import socket
import sys
import urllib.request
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from soc_common import append_line, soc_path  # noqa: E402

SEVERITY_BY_TYPE = {
    "INTRUSION_DETECTED": "critical",
    "WEB_ATTACK": "critical",
    "ACCOUNT_COMPROMISE": "critical",
    "BRUTE_FORCE": "high",
    "BLOCK_FAILED": "high",
    "PORT_SCAN": "medium",
    "IP_BLOCKED": "medium",
    "IP_UNBLOCKED": "low",
    "PLAYBOOK_STARTED": "low",
    "PLAYBOOK_COMPLETED": "low",
    "TEST": "low",
}


def severity_for(alert_type):
    return SEVERITY_BY_TYPE.get(alert_type.upper(), "medium")


def _post_webhook(url, alert):
    body = json.dumps({"text": f"[{alert['severity'].upper()}] {alert['type']}: "
                               f"{alert['message']} ({alert['host']})"}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status


def send_alert(alert_type, message, severity=None, extra=None, alerts_dir=None):
    alerts_dir = alerts_dir or soc_path("alerts")
    os.makedirs(alerts_dir, exist_ok=True)
    now = datetime.now().astimezone()
    alert_type = alert_type.upper().replace(" ", "_")
    alert = {
        "timestamp": now.isoformat(timespec="seconds"),
        "type": alert_type,
        "severity": (severity or severity_for(alert_type)).lower(),
        "message": message,
        "host": socket.gethostname(),
    }
    if extra:
        alert["details"] = extra

    # Microseconds + O_EXCL: two alerts in the same second never overwrite
    # each other (the lab's <type>_<timestamp>.json would).
    stamp = now.strftime("%Y%m%d_%H%M%S_%f")
    path = os.path.join(alerts_dir, f"{alert_type}_{stamp}.json")
    n = 1
    while True:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            break
        except FileExistsError:
            n += 1
            path = os.path.join(alerts_dir, f"{alert_type}_{stamp}_{n}.json")
    with os.fdopen(fd, "w") as fh:
        json.dump(alert, fh, indent=2)
        fh.write("\n")
    alert["file"] = path

    append_line(os.path.join(alerts_dir, "all_alerts.log"),
                f"{alert['timestamp']} [{alert['severity'].upper()}] {alert_type}: {message}")

    url = os.environ.get("SOC_WEBHOOK_URL")
    if url:
        try:
            _post_webhook(url, alert)
            alert["webhook"] = "sent"
        except Exception as exc:  # noqa: BLE001 - never lose the alert over a webhook
            alert["webhook"] = f"failed: {exc}"
            append_line(os.path.join(alerts_dir, "all_alerts.log"),
                        f"{alert['timestamp']} [WARN] webhook failed for {alert_type}: {exc}")
    return alert


def main(argv=None):
    p = argparse.ArgumentParser(description="Record a SOC alert")
    p.add_argument("alert_type")
    p.add_argument("message")
    p.add_argument("--severity", choices=["low", "medium", "high", "critical"])
    args = p.parse_args(argv)
    alert = send_alert(args.alert_type, args.message, args.severity)
    print(f"[{alert['severity'].upper()}] {alert['type']}: {alert['message']} -> {alert['file']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
