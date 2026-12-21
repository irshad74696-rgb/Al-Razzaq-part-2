#!/usr/bin/env python3
"""SOC response engine: read the analyzer's report, act on each alert, start
the matching playbook, archive the report.

    response_engine.py                 # watch reports/ every 30 s (Ctrl+C stops)
    response_engine.py --once          # one pass, then exit
    response_engine.py --analyze       # run log_analyzer.py before every pass
    response_engine.py --dry-run       # decide and log, but never touch iptables

What it does per alert:
  * skip it if this alert_id was handled before (state survives restarts)
  * skip it if the source IP is allowlisted (loopback, this host, admins)
  * if a rule exists, auto_execute is on and the severity is high enough,
    run block_ip.sh (at most --max-blocks per pass: a flood of alerts must
    not turn into a firewall the size of the internet)
  * start the playbook and log the automated immediate-action steps; the
    rest of the playbook stays open for the analyst
  * escalations (a login that succeeded, root targeted) raise their own alert

Every decision goes to logs/response_actions.log.
"""

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from playbook_tracker import PlaybookTracker  # noqa: E402
from send_alert import send_alert  # noqa: E402
from soc_common import (append_line, is_allowlisted, load_allowlist, now_iso,  # noqa: E402
                        severity_at_least, soc_path, write_json_atomic)

SCRIPT_DIR = Path(__file__).resolve().parent


class ResponseEngine:
    def __init__(self, dry_run=False, max_blocks=25, interval=30):
        self.response_rules = {
            "brute_force": {"action": "block_ip", "auto_execute": True, "min_severity": "high"},
            "web_attack": {"action": "block_ip", "auto_execute": True, "min_severity": "high"},
            "port_scan": {"action": "block_ip", "auto_execute": True, "min_severity": "medium"},
        }
        self.dry_run = dry_run
        self.max_blocks = max_blocks
        self.interval = interval
        self.report_path = Path(soc_path("reports", "analysis_report.json"))
        self.archive_dir = Path(soc_path("reports", "archive"))
        self.action_log = soc_path("logs", "response_actions.log")
        self.state_path = Path(soc_path("logs", "response_state.json"))
        self.block_script = os.environ.get("SOC_BLOCK_SCRIPT", str(SCRIPT_DIR / "block_ip.sh"))
        self.tracker = PlaybookTracker()
        self.allowlist = load_allowlist()
        self._stop = False
        self._last_error = ""
        self._blocks_this_pass = 0
        state = self._load_state()
        self.processed = set(state.get("processed", []))
        self.blocked_ips = set(state.get("blocked_ips", []))

    # -------------------------------------------------------------- state
    def _load_state(self):
        try:
            return json.loads(self.state_path.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def _save_state(self):
        write_json_atomic(str(self.state_path), {"processed": sorted(self.processed),
                                                 "blocked_ips": sorted(self.blocked_ips),
                                                 "updated_at": now_iso()})

    def log(self, decision, alert, detail=""):
        line = (f"{now_iso()} {decision:<20} type={alert.get('alert_type')} "
                f"severity={alert.get('severity')} ip={alert.get('source_ip')} "
                f"alert={alert.get('alert_id')}" + (f" {detail}" if detail else ""))
        append_line(self.action_log, line)
        print(line)

    # ------------------------------------------------------------ actions
    def execute_ip_block(self, ip_address, reason):
        """Returns 'blocked', 'already_blocked', 'allowlisted' or 'failed'."""
        # No shortcut on self.blocked_ips: after a reboot the rules are gone,
        # and block_ip.sh is idempotent anyway (iptables -C before -I).
        env = dict(os.environ, SOC_DRY_RUN="1" if self.dry_run else os.environ.get("SOC_DRY_RUN", "0"))
        try:
            res = subprocess.run([self.block_script, ip_address, reason], env=env,
                                 capture_output=True, text=True, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._last_error = str(exc)
            return "failed"
        self._last_error = (res.stderr or res.stdout).strip()
        if res.returncode == 0:
            if not self.dry_run:
                self.blocked_ips.add(ip_address)
            return "dry_run" if self.dry_run else (
                "already_blocked" if "already blocked" in res.stdout else "blocked")
        if res.returncode == 2:
            return "allowlisted"
        return "failed"

    def process_alert(self, alert):
        aid = alert.get("alert_id")
        atype = alert.get("alert_type")
        severity = alert.get("severity", "low")
        ip = alert.get("source_ip", "")
        if aid in self.processed:
            return "duplicate"

        rule = self.response_rules.get(atype)
        outcome = "logged"
        incident_id = f"INC-{atype}-{ip}".replace(":", "_")
        exec_id, joined = None, False
        if alert.get("playbook") in self.tracker.playbooks:
            joined = self.tracker.find_running(incident_id) is not None
            exec_id = self.tracker.start_playbook(alert["playbook"], incident_id)
            if joined:  # second sensor, same incident: note it, don't redo the steps
                self.tracker.log_step(exec_id, "Corroborating alert", "completed",
                                      f"{alert.get('source')}: {alert.get('description')}")
            else:
                self.tracker.log_step(exec_id, "Verify alert authenticity", "completed",
                                      f"{alert.get('source')}: {alert.get('description')}")
                self.tracker.log_step(exec_id, "Identify source IP address", "completed", ip)

        if is_allowlisted(ip, self.allowlist):
            outcome = "allowlisted"
            self.log("SKIP_ALLOWLISTED", alert, "analyst review needed")
        elif rule is None:
            self.log("NO_RULE", alert, "logged for analyst")
        elif not rule["auto_execute"]:
            self.log("MANUAL_APPROVAL", alert, f"suggested action={rule['action']}")
        elif not severity_at_least(severity, rule["min_severity"]):
            self.log("BELOW_THRESHOLD", alert, f"needs {rule['min_severity']}+")
        elif self._blocks_this_pass >= self.max_blocks:
            outcome = "deferred"
            self.log("RATE_LIMITED", alert, f"max {self.max_blocks} blocks per pass, retry next pass")
            return outcome  # not marked processed: try again next pass
        else:
            outcome = self.execute_ip_block(ip, atype)
            if outcome in ("blocked", "dry_run"):
                self._blocks_this_pass += 1
            self.log(f"BLOCK_{outcome.upper()}", alert,
                     f"error={self._last_error!r}" if outcome == "failed" else "")
            if exec_id and not (joined and outcome == "already_blocked"):
                self.tracker.log_step(exec_id, "Block IP", "failed" if outcome == "failed" else "completed",
                                      outcome)

        # Only the auth log can show a successful login.
        if exec_id and alert.get("alert_type") == "brute_force" and alert.get("source") == "auth.log":
            reasons = [r for r in alert.get("escalation_reasons", []) if r.startswith("successful")]
            self.tracker.log_step(exec_id, "Check for successful logins from same IP", "completed",
                                  reasons[0] if reasons else "none found")
        if alert.get("escalate"):
            kind = "ACCOUNT_COMPROMISE" if any(r.startswith("successful") for r in alert["escalation_reasons"]) \
                else "BRUTE_FORCE"
            send_alert(kind, f"ESCALATE {ip}: " + "; ".join(alert["escalation_reasons"]),
                       severity="critical", extra={"alert_id": aid, "playbook_execution": exec_id})
            self.log("ESCALATED", alert, "; ".join(alert["escalation_reasons"]))

        self.processed.add(aid)
        return outcome

    # ------------------------------------------------------------- loop
    def process_report(self, path=None):
        path = Path(path or self.report_path)
        try:
            report = json.loads(path.read_text())
        except FileNotFoundError:
            return None
        except json.JSONDecodeError as exc:
            print(f"warning: unreadable report {path}: {exc}", file=sys.stderr)
            return None
        self._blocks_this_pass = 0
        results = {}
        deferred = False
        for alert in report.get("alerts", []):
            r = self.process_alert(alert)
            deferred |= r == "deferred"
            results[r] = results.get(r, 0) + 1
        self._save_state()
        if not deferred:  # keep it in place so the deferred alerts get another pass
            self.archive_dir.mkdir(parents=True, exist_ok=True)
            dest = self.archive_dir / f"analysis_report_{time.strftime('%Y%m%d_%H%M%S')}_{os.getpid()}.json"
            path.replace(dest)
        return results

    def run_analyzer(self):
        subprocess.run([sys.executable, str(SCRIPT_DIR / "log_analyzer.py"), "--quiet"], check=False)

    def _handle_signal(self, *_):
        self._stop = True

    def monitor_alerts(self, once=False, analyze=False):
        print(f"Response Engine started (interval {self.interval}s, "
              f"{'DRY RUN, ' if self.dry_run else ''}watching {self.report_path})")
        signal.signal(signal.SIGTERM, self._handle_signal)
        try:
            while not self._stop:
                if analyze:
                    self.run_analyzer()
                results = self.process_report()
                if results:
                    print("pass:", ", ".join(f"{k} {v}" for k, v in sorted(results.items())))
                if once:
                    break
                for _ in range(self.interval * 10):  # wake fast on Ctrl+C / SIGTERM
                    if self._stop:
                        break
                    time.sleep(0.1)
        except KeyboardInterrupt:
            pass
        finally:
            self._save_state()
            print(f"Response Engine stopped. {len(self.blocked_ips)} IP(s) blocked so far, "
                  f"{len(self.processed)} alert(s) handled.")


def main(argv=None):
    p = argparse.ArgumentParser(description="SOC response engine")
    p.add_argument("--once", action="store_true")
    p.add_argument("--analyze", action="store_true", help="run log_analyzer.py before each pass")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--interval", type=int, default=30)
    p.add_argument("--max-blocks", type=int, default=25)
    args = p.parse_args(argv)
    engine = ResponseEngine(dry_run=args.dry_run, max_blocks=args.max_blocks, interval=args.interval)
    engine.monitor_alerts(once=args.once, analyze=args.analyze)
    return 0


if __name__ == "__main__":
    sys.exit(main())
