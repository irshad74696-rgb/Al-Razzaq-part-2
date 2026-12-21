#!/usr/bin/env python3
"""Track incident response playbook executions.

Everything is an append-only JSON-lines log (logs/playbook_executions.log):
one line when a playbook starts, one per step, one when it completes. The
current state is rebuilt by replaying the log, so nothing is ever edited in
place and the log doubles as the incident's audit trail.

    playbook_tracker.py                      # the lab's example run
    playbook_tracker.py checklist brute_force
    playbook_tracker.py start brute_force INC-2026-001
    playbook_tracker.py step EXE-1a2b3c4d "Block IP" completed
    playbook_tracker.py complete EXE-1a2b3c4d resolved
    playbook_tracker.py show EXE-1a2b3c4d
    playbook_tracker.py list
"""

import argparse
import json
import os
import re
import sys
import uuid
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from soc_common import append_line, soc_path, write_json_atomic  # noqa: E402

STEP_STATUSES = {"completed", "skipped", "failed", "in_progress"}
OUTCOMES = {"resolved", "false_positive", "escalated", "contained", "unresolved"}
PHASE_RE = re.compile(r"^###\s+(?P<name>.+?)\s*\((?P<lo>\d+)\s*-\s*(?P<hi>\d+)\s*(?P<unit>min|hours?)\)", re.I)
STEP_RE = re.compile(r"^\s*\d+\.\s+(?P<step>.+)$")


def _now():
    return datetime.now().astimezone()


def parse_playbook(path):
    """Phases ("### Immediate Actions (0-15 min)") and their numbered steps."""
    phases, current = [], None
    try:
        with open(path) as fh:
            for line in fh:
                m = PHASE_RE.match(line)
                if m:
                    mult = 60 if m.group("unit").lower().startswith("hour") else 1
                    current = {"phase": m.group("name"), "deadline_min": int(m.group("hi")) * mult, "steps": []}
                    phases.append(current)
                    continue
                if line.startswith("## "):
                    current = None
                    continue
                s = STEP_RE.match(line)
                if s and current is not None:
                    current["steps"].append(s.group("step").strip())
    except FileNotFoundError:
        pass
    return phases


class PlaybookTracker:
    def __init__(self, execution_log=None, playbook_dir=None, report_dir=None):
        self.execution_log = execution_log or soc_path("logs", "playbook_executions.log")
        playbook_dir = playbook_dir or soc_path("playbooks")
        self.report_dir = report_dir or soc_path("reports")
        self.playbooks = {
            "brute_force": os.path.join(playbook_dir, "brute_force_response.md"),
            "web_attack": os.path.join(playbook_dir, "web_attack_response.md"),
            "port_scan": os.path.join(playbook_dir, "port_scan_response.md"),
        }

    # ------------------------------------------------------------ storage
    def _write(self, record):
        append_line(self.execution_log, json.dumps(record, sort_keys=True))

    def executions(self):
        state = {}
        try:
            with open(self.execution_log) as fh:
                for line in fh:
                    try:
                        r = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    eid = r.get("execution_id")
                    if r.get("event") == "start":
                        state[eid] = dict(r, steps=[], status="running")
                    elif eid in state and r.get("event") == "step":
                        state[eid]["steps"].append(r)
                    elif eid in state and r.get("event") == "complete":
                        state[eid].update(status="completed", outcome=r["outcome"],
                                          completed_at=r["at"], duration_s=r["duration_s"])
        except FileNotFoundError:
            pass
        return state

    def find_running(self, incident_id):
        for eid, ex in self.executions().items():
            if ex["incident_id"] == incident_id and ex["status"] == "running":
                return eid
        return None

    def get(self, execution_id):
        ex = self.executions().get(execution_id)
        if ex is None:
            raise KeyError(f"unknown execution {execution_id}")
        return ex

    # --------------------------------------------------------------- API
    def start_playbook(self, incident_type, incident_id):
        if incident_type not in self.playbooks:
            raise ValueError(f"no playbook for '{incident_type}' (have: {', '.join(self.playbooks)})")
        # One running execution per incident: a second alert for the same
        # incident joins the open playbook instead of starting a duplicate.
        running = self.find_running(incident_id)
        if running:
            return running
        eid = "EXE-" + uuid.uuid4().hex[:8]
        self._write({"event": "start", "execution_id": eid, "incident_type": incident_type,
                     "incident_id": incident_id, "playbook": self.playbooks[incident_type],
                     "at": _now().isoformat(timespec="seconds"), "ts": _now().timestamp()})
        return eid

    def log_step(self, execution_id, step_name, status, note=""):
        if status not in STEP_STATUSES:
            raise ValueError(f"status must be one of {sorted(STEP_STATUSES)}")
        ex = self.get(execution_id)
        if ex["status"] != "running":
            raise ValueError(f"{execution_id} is already completed")
        now = _now()
        last = ex["steps"][-1]["ts"] if ex["steps"] else ex["ts"]
        rec = {"event": "step", "execution_id": execution_id, "step": step_name, "status": status,
               "note": note, "at": now.isoformat(timespec="seconds"), "ts": now.timestamp(),
               "elapsed_s": round(now.timestamp() - ex["ts"], 3),
               "since_last_s": round(now.timestamp() - last, 3)}
        self._write(rec)
        return rec

    def complete_playbook(self, execution_id, outcome):
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome must be one of {sorted(OUTCOMES)}")
        ex = self.get(execution_id)
        if ex["status"] != "running":
            raise ValueError(f"{execution_id} is already completed")
        now = _now()
        duration = round(now.timestamp() - ex["ts"], 3)
        self._write({"event": "complete", "execution_id": execution_id, "outcome": outcome,
                     "at": now.isoformat(timespec="seconds"), "ts": now.timestamp(),
                     "duration_s": duration})
        summary = self.summary(execution_id)
        write_json_atomic(os.path.join(self.report_dir, f"playbook_{execution_id}.json"), summary)
        return summary

    def summary(self, execution_id):
        ex = self.get(execution_id)
        phases = parse_playbook(ex["playbook"])
        planned = sum(len(p["steps"]) for p in phases)
        done = [s for s in ex["steps"] if s["status"] == "completed"]
        # Time to contain: first completed step that blocks / isolates.
        contain = next((s for s in done if re.search(r"block|isolat|contain", s["step"], re.I)), None)
        sla_min = phases[0]["deadline_min"] if phases else None
        result = {
            "execution_id": execution_id,
            "incident_id": ex["incident_id"],
            "incident_type": ex["incident_type"],
            "status": ex["status"],
            "outcome": ex.get("outcome"),
            "started_at": ex["at"],
            "completed_at": ex.get("completed_at"),
            "duration_s": ex.get("duration_s"),
            "steps_logged": len(ex["steps"]),
            "steps_completed": len(done),
            "steps_failed": [s["step"] for s in ex["steps"] if s["status"] == "failed"],
            "steps_in_playbook": planned,
            "time_to_contain_s": contain["elapsed_s"] if contain else None,
            "immediate_phase_deadline_min": sla_min,
            "contained_within_deadline": (contain["elapsed_s"] <= sla_min * 60) if (contain and sla_min) else None,
            "timeline": [{"at": s["at"], "step": s["step"], "status": s["status"],
                          "elapsed_s": s["elapsed_s"], "note": s.get("note", "")} for s in ex["steps"]],
        }
        return result


def _print_summary(s):
    print(f"{s['execution_id']}  {s['incident_type']}  incident {s['incident_id']}  "
          f"{s['status']}{' / ' + s['outcome'] if s['outcome'] else ''}")
    for t in s["timeline"]:
        print(f"  +{t['elapsed_s']:>8.1f}s  {t['status']:<11} {t['step']}" + (f"  ({t['note']})" if t["note"] else ""))
    if s["time_to_contain_s"] is not None:
        verdict = "within" if s["contained_within_deadline"] else "OUTSIDE"
        print(f"  contained after {s['time_to_contain_s']:.1f}s, {verdict} the "
              f"{s['immediate_phase_deadline_min']}-minute immediate-action window")
    if s["duration_s"] is not None:
        print(f"  total {s['duration_s']:.1f}s, {s['steps_completed']} step(s) completed "
              f"of {s['steps_in_playbook']} in the playbook")


def main(argv=None):
    p = argparse.ArgumentParser(description="Track playbook executions")
    sub = p.add_subparsers(dest="cmd")
    c = sub.add_parser("checklist"); c.add_argument("incident_type")
    s = sub.add_parser("start"); s.add_argument("incident_type"); s.add_argument("incident_id")
    st = sub.add_parser("step"); st.add_argument("execution_id"); st.add_argument("step_name")
    st.add_argument("status", choices=sorted(STEP_STATUSES)); st.add_argument("--note", default="")
    cp = sub.add_parser("complete"); cp.add_argument("execution_id"); cp.add_argument("outcome", choices=sorted(OUTCOMES))
    sh = sub.add_parser("show"); sh.add_argument("execution_id")
    sub.add_parser("list")
    args = p.parse_args(argv)
    tracker = PlaybookTracker()

    try:
        if args.cmd is None:  # the lab's example usage
            exec_id = tracker.start_playbook("brute_force", "INC-2024-001")
            tracker.log_step(exec_id, "Block IP", "completed")
            _print_summary(tracker.complete_playbook(exec_id, "resolved"))
        elif args.cmd == "checklist":
            for ph in parse_playbook(tracker.playbooks[args.incident_type]):
                print(f"{ph['phase']} (within {ph['deadline_min']} min)")
                for i, step in enumerate(ph["steps"], 1):
                    print(f"  [ ] {i}. {step}")
        elif args.cmd == "start":
            print(tracker.start_playbook(args.incident_type, args.incident_id))
        elif args.cmd == "step":
            r = tracker.log_step(args.execution_id, args.step_name, args.status, args.note)
            print(f"logged '{r['step']}' {r['status']} at +{r['elapsed_s']}s")
        elif args.cmd == "complete":
            _print_summary(tracker.complete_playbook(args.execution_id, args.outcome))
        elif args.cmd == "show":
            _print_summary(tracker.summary(args.execution_id))
        elif args.cmd == "list":
            for eid, ex in tracker.executions().items():
                print(f"{eid}  {ex['at']}  {ex['incident_type']:<12} {ex['incident_id']:<28} "
                      f"{ex['status']}{' / ' + ex['outcome'] if ex.get('outcome') else ''}")
    except (KeyError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
