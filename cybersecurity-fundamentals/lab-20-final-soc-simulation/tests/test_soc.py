"""Tests for the Lab 20 SOC pipeline.

Run from the lab folder:
    python3 -m pytest -q tests/

Everything runs in a throwaway SOC_HOME. The response engine is tested with a
fake block script; the real block_ip.sh / iptables tests run only as root on a
machine where iptables works, and remove every rule they add.
"""

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime

import pytest

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(LAB, "scripts")
SAMPLES = os.path.join(LAB, "samples")
sys.path.insert(0, SCRIPTS)

import log_analyzer  # noqa: E402
import playbook_tracker  # noqa: E402
import send_alert  # noqa: E402

TEST_NET = "203.0.113."  # documentation range


@pytest.fixture
def soc(tmp_path, monkeypatch):
    home = tmp_path / "soc"
    for d in ("logs", "alerts", "reports", "playbooks", "config"):
        (home / d).mkdir(parents=True)
    for f in os.listdir(os.path.join(LAB, "playbooks")):
        shutil.copy(os.path.join(LAB, "playbooks", f), home / "playbooks" / f)
    (home / "config" / "allowlist.txt").write_text("10.0.0.0/8  # office\n")
    monkeypatch.setenv("SOC_HOME", str(home))
    monkeypatch.delenv("SOC_WEBHOOK_URL", raising=False)
    monkeypatch.delenv("SOC_ALLOWLIST", raising=False)
    return home


def auth_lines(ip, n, start_min=0, step_s=5, user="root", invalid=False, prog="sshd"):
    out = []
    for i in range(n):
        t = start_min * 60 + i * step_s
        ts = f"Dec 21 {9 + t // 3600:02d}:{(t // 60) % 60:02d}:{t % 60:02d}"
        pid = 2000 + i
        if invalid:
            out.append(f"{ts} host {prog}[{pid}]: Invalid user {user} from {ip} port {40000 + i}")
            out.append(f"{ts} host {prog}[{pid}]: Failed password for invalid user {user} from {ip} port {40000 + i} ssh2")
        else:
            out.append(f"{ts} host {prog}[{pid}]: Failed password for {user} from {ip} port {40000 + i} ssh2")
    return out


def analyze(tmp_path, lines, eve=None, **kw):
    auth = tmp_path / "auth.log"
    auth.write_text("\n".join(lines) + "\n")
    eve_path = tmp_path / "eve.json"
    eve_path.write_text("\n".join(json.dumps(e) if isinstance(e, dict) else e for e in (eve or [])) + "\n")
    a = log_analyzer.SOCAnalyzer(report_path=str(tmp_path / "report.json"), **kw)
    a.analyze_auth_logs(str(auth))
    a.analyze_suricata_logs(str(eve_path))
    return a.generate_report()


def eve_alert(sid, src, sig="sig", sev=1, ts="2026-12-21T09:00:00.000000+0000", port=22, url=None):
    e = {"timestamp": ts, "event_type": "alert", "src_ip": src, "dest_ip": "192.168.77.1",
         "dest_port": port, "alert": {"signature_id": sid, "signature": sig, "severity": sev, "category": "c"}}
    if url:
        e["http"] = {"url": url}
    return e


# ------------------------------------------------------------------ analyzer
def test_brute_force_detected(soc, tmp_path):
    r = analyze(tmp_path, auth_lines(TEST_NET + "1", 6))
    assert r["total_alerts"] == 1
    a = r["alerts"][0]
    assert (a["alert_type"], a["severity"], a["count"], a["source_ip"]) == ("brute_force", "high", 6, TEST_NET + "1")
    assert a["mitre"] == "T1110" and a["playbook"] == "brute_force"


def test_below_threshold_and_slow_guessing_ignored(soc, tmp_path):
    lines = auth_lines(TEST_NET + "2", 4) + auth_lines(TEST_NET + "3", 6, start_min=60, step_s=120)
    assert analyze(tmp_path, lines)["total_alerts"] == 0


def test_invalid_user_attempt_counted_once(soc, tmp_path):
    # each attempt writes "Invalid user" AND "Failed password": 5 attempts, not 10
    r = analyze(tmp_path, auth_lines(TEST_NET + "4", 5, user="admin", invalid=True))
    assert r["alerts"][0]["count"] == 5


def test_batchmode_sessions_count_via_invalid_user(soc, tmp_path):
    lines = [f"Dec 21 09:00:0{i} h sshd[{300 + i}]: Invalid user test from {TEST_NET}5 port {41000 + i}"
             for i in range(5)]
    assert analyze(tmp_path, lines)["alerts"][0]["count"] == 5


def test_message_repeated_is_expanded(soc, tmp_path):
    lines = [f"Dec 21 09:00:00 h sshd[9]: Failed password for root from {TEST_NET}6 port 1 ssh2",
             f"Dec 21 09:00:05 h sshd[9]: message repeated 4 times: [ Failed password for root from {TEST_NET}6 port 1 ssh2]"]
    a = analyze(tmp_path, lines)["alerts"][0]
    assert a["count"] == 5 and a["escalate"]  # root targeted


def test_success_after_failures_is_critical(soc, tmp_path):
    lines = auth_lines(TEST_NET + "7", 5, user="deploy") + [
        f"Dec 21 09:01:00 h sshd[99]: Accepted password for deploy from {TEST_NET}7 port 5 ssh2"]
    a = analyze(tmp_path, lines)["alerts"][0]
    assert a["severity"] == "critical" and a["escalate"]
    assert "successful login" in a["escalation_reasons"][0]


def test_openssh_98_program_name_and_rfc3339(soc, tmp_path):
    lines = [f"2026-12-21T09:00:0{i}.123456+05:00 host sshd-session[{500 + i}]: Failed password for root "
             f"from 2001:db8::bad port {50000 + i} ssh2" for i in range(5)]
    a = analyze(tmp_path, lines)["alerts"][0]
    assert a["source_ip"] == "2001:db8::bad" and a["count"] == 5


def test_year_rollover():
    ts = log_analyzer.parse_timestamp("Dec 31 23:59:00", now=datetime(2027, 1, 1, 0, 5))
    assert ts.year == 2026


def test_suricata_grouping_mapping_and_bad_lines(soc, tmp_path):
    eve = [eve_alert(1000003, TEST_NET + "8", "scan", 2) for _ in range(3)] + [
        eve_alert(1000002, TEST_NET + "9", "shell", 1, port=80, url="/x.php?cmd=id"),
        eve_alert(2210054, TEST_NET + "8", "stream", 3),
        {"event_type": "http", "src_ip": TEST_NET + "9"},
        '{"event_type": "alert", "src_ip": "cut off mid-wri',
    ]
    r = analyze(tmp_path, [], eve)
    by = {(a["alert_type"], a["source_ip"]): a for a in r["alerts"]}
    assert by[("port_scan", TEST_NET + "8")]["count"] == 3
    assert by[("port_scan", TEST_NET + "8")]["severity"] == "medium"
    assert by[("web_attack", TEST_NET + "9")]["severity"] == "critical"
    assert by[("web_attack", TEST_NET + "9")]["sample_uris"] == ["/x.php?cmd=id"]
    assert by[("network_alert", TEST_NET + "8")]["severity"] == "low"
    src = [s for s in r["sources"] if s["source"] == "suricata"][0]
    assert src["bad_json"] == 1 and src["alert_events"] == 5


def test_correlation_across_sensors(soc, tmp_path):
    r = analyze(tmp_path, auth_lines(TEST_NET + "10", 6), [eve_alert(1000001, TEST_NET + "10")])
    auth = [a for a in r["alerts"] if a["source"] == "auth.log"][0]
    assert auth["corroborated_by"] == ["suricata:brute_force"]


def test_report_file_and_missing_inputs(soc, tmp_path):
    a = log_analyzer.SOCAnalyzer(report_path=str(tmp_path / "out" / "r.json"))
    a.analyze_auth_logs(str(tmp_path / "nope.log"))
    a.analyze_suricata_logs(str(tmp_path / "nope.json"))
    r = a.generate_report()
    on_disk = json.loads((tmp_path / "out" / "r.json").read_text())
    assert r["total_alerts"] == on_disk["total_alerts"] == 0
    assert all(not s["exists"] for s in on_disk["sources"])


def test_sample_log_results(soc, tmp_path):
    a = log_analyzer.SOCAnalyzer(report_path=str(tmp_path / "r.json"))
    a.analyze_auth_logs(os.path.join(SAMPLES, "auth-sample.log"))
    got = {x["source_ip"]: (x["count"], x["severity"]) for x in a.generate_report()["alerts"]}
    assert got == {"203.0.113.10": (8, "high"), "192.0.2.44": (5, "critical"), "198.51.100.7": (5, "high")}


def test_live_run_samples_reproduce(soc, tmp_path):
    """The real logs from lab_demo.sh give the same alerts again."""
    a = log_analyzer.SOCAnalyzer(report_path=str(tmp_path / "r.json"))
    a.analyze_auth_logs(os.path.join(SAMPLES, "auth-live-run.log"))
    a.analyze_suricata_logs(os.path.join(SAMPLES, "suricata-eve-alerts-live-run.json"))
    r = a.generate_report()
    kinds = sorted((x["alert_type"], x["source_ip"], x["source"]) for x in r["alerts"])
    assert ("brute_force", "203.0.113.50", "auth.log") in kinds
    assert ("web_attack", "198.51.100.23", "suricata") in kinds
    assert ("port_scan", "198.51.100.23", "suricata") in kinds
    bf = [x for x in r["alerts"] if x["source"] == "auth.log" and x["source_ip"] == "203.0.113.50"][0]
    assert bf["count"] == 6 and bf["severity"] == "critical"


# ---------------------------------------------------------------- send_alert
def test_send_alert_writes_file_and_log(soc):
    a = send_alert.send_alert("ip_blocked", "203.0.113.1 blocked")
    assert a["type"] == "IP_BLOCKED" and a["severity"] == "medium"
    assert json.loads(open(a["file"]).read())["message"] == "203.0.113.1 blocked"
    assert "[MEDIUM] IP_BLOCKED: 203.0.113.1 blocked" in (soc / "alerts" / "all_alerts.log").read_text()


def test_send_alert_never_overwrites(soc):
    files = {send_alert.send_alert("TEST", f"m{i}")["file"] for i in range(20)}
    assert len(files) == 20


def test_send_alert_webhook_failure_not_fatal(soc, monkeypatch):
    monkeypatch.setenv("SOC_WEBHOOK_URL", "http://127.0.0.1:9/hook")
    a = send_alert.send_alert("WEB_ATTACK", "x")
    assert a["severity"] == "critical" and a["webhook"].startswith("failed")
    assert os.path.exists(a["file"])


# ------------------------------------------------------------------ block_ip
def run_block(soc, *args, env=None):
    e = dict(os.environ, SOC_HOME=str(soc), **(env or {}))
    return subprocess.run([os.path.join(SCRIPTS, "block_ip.sh"), *args], capture_output=True, text=True, env=e)


@pytest.mark.parametrize("bad", ["999.1.1.1", "01.2.3.4", "1.2.3", "abc", "1.2.3.4; rm -rf /", "0.0.0.0"])
def test_block_rejects_invalid(soc, bad):
    assert run_block(soc, bad, "test", "--dry-run").returncode == 1


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.20.30.40"])
def test_block_refuses_allowlisted(soc, ip):
    r = run_block(soc, ip, "test", "--dry-run")
    assert r.returncode == 2 and "allowlisted" in r.stderr
    assert "SKIPPED_ALLOWLISTED" in (soc / "logs" / "blocked_ips.log").read_text()


def test_block_dry_run(soc):
    r = run_block(soc, TEST_NET + "20", "brute_force", "--dry-run")
    assert r.returncode == 0 and "[dry-run]" in r.stdout
    assert "DRY_RUN" in (soc / "logs" / "blocked_ips.log").read_text()


def _iptables_usable():
    return os.geteuid() == 0 and shutil.which("iptables") and \
        subprocess.run(["iptables", "-L", "-n"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _iptables_usable(), reason="needs root and a working iptables")
def test_block_real_iptables_idempotent_and_unblock(soc):
    ip = TEST_NET + "222"
    try:
        assert run_block(soc, ip, "test_block").returncode == 0
        assert run_block(soc, ip, "test_block").stdout.strip().endswith("already blocked")
        rules = subprocess.run(["iptables", "-S", "SOC_BLOCK"], capture_output=True, text=True).stdout
        assert rules.count(f"-s {ip}/32 ") == 1
        alerts = (soc / "alerts" / "all_alerts.log").read_text()
        assert f"IP_BLOCKED: {ip} blocked for: test_block" in alerts
    finally:
        subprocess.run([os.path.join(SCRIPTS, "unblock_ip.sh"), ip, "test cleanup"],
                       env=dict(os.environ, SOC_HOME=str(soc)), capture_output=True)
    rules = subprocess.run(["iptables", "-S", "SOC_BLOCK"], capture_output=True, text=True).stdout
    assert f"-s {ip}/32 " not in rules


# ------------------------------------------------------------------ tracker
def test_parse_playbooks():
    phases = playbook_tracker.parse_playbook(os.path.join(LAB, "playbooks", "brute_force_response.md"))
    assert [p["deadline_min"] for p in phases] == [15, 60, 90, 240]
    assert phases[0]["steps"][2] == "Block IP"
    web = playbook_tracker.parse_playbook(os.path.join(LAB, "playbooks", "web_attack_response.md"))
    assert [p["deadline_min"] for p in web] == [10, 45, 120, 480]


def test_tracker_lifecycle_persists(soc):
    t = playbook_tracker.PlaybookTracker()
    eid = t.start_playbook("brute_force", "INC-1")
    assert t.start_playbook("brute_force", "INC-1") == eid  # joins the open one
    t.log_step(eid, "Block IP", "completed")
    s = playbook_tracker.PlaybookTracker().complete_playbook(eid, "resolved")  # fresh instance
    assert s["status"] == "completed" and s["steps_completed"] == 1
    assert s["contained_within_deadline"] is True and s["immediate_phase_deadline_min"] == 15
    assert (soc / "reports" / f"playbook_{eid}.json").exists()
    with pytest.raises(ValueError):
        t.complete_playbook(eid, "resolved")
    with pytest.raises(ValueError):
        t.log_step(eid, "late", "completed")
    assert t.start_playbook("brute_force", "INC-1") != eid  # closed -> new execution


def test_tracker_rejects_bad_input(soc):
    t = playbook_tracker.PlaybookTracker()
    with pytest.raises(ValueError):
        t.start_playbook("ransomware", "INC-2")
    eid = t.start_playbook("web_attack", "INC-2")
    with pytest.raises(ValueError):
        t.log_step(eid, "x", "done-ish")
    with pytest.raises(KeyError):
        t.log_step("EXE-nope", "x", "completed")


def test_tracker_cli_example(soc):
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "playbook_tracker.py")],
                       capture_output=True, text=True, env=dict(os.environ, SOC_HOME=str(soc)))
    assert r.returncode == 0 and "INC-2024-001" in r.stdout and "completed / resolved" in r.stdout


# ------------------------------------------------------------ response engine
@pytest.fixture
def engine_env(soc, tmp_path, monkeypatch):
    calls = tmp_path / "calls.txt"
    fake = tmp_path / "fake_block.sh"
    fake.write_text(f"""#!/usr/bin/env bash
echo "$1 $2 dry=${{SOC_DRY_RUN:-0}}" >> {calls}
case "$1" in
  *.66) echo "Error" >&2; exit 3 ;;
  10.*) exit 2 ;;
esac
grep -q "^$1 " {calls}.done 2>/dev/null && {{ echo "IP $1 is already blocked"; exit 0; }}
echo "$1 " >> {calls}.done
echo "IP $1 blocked for: $2"
""")
    fake.chmod(0o755)
    monkeypatch.setenv("SOC_BLOCK_SCRIPT", str(fake))
    import importlib
    import response_engine
    importlib.reload(response_engine)
    return response_engine, calls


def write_report(soc, alerts):
    (soc / "reports" / "analysis_report.json").write_text(json.dumps({"alerts": alerts}))


def alert(aid, atype, sev, ip, **kw):
    a = {"alert_id": aid, "alert_type": atype, "severity": sev, "source_ip": ip, "source": "auth.log",
         "playbook": atype if atype in ("brute_force", "web_attack", "port_scan") else None,
         "description": "d", "escalate": False, "escalation_reasons": []}
    a.update(kw)
    return a


def test_engine_decisions(soc, engine_env):
    re_mod, calls = engine_env
    write_report(soc, [
        alert("A1", "brute_force", "high", TEST_NET + "30"),
        alert("A2", "brute_force", "medium", TEST_NET + "31"),        # below threshold
        alert("A3", "port_scan", "medium", TEST_NET + "32", source="suricata"),
        alert("A4", "web_attack", "critical", "10.1.2.3", source="suricata"),  # allowlisted
        alert("A5", "network_alert", "low", TEST_NET + "34", source="suricata"),  # no rule
        alert("A6", "web_attack", "critical", TEST_NET + "66", source="suricata"),  # block fails
    ])
    e = re_mod.ResponseEngine()
    results = e.process_report()
    assert results == {"blocked": 2, "logged": 2, "allowlisted": 1, "failed": 1}
    called = calls.read_text().split("\n")
    assert any(c.startswith(TEST_NET + "30 ") for c in called)
    assert not any(c.startswith(TEST_NET + "31 ") for c in called)
    assert not any(c.startswith("10.1.2.3 ") for c in called)  # engine checks allowlist itself
    log = (soc / "logs" / "response_actions.log").read_text()
    for word in ("BLOCK_BLOCKED", "BELOW_THRESHOLD", "SKIP_ALLOWLISTED", "NO_RULE", "BLOCK_FAILED"):
        assert word in log
    assert not (soc / "reports" / "analysis_report.json").exists()
    assert len(os.listdir(soc / "reports" / "archive")) == 1


def test_engine_dedups_across_restarts(soc, engine_env):
    re_mod, calls = engine_env
    alerts = [alert("B1", "brute_force", "high", TEST_NET + "40")]
    write_report(soc, alerts)
    re_mod.ResponseEngine().process_report()
    write_report(soc, alerts)  # analyzer runs again, same attack still in the log
    assert re_mod.ResponseEngine().process_report() == {"duplicate": 1}
    assert calls.read_text().count(TEST_NET + "40 ") == 1


def test_engine_rate_limit_defers(soc, engine_env):
    re_mod, calls = engine_env
    write_report(soc, [alert(f"C{i}", "brute_force", "high", f"{TEST_NET}{100 + i}") for i in range(5)])
    e = re_mod.ResponseEngine(max_blocks=2)
    assert e.process_report() == {"blocked": 2, "deferred": 3}
    assert (soc / "reports" / "analysis_report.json").exists()  # kept for the next pass
    assert e.process_report() == {"duplicate": 2, "blocked": 2, "deferred": 1}


def test_engine_dry_run_passes_flag(soc, engine_env):
    re_mod, calls = engine_env
    write_report(soc, [alert("D1", "web_attack", "critical", TEST_NET + "50")])
    re_mod.ResponseEngine(dry_run=True).process_report()
    assert f"{TEST_NET}50 web_attack dry=1" in calls.read_text()


def test_engine_escalation_and_playbook(soc, engine_env):
    re_mod, _ = engine_env
    ip = TEST_NET + "60"
    write_report(soc, [
        alert("E1", "brute_force", "critical", ip, escalate=True,
              escalation_reasons=["successful login from the attacking IP: deploy"]),
        alert("E2", "brute_force", "high", ip, source="suricata"),
    ])
    re_mod.ResponseEngine().process_report()
    alerts_log = (soc / "alerts" / "all_alerts.log").read_text()
    assert "[CRITICAL] ACCOUNT_COMPROMISE" in alerts_log
    t = playbook_tracker.PlaybookTracker()
    ex = list(t.executions().values())
    assert len(ex) == 1  # the Suricata alert joined the same incident
    steps = [s["step"] for s in ex[0]["steps"]]
    assert steps == ["Verify alert authenticity", "Identify source IP address", "Block IP",
                     "Check for successful logins from same IP", "Corroborating alert"]


def test_engine_once_cli_with_analyzer(soc, engine_env, tmp_path):
    shutil.copy(os.path.join(SAMPLES, "auth-sample.log"), soc / "logs" / "auth.log")
    env = dict(os.environ, SOC_HOME=str(soc))
    r = subprocess.run([sys.executable, os.path.join(SCRIPTS, "response_engine.py"), "--once", "--analyze"],
                       capture_output=True, text=True, env=env, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "Response Engine stopped" in r.stdout and "BLOCK_BLOCKED" in r.stdout
    state = json.loads((soc / "logs" / "response_state.json").read_text())
    assert set(state["blocked_ips"]) == {"203.0.113.10", "192.0.2.44", "198.51.100.7"}
