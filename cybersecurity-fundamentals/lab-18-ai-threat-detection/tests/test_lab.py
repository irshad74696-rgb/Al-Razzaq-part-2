"""Tests for the AI threat detection lab.

Run from the lab folder:
    python -m pytest -q tests/
"""

import datetime as dt
import json
import os
import subprocess
import sys

import pandas as pd
import pytest

LAB = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(LAB, "scripts")
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, LAB)

import generate_logs  # noqa: E402
import log_utils  # noqa: E402
from log_analyzer import LogAnalyzer  # noqa: E402
from ml_threat_detector import FEATURE_COLUMNS, MLThreatDetector, extract_features, prepare_ml_features  # noqa: E402
from model_evaluator import ModelEvaluator  # noqa: E402
from real_time_monitor import ConfigError, ThreatMonitor  # noqa: E402

START = dt.datetime(2026, 11, 24)


def line(when, level, ip, user, activity):
    return " | ".join([when, level, ip, user, activity])


def write(path, lines):
    path.write_text("".join(l + "\n" for l in lines), encoding="utf-8")
    return str(path)


@pytest.fixture(scope="module")
def sample_log(tmp_path_factory):
    path = tmp_path_factory.mktemp("logs") / "system.log"
    generate_logs.generate_sample_logs(str(path), start=START, seed=42)
    return str(path)


@pytest.fixture(scope="module")
def trained_models(tmp_path_factory, sample_log):
    models = tmp_path_factory.mktemp("models")
    det = MLThreatDetector(sample_log, str(models))
    X, y, names = det.prepare_ml_features(det.load_and_preprocess_data())
    iso, _ = det.train_isolation_forest(X)
    rf, _, _, _ = det.train_random_forest(X, y)
    det.save_models(iso, rf, names)
    return str(models)


@pytest.fixture
def config_file(tmp_path):
    cfg = json.load(open(os.path.join(SCRIPTS, "alert_config.json")))
    cfg["alert_log_file"] = "alerts/out.log"
    cfg["console_alerts"] = False
    path = tmp_path / "config.json"
    path.write_text(json.dumps(cfg))
    return str(path)


# ---------------------------------------------------------------- generator
def test_generator_counts_and_format(sample_log):
    df, skipped = log_utils.parse_log_file(sample_log)
    assert skipped == 0
    assert len(df) == 1050
    assert (df["level"] == "INFO").sum() == 1000
    assert (df["level"] == "WARNING").sum() == 50
    info_ips = df.loc[df["level"] == "INFO", "ip_address"]
    assert info_ips.str.startswith("192.168.1.").all()
    warn_ips = df.loc[df["level"] == "WARNING", "ip_address"]
    assert warn_ips.str.match(r"^(10\.0\.0\.|203\.0\.113\.)").all()
    assert df["timestamp"].is_monotonic_increasing


def test_generator_is_deterministic(tmp_path):
    a, b = tmp_path / "a.log", tmp_path / "b.log"
    generate_logs.generate_sample_logs(str(a), start=START, seed=1)
    generate_logs.generate_sample_logs(str(b), start=START, seed=1)
    assert a.read_bytes() == b.read_bytes()
    generate_logs.generate_sample_logs(str(b), start=START, seed=2)
    assert a.read_bytes() != b.read_bytes()


def test_generator_small_counts_and_errors(tmp_path):
    out = tmp_path / "sub" / "x.log"
    assert generate_logs.generate_sample_logs(str(out), normal_count=10, suspicious_count=3, start=START) == 13
    with pytest.raises(ValueError):
        generate_logs.build_entries(normal_count=-1)


# ------------------------------------------------------------------- parser
def test_parse_line_handles_bad_input():
    good = log_utils.parse_line("2026-11-24 10:00:00 | info | 1.2.3.4 | bob | Report | with pipe")
    assert good["level"] == "INFO" and good["activity"] == "Report | with pipe"
    for bad in ["", "garbage", "2026-13-40 10:00:00 | INFO | ip | u | a", "2026-11-24 10:00:00 | INFO | ip |  | a"]:
        assert log_utils.parse_line(bad) is None


def test_parse_file_counts_skipped(tmp_path):
    path = write(tmp_path / "l.log", [line("2026-11-24 10:00:00", "INFO", "192.168.1.5", "a", "x"), "not a log line", ""])
    df, skipped = log_utils.parse_log_file(path)
    assert len(df) == 1 and skipped == 1
    assert pd.api.types.is_datetime64_any_dtype(df["timestamp"])
    with pytest.raises(FileNotFoundError):
        log_utils.parse_log_file(str(tmp_path / "missing.log"))


def test_private_ip():
    assert log_utils.is_private_ip("10.0.0.5") and log_utils.is_private_ip("192.168.1.9")
    assert log_utils.is_private_ip("172.20.1.1")
    # 203.0.113.0/24 is "reserved" and Python's is_private says True; for us it is outside.
    assert not log_utils.is_private_ip("203.0.113.45")
    assert not log_utils.is_private_ip("8.8.8.8") and not log_utils.is_private_ip("nonsense")


# ----------------------------------------------------------------- analyzer
def test_analyzer_detectors_on_crafted_log(tmp_path):
    rows = []
    for i in range(7):   # 7 failed logins for mallory at night from one IP
        rows.append(line("2026-11-24 02:0{}:00".format(i), "WARNING", "10.0.0.66", "mallory", "Multiple failed login attempts"))
    rows.append(line("2026-11-24 10:00:00", "INFO", "192.168.1.20", "bob", "User login failed - mistyped password"))
    for i in range(20):  # 20 IPs with one request each in business hours
        rows.append(line("2026-11-24 1{}:00:00".format(i % 7), "INFO", "192.168.1.{}".format(100 + i), "alice", "Report generated"))
    rows.append(line("2026-11-24 23:00:00", "INFO", "192.168.1.20", "bob", "Scheduled malware scan completed"))
    rows.append(line("2026-11-24 11:00:00", "WARNING", "10.0.0.13", "eve", "SQL INJECTION attempt detected"))
    an = LogAnalyzer(write(tmp_path / "c.log", rows))

    failed = an.detect_failed_login_anomalies(threshold=5)
    assert failed.to_dict() == {"mallory": 7}
    assert an.detect_failed_login_anomalies(threshold=7).empty   # "exceeding" means more than

    ips, stats = an.detect_ip_anomalies()
    assert list(ips.index) == ["10.0.0.66"] and stats["threshold"] < 7

    after = an.detect_time_based_anomalies()
    assert "mallory" in after.index and "alice" not in after.index
    assert "bob" not in after.index  # only 1 after-hours event: below min_count=2

    kw = an.detect_keyword_anomalies()
    assert set(kw["keyword"]) == {"malware", "injection"}

    s = an.generate_summary_report()
    assert s["total_entries"] == len(rows) and s["warning_entries"] == 8 and s["unique_users"] == 4


def test_after_hours_needs_two_events(tmp_path):
    rows = [line("2026-11-24 23:00:00", "INFO", "192.168.1.20", "bob", "x"),
            line("2026-11-24 10:00:00", "INFO", "192.168.1.20", "bob", "x")]
    assert LogAnalyzer(write(tmp_path / "b.log", rows)).detect_time_based_anomalies().empty


def test_analyzer_on_generated_log(sample_log):
    report = LogAnalyzer(sample_log).run_all()
    assert set(report["failed_logins"]["users"]) == {"admin", "root"}
    assert "10.0.0.66" in report["ip_anomalies"]["ips"]
    flagged = {r["user"] for r in report["after_hours_users"]}
    assert {"admin", "root"} <= flagged
    assert not flagged & set(generate_logs.NORMAL_USERS)
    assert report["keyword_matches"]["info_level"] > 0   # the deliberate false positives
    json.dumps(report)  # must be JSON serialisable


def test_analyzer_empty_log(tmp_path):
    an = LogAnalyzer(write(tmp_path / "e.log", ["junk"]))
    assert an.generate_summary_report()["total_entries"] == 0
    assert an.detect_failed_login_anomalies().empty
    assert an.detect_ip_anomalies()[0].empty


# ------------------------------------------------------------------ monitor
def test_monitor_reads_only_new_complete_lines(tmp_path, config_file):
    log = tmp_path / "s.log"
    write(log, [line("2026-11-24 10:00:00", "WARNING", "10.0.0.1", "x", "SQL injection attempt detected")])
    mon = ThreatMonitor(str(log), config_file)
    mon.skip_existing()
    assert mon.process_new_entries() == []          # history skipped

    with open(log, "a") as fh:
        fh.write(line("2026-11-24 10:00:01", "WARNING", "10.0.0.50", "admin", "Malware signature detected") + "\n")
        fh.write("2026-11-24 10:00:02 | WARNING | 10.0.0.50 | admin | Unauthor")   # half-written
    alerts = mon.process_new_entries()
    assert [a["severity"] for a in alerts] == ["HIGH"] and alerts[0]["patterns"] == ["malware"]

    with open(log, "a") as fh:
        fh.write("ized file access attempt\n")
    alerts = mon.process_new_entries()
    # second hit from 10.0.0.50 reaches alert_threshold=2: MEDIUM alert plus a HIGH repeat alert
    assert [a["patterns"] for a in alerts] == [["unauthorized"], ["REPEAT"]]
    assert alerts[1]["severity"] == "HIGH" and alerts[1]["ip"] == "10.0.0.50"

    lines = open(mon.config["alert_log_file"]).read().splitlines()
    assert len(lines) == 3 and "[HIGH  ] pattern=malware ip=10.0.0.50 user=admin" in lines[0]


def test_monitor_severity_ignore_and_truncation(tmp_path, config_file):
    log = tmp_path / "s.log"
    write(log, [line("2026-11-24 10:00:00", "INFO", "192.168.1.2", "o", "Scheduled malware scan completed - no threats found"),
                line("2026-11-24 10:00:01", "WARNING", "10.0.0.9", "t", "Port scanning plus SQL injection"),
                line("2026-11-24 10:00:02", "INFO", "192.168.1.3", "a", "User login successful")])
    mon = ThreatMonitor(str(log), config_file, from_start=True)
    alerts = mon.process_new_entries()
    assert len(alerts) == 1 and alerts[0]["severity"] == "HIGH"
    assert alerts[0]["patterns"] == ["injection", "scanning"]

    write(log, [line("2026-11-24 11:00:00", "WARNING", "10.0.0.7", "z", "Multiple failed login attempts")])  # rotated/truncated
    alerts = mon.process_new_entries()
    assert len(alerts) == 1 and alerts[0]["severity"] == "LOW" and alerts[0]["user"] == "z"


def test_monitor_missing_log_and_bad_config(tmp_path, config_file):
    mon = ThreatMonitor(str(tmp_path / "nope.log"), config_file)
    assert mon.check_new_entries() == []
    bad = tmp_path / "bad.json"
    bad.write_text("{ not json")
    with pytest.raises(ConfigError, match="not valid JSON"):
        ThreatMonitor("x", str(bad))
    bad.write_text(json.dumps({"threat_patterns": []}))
    with pytest.raises(ConfigError, match="threat_patterns"):
        ThreatMonitor("x", str(bad))
    bad.write_text(json.dumps({"severity_levels": {"x": "SEVERE"}}))
    with pytest.raises(ConfigError, match="severity"):
        ThreatMonitor("x", str(bad))
    with pytest.raises(ConfigError, match="not found"):
        ThreatMonitor("x", str(tmp_path / "missing.json"))


def test_monitor_process_end_to_end(tmp_path, config_file):
    """Run the real script in the background and append lines like the lab's Terminal 2."""
    log = tmp_path / "live.log"
    write(log, [line("2026-11-24 10:00:00", "WARNING", "10.0.0.1", "x", "SQL injection attempt detected")])
    cfg = json.load(open(config_file))
    cfg["monitoring_interval"] = 0.2
    cfg["console_alerts"] = True
    path = tmp_path / "fast.json"
    path.write_text(json.dumps(cfg))
    proc = subprocess.Popen([sys.executable, os.path.join(SCRIPTS, "real_time_monitor.py"),
                             "--log", str(log), "--config", str(path), "--duration", "3"],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    import time
    time.sleep(1)
    with open(log, "a") as fh:
        fh.write(line("2026-11-24 10:05:00", "WARNING", "192.168.1.100", "testuser", "SQL injection attempt detected") + "\n")
        fh.write(line("2026-11-24 10:05:01", "WARNING", "10.0.0.50", "admin", "Malware signature detected") + "\n")
    out, err = proc.communicate(timeout=20)
    assert proc.returncode == 0, err
    assert out.count("ALERT ") == 2 and "2 alert(s) raised" in out
    assert len((tmp_path / "alerts" / "out.log").read_text().splitlines()) == 2


# ----------------------------------------------------------------------- ML
def test_extract_features_values():
    df = pd.DataFrame([
        {"timestamp": pd.Timestamp("2026-11-28 02:30:00"), "level": "WARNING", "ip_address": "203.0.113.45",
         "user": "root", "activity": "Unauthorized SQL injection after failed login"},
        {"timestamp": pd.Timestamp("2026-11-24 09:00:00"), "level": "INFO", "ip_address": "192.168.1.5",
         "user": "a", "activity": "Report generated"},
    ])
    f = extract_features(df)
    first = f.iloc[0]
    assert (first["hour"], first["day_of_week"], first["is_weekend"], first["is_business_hours"]) == (2, 5, 1, 0)
    assert first["is_private_ip"] == 0 and first["is_threat"] == 1
    assert first["has_failed"] == first["has_unauthorized"] == first["has_injection"] == 1
    assert first["has_malware"] == 0
    second = f.iloc[1]
    assert (second["is_business_hours"], second["is_private_ip"], second["is_threat"]) == (1, 1, 0)
    assert second["activity_length"] == len("Report generated")
    X, y, names = prepare_ml_features(f)
    assert names == FEATURE_COLUMNS and list(X.columns) == FEATURE_COLUMNS and list(y) == [1, 0]
    assert not X.isna().any().any()


def test_training_saves_models(trained_models):
    for name in ("isolation_forest.pkl", "random_forest.pkl", "feature_names.pkl", "metadata.json"):
        assert os.path.isfile(os.path.join(trained_models, name))


def test_isolation_forest_flags_ten_percent(sample_log):
    det = MLThreatDetector(sample_log, "unused")
    X, y, _ = det.prepare_ml_features(det.load_and_preprocess_data())
    _, pred = det.train_isolation_forest(X)
    assert set(pred) <= {-1, 1}
    assert abs((pred == -1).mean() - 0.10) < 0.01


def test_random_forest_needs_both_classes(sample_log):
    det = MLThreatDetector(sample_log, "unused")
    X, y, _ = det.prepare_ml_features(det.load_and_preprocess_data())
    with pytest.raises(ValueError, match="both"):
        det.train_random_forest(X, y * 0)


def test_evaluate_on_unseen_log(tmp_path, trained_models):
    fresh = tmp_path / "fresh.log"
    generate_logs.generate_sample_logs(str(fresh), start=START, seed=2026)
    ev = ModelEvaluator(trained_models)
    res = ev.evaluate_on_new_data(str(fresh))
    assert res["entries"] == 1050 and res["threats"] == 50
    rf, iso = res["random_forest"], res["isolation_forest"]
    # Floors well below today's numbers (RF recall 0.8, IF recall 0.94), to catch real regressions.
    assert rf["accuracy"] > 0.95 and rf["recall"] >= 0.6 and rf["precision"] >= 0.5
    assert iso["recall"] >= 0.8
    assert rf["caught"] + rf["missed"] == 50


def test_predict_single_entry(trained_models):
    ev = ModelEvaluator(trained_models)
    night = ev.predict_single_entry("2026-12-01 02:47:31 | WARNING | 10.0.0.66 | admin | Privilege escalation attempt")
    assert night["random_forest"]["prediction"] == "threat" and night["verdict"].startswith("THREAT")
    day = ev.predict_single_entry("2026-12-01 10:14:02 | INFO | 192.168.1.40 | alice | User login successful")
    assert day["verdict"] == "NORMAL" and 0.5 <= day["random_forest"]["confidence"] <= 1
    with pytest.raises(ValueError):
        ev.predict_single_entry("this is not a log line")


def test_evaluator_without_models(tmp_path):
    with pytest.raises(FileNotFoundError, match="ml_threat_detector.py"):
        ModelEvaluator(str(tmp_path)).load_models()


def test_scripts_run_from_another_directory(tmp_path, sample_log):
    """CLI smoke test: every script runs with its own folder not as the working directory."""
    py = sys.executable
    models = tmp_path / "m"
    run = lambda *a: subprocess.run([py, *a], cwd=str(tmp_path), capture_output=True, text=True, timeout=300)
    r = run(os.path.join(SCRIPTS, "log_analyzer.py"), "--log", sample_log, "--json", "r.json")
    assert r.returncode == 0 and "ALERT  admin" in r.stdout and (tmp_path / "r.json").exists()
    r = run(os.path.join(SCRIPTS, "ml_threat_detector.py"), "--log", sample_log, "--models-dir", str(models))
    assert r.returncode == 0 and "Top 10 features" in r.stdout
    r = run(os.path.join(SCRIPTS, "model_evaluator.py"), "--models-dir", str(models), "--log", sample_log)
    assert r.returncode == 0 and "Random Forest" in r.stdout
    r = run(os.path.join(SCRIPTS, "log_analyzer.py"), "--log", str(tmp_path / "missing.log"))
    assert r.returncode == 1 and "generate_logs.py" in r.stderr
