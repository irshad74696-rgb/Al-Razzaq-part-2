#!/usr/bin/env python3
"""Watch a log file and raise alerts on threat patterns as lines arrive.

Works like `tail -f` with a rule engine on top:
  * remembers its byte position and reads only what was appended;
  * leaves a half-written last line for the next check instead of
    alerting on a fragment;
  * notices when the file is truncated or replaced (log rotation) and
    starts again from the top of the new file;
  * every match is one alert; when one source address reaches
    `alert_threshold` matches, an extra REPEAT alert is raised one
    severity level higher.

By default it starts at the END of the file, so the 1,000 lines that are
already there do not flood the screen. Use --from-start to scan them too.

Usage:
    python3 real_time_monitor.py                     # watch ../logs/system.log
    python3 real_time_monitor.py --from-start --once # one pass over the file, then exit
    python3 real_time_monitor.py --duration 60       # stop by itself after 60 s
"""

import argparse
import json
import os
import sys
import time
from collections import Counter
from datetime import datetime

from log_utils import DEFAULT_LOG, parse_line

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(HERE, "alert_config.json")
SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH"]

DEFAULT_SETTINGS = {
    "console_alerts": True,
    "alert_threshold": 2,
    "monitoring_interval": 3,
    "alert_log_file": "../alerts/threat_alerts.log",
    "threat_patterns": ["failed login", "unauthorized", "injection", "malware", "scanning"],
    "severity_levels": {},
    "default_severity": "LOW",
    "ignore_patterns": [],
}


class ConfigError(Exception):
    pass


class ThreatMonitor:
    def __init__(self, log_file_path, config_file, from_start=False):
        self.log_file_path = log_file_path
        self.config = self.load_config(config_file)
        self.last_position = 0
        self.last_inode = None
        self.from_start = from_start
        self.source_hits = Counter()
        self.escalated = set()
        self.alert_count = 0
        self.lines_seen = 0

    # ------------------------------------------------------------------ config
    def load_config(self, config_file):
        """Load the JSON config, fill in defaults and check the values.

        Relative paths in the config are taken relative to the config file,
        so the monitor works from any working directory.
        Raises ConfigError with a readable message on any problem.
        """
        try:
            with open(config_file, encoding="utf-8") as handle:
                loaded = json.load(handle)
        except FileNotFoundError:
            raise ConfigError("config file not found: {}".format(config_file))
        except json.JSONDecodeError as exc:
            raise ConfigError("config file {} is not valid JSON (line {}, column {}): {}".format(
                config_file, exc.lineno, exc.colno, exc.msg))
        if not isinstance(loaded, dict):
            raise ConfigError("config file must contain a JSON object")

        unknown = set(loaded) - set(DEFAULT_SETTINGS)
        if unknown:
            print("warning: ignoring unknown config keys: {}".format(", ".join(sorted(unknown))),
                  file=sys.stderr)
        config = dict(DEFAULT_SETTINGS)
        config.update({k: v for k, v in loaded.items() if k in DEFAULT_SETTINGS})

        if not isinstance(config["threat_patterns"], list) or not config["threat_patterns"] \
                or not all(isinstance(p, str) and p.strip() for p in config["threat_patterns"]):
            raise ConfigError("threat_patterns must be a non-empty list of strings")
        if not isinstance(config["ignore_patterns"], list) \
                or not all(isinstance(p, str) for p in config["ignore_patterns"]):
            raise ConfigError("ignore_patterns must be a list of strings")
        for key in ("alert_threshold", "monitoring_interval"):
            value = config[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
                raise ConfigError("{} must be a positive number".format(key))
        levels = config["severity_levels"]
        if not isinstance(levels, dict):
            raise ConfigError("severity_levels must be an object")
        config["severity_levels"] = {}
        for pattern, level in levels.items():
            level = str(level).upper()
            if level not in SEVERITY_ORDER:
                raise ConfigError("severity for '{}' must be one of {}".format(pattern, SEVERITY_ORDER))
            config["severity_levels"][pattern.lower()] = level
        config["default_severity"] = str(config["default_severity"]).upper()
        if config["default_severity"] not in SEVERITY_ORDER:
            raise ConfigError("default_severity must be one of {}".format(SEVERITY_ORDER))

        config["threat_patterns"] = [p.lower() for p in config["threat_patterns"]]
        config["ignore_patterns"] = [p.lower() for p in config["ignore_patterns"] if p.strip()]
        base = os.path.dirname(os.path.abspath(config_file))
        config["alert_log_file"] = os.path.normpath(os.path.join(base, config["alert_log_file"]))
        return config

    # ----------------------------------------------------------------- reading
    def check_new_entries(self):
        """Return complete lines appended since the last check.

        Reads in binary so the saved position is an exact byte offset.
        """
        try:
            stat = os.stat(self.log_file_path)
        except FileNotFoundError:
            return []
        if self.last_inode is not None and stat.st_ino != self.last_inode:
            self.last_position = 0          # file was replaced (rotation)
        elif stat.st_size < self.last_position:
            self.last_position = 0          # file was truncated
        self.last_inode = stat.st_ino
        if stat.st_size == self.last_position:
            return []

        with open(self.log_file_path, "rb") as handle:
            handle.seek(self.last_position)
            data = handle.read()
        end = data.rfind(b"\n")
        if end == -1:
            return []                       # only a partial line so far
        complete = data[:end + 1]
        self.last_position += len(complete)
        lines = complete.decode("utf-8", errors="replace").splitlines()
        lines = [line for line in lines if line.strip()]
        self.lines_seen += len(lines)
        return lines

    def skip_existing(self):
        """Move to the current end of the file (start watching from now)."""
        try:
            stat = os.stat(self.log_file_path)
        except FileNotFoundError:
            return
        self.last_inode = stat.st_ino
        with open(self.log_file_path, "rb") as handle:
            data = handle.read()
        # Stop after the last full line, so a line being written right now is still read.
        self.last_position = data.rfind(b"\n") + 1

    # --------------------------------------------------------------- analysis
    def analyze_entry(self, log_entry):
        """Match one line against the threat patterns.

        Returns a dict (severity, patterns, ip, user, entry, detected_at)
        or None if nothing matched or an ignore pattern applies.
        """
        text = log_entry.strip()
        lowered = text.lower()
        if not text or any(p in lowered for p in self.config["ignore_patterns"]):
            return None
        matched = [p for p in self.config["threat_patterns"] if p in lowered]
        if not matched:
            return None
        levels = self.config["severity_levels"]
        severity = max((levels.get(p, self.config["default_severity"]) for p in matched),
                       key=SEVERITY_ORDER.index)
        fields = parse_line(text) or {}
        return {
            "detected_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "severity": severity,
            "patterns": matched,
            "ip": fields.get("ip_address", "unknown"),
            "user": fields.get("user", "unknown"),
            "entry": text,
        }

    def check_repeat_offender(self, threat_info):
        """Count matches per source; return a REPEAT alert when the threshold is reached."""
        ip = threat_info["ip"]
        self.source_hits[ip] += 1
        if ip == "unknown" or ip in self.escalated:
            return None
        if self.source_hits[ip] < self.config["alert_threshold"]:
            return None
        self.escalated.add(ip)
        level = min(SEVERITY_ORDER.index(threat_info["severity"]) + 1, len(SEVERITY_ORDER) - 1)
        return {
            "detected_at": threat_info["detected_at"],
            "severity": SEVERITY_ORDER[level],
            "patterns": ["REPEAT"],
            "ip": ip,
            "user": threat_info["user"],
            "entry": "{} threat events from {} (threshold {})".format(
                self.source_hits[ip], ip, self.config["alert_threshold"]),
        }

    # ----------------------------------------------------------------- alerts
    @staticmethod
    def format_alert(threat_info):
        return "[{detected_at}] [{severity:<6}] pattern={pattern} ip={ip} user={user} | {entry}".format(
            pattern=",".join(threat_info["patterns"]), **threat_info)

    def send_alert(self, threat_info):
        """Print the alert (if enabled) and append it to the alert log."""
        message = self.format_alert(threat_info)
        if self.config["console_alerts"]:
            print("ALERT " + message, flush=True)
        path = self.config["alert_log_file"]
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(message + "\n")
        self.alert_count += 1
        return message

    def process_new_entries(self):
        """One check: read new lines, analyse them, send alerts. Returns the alerts."""
        alerts = []
        for line in self.check_new_entries():
            threat = self.analyze_entry(line)
            if threat is None:
                continue
            alerts.append(threat)
            self.send_alert(threat)
            repeat = self.check_repeat_offender(threat)
            if repeat:
                alerts.append(repeat)
                self.send_alert(repeat)
        return alerts

    # ------------------------------------------------------------------- loop
    def start_monitoring(self, duration=None, once=False):
        """Check every `monitoring_interval` seconds until Ctrl+C (or `duration`)."""
        if not self.from_start:
            self.skip_existing()
        interval = self.config["monitoring_interval"]
        print("Monitoring {} every {}s (alerts -> {}). Press Ctrl+C to stop.".format(
            self.log_file_path, interval, self.config["alert_log_file"]), flush=True)
        if not os.path.exists(self.log_file_path):
            print("note: log file does not exist yet; waiting for it", flush=True)
        started = time.monotonic()
        try:
            while True:
                self.process_new_entries()
                if once:
                    break
                if duration is not None and time.monotonic() - started >= duration:
                    break
                time.sleep(interval)
        except KeyboardInterrupt:
            print()
        print("Stopped. {} new line(s) checked, {} alert(s) raised.".format(
            self.lines_seen, self.alert_count), flush=True)
        return self.alert_count


def main(argv=None):
    parser = argparse.ArgumentParser(description="Real-time threat monitor for a log file.")
    parser.add_argument("--log", default=DEFAULT_LOG, help="log file to watch (default: ../logs/system.log)")
    parser.add_argument("--config", default=DEFAULT_CONFIG, help="alert config (default: alert_config.json)")
    parser.add_argument("--from-start", action="store_true", help="also scan lines already in the file")
    parser.add_argument("--once", action="store_true", help="do a single check and exit")
    parser.add_argument("--duration", type=float, help="stop after this many seconds")
    args = parser.parse_args(argv)
    try:
        monitor = ThreatMonitor(args.log, args.config, from_start=args.from_start)
    except ConfigError as exc:
        print("config error: {}".format(exc), file=sys.stderr)
        return 2
    monitor.start_monitoring(duration=args.duration, once=args.once)
    return 0


if __name__ == "__main__":
    sys.exit(main())
