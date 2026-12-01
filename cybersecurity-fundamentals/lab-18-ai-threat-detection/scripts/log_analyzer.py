#!/usr/bin/env python3
"""Statistical anomaly detection on a security log.

Four detectors, each a few lines of pandas:
  1. failed logins per user above a threshold
  2. IP addresses whose request count is an outlier (mean + 2 standard deviations)
  3. users who work mostly outside business hours
  4. activities that contain suspicious keywords

Usage:
    python3 log_analyzer.py                       # ../logs/system.log
    python3 log_analyzer.py --log other.log --threshold 3 --json report.json
"""

import argparse
import json
import sys

import pandas as pd

from log_utils import DEFAULT_LOG, BUSINESS_START_HOUR, BUSINESS_END_HOUR, parse_log_file

FAILED_LOGIN_PATTERN = r"failed login|login failed"
SUSPICIOUS_KEYWORDS = ["injection", "malware", "unauthorized", "escalation", "scanning"]


class LogAnalyzer:
    def __init__(self, log_file_path):
        self.log_file_path = log_file_path
        self.parsed_logs = None
        self.skipped_lines = 0

    def parse_logs(self):
        """Parse the log file into a DataFrame (timestamp parsed as datetime)."""
        self.parsed_logs, self.skipped_lines = parse_log_file(self.log_file_path)
        return self.parsed_logs

    def _logs(self):
        if self.parsed_logs is None:
            self.parse_logs()
        return self.parsed_logs

    def detect_failed_login_anomalies(self, threshold=5):
        """Users with more than `threshold` failed logins.

        Returns a Series (user -> count), largest first.
        """
        df = self._logs()
        failed = df[df["activity"].str.contains(FAILED_LOGIN_PATTERN, case=False, regex=True)]
        counts = failed.groupby("user").size().sort_values(ascending=False)
        return counts[counts > threshold]

    def detect_ip_anomalies(self, sigma=2.0):
        """IPs whose request count exceeds mean + sigma * std.

        Returns (Series ip -> count, stats dict with mean, std, threshold).
        Uses the population standard deviation (ddof=0): we are describing
        this log, not estimating from a sample.
        """
        df = self._logs()
        counts = df["ip_address"].value_counts()
        if counts.empty:
            return counts, {"mean": 0.0, "std": 0.0, "threshold": 0.0}
        mean = float(counts.mean())
        std = float(counts.std(ddof=0))
        threshold = mean + sigma * std
        stats = {"mean": round(mean, 2), "std": round(std, 2), "threshold": round(threshold, 2)}
        return counts[counts > threshold].sort_values(ascending=False), stats

    def detect_time_based_anomalies(self, min_count=2, min_share=0.3):
        """Users active outside business hours (09:00-16:59).

        Counting after-hours events alone would flag everyone who works late
        now and then, so a user is reported only when at least `min_count`
        events AND at least `min_share` of all their events are after hours.

        Returns a DataFrame indexed by user: after_hours, total, share.
        """
        df = self._logs()
        hours = df["timestamp"].dt.hour
        after = df[(hours < BUSINESS_START_HOUR) | (hours >= BUSINESS_END_HOUR)]
        table = pd.DataFrame({
            "after_hours": after.groupby("user").size(),
            "total": df.groupby("user").size(),
        }).fillna(0).astype(int)
        table["share"] = (table["after_hours"] / table["total"]).round(2)
        flagged = table[(table["after_hours"] >= min_count) & (table["share"] >= min_share)]
        return flagged.sort_values(["after_hours", "share"], ascending=False)

    def detect_keyword_anomalies(self, keywords=None):
        """Entries whose activity contains a suspicious keyword (case-insensitive).

        Returns a DataFrame of matching entries with a `keyword` column.
        """
        df = self._logs()
        keywords = keywords or SUSPICIOUS_KEYWORDS
        lowered = df["activity"].str.lower()
        matched = lowered.apply(lambda text: next((k for k in keywords if k in text), None))
        result = df[matched.notna()].copy()
        result["keyword"] = matched[matched.notna()]
        return result

    def generate_summary_report(self):
        """Headline numbers about the log as a dict."""
        df = self._logs()
        if df.empty:
            return {"total_entries": 0, "warning_entries": 0, "unique_users": 0,
                    "unique_ips": 0, "start": None, "end": None, "skipped_lines": self.skipped_lines}
        return {
            "total_entries": int(len(df)),
            "warning_entries": int((df["level"] == "WARNING").sum()),
            "unique_users": int(df["user"].nunique()),
            "unique_ips": int(df["ip_address"].nunique()),
            "start": df["timestamp"].min().strftime("%Y-%m-%d %H:%M:%S"),
            "end": df["timestamp"].max().strftime("%Y-%m-%d %H:%M:%S"),
            "skipped_lines": self.skipped_lines,
        }

    def run_all(self, threshold=5):
        """Run every detector and return a JSON-friendly dict."""
        ips, ip_stats = self.detect_ip_anomalies()
        after = self.detect_time_based_anomalies()
        keywords = self.detect_keyword_anomalies()
        warnings_matched = int((keywords["level"] == "WARNING").sum())
        return {
            "summary": self.generate_summary_report(),
            "failed_logins": {"threshold": threshold,
                              "users": self.detect_failed_login_anomalies(threshold).to_dict()},
            "ip_anomalies": {"stats": ip_stats, "ips": ips.to_dict()},
            "after_hours_users": after.reset_index(names="user").to_dict(orient="records"),
            "keyword_matches": {
                "total": int(len(keywords)),
                "warning_level": warnings_matched,
                "info_level": int(len(keywords)) - warnings_matched,
                "by_keyword": keywords["keyword"].value_counts().to_dict(),
            },
        }


def print_report(analyzer, threshold):
    report = analyzer.run_all(threshold)
    s = report["summary"]
    line = "=" * 64
    print(line)
    print("SECURITY LOG ANALYSIS  {}".format(analyzer.log_file_path))
    print(line)
    print("Entries: {total_entries}   WARNING: {warning_entries}   Users: {unique_users}   "
          "IPs: {unique_ips}".format(**s))
    print("Period:  {start}  to  {end}".format(**s))
    if s["skipped_lines"]:
        print("Skipped {} malformed line(s)".format(s["skipped_lines"]))

    print("\n[1] Failed logins (more than {} per user)".format(threshold))
    users = report["failed_logins"]["users"]
    if users:
        for user, count in users.items():
            print("    ALERT  {:<12} {:>3} failed attempts".format(user, count))
    else:
        print("    none")

    st = report["ip_anomalies"]["stats"]
    print("\n[2] Busy IPs (requests > mean {} + 2 x std {} = {})".format(st["mean"], st["std"], st["threshold"]))
    if report["ip_anomalies"]["ips"]:
        for ip, count in report["ip_anomalies"]["ips"].items():
            print("    ALERT  {:<15} {:>3} requests".format(ip, count))
    else:
        print("    none")

    print("\n[3] After-hours users (outside 09:00-16:59, at least 2 events and 30% of their activity)")
    if report["after_hours_users"]:
        for row in report["after_hours_users"]:
            print("    ALERT  {:<12} {:>3} of {:>3} events after hours ({:.0%})".format(
                row["user"], row["after_hours"], row["total"], row["share"]))
    else:
        print("    none")

    kw = report["keyword_matches"]
    print("\n[4] Suspicious keywords ({})".format(", ".join(SUSPICIOUS_KEYWORDS)))
    print("    {} matches: {} WARNING, {} INFO (INFO matches are likely false positives)".format(
        kw["total"], kw["warning_level"], kw["info_level"]))
    for word, count in kw["by_keyword"].items():
        print("    {:<14} {:>3}".format(word, count))
    print(line)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description="Statistical anomaly detection on a security log.")
    parser.add_argument("--log", default=DEFAULT_LOG, help="log file (default: ../logs/system.log)")
    parser.add_argument("--threshold", type=int, default=5,
                        help="max allowed failed logins per user (default 5)")
    parser.add_argument("--json", metavar="FILE", help="also write the results as JSON")
    args = parser.parse_args(argv)

    analyzer = LogAnalyzer(args.log)
    try:
        analyzer.parse_logs()
    except FileNotFoundError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    report = print_report(analyzer, args.threshold)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
        print("JSON report written to {}".format(args.json))
    return 0


if __name__ == "__main__":
    sys.exit(main())
