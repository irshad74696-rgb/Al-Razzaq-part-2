#!/usr/bin/env python3
"""Shared log parsing for the threat detection scripts.

Every tool in this lab reads the same line format:

    timestamp | level | ip_address | user | activity

so the parsing lives here once instead of being copied into four scripts.
"""

import datetime as dt
import ipaddress
import os

import pandas as pd

LOG_FIELDS = ["timestamp", "level", "ip_address", "user", "activity"]
TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
SEPARATOR = " | "

# Business hours are 09:00:00 to 16:59:59 (hour 9 up to, not including, 17).
BUSINESS_START_HOUR = 9
BUSINESS_END_HOUR = 17

LAB_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_LOG = os.path.join(LAB_DIR, "logs", "system.log")
DEFAULT_MODELS_DIR = os.path.join(LAB_DIR, "models")


def parse_line(line):
    """Parse one log line into a dict, or return None if it is malformed.

    The activity is the last field, so it may itself contain " | ".
    """
    line = line.strip()
    if not line:
        return None
    parts = [p.strip() for p in line.split(SEPARATOR, 4)]
    if len(parts) != 5 or not all(parts):
        return None
    try:
        when = dt.datetime.strptime(parts[0], TIMESTAMP_FORMAT)
    except ValueError:
        return None
    return {
        "timestamp": when,
        "level": parts[1].upper(),
        "ip_address": parts[2],
        "user": parts[3],
        "activity": parts[4],
    }


def parse_lines(lines):
    """Parse an iterable of lines. Returns (DataFrame, skipped_line_count)."""
    rows, skipped = [], 0
    for line in lines:
        if not line.strip():
            continue
        row = parse_line(line)
        if row is None:
            skipped += 1
        else:
            rows.append(row)
    df = pd.DataFrame(rows, columns=LOG_FIELDS)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    return df, skipped


def parse_log_file(path):
    """Read a log file into a DataFrame. Returns (DataFrame, skipped_line_count).

    Raises FileNotFoundError with a helpful message if the file is missing.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(
            "log file not found: {} (run generate_logs.py first, or pass the right path)".format(path))
    with open(path, encoding="utf-8", errors="replace") as handle:
        return parse_lines(handle)


def is_business_hour(hour):
    return BUSINESS_START_HOUR <= hour < BUSINESS_END_HOUR


def is_private_ip(address):
    """True for RFC 1918 addresses (10/8, 172.16/12, 192.168/16)."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if ip.version != 4:
        return ip.is_private
    return any(ip in ipaddress.ip_network(net)
               for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
