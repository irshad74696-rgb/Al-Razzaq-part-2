#!/usr/bin/env python3
"""Generate a synthetic security log with normal and suspicious activity.

Line format (one entry per line, fields separated by " | "):

    2026-11-24 10:15:03 | INFO | 192.168.1.23 | alice | User login successful

Normal entries are INFO and come from the office LAN (192.168.1.x), mostly in
business hours. Suspicious entries are WARNING and come mostly from
10.0.0.x, with a few from an outside address (203.0.113.x, a range reserved
for documentation), mostly at night.

To keep the lab honest the data is deliberately a little messy:
  * a brute-force burst against "admin" and a slower one against "root", so
    the failed-login detector has something real to find;
  * benign INFO lines that contain alarming words ("Scheduled malware scan
    completed", a single mistyped password), so keyword rules give false
    positives;
  * WARNING lines with no obvious keyword ("Account lockout triggered",
    "Outbound connection to known C2 address"), so a model has to use more
    than one word.

Everything is driven by a seeded random generator: the same --seed and
--start always give the same file.

Usage:
    python3 generate_logs.py                         # logs/system.log, 1000 + 50
    python3 generate_logs.py --seed 7 --output logs/test_system.log
"""

import argparse
import datetime as dt
import os
import random
import sys

TIMESTAMP_FORMAT = "%Y-%m-%d %H:%M:%S"
SEPARATOR = " | "

NORMAL_USERS = [
    "alice", "bilal", "chen", "danish", "erin", "fatima", "george", "hina",
    "imran", "julia", "kamran", "laila", "maria", "nadia", "omar",
]

NORMAL_ACTIVITIES = [
    "User login successful",
    "User logout",
    "File access granted",
    "Database query executed",
    "Report generated",
    "Email sent",
    "Password changed successfully",
    "VPN session established",
    "Document uploaded to share",
    "Print job submitted",
    "Calendar event created",
    "Backup job completed",
    "Software update installed",
    "Session timeout - user logged out",
    "API request processed",
]

# INFO lines that look scary to a keyword rule but are routine.
BENIGN_LOOKALIKES = [
    "Scheduled malware scan completed - no threats found",
    "User login failed - mistyped password",
    "Vulnerability scanning job finished by IT",
]

SUSPICIOUS_ACTIVITIES = [
    "SQL injection attempt detected",
    "Unauthorized file access attempt",
    "Malware signature detected",
    "Privilege escalation attempt",
    "Port scanning activity detected",
    "Unauthorized sudo command",
    "Command injection in web form",
    "Account lockout triggered",
    "Outbound connection to known C2 address",
    "Large data transfer to external host",
]

BRUTE_FORCE_ACTIVITY = "Multiple failed login attempts"

ATTACKER_USERS = ["admin", "root", "guest", "svc_backup", "test"]


def office_ip(rng):
    return "192.168.1.{}".format(rng.randint(10, 250))


def attacker_ip(rng):
    # A handful of internal hosts that are misbehaving, plus one outside source.
    if rng.random() < 0.15:
        return "203.0.113.{}".format(rng.choice([45, 77]))
    return "10.0.0.{}".format(rng.choice([13, 37, 50, 66, 99]))


def business_hours_time(rng, day):
    """A time on `day` between 09:00:00 and 16:59:59."""
    return day + dt.timedelta(seconds=rng.randint(9 * 3600, 17 * 3600 - 1))


def edge_of_day_time(rng, day):
    """Early (07:00-08:59) or late (17:00-19:59): people working a bit long."""
    if rng.random() < 0.5:
        return day + dt.timedelta(seconds=rng.randint(7 * 3600, 9 * 3600 - 1))
    return day + dt.timedelta(seconds=rng.randint(17 * 3600, 20 * 3600 - 1))


def night_time(rng, day):
    """Between 22:00 and 04:59, the hours attackers like."""
    seconds = rng.randint(0, 7 * 3600 - 1)  # 7 hours starting at 22:00
    return day + dt.timedelta(hours=22, seconds=seconds)


def format_entry(when, level, ip, user, activity):
    return SEPARATOR.join([when.strftime(TIMESTAMP_FORMAT), level, ip, user, activity])


def build_entries(normal_count=1000, suspicious_count=50, days=7, start=None, seed=42):
    """Return a list of (datetime, line) tuples, already shuffled and sorted.

    `start` is the first day covered (a date or datetime); by default the
    `days` days that end yesterday.
    """
    if normal_count < 0 or suspicious_count < 0:
        raise ValueError("counts must not be negative")
    if days < 1:
        raise ValueError("days must be at least 1")
    rng = random.Random(seed)
    if start is None:
        today = dt.datetime.combine(dt.date.today(), dt.time())
        start = today - dt.timedelta(days=days)
    elif isinstance(start, dt.date) and not isinstance(start, dt.datetime):
        start = dt.datetime.combine(start, dt.time())
    start = start.replace(hour=0, minute=0, second=0, microsecond=0)
    day_list = [start + dt.timedelta(days=i) for i in range(days)]

    entries = []

    # Normal activity: ~93% business hours, ~6% edge of day, ~1% night.
    lookalikes = min(len(BENIGN_LOOKALIKES) * 3, normal_count // 50)
    for i in range(normal_count):
        day = rng.choice(day_list)
        roll = rng.random()
        if roll < 0.93:
            when = business_hours_time(rng, day)
        elif roll < 0.99:
            when = edge_of_day_time(rng, day)
        else:
            when = night_time(rng, day)
        activity = BENIGN_LOOKALIKES[i % len(BENIGN_LOOKALIKES)] if i < lookalikes \
            else rng.choice(NORMAL_ACTIVITIES)
        entries.append((when, "INFO", office_ip(rng), rng.choice(NORMAL_USERS), activity))

    # Suspicious activity. Two brute-force bursts first, then a random mix.
    remaining = suspicious_count
    bursts = [("admin", "10.0.0.66", 12, 20), ("root", "203.0.113.45", 7, 300)]
    for user, ip, size, max_gap in bursts:
        size = min(size, remaining)
        if size <= 0:
            break
        when = night_time(rng, rng.choice(day_list))
        for _ in range(size):
            entries.append((when, "WARNING", ip, user, BRUTE_FORCE_ACTIVITY))
            when += dt.timedelta(seconds=rng.randint(2, max_gap))
        remaining -= size

    for _ in range(remaining):
        day = rng.choice(day_list)
        when = night_time(rng, day) if rng.random() < 0.75 else business_hours_time(rng, day)
        # Mostly attacker-style accounts, sometimes a real user's stolen login.
        user = rng.choice(ATTACKER_USERS) if rng.random() < 0.7 else rng.choice(NORMAL_USERS)
        entries.append((when, "WARNING", attacker_ip(rng), user, rng.choice(SUSPICIOUS_ACTIVITIES)))

    # Shuffle (so equal timestamps don't keep generation order), then sort by
    # time, the way a real log file reads.
    rng.shuffle(entries)
    entries.sort(key=lambda e: e[0])
    return [(e[0], format_entry(*e)) for e in entries]


def generate_sample_logs(output="logs/system.log", normal_count=1000, suspicious_count=50,
                         days=7, start=None, seed=42):
    """Write the log file and return the number of lines written."""
    entries = build_entries(normal_count, suspicious_count, days, start, seed)
    folder = os.path.dirname(output)
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(output, "w", encoding="utf-8") as handle:
        for _, line in entries:
            handle.write(line + "\n")
    return len(entries)


def parse_args(argv=None):
    here = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description="Generate a synthetic security log.")
    parser.add_argument("--output", default=os.path.join(here, "logs", "system.log"),
                        help="file to write (default: logs/system.log next to this script)")
    parser.add_argument("--normal", type=int, default=1000, help="normal INFO entries (default 1000)")
    parser.add_argument("--suspicious", type=int, default=50, help="suspicious WARNING entries (default 50)")
    parser.add_argument("--days", type=int, default=7, help="days covered (default 7)")
    parser.add_argument("--start", help="first day, YYYY-MM-DD (default: %(prog)s picks the last DAYS days)")
    parser.add_argument("--seed", type=int, default=42, help="random seed (default 42)")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    start = None
    if args.start:
        try:
            start = dt.datetime.strptime(args.start, "%Y-%m-%d")
        except ValueError:
            print("error: --start must look like 2026-11-24", file=sys.stderr)
            return 2
    try:
        count = generate_sample_logs(args.output, args.normal, args.suspicious,
                                     args.days, start, args.seed)
    except (ValueError, OSError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    print("Wrote {} entries ({} normal, {} suspicious) to {}".format(
        count, args.normal, args.suspicious, args.output))
    return 0


if __name__ == "__main__":
    sys.exit(main())
