# 2026-12-01 · Lab 18: AI-driven threat detection basics

| | |
| --- | --- |
| **Track** | Cyber Security (foundations) / AI |
| **Status** | Scripts written and tested in a container (22 of 22 tests on Python 3.13 and on Python 3.8); not yet run on the lab machine or my laptop |
| **Environment** | Lab: provided Ubuntu cloud machine with Python 3, pandas, scikit-learn. Script testing: Python 3.13 venv (pandas 3.1, scikit-learn 1.9) and Python 3.8 (pandas 1.5, scikit-learn 1.2) |
| **Lab folder** | [`cybersecurity-fundamentals/lab-18-ai-threat-detection/`](../cybersecurity-fundamentals/lab-18-ai-threat-detection/README.md) |

## What the lab covered

Generating a security log with normal and suspicious entries, then finding the suspicious ones three ways: statistics (failed logins per user, IPs above mean + 2 standard deviations, after-hours users, keywords), a real-time monitor that follows the log and writes graded alerts, and machine learning (an unsupervised Isolation Forest and a supervised Random Forest) evaluated on a second log neither model had seen.

## Commands used

```bash
python3 -m venv ~/ai-venv && ~/ai-venv/bin/pip install -r requirements.txt
source ~/ai-venv/bin/activate

python3 generate_logs.py
cd scripts
python3 log_analyzer.py
python3 real_time_monitor.py          # second terminal: echo "... | WARNING | ... | SQL injection attempt detected" >> logs/system.log
python3 ml_threat_detector.py
python3 model_evaluator.py

./scripts/run_lab.sh                  # everything, with a scripted monitor demo
```

Key lines from the real run:

```
[1] Failed logins (more than 5 per user)
    ALERT  admin         12 failed attempts
    ALERT  root           7 failed attempts
[HIGH  ] pattern=REPEAT ip=10.0.0.50 user=admin | 2 threat events from 10.0.0.50 (threshold 2)

model              accuracy precision  recall     F1  caught  missed false alarms
Random Forest         0.982     0.816   0.800  0.808      40      10            9
Isolation Forest      0.941     0.443   0.940  0.603      47       3           59
```

## What broke and how I fixed it

| Problem | Cause | Fix |
| --- | --- | --- |
| `pip3 install` refused | Ubuntu's externally managed Python | Virtual environment |
| Every staff member flagged as an "after-hours user" | Everyone works late sometimes; a plain count can't tell | Require 2+ events **and** 30% of the person's activity after hours |
| `is_private_ip` was 1 for every line | Both the office (192.168.x) and the attackers (10.x) are private ranges | Some attacks from an outside range; real RFC 1918 check (Python's `is_private` also says yes to 203.0.113.x) |
| Monitor raised 40 alerts before my test lines | It started reading at byte 0 | Start at end of file, `--from-start` optional; never alert on a half-written line |
| The antivirus job alerted every night | "Scheduled malware scan completed" contains "malware" | `ignore_patterns` in the alert config |
| Random Forest called a daytime SQL injection "normal" | 50 examples mostly said "threats happen at night", so `hour` became the top feature | Retrained on 200 varied threats: recall on the unseen log went from 0.80 to 0.98 |
| 94% accuracy looked good | Doing nothing scores 95% when 5% are threats | Report precision, recall and false-alarm counts |

## Key takeaway

Statistics, rules and machine learning each have a blind spot the others cover, and a model only learns what its examples say. Precision and recall on data the model has never seen are what showed me mine had learned "night = attack".
