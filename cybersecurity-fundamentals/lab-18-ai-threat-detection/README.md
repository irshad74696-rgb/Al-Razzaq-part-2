# Lab 18: AI-Driven Threat Detection Basics

Three ways to find trouble in a security log, side by side: simple statistics, a live rule-based monitor, and machine learning. All three read the same log, so you can see what each one catches, what each one misses, and where they disagree.

| Approach | Script | Finds |
| --- | --- | --- |
| Statistics | [`log_analyzer.py`](scripts/log_analyzer.py) | Brute force (failed logins per user), noisy IPs (mean + 2 standard deviations), night-time users, suspicious keywords |
| Real-time rules | [`real_time_monitor.py`](scripts/real_time_monitor.py) + [`alert_config.json`](scripts/alert_config.json) | Threat patterns in new lines as they are written, graded LOW / MEDIUM / HIGH, with a repeat-offender alert |
| Machine learning | [`ml_threat_detector.py`](scripts/ml_threat_detector.py), [`model_evaluator.py`](scripts/model_evaluator.py) | Isolation Forest (no labels) and Random Forest (labelled), tested on a log neither model has seen |

[`run_lab.sh`](scripts/run_lab.sh) runs everything in one go. **Output from a real run:** [full transcript](samples/run_lab-output.txt), [analysis report (JSON)](samples/analysis_report.json), [alert log](samples/threat_alerts.log), [model metadata](samples/metadata.json), [more-data experiment](samples/more-training-data-experiment.txt).

## Contents

1. [Files in this folder](#1-files-in-this-folder)
2. [Setup](#2-setup)
3. [Quick start](#3-quick-start)
4. [The sample log](#4-the-sample-log)
5. [Task 2: statistical detection](#5-task-2-statistical-detection)
6. [Task 3: real-time monitoring and alerts](#6-task-3-real-time-monitoring-and-alerts)
7. [Task 4: machine learning](#7-task-4-machine-learning)
8. [What the results taught me](#8-what-the-results-taught-me)
9. [What I changed from the starting templates, and why](#9-what-i-changed-from-the-starting-templates-and-why)
10. [How I tested it](#10-how-i-tested-it)
11. [Troubleshooting](#11-troubleshooting)
12. [Takeaway](#12-takeaway)

## 1. Files in this folder

| File | What it does |
| --- | --- |
| [`generate_logs.py`](generate_logs.py) | Writes `logs/system.log`: 1,000 normal and 50 suspicious entries, seeded so every run is the same |
| [`scripts/log_utils.py`](scripts/log_utils.py) | The one log parser every script shares, plus business-hours and private-IP helpers |
| [`scripts/log_analyzer.py`](scripts/log_analyzer.py) | Four statistical detectors and a summary; `--json` saves the results |
| [`scripts/alert_config.json`](scripts/alert_config.json) | Patterns, severities, threshold, interval, alert file, and an ignore list for known-benign lines |
| [`scripts/real_time_monitor.py`](scripts/real_time_monitor.py) | Follows the log like `tail -f` and writes alerts to `alerts/threat_alerts.log` |
| [`scripts/ml_threat_detector.py`](scripts/ml_threat_detector.py) | Feature extraction, Isolation Forest, Random Forest, feature importance; saves models to `models/` |
| [`scripts/model_evaluator.py`](scripts/model_evaluator.py) | Scores the saved models on a fresh log and on single lines |
| [`scripts/run_lab.sh`](scripts/run_lab.sh) | All steps end to end, including a scripted live-monitor demo |
| [`tests/test_lab.py`](tests/test_lab.py) | 22 tests: generator, parser, each detector, monitor (including a real background run), features, training, evaluation |
| `logs/`, `alerts/`, `models/` | Created by the scripts. Their contents are not committed; the `.pkl` models are 2.6 MB and rebuild in seconds |
| [`samples/`](samples/) | The training log and the outputs from one run |
| [`social/`](social/) | Post text and graphic for sharing the lab |

## 2. Setup

Ubuntu 23.04 and later refuse `pip3 install` outside a virtual environment (the "externally managed environment" error), so use one:

```bash
sudo apt install -y python3-venv
python3 -m venv ~/ai-venv
~/ai-venv/bin/pip install -r requirements.txt
source ~/ai-venv/bin/activate          # now "python3" means the venv's Python
```

On the lab's own cloud machine the lab's `pip3 install pandas numpy scikit-learn matplotlib` works as given. The code runs on both: I tested it on Python 3.13 with current libraries and on Python 3.8 with pandas 1.5 and scikit-learn 1.2 (what an Ubuntu 20.04 machine gets).

## 3. Quick start

```bash
cd cybersecurity-fundamentals/lab-18-ai-threat-detection
python3 generate_logs.py                 # logs/system.log
cd scripts
python3 log_analyzer.py                  # Task 2
python3 real_time_monitor.py             # Task 3 (Ctrl+C to stop)
python3 ml_threat_detector.py            # Task 4: train
python3 model_evaluator.py               # Task 4: evaluate

# or everything at once from the lab folder:
./scripts/run_lab.sh
```

Every script finds its files relative to its own location, so it does not matter which folder you run it from.

## 4. The sample log

Each line has five fields separated by ` | `:

```
2026-11-24 10:15:03 | INFO | 192.168.1.23 | alice | User login successful
2026-11-29 02:41:17 | WARNING | 10.0.0.66 | admin | Multiple failed login attempts
```

What `generate_logs.py` puts in it:

| | Normal (INFO, 1,000) | Suspicious (WARNING, 50) |
| --- | --- | --- |
| Source | Office LAN, `192.168.1.10`–`250` | Five `10.0.0.x` hosts, plus `203.0.113.45` and `.77` (an outside range reserved for documentation) |
| When | 93% in business hours, 6% just before or after, 1% at night | 75% between 22:00 and 05:00 |
| Who | 15 staff accounts | Mostly `admin`, `root`, `guest`, `svc_backup`, `test`; sometimes a staff account (a stolen login) |
| Special | 6 routine lines that *sound* alarming: "Scheduled malware scan completed", a single mistyped password, an IT vulnerability scan | Two brute-force bursts: 12 attempts on `admin` within minutes, 7 slower ones on `root` from outside. Some threats have no keyword at all ("Account lockout triggered", "Outbound connection to known C2 address") |

The "special" row is on purpose. A log where every threat says "attack" and nothing else does is easy, and teaches nothing about false positives. `--seed`, `--normal`, `--suspicious`, `--days` and `--start` change the mix; the same seed always gives the same file.

## 5. Task 2: statistical detection

```bash
python3 log_analyzer.py                    # or --threshold 3, --log FILE, --json report.json
```

Result on the sample log:

| Detector | Rule | Flagged | Verdict |
| --- | --- | --- | --- |
| Failed logins | more than 5 per user | `admin` (12), `root` (7) | Both real brute-force bursts, nothing else |
| Busy IPs | count > mean 4.27 + 2 × std 2.09 = 8.44 | `10.0.0.66` (15), `203.0.113.45` (10), `192.168.1.39` (11), `192.168.1.105` (9) | Two attackers and two busy office PCs |
| After hours | at least 2 events **and** 30% of the user's activity outside 09:00–16:59 | `admin`, `root`, `guest`, `test` | All attacker accounts, no staff |
| Keywords | injection, malware, unauthorized, escalation, scanning | 22 lines: 16 WARNING, 6 INFO | The 6 INFO lines are the routine scans: false positives |

Two choices worth explaining:

* **Mean + 2 standard deviations** assumes counts are roughly bell-shaped. With 246 IPs, a couple of legitimate busy machines will always sit above the line, which is exactly what happened. That is fine for a "look at these" list; it is not proof of anything.
* **After hours needs two conditions.** The lab's version counts after-hours events per user, but almost every staff member works late sometimes, so a pure count flags everybody. Requiring that after-hours work is also a real share of that person's activity leaves only the accounts that live at night.

## 6. Task 3: real-time monitoring and alerts

Terminal 1:

```bash
cd scripts
python3 real_time_monitor.py
```

Terminal 2 (from the lab folder):

```bash
echo "$(date '+%Y-%m-%d %H:%M:%S') | WARNING | 192.168.1.100 | testuser | SQL injection attempt detected" >> logs/system.log
echo "$(date '+%Y-%m-%d %H:%M:%S') | WARNING | 10.0.0.50 | admin | Malware signature detected" >> logs/system.log
echo "$(date '+%Y-%m-%d %H:%M:%S') | WARNING | 10.0.0.50 | admin | Unauthorized file access attempt" >> logs/system.log
```

Then Ctrl+C in terminal 1 and `cat alerts/threat_alerts.log`:

```
[2026-12-01 20:47:25] [HIGH  ] pattern=injection ip=192.168.1.100 user=testuser | ... SQL injection attempt detected
[2026-12-01 20:47:25] [HIGH  ] pattern=malware ip=10.0.0.50 user=admin | ... Malware signature detected
[2026-12-01 20:47:25] [MEDIUM] pattern=unauthorized ip=10.0.0.50 user=admin | ... Unauthorized file access attempt
[2026-12-01 20:47:25] [HIGH  ] pattern=REPEAT ip=10.0.0.50 user=admin | 2 threat events from 10.0.0.50 (threshold 2)
```

How the monitor behaves:

* **Starts at the end of the file.** Starting at byte 0, as the template does, would raise about 40 alerts for history before your test lines. `--from-start` scans the history if you want it.
* **Reads only new bytes.** It saves its byte position and `seek()`s there each check, so a large log costs nothing between checks.
* **Waits for complete lines.** If a writer is half-way through a line, the fragment is left for the next check instead of producing a broken alert.
* **Survives log rotation.** If the file shrinks or is replaced (new inode), it starts again from the top of the new file.
* **Severity** is the highest level among the matched patterns (a line with "scanning" and "injection" is HIGH). Unlisted patterns get `default_severity`.
* **`alert_threshold`** was a number in the lab's config with no explanation. I use it as a repeat-offender rule: when one source address reaches that many matches, an extra REPEAT alert is raised one level higher. Two hits from `10.0.0.50` above is the example.
* **`ignore_patterns`** (my addition) silences known-benign lines such as "Scheduled malware scan completed". Without it, the nightly antivirus job pages you every night.
* Paths in the config are relative to the config file. A broken config stops the monitor with a clear message (`config error: ... not valid JSON (line 3, column 5)`).

`--once` does a single pass and exits; `--duration 60` stops by itself.

## 7. Task 4: machine learning

```bash
python3 ml_threat_detector.py              # trains on ../logs/system.log, saves to ../models/
python3 model_evaluator.py                 # tests on ../logs/test_system.log (generated with seed 2026 if missing)
python3 model_evaluator.py --entry "2026-12-01 02:47:31 | WARNING | 10.0.0.66 | admin | Privilege escalation attempt"
```

**Features.** Every feature comes from the line itself, so a trained model can score one new line with no history:

| Feature | Meaning |
| --- | --- |
| `hour`, `day_of_week`, `is_weekend`, `is_business_hours` | When it happened |
| `is_private_ip` | Source in 10/8, 172.16/12 or 192.168/16 |
| `activity_length` | Length of the message |
| `has_failed`, `has_unauthorized`, `has_injection` | Keywords the lab asked for |
| `has_malware`, `has_scanning`, `has_escalation` | Three more keywords this log uses |
| `is_threat` | The label: WARNING = 1, INFO = 0 (not a feature) |

**The models.**

* *Isolation Forest* never sees the label. It builds random trees and measures how quickly each line gets isolated; unusual lines get isolated fast. `contamination=0.1` tells it to call the strangest 10% anomalies.
* *Random Forest* learns from the labels. I trained it on a stratified 70/30 split with `class_weight="balanced"`, because threats are under 5% of the data and an unweighted model scores 95% accuracy by saying "normal" to everything.

**Results.** Training run, then the honest test on a log neither model has seen:

| | Accuracy | Precision | Recall | Caught | Missed | False alarms |
| --- | --- | --- | --- | --- | --- | --- |
| Random Forest, held-out 30% of training log | 0.968 | 0.647 | 0.733 | 11 / 15 | 4 | 6 |
| **Random Forest, unseen log** | 0.982 | 0.816 | 0.800 | 40 / 50 | 10 | 9 |
| **Isolation Forest, unseen log** | 0.941 | 0.443 | 0.940 | 47 / 50 | 3 | 59 |
| Both models agree | 0.983 | 0.833 | 0.800 | 40 / 50 | 10 | 8 |

Feature importance (Random Forest): `hour` 0.33, `activity_length` 0.26, `is_business_hours` 0.16, then the keywords at 0.02–0.05 each.

## 8. What the results taught me

**Accuracy is the wrong number.** Isolation Forest scores 94% accuracy while raising 59 false alarms for 47 real catches. With 5% threats, a model that does nothing scores 95%. Precision (how many alerts are real) and recall (how many threats are found) are what an analyst lives with.

**The model learned *when*, not *what*.** The top features are time of day, and the keyword flags barely count. So the model gets this wrong:

```
2026-12-01 11:05:10 | WARNING | 192.168.1.100 | testuser | SQL injection attempt detected
  Random Forest: normal (threat probability 0.38)   Isolation Forest: normal   -> NORMAL
2026-12-01 14:30:00 | INFO | 192.168.1.12 | omar | Scheduled malware scan completed - no threats found
  Random Forest: threat (threat probability 0.77)   Isolation Forest: anomaly  -> THREAT
```

A daytime SQL injection from an office address looks "normal" to it, and the daily antivirus job looks like an attack. With only 50 threats, the word "injection" appeared in only two lines of the whole training log, while 39 of the 50 threats happened at night. `activity_length` ranks second because it acts as a fingerprint for which message it is, which is memorising, not understanding.

**More, varied examples fixed most of it.** The lab's troubleshooting section suggests more diverse data. I retrained on 4,000 normal and 200 suspicious lines and tested on the same unseen log ([output](samples/more-training-data-experiment.txt)): Random Forest recall went from 0.80 to **0.98** (49 of 50 caught) and the daytime SQL injection was caught with probability 0.94. The price was more false alarms (9 to 20). Requiring both models to agree then gave the best balance: 46 of 50 caught with only 9 false alarms.

**The statistical rules and the models catch different things.** The failed-login rule found both brute-force bursts with zero false positives, something no single-line model can do, because a burst only exists across lines. The models, in turn, flag threats that contain no keyword. That is why real SIEMs layer them.

## 9. What I changed from the starting templates, and why

| Template | Change | Why |
| --- | --- | --- |
| Each script parses the log itself | One shared parser in `log_utils.py`; malformed lines are counted and skipped | One place to fix; a garbage line should not crash a detector |
| Suspicious IPs only `10.0.0.x` | A few from `203.0.113.x` | Every `10.x` and `192.168.x` address is private, so `is_private_ip` would be 1 for every line and useless |
| `is_private_ip` via string prefix | Real RFC 1918 check with `ipaddress` | Python's own `is_private` says yes to `203.0.113.x` (it is "reserved"), which would hide the outside attacker |
| Business hours "9–17" | 09:00:00 to 16:59:59 everywhere | So the analyzer and the ML features agree on 17:00 exactly |
| After-hours count per user | Count **and** share of activity | A count alone flags every staff member |
| Monitor starts at byte 0 | Starts at end of file; `--from-start` optional; partial lines and rotation handled | Avoid an alert flood; never alert on half a line |
| `alert_threshold` unexplained | Repeat-offender escalation per source IP | Gives the number a clear, testable meaning |
| Random Forest defaults | `class_weight="balanced"`, stratified split, fixed `random_state` | Rare class; reproducible numbers |
| Evaluate on "test data" | A second log with a different seed, generated automatically | Testing on training data only measures memory |
| Accuracy only | Precision, recall, F1, confusion counts, plus "either" and "both" model combinations | Accuracy hides false alarms when threats are rare |

## 10. How I tested it

`tests/test_lab.py` has 22 tests (`python3 -m pytest -q tests/`). Among them:

* the generator writes exactly 1,000 + 50 lines with the right IP ranges, in time order, identical for the same seed;
* hand-built logs where the right answer is known for each detector, including the "more than 5" boundary, case-insensitive keywords and the two-condition after-hours rule;
* the monitor ignores history, leaves a half-written line until it is finished, raises the REPEAT alert at the threshold, honours the ignore list, recovers from truncation, and rejects broken configs;
* the real monitor script running in the background while lines are appended, like the lab's two terminals;
* exact feature values for hand-picked lines, Isolation Forest flagging 10%, models saved and reloaded, minimum precision and recall on an unseen log, single-line prediction;
* every script run from a different working directory.

All 22 pass on Python 3.13 (pandas 3.1, scikit-learn 1.9) and on Python 3.8 (pandas 1.5, scikit-learn 1.2). On scikit-learn 1.2 you may see a harmless "X does not have valid feature names" warning from inside `IsolationForest`; newer versions fixed it.

## 11. Troubleshooting

| Problem | Fix |
| --- | --- |
| `error: externally-managed-environment` from `pip3` | Use the venv in [Setup](#2-setup) |
| `ModuleNotFoundError: No module named 'pandas'` | You ran the system `python3`; activate the venv or call `~/ai-venv/bin/python` |
| `log file not found ... run generate_logs.py first` | Run `python3 generate_logs.py` in the lab folder |
| Monitor shows nothing | It starts at the end of the file: append lines *after* it says "Monitoring". Use `>>`, not `>`. Or run with `--from-start` |
| `... not found; run ml_threat_detector.py first` | Train before evaluating |
| Numbers differ slightly from this README | The log covers the 7 days before today, so weekdays shift. `python3 generate_logs.py --start 2026-11-24` reproduces mine exactly |

## 12. Takeaway

Each method has a blind spot the others cover: thresholds see bursts across many lines, keyword rules are fast but noisy, and machine learning is only as good as the examples it gets. Mine learned "attacks happen at night" because that is what 50 examples mostly said, and it let a daytime SQL injection through. Measuring with precision and recall on data the model has never seen is what exposed that.
