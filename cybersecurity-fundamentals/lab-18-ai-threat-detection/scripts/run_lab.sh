#!/usr/bin/env bash
# Run the whole lab end to end: generate logs, statistical analysis,
# a short live-monitor demo, ML training and evaluation on a fresh log.
#
#   ./scripts/run_lab.sh                 # uses python3 on PATH
#   PYTHON=~/ai-venv/bin/python ./scripts/run_lab.sh
set -euo pipefail

PY="${PYTHON:-python3}"
LAB="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$LAB"

step() { printf '\n==== %s ====\n' "$1"; }

step "1. Generate logs (training seed 42, test seed 2026)"
"$PY" generate_logs.py --seed 42
"$PY" generate_logs.py --seed 2026 --output logs/test_system.log

step "2. Statistical anomaly detection"
"$PY" scripts/log_analyzer.py --json alerts/analysis_report.json

step "3. Real-time monitor (8 second demo)"
: > alerts/threat_alerts.log
"$PY" scripts/real_time_monitor.py --duration 8 &
MON=$!
sleep 2
echo "$(date '+%Y-%m-%d %H:%M:%S') | WARNING | 192.168.1.100 | testuser | SQL injection attempt detected" >> logs/system.log
echo "$(date '+%Y-%m-%d %H:%M:%S') | WARNING | 10.0.0.50 | admin | Malware signature detected" >> logs/system.log
echo "$(date '+%Y-%m-%d %H:%M:%S') | WARNING | 10.0.0.50 | admin | Unauthorized file access attempt" >> logs/system.log
wait "$MON"
echo "--- alerts/threat_alerts.log"
cat alerts/threat_alerts.log

# Regenerate so the three demo lines don't end up in the training data.
"$PY" generate_logs.py --seed 42 > /dev/null

step "4. Train Isolation Forest and Random Forest"
(cd scripts && "$PY" ml_threat_detector.py)

step "5. Evaluate on the unseen test log"
(cd scripts && "$PY" model_evaluator.py)
