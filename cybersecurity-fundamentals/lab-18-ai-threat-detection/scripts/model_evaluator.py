#!/usr/bin/env python3
"""Evaluate the saved models on a log they have never seen, or score one line.

Testing on the training file only tells you how well a model memorised it.
The honest test is a fresh log: by default this script uses
../logs/test_system.log, and if that file does not exist it generates one
with a different random seed (2026) than the training log (42).

Only load .pkl files you created yourself: unpickling runs code, so a
model file from someone else is as dangerous as a script from someone else.

Usage:
    python3 model_evaluator.py                         # evaluate on ../logs/test_system.log
    python3 model_evaluator.py --log some_other.log
    python3 model_evaluator.py --entry "2026-12-01 03:12:44 | WARNING | 10.0.0.66 | admin | Privilege escalation attempt"
"""

import argparse
import os
import pickle
import sys

import pandas as pd
from sklearn.metrics import accuracy_score, confusion_matrix, f1_score, precision_score, recall_score

from log_utils import DEFAULT_MODELS_DIR, LAB_DIR, parse_line, parse_log_file
from ml_threat_detector import extract_features, prepare_ml_features

DEFAULT_TEST_LOG = os.path.join(LAB_DIR, "logs", "test_system.log")
TEST_SEED = 2026

DEMO_ENTRIES = [
    "2026-12-01 10:14:02 | INFO | 192.168.1.40 | alice | User login successful",
    "2026-12-01 02:47:31 | WARNING | 10.0.0.66 | admin | Privilege escalation attempt",
    "2026-12-01 11:05:10 | WARNING | 192.168.1.100 | testuser | SQL injection attempt detected",
    "2026-12-01 14:30:00 | INFO | 192.168.1.12 | omar | Scheduled malware scan completed - no threats found",
    "2026-12-01 03:15:09 | INFO | 192.168.1.77 | laila | Report generated",
]


class ModelEvaluator:
    def __init__(self, models_dir=DEFAULT_MODELS_DIR):
        self.models_dir = models_dir
        self.models = {}
        self.feature_names = []

    def load_models(self):
        """Load isolation_forest.pkl, random_forest.pkl and feature_names.pkl."""
        for name in ("isolation_forest", "random_forest", "feature_names"):
            path = os.path.join(self.models_dir, name + ".pkl")
            if not os.path.isfile(path):
                raise FileNotFoundError(
                    "{} not found; run ml_threat_detector.py first to train the models".format(path))
            with open(path, "rb") as handle:
                obj = pickle.load(handle)
            if name == "feature_names":
                self.feature_names = list(obj)
            else:
                self.models[name] = obj
        return self.models

    def _matrix(self, df):
        """Features in exactly the order the models were trained with."""
        features = extract_features(df)
        X, y, _ = prepare_ml_features(features)
        unknown = [n for n in self.feature_names if n not in X.columns]
        if unknown:
            raise ValueError("models expect features this code does not produce: {}".format(unknown))
        return X[self.feature_names], y

    @staticmethod
    def _metrics(y_true, y_pred):
        tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
        return {
            "accuracy": round(accuracy_score(y_true, y_pred), 3),
            "precision": round(precision_score(y_true, y_pred, zero_division=0), 3),
            "recall": round(recall_score(y_true, y_pred, zero_division=0), 3),
            "f1": round(f1_score(y_true, y_pred, zero_division=0), 3),
            "caught": int(tp), "missed": int(fn), "false_alarms": int(fp), "true_normals": int(tn),
        }

    def evaluate_on_new_data(self, new_log_file):
        """Score both models on a labelled log file and print a comparison."""
        if not self.models:
            self.load_models()
        df, skipped = parse_log_file(new_log_file)
        if df.empty:
            raise ValueError("no valid log entries in {}".format(new_log_file))
        X, y = self._matrix(df)
        rf_pred = self.models["random_forest"].predict(X)
        iso_pred = (self.models["isolation_forest"].predict(X) == -1).astype(int)
        results = {
            "file": new_log_file, "entries": int(len(X)), "threats": int(y.sum()), "skipped_lines": skipped,
            "random_forest": self._metrics(y, rf_pred),
            "isolation_forest": self._metrics(y, iso_pred),
            "either_model": self._metrics(y, ((rf_pred == 1) | (iso_pred == 1)).astype(int)),
            "both_models": self._metrics(y, ((rf_pred == 1) & (iso_pred == 1)).astype(int)),
        }

        print("Evaluation on {} ({} entries, {} threats)\n".format(new_log_file, results["entries"], results["threats"]))
        header = "{:<18}{:>9}{:>10}{:>8}{:>7}{:>8}{:>8}{:>13}".format(
            "model", "accuracy", "precision", "recall", "F1", "caught", "missed", "false alarms")
        print(header)
        print("-" * len(header))
        for label, key in (("Random Forest", "random_forest"), ("Isolation Forest", "isolation_forest"),
                           ("Either flags it", "either_model"), ("Both agree", "both_models")):
            m = results[key]
            print("{:<18}{accuracy:>9.3f}{precision:>10.3f}{recall:>8.3f}{f1:>7.3f}{caught:>8}{missed:>8}{false_alarms:>13}"
                  .format(label, **m))
        print()
        return results

    def predict_single_entry(self, log_entry):
        """Score one log line with both models.

        Returns a dict with each model's prediction and confidence, and a
        combined verdict. Raises ValueError if the line cannot be parsed.
        """
        if not self.models:
            self.load_models()
        row = parse_line(log_entry)
        if row is None:
            raise ValueError("not a valid log line (expected 'timestamp | level | ip | user | activity')")
        X, _ = self._matrix(pd.DataFrame([row]))
        rf = self.models["random_forest"]
        threat_probability = float(rf.predict_proba(X)[0][list(rf.classes_).index(1)]) \
            if 1 in rf.classes_ else 0.0
        rf_threat = threat_probability >= 0.5
        iso = self.models["isolation_forest"]
        # decision_function: below 0 means "anomaly"; the further below, the stranger.
        iso_score = float(iso.decision_function(X)[0])
        iso_anomaly = iso_score < 0
        if rf_threat and iso_anomaly:
            verdict = "THREAT (both models agree)"
        elif rf_threat or iso_anomaly:
            verdict = "REVIEW (one model flags it)"
        else:
            verdict = "NORMAL"
        return {
            "entry": log_entry.strip(),
            "random_forest": {"prediction": "threat" if rf_threat else "normal",
                              "threat_probability": round(threat_probability, 3),
                              "confidence": round(max(threat_probability, 1 - threat_probability), 3)},
            "isolation_forest": {"prediction": "anomaly" if iso_anomaly else "normal",
                                 "score": round(iso_score, 3)},
            "verdict": verdict,
        }


def ensure_test_log(path):
    """Generate the default test log with a different seed if it is missing."""
    if os.path.exists(path):
        return False
    sys.path.insert(0, LAB_DIR)
    import generate_logs  # noqa: E402  (lives one folder up)
    generate_logs.generate_sample_logs(output=path, seed=TEST_SEED)
    print("Generated a fresh test log with seed {}: {}\n".format(TEST_SEED, path))
    return True


def print_prediction(result):
    rf, iso = result["random_forest"], result["isolation_forest"]
    print(result["entry"])
    print("  Random Forest: {:<7} (threat probability {:.2f})   Isolation Forest: {:<7} (score {:+.3f})   -> {}"
          .format(rf["prediction"], rf["threat_probability"], iso["prediction"], iso["score"], result["verdict"]))


def main(argv=None):
    parser = argparse.ArgumentParser(description="Evaluate the trained threat models.")
    parser.add_argument("--models-dir", default=DEFAULT_MODELS_DIR, help="folder with the .pkl files")
    parser.add_argument("--log", default=DEFAULT_TEST_LOG,
                        help="labelled log to evaluate on (default: ../logs/test_system.log, generated if missing)")
    parser.add_argument("--entry", action="append", help="score this single log line instead (repeatable)")
    args = parser.parse_args(argv)

    evaluator = ModelEvaluator(args.models_dir)
    try:
        evaluator.load_models()
        if args.entry:
            for line in args.entry:
                print_prediction(evaluator.predict_single_entry(line))
            return 0
        if args.log == DEFAULT_TEST_LOG:
            ensure_test_log(args.log)
        evaluator.evaluate_on_new_data(args.log)
        print("Single-entry predictions:")
        for line in DEMO_ENTRIES:
            print_prediction(evaluator.predict_single_entry(line))
    except (FileNotFoundError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
