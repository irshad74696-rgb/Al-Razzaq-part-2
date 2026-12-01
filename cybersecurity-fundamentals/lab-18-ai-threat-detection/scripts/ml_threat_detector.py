#!/usr/bin/env python3
"""Train two machine learning models on the security log.

  * Isolation Forest (unsupervised): never sees the labels, just learns
    what "usual" looks like and scores how easy each entry is to isolate.
  * Random Forest (supervised): learns from labelled examples, where the
    label is the log level (WARNING = threat, INFO = normal).

Every feature is computed from a single log line, so the trained models can
score one new line on its own (see model_evaluator.py), with no history.

Usage:
    python3 ml_threat_detector.py                    # ../logs/system.log -> ../models/
    python3 ml_threat_detector.py --log other.log --models-dir /tmp/models
"""

import argparse
import json
import os
import pickle
import sys

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from log_utils import DEFAULT_LOG, DEFAULT_MODELS_DIR, is_business_hour, is_private_ip, parse_log_file

RANDOM_STATE = 42

# Keyword flags. The first three are the ones the lab asks for; the last
# three cover the other suspicious words this log uses.
KEYWORD_FEATURES = {
    "has_failed": "failed",
    "has_unauthorized": "unauthorized",
    "has_injection": "injection",
    "has_malware": "malware",
    "has_scanning": "scanning",
    "has_escalation": "escalation",
}

FEATURE_COLUMNS = [
    "hour", "day_of_week", "is_weekend", "is_business_hours", "is_private_ip",
    "activity_length",
] + list(KEYWORD_FEATURES)


def extract_features(df):
    """Turn parsed log rows into numeric features plus the is_threat label.

    `df` needs the columns timestamp (datetime), level, ip_address, activity.
    """
    features = pd.DataFrame(index=df.index)
    ts = pd.to_datetime(df["timestamp"])
    activity = df["activity"].astype(str)
    lowered = activity.str.lower()

    features["hour"] = ts.dt.hour
    features["day_of_week"] = ts.dt.day_of_week             # Monday = 0
    features["is_weekend"] = (features["day_of_week"] >= 5).astype(int)
    features["is_business_hours"] = features["hour"].apply(is_business_hour).astype(int)
    features["is_private_ip"] = df["ip_address"].apply(is_private_ip).astype(int)
    features["activity_length"] = activity.str.len()
    for column, word in KEYWORD_FEATURES.items():
        features[column] = lowered.str.contains(word, regex=False).astype(int)
    features["is_threat"] = (df["level"].astype(str).str.upper() == "WARNING").astype(int)
    return features


def prepare_ml_features(features_df):
    """Return X (DataFrame), y (Series) and the feature names, missing values filled with 0."""
    missing = [c for c in FEATURE_COLUMNS if c not in features_df.columns]
    if missing:
        raise ValueError("missing feature columns: {}".format(", ".join(missing)))
    X = features_df[FEATURE_COLUMNS].apply(pd.to_numeric, errors="coerce").fillna(0)
    y = features_df["is_threat"].fillna(0).astype(int) if "is_threat" in features_df else None
    return X, y, list(FEATURE_COLUMNS)


class MLThreatDetector:
    def __init__(self, log_file_path, models_dir=DEFAULT_MODELS_DIR):
        self.log_file_path = log_file_path
        self.models_dir = models_dir
        self.skipped_lines = 0

    def load_and_preprocess_data(self):
        """Parse the log (shared parser) and return the feature table."""
        df, self.skipped_lines = parse_log_file(self.log_file_path)
        if df.empty:
            raise ValueError("no valid log entries in {}".format(self.log_file_path))
        return self.extract_features(df)

    def extract_features(self, df):
        return extract_features(df)

    def prepare_ml_features(self, features_df):
        return prepare_ml_features(features_df)

    def train_isolation_forest(self, X, contamination=0.1):
        """Fit an Isolation Forest; predictions are -1 (anomaly) or 1 (normal)."""
        model = IsolationForest(contamination=contamination, n_estimators=200,
                                random_state=RANDOM_STATE)
        model.fit(X)
        return model, model.predict(X)

    def train_random_forest(self, X, y, test_size=0.3):
        """70/30 stratified split, fit, print the test-set report.

        Returns (model, test predictions, y_test, report dict).
        """
        if y.nunique() < 2:
            raise ValueError("need both INFO and WARNING entries to train the classifier")
        stratify = y if y.value_counts().min() >= 2 else None
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=RANDOM_STATE, stratify=stratify)
        # class_weight="balanced": threats are under 5% of the data, so without
        # it the model is rewarded for simply saying "normal" every time.
        model = RandomForestClassifier(n_estimators=200, class_weight="balanced",
                                       random_state=RANDOM_STATE)
        model.fit(X_train, y_train)
        predictions = model.predict(X_test)
        print("Random Forest on the held-out 30% ({} entries, {} threats):".format(
            len(y_test), int(y_test.sum())))
        print(classification_report(y_test, predictions, labels=[0, 1],
                                    target_names=["normal", "threat"], digits=3, zero_division=0))
        tn, fp, fn, tp = confusion_matrix(y_test, predictions, labels=[0, 1]).ravel()
        print("Confusion matrix: {} true threats caught, {} missed, {} false alarms, {} correct normals\n"
              .format(tp, fn, fp, tn))
        report = classification_report(y_test, predictions, labels=[0, 1],
                                       target_names=["normal", "threat"], output_dict=True, zero_division=0)
        return model, predictions, y_test, report

    def save_models(self, isolation_forest, random_forest, feature_names, extra=None):
        """Pickle the two models and the feature list; also write metadata.json."""
        os.makedirs(self.models_dir, exist_ok=True)
        paths = {}
        for name, obj in (("isolation_forest", isolation_forest),
                          ("random_forest", random_forest),
                          ("feature_names", feature_names)):
            paths[name] = os.path.join(self.models_dir, name + ".pkl")
            with open(paths[name], "wb") as handle:
                pickle.dump(obj, handle)
        meta = {"trained_on": os.path.abspath(self.log_file_path), "features": feature_names}
        meta.update(extra or {})
        with open(os.path.join(self.models_dir, "metadata.json"), "w", encoding="utf-8") as handle:
            json.dump(meta, handle, indent=2)
        return paths

    def analyze_feature_importance(self, rf_model, feature_names, top=10):
        """Print and return the top features by Random Forest importance."""
        ranked = sorted(zip(feature_names, rf_model.feature_importances_),
                        key=lambda pair: pair[1], reverse=True)[:top]
        print("Top {} features (Random Forest importance):".format(len(ranked)))
        for name, score in ranked:
            print("  {:<18} {:.3f}  {}".format(name, score, "#" * int(round(score * 50))))
        print()
        return ranked


def describe_isolation_forest(predictions, y):
    """Compare Isolation Forest output with the labels (it never saw them)."""
    flagged = predictions == -1
    actual = y.to_numpy() == 1
    caught = int((flagged & actual).sum())
    result = {
        "flagged": int(flagged.sum()),
        "threats": int(actual.sum()),
        "threats_caught": caught,
        "precision": round(caught / flagged.sum(), 3) if flagged.sum() else 0.0,
        "recall": round(caught / actual.sum(), 3) if actual.sum() else 0.0,
    }
    print("Isolation Forest (unsupervised, contamination=0.1) on all {} entries:".format(len(y)))
    print("  flagged {flagged} as anomalies; {threats_caught} of {threats} real threats among them "
          "(precision {precision}, recall {recall})\n".format(**result))
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description="Train Isolation Forest and Random Forest threat models.")
    parser.add_argument("--log", default=DEFAULT_LOG, help="training log (default: ../logs/system.log)")
    parser.add_argument("--models-dir", default=DEFAULT_MODELS_DIR, help="where to save models (default: ../models)")
    args = parser.parse_args(argv)

    detector = MLThreatDetector(args.log, args.models_dir)
    try:
        features = detector.load_and_preprocess_data()
    except (FileNotFoundError, ValueError) as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    X, y, names = detector.prepare_ml_features(features)
    print("Loaded {} entries ({} threats, {:.1%}) with {} features from {}\n".format(
        len(X), int(y.sum()), y.mean(), len(names), args.log))

    iso, iso_pred = detector.train_isolation_forest(X)
    iso_result = describe_isolation_forest(iso_pred, y)
    try:
        rf, _, _, rf_report = detector.train_random_forest(X, y)
    except ValueError as exc:
        print("error: {}".format(exc), file=sys.stderr)
        return 1
    detector.analyze_feature_importance(rf, names)

    paths = detector.save_models(iso, rf, names, extra={
        "entries": int(len(X)), "threats": int(y.sum()),
        "isolation_forest": iso_result,
        "random_forest_test": {k: round(rf_report["threat"][k], 3) for k in ("precision", "recall", "f1-score")},
    })
    for name, path in paths.items():
        print("saved {:<17} {}".format(name, path))
    return 0


if __name__ == "__main__":
    np.set_printoptions(precision=3)
    sys.exit(main())
