#!/usr/bin/env python3
"""
Objective 3 - Phase 4 (Engine C v2): 2-Stage Hierarchical Hybrid ML Detector.
  Stage 1 (Gatekeeper): Isolation Forest trained strictly on label == 0 (catches zero-days).
  Stage 2 (Attribution): Unified Multi-Class Classifier (HistGradientBoosting & Random Forest)
    Classes:
      0: NORMAL
      1: FDI (False Data Injection)
      2: DOS_FLOOD (Volumetric DoS / MQTT Flood)
      3: SLOWITE_DOS (Slow-Rate MQTT DoS)
      4: MALFORMED_DATA (Malformed MQTT Payload)
      5: BRUTEFORCE (MQTT Auth Brute-Force)
      6: SENSOR_FAULT (Hardware / Calibration Fault)
  Confidence Gate: If Stage 1 flags anomaly AND Stage 2 max prob < 0.80 -> UNKNOWN_ZERO_DAY.
"""

import os
import sys
import json
import argparse
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
    accuracy_score,
)

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

NON_FEATURE_COLS = {"window_id", "window_start_utc", "label"}

CLASS_NAMES = {
    0: "NORMAL",
    1: "FDI",
    2: "DOS_FLOOD",
    3: "MALFORMED_INJECTION",
    4: "BRUTEFORCE",
    5: "RECON_SCAN",
    6: "MITM",
    7: "MALWARE_BACKDOOR",
    8: "SENSOR_FAULT",
}


# [Function] get_feature_columns: handles get feature columns
def get_feature_columns(df: pd.DataFrame):
    """Extracts the numeric feature columns used for model training and inference."""
    return [c for c in df.columns if c not in NON_FEATURE_COLS and pd.api.types.is_numeric_dtype(df[c])]


# [Function] compute_fpr: handles compute fpr
def compute_fpr(y_true_bin, y_pred_bin) -> float:
    """Computes False Positive Rate (FP / (FP + TN)) for binary anomaly detection."""
    tn = int(np.sum((y_true_bin == 0) & (y_pred_bin == 0)))
    fp = int(np.sum((y_true_bin == 0) & (y_pred_bin == 1)))
    return float(fp / max(1, fp + tn))


# [Function] predict_hybrid: handles predict hybrid
def predict_hybrid(X_scaled, iso_forest, clf, conf_threshold: float = 0.80):
    """Two-stage inference: supervised classifier for high-confidence classes, Isolation Forest for zero-day outliers."""
    """2-Stage Hierarchical Hybrid prediction with UNKNOWN_ZERO_DAY fallback."""
    iso_raw = iso_forest.predict(X_scaled)  # 1=inlier, -1=outlier
    probs = clf.predict_proba(X_scaled)
    classes = clf.classes_
    outputs = []
    for i in range(len(X_scaled)):
        max_idx = int(np.argmax(probs[i]))
        max_prob = float(probs[i][max_idx])
        pred_cls = int(classes[max_idx])
        is_iso_anom = (iso_raw[i] == -1)

        # Check: if is_iso_anom and max_prob < conf_threshold
        if is_iso_anom and max_prob < conf_threshold:
            outputs.append("UNKNOWN_ZERO_DAY")
        # Else-if: if pred_cls == 0 and is_iso_anom and (max_prob < 0.9)
        elif pred_cls == 0 and is_iso_anom and max_prob < 0.90:
            outputs.append("UNKNOWN_ZERO_DAY")
        else:
            outputs.append(CLASS_NAMES.get(pred_cls, f"CLASS_{pred_cls}"))
    return outputs


# [Function] train_and_evaluate: handles train and evaluate
def train_and_evaluate(dataset_path: str, model_dir: str):
    """Trains StandardScaler, IsolationForest, RandomForest, and HistGradientBoosting on master_dataset_v5.csv."""
    os.makedirs(model_dir, exist_ok=True)
    df = pd.read_csv(dataset_path)
    feature_cols = get_feature_columns(df)

    X = df[feature_cols].fillna(0.0).values
    y = df["label"].astype(int).values

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y if len(np.unique(y)) > 1 else None
    )

    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    # Stage 1: Isolation Forest (Normal-only fit)
    X_train_normal = X_train_scaled[y_train == 0]
    iso_forest = IsolationForest(n_estimators=200, contamination=0.02, random_state=42)
    iso_forest.fit(X_train_normal)

    iso_raw_pred = iso_forest.predict(X_test_scaled)
    iso_pred_bin = (iso_raw_pred == -1).astype(int)
    y_test_bin = (y_test != 0).astype(int)
    iso_prec, iso_rec, iso_f1, _ = precision_recall_fscore_support(
        y_test_bin, iso_pred_bin, average="binary", zero_division=0
    )
    iso_fpr = compute_fpr(y_test_bin, iso_pred_bin)

    # Stage 2A: Random Forest (Multi-Class)
    rf = RandomForestClassifier(n_estimators=250, random_state=42, class_weight="balanced")
    rf.fit(X_train_scaled, y_train)
    rf_pred = rf.predict(X_test_scaled)
    rf_acc = accuracy_score(y_test, rf_pred)
    rf_prec, rf_rec, rf_f1, _ = precision_recall_fscore_support(
        y_test, rf_pred, average="weighted", zero_division=0
    )
    rf_fpr = compute_fpr(y_test_bin, (rf_pred != 0).astype(int))
    rf_cm = confusion_matrix(y_test, rf_pred)

    # Stage 2B: HistGradientBoosting (Multi-Class)
    gb = HistGradientBoostingClassifier(max_iter=200, random_state=42)
    gb.fit(X_train_scaled, y_train)
    gb_pred = gb.predict(X_test_scaled)
    gb_acc = accuracy_score(y_test, gb_pred)
    gb_prec, gb_rec, gb_f1, _ = precision_recall_fscore_support(
        y_test, gb_pred, average="weighted", zero_division=0
    )
    gb_fpr = compute_fpr(y_test_bin, (gb_pred != 0).astype(int))
    gb_cm = confusion_matrix(y_test, gb_pred)

    # Persist artifacts
    joblib.dump(scaler, os.path.join(model_dir, "scaler.joblib"))
    joblib.dump(iso_forest, os.path.join(model_dir, "isolation_forest.joblib"))
    joblib.dump(rf, os.path.join(model_dir, "random_forest.joblib"))
    joblib.dump(gb, os.path.join(model_dir, "hist_gradient_boosting.joblib"))
    with open(os.path.join(model_dir, "feature_columns.json"), "w", encoding="utf-8") as f:
        json.dump(feature_cols, f, indent=2)

    present_labels = sorted(np.unique(y).tolist())
    target_names = [CLASS_NAMES.get(c, str(c)) for c in present_labels]

    metrics = {
        "dataset": os.path.basename(dataset_path),
        "dataset_rows": int(len(df)),
        "feature_count": int(len(feature_cols)),
        "class_distribution": {CLASS_NAMES.get(int(k), str(k)): int(v) for k, v in pd.Series(y).value_counts().sort_index().items()},
        "isolation_forest": {
            "precision": round(float(iso_prec), 4),
            "recall": round(float(iso_rec), 4),
            "f1": round(float(iso_f1), 4),
            "fpr": round(float(iso_fpr), 4),
        },
        "random_forest": {
            "accuracy": round(float(rf_acc), 4),
            "precision_weighted": round(float(rf_prec), 4),
            "recall_weighted": round(float(rf_rec), 4),
            "f1_weighted": round(float(rf_f1), 4),
            "fpr": round(float(rf_fpr), 4),
            "confusion_matrix": rf_cm.tolist(),
        },
        "hist_gradient_boosting": {
            "accuracy": round(float(gb_acc), 4),
            "precision_weighted": round(float(gb_prec), 4),
            "recall_weighted": round(float(gb_rec), 4),
            "f1_weighted": round(float(gb_f1), 4),
            "fpr": round(float(gb_fpr), 4),
            "confusion_matrix": gb_cm.tolist(),
        },
    }
    with open(os.path.join(model_dir, "metrics.json"), "w", encoding="utf-8") as f:
        json.dump(metrics, f, indent=2)

    print("=" * 80)
    print("ENGINE C v2: 2-STAGE HYBRID ML ANOMALY DETECTION BENCHMARK")
    print("=" * 80)
    print(f"Dataset: {dataset_path} ({len(df)} rows, {len(feature_cols)} features, {len(present_labels)} classes)")
    print(f"Train/Test Split: {len(X_train)} / {len(X_test)}")
    print("-" * 80)
    print("[Stage 1] Isolation Forest (Zero-Day Gatekeeper, Normal-Only Fit):")
    print(f"    Precision={iso_prec:.4f} | Recall={iso_rec:.4f} | F1={iso_f1:.4f} | FPR={iso_fpr:.4f}")
    print("-" * 80)
    print("[Stage 2A] Random Forest (Unified Multi-Class):")
    print(f"    Accuracy={rf_acc:.4f} | Precision={rf_prec:.4f} | Recall={rf_rec:.4f} | F1={rf_f1:.4f} | FPR={rf_fpr:.4f}")
    print("-" * 80)
    print("[Stage 2B] HistGradientBoosting (Unified Multi-Class):")
    print(f"    Accuracy={gb_acc:.4f} | Precision={gb_prec:.4f} | Recall={gb_rec:.4f} | F1={gb_f1:.4f} | FPR={gb_fpr:.4f}")
    print(classification_report(y_test, gb_pred, labels=present_labels, target_names=target_names, zero_division=0))
    print(f"Confusion Matrix:\n{gb_cm}")
    print("=" * 80)
    return metrics


# [Function] main: handles main
def main():
    """CLI entry point for detectors/ml_anomaly.py. Called by: audit/dashboard_server.py, detectors/predict_session.py, detectors/process_rules.py, eval_agent_ablation.py."""
    parser = argparse.ArgumentParser(description="Engine C v2: 2-Stage Hybrid ML Anomaly Detectors")
    parser.add_argument(
        "--dataset",
        default=os.path.join(PROJECT_ROOT, "data", "processed", "master_dataset_v3.csv"),
        help="Path to master_dataset_v3.csv",
    )
    parser.add_argument(
        "--model-dir",
        default=os.path.join(PROJECT_ROOT, "data", "models"),
        help="Directory to save trained models and metrics",
    )
    args = parser.parse_args()
    train_and_evaluate(args.dataset, args.model_dir)


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
