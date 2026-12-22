#!/usr/bin/env python3
"""
Live Session Inference Tool for Objective 3.
Loads saved Engine C v2 models (RandomForest, HistGradientBoosting, IsolationForest)
and Engine A v2 (ProcessRuleEngine) to classify any captured feature_matrix_*.csv.
"""

import os
import sys
import glob
import json
import argparse
import joblib
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.detectors.process_rules import ProcessRuleEngine
from src.detectors.ml_anomaly import CLASS_NAMES, predict_hybrid


# [Function] main: handles main
def main():
    """Scores a feature CSV offline using the saved Engine C hybrid ML models."""
    parser = argparse.ArgumentParser(description="Run Engine A + Engine C inference on a captured session")
    parser.add_argument("--input", default=None, help="Path to feature_matrix_*.csv (defaults to latest)")
    parser.add_argument("--model-dir", default=os.path.join(PROJECT_ROOT, "data", "models"))
    args = parser.parse_args()

    # Check: if args.input
    if args.input:
        csv_path = args.input
    else:
        files = glob.glob(os.path.join(PROJECT_ROOT, "data", "processed", "feature_matrix_*.csv"))
        # Check: if not files
        if not files:
            print("[ERROR] No feature_matrix_*.csv found!")
            sys.exit(1)
        csv_path = max(files, key=os.path.getmtime)

    df = pd.read_csv(csv_path)
    with open(os.path.join(args.model_dir, "feature_columns.json"), "r", encoding="utf-8") as f:
        feature_cols = json.load(f)

    scaler = joblib.load(os.path.join(args.model_dir, "scaler.joblib"))
    iso = joblib.load(os.path.join(args.model_dir, "isolation_forest.joblib"))
    rf = joblib.load(os.path.join(args.model_dir, "random_forest.joblib"))
    hgb = joblib.load(os.path.join(args.model_dir, "hist_gradient_boosting.joblib"))

    X_scaled = scaler.transform(df[feature_cols].fillna(0.0).values)

    # Engine A
    eng_a = ProcessRuleEngine()
    res_a = eng_a.evaluate_dataframe(df)

    # Engine C
    rf_preds = [CLASS_NAMES.get(int(c), str(c)) for c in rf.predict(X_scaled)]
    hgb_preds = [CLASS_NAMES.get(int(c), str(c)) for c in hgb.predict(X_scaled)]
    hybrid_preds = predict_hybrid(X_scaled, iso, hgb, conf_threshold=0.80)

    out = pd.DataFrame({
        "window_id": df["window_id"],
        "pkt_rate": df["pkt_rate"],
        "val_ph": df["val_ph"],
        "engine_a_state": res_a["state"],
        "rf_pred": rf_preds,
        "hgb_pred": hgb_preds,
        "hybrid_pred": hybrid_preds,
    })

    print("=" * 85)
    print(f"LIVE SESSION DETECTION REPORT: {os.path.basename(csv_path)} ({len(df)} windows)")
    print("=" * 85)
    print("\n[Engine A] Process Rule & Fault Summary:")
    print(out["engine_a_state"].value_counts().to_string())
    print("\n[Engine C - Random Forest] Prediction Summary:")
    print(out["rf_pred"].value_counts().to_string())
    print("\n[Engine C - Hybrid (Stage 1 + HGB)] Prediction Summary:")
    print(out["hybrid_pred"].value_counts().to_string())
    print("\nSample Window Predictions (first 10 rows):")
    print(out.head(10).to_string(index=False))
    print("=" * 85)


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
