"""
Runner for Objective 3 Phase 3: Feature Engineering.
Extracts the numerical feature matrix from aligned windows.
"""

import os
import sys
import glob
import argparse

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.features.feature_extractor import FeatureExtractor


# [Function] run_features_pipeline: handles run features pipeline
def run_features_pipeline(session_id: str = None, label: int = 0):
    """CLI runner that extracts the 19-feature cyber-physical matrix from aligned windows."""
    proc_dir = os.path.join(PROJECT_ROOT, "data", "processed")

    # Check: if session_id
    if session_id:
        run_id = session_id
        latest_window_file = os.path.join(proc_dir, f"aligned_windows_{run_id}.csv")
        # Check: if not os.path.exists(latest_window_file)
        if not os.path.exists(latest_window_file):
            print(f"[ERROR] Aligned windows file not found: {latest_window_file}")
            return
    else:
        window_files = glob.glob(os.path.join(proc_dir, "aligned_windows_*.csv"))
        # Check: if not window_files
        if not window_files:
            print("[ERROR] No aligned_windows_*.csv found in data/processed! Run time alignment first.")
            return
        latest_window_file = max(window_files, key=os.path.getmtime)
        run_id = os.path.basename(latest_window_file).replace("aligned_windows_", "").replace(".csv", "")

    print("=" * 80)
    print(f" STARTING OBJECTIVE 3 FEATURE ENGINEERING PIPELINE (Run ID: {run_id}, Label: {label})")
    print(f" Source: {os.path.basename(latest_window_file)}")
    print("=" * 80)

    extractor = FeatureExtractor(run_id=run_id, data_dir=os.path.join(PROJECT_ROOT, "data"), label=label)
    df_features = extractor.extract_features()

    out_file = os.path.join(proc_dir, f"feature_matrix_{run_id}.csv")
    print("\n" + "=" * 80)
    print(" FEATURE MATRIX GENERATED SUCCESSFULLY!")
    print(f"  - Output File:       {out_file}")
    print(f"  - Matrix Dimensions: {df_features.shape[0]} rows (time windows) x {df_features.shape[1]} features")
    print("=" * 80)

    display_cols = ["window_id", "pkt_rate", "avg_pkt_size", "pct_mqtt", "pct_http", "val_ph", "ph_delta", "val_tds", "is_out_of_bounds", "label"]
    print(df_features[display_cols].head(5).to_string(index=False))
    print("-" * 80 + "\n")


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Objective 3 Feature Matrix Runner")
    parser.add_argument("--session", type=str, default=None, help="Specific collection session ID")
    parser.add_argument("--label", type=int, default=0, help="Ground-truth class label (0=Normal, 1=FDI, 2=DoS)")
    args = parser.parse_args()

    run_features_pipeline(session_id=args.session, label=args.label)
