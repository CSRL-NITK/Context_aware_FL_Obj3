#!/usr/bin/env python3
"""
Combines individual session feature matrices into a single master ML training dataset.
"""

import glob
import os
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


# [Function] assemble: handles assemble
def assemble():
    """Combines aligned lab captures and external benchmark datasets into master_dataset_v5.csv."""
    proc_dir = os.path.join(PROJECT_ROOT, "data", "processed")
    feature_files = sorted(glob.glob(os.path.join(proc_dir, "feature_matrix_*.csv")))
    # Check: if not feature_files
    if not feature_files:
        raise FileNotFoundError(f"No feature_matrix_*.csv found in {proc_dir}")

    dfs = []
    for f in feature_files:
        df = pd.read_csv(f)
        dfs.append(df)
        print(f"Loaded {os.path.basename(f)}: {len(df)} rows, class counts: {df['label'].value_counts().to_dict()}")

    master_df = pd.concat(dfs, ignore_index=True)
    out_path = os.path.join(proc_dir, "master_dataset.csv")
    master_df.to_csv(out_path, index=False)
    print(f"\n[SUCCESS] Master Dataset assembled: {out_path}")
    print(f"Total Rows: {len(master_df)}, Total Columns: {len(master_df.columns)}")
    print("Class Balance:")
    print(master_df["label"].value_counts().sort_index())
    return master_df


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    assemble()
