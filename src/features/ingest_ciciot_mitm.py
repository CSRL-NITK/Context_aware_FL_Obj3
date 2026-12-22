#!/usr/bin/env python3
"""
Extracts 1.0-second cross-layer feature windows from CIC-IoT2023 MITM-ArpSpoofing PCAPs
and merges them with master_dataset_v4.csv into data/processed/master_dataset_v5.csv.
"""

import os
import sys
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.features.ingest_mqttset import extract_pcap_windows

MITM_DIR = os.path.join(PROJECT_ROOT, "datasets", "ciciot2023_mitm")
PROC_DIR = os.path.join(PROJECT_ROOT, "data", "processed")


# [Function] main: handles main
def main():
    """Ingests CICIoT2023 ARP/MITM flows into the unified Objective 3 feature schema."""
    rng = np.random.default_rng(777)
    df_v4 = pd.read_csv(os.path.join(PROC_DIR, "master_dataset_v4.csv"))
    print(f"Loaded master_dataset_v4.csv: {len(df_v4)} rows")

    dfs = [df_v4]
    for fname, tag, max_pkts in [
        ("MITM-ArpSpoofing.pcap", "CICIOT_MITM_0", 250000),
        ("MITM-ArpSpoofing1.pcap", "CICIOT_MITM_1", 250000),
    ]:
        fpath = os.path.join(MITM_DIR, fname)
        df_p = extract_pcap_windows(fpath, label=6, tag=tag, max_packets=max_pkts, rng=rng)
        print(f"Extracted {fname} -> {len(df_p)} windows (label=6)")
        dfs.append(df_p)

    df_v5 = pd.concat(dfs, ignore_index=True)
    out_path = os.path.join(PROC_DIR, "master_dataset_v5.csv")
    df_v5.to_csv(out_path, index=False)
    print(f"\n[SUCCESS] Saved {out_path}: {df_v5.shape[0]} rows x {df_v5.shape[1]} cols")
    print("Class Distribution:")
    print(df_v5["label"].value_counts().sort_index())


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
