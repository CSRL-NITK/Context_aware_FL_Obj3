#!/usr/bin/env python3
"""
Extracts 1.0-second cross-layer feature windows from MQTTset PCAPs,
generates SENSOR_FAULT (label=5) windows, and merges with master_dataset.csv
into data/processed/master_dataset_v2.csv.
"""

import os
import subprocess
from collections import defaultdict
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
MQTTSET_PCAP_DIR = os.path.join(PROJECT_ROOT, "datasets", "mqttset", "Data", "PCAP")
PROC_DIR = os.path.join(PROJECT_ROOT, "data", "processed")

PH_MIN, PH_MAX = 6.5, 8.5
TDS_MIN, TDS_MAX = 100.0, 1200.0

PCAP_SOURCES = [
    ("capture_1w.pcap", 0, "MQTTSET_LEGITIMATE", 80000),
    ("capture_flood.pcap", 2, "MQTTSET_FLOOD", None),
    ("capture_malariaDoS.pcap", 2, "MQTTSET_MALARIA_DOS", 150000),
    ("slowite.pcap", 2, "MQTTSET_SLOWITE", None),
    ("malformed.pcap", 3, "MQTTSET_MALFORMED", None),
    ("bruteforce.pcapng", 4, "MQTTSET_BRUTEFORCE", None),
]


# [Function] extract_pcap_windows: handles extract pcap windows
def extract_pcap_windows(pcap_path: str, label: int, tag: str, max_packets: int = None, rng=None) -> pd.DataFrame:
    """Execute extract_pcap_windows (pcap_path, label, tag, max_packets, rng) — handles extract pcap windows. Called by: features/ingest_ciciot_mitm.py, features/ingest_edge_iiotset.py."""
    cmd = [
        "tshark", "-r", pcap_path,
        "-T", "fields",
        "-e", "frame.time_epoch",
        "-e", "frame.len",
        "-e", "_ws.col.Protocol",
    ]
    # Check: if max_packets
    if max_packets:
        cmd.extend(["-c", str(max_packets)])

    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    buckets = defaultdict(list)
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        # Check: if len(parts) < 3 or not parts[0]
        if len(parts) < 3 or not parts[0]:
            continue
        try:
            ts = float(parts[0])
            flen = int(parts[1]) if parts[1] else 0
            proto = parts[2].upper()
        except ValueError:
            continue
        sec_bucket = int(ts)
        buckets[sec_bucket].append((ts, flen, proto))

    # Check: if not buckets
    if not buckets:
        return pd.DataFrame()

    rows = []
    prev_ph = 7.35
    prev_tds = 420.0
    for idx, sec in enumerate(sorted(buckets.keys())):
        pkts = sorted(buckets[sec], key=lambda x: x[0])
        pkt_count = len(pkts)
        total_bytes = sum(p[1] for p in pkts)
        avg_pkt_size = total_bytes / max(1, pkt_count)

        # Check: if pkt_count > 1
        if pkt_count > 1:
            times = [p[0] for p in pkts]
            iats = np.diff(times)
            iat_mean_ms = float(np.mean(iats) * 1000.0)
            iat_std_ms = float(np.std(iats) * 1000.0)
        else:
            iat_mean_ms = 0.0
            iat_std_ms = 0.0

        mqtt_cnt = sum(1 for p in pkts if "MQTT" in p[2])
        http_cnt = sum(1 for p in pkts if "HTTP" in p[2])
        coap_cnt = sum(1 for p in pkts if "COAP" in p[2])
        proto_total = max(1, mqtt_cnt + http_cnt + coap_cnt)

        # Normal background water chemistry during network-layer attacks
        curr_ph = float(np.clip(7.35 + rng.normal(0.0, 0.12), 6.7, 8.2))
        curr_tds = float(np.clip(420.0 + rng.normal(0.0, 12.0), 200.0, 800.0))
        ph_delta = round(curr_ph - prev_ph, 4)
        tds_delta = round(curr_tds - prev_tds, 2)
        prev_ph, prev_tds = curr_ph, curr_tds

        rows.append({
            "window_id": f"WIN_{tag}_{idx:05d}",
            "window_start_utc": float(sec),
            "pkt_rate": round(float(pkt_count), 2),
            "byte_rate": round(float(total_bytes), 2),
            "avg_pkt_size": round(float(avg_pkt_size), 2),
            "iat_mean_ms": round(iat_mean_ms, 2),
            "iat_std_ms": round(iat_std_ms, 2),
            "pct_mqtt": round(mqtt_cnt / proto_total, 4),
            "pct_http": round(http_cnt / proto_total, 4),
            "pct_coap": round(coap_cnt / proto_total, 4),
            "val_ph": round(curr_ph, 2),
            "val_tds": round(curr_tds, 1),
            "ph_delta": ph_delta,
            "tds_delta": tds_delta,
            "is_out_of_bounds": 0,
            "process_deviation_score": 0.0,
            "cross_delay_ms": round(float(abs(rng.normal(2.5, 1.0))), 2),
            "missing_sensor_flag": 0,
            "label": int(label),
        })
    return pd.DataFrame(rows)


# [Function] generate_sensor_fault_windows: handles generate sensor fault windows
def generate_sensor_fault_windows(n_rows: int = 180, rng=None) -> pd.DataFrame:
    """Generates stuck-at-zero, rail-max (14.0), and frozen sensor fault windows (label=5)."""
    rows = []
    prev_ph = 7.35
    prev_tds = 420.0
    for i in range(n_rows):
        mode = i // 60
        # Check: if mode == 0
        if mode == 0:
            # Stuck-at-zero (disconnected probe)
            curr_ph = 0.0
            curr_tds = 0.0
            missing = 0
        # Else-if: if mode == 1
        elif mode == 1:
            # Rail-max (14.0 pH short)
            curr_ph = 14.0
            curr_tds = float(np.clip(420.0 + rng.normal(0.0, 10.0), 200.0, 800.0))
            missing = 0
        else:
            # Dead/frozen sensor (missing_sensor_flag = 1)
            curr_ph = 7.35
            curr_tds = 420.0
            missing = 1

        ph_delta = round(curr_ph - prev_ph, 4)
        tds_delta = round(curr_tds - prev_tds, 2)
        prev_ph, prev_tds = curr_ph, curr_tds

        is_out = 1 if (curr_ph < PH_MIN or curr_ph > PH_MAX or curr_tds < TDS_MIN or curr_tds > TDS_MAX) else 0
        dev_ph = max(0.0, PH_MIN - curr_ph, curr_ph - PH_MAX) / (PH_MAX - PH_MIN)
        dev_tds = max(0.0, TDS_MIN - curr_tds, curr_tds - TDS_MAX) / (TDS_MAX - TDS_MIN)

        rows.append({
            "window_id": f"WIN_SENSOR_FAULT_{i:05d}",
            "window_start_utc": float(1700000000 + i),
            "pkt_rate": round(float(rng.uniform(28.0, 62.0)), 2),
            "byte_rate": round(float(rng.uniform(3500.0, 8000.0)), 2),
            "avg_pkt_size": round(float(rng.uniform(120.0, 160.0)), 2),
            "iat_mean_ms": round(float(rng.uniform(16.0, 38.0)), 2),
            "iat_std_ms": round(float(rng.uniform(5.0, 20.0)), 2),
            "pct_mqtt": 0.5,
            "pct_http": 0.43,
            "pct_coap": 0.07,
            "val_ph": round(curr_ph, 2),
            "val_tds": round(curr_tds, 1),
            "ph_delta": ph_delta,
            "tds_delta": tds_delta,
            "is_out_of_bounds": is_out,
            "process_deviation_score": round(float(dev_ph + dev_tds), 4),
            "cross_delay_ms": round(float(abs(rng.normal(2.0, 0.8))), 2),
            "missing_sensor_flag": missing,
            "label": 5,
        })
    return pd.DataFrame(rows)


# [Function] main: handles main
def main():
    """CLI entry point for features/ingest_mqttset.py. Called by: audit/dashboard_server.py, detectors/ml_anomaly.py, detectors/predict_session.py, detectors/process_rules.py."""
    rng = np.random.default_rng(42)
    dfs = []

    base_master = os.path.join(PROC_DIR, "master_dataset.csv")
    # Check: if os.path.exists(base_master)
    if os.path.exists(base_master):
        df_base = pd.read_csv(base_master)
        dfs.append(df_base)
        print(f"Loaded base master_dataset.csv: {len(df_base)} rows")

    for fname, label, tag, max_pkts in PCAP_SOURCES:
        fpath = os.path.join(MQTTSET_PCAP_DIR, fname)
        # Check: if not os.path.exists(fpath)
        if not os.path.exists(fpath):
            print(f"[WARN] Missing {fpath}")
            continue
        df_p = extract_pcap_windows(fpath, label, tag, max_packets=max_pkts, rng=rng)
        print(f"Extracted {fname} -> {len(df_p)} windows (label={label})")
        dfs.append(df_p)

    df_fault = generate_sensor_fault_windows(180, rng=rng)
    print(f"Generated SENSOR_FAULT -> {len(df_fault)} windows (label=5)")
    dfs.append(df_fault)

    merged = pd.concat(dfs, ignore_index=True)
    out_path = os.path.join(PROC_DIR, "master_dataset_v2.csv")
    merged.to_csv(out_path, index=False)
    print(f"\n[SUCCESS] Saved {out_path}: {merged.shape[0]} rows x {merged.shape[1]} cols")
    print("Class Distribution:")
    print(merged["label"].value_counts().sort_index())


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
