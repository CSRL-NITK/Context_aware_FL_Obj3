#!/usr/bin/env python3
"""
Extracts 1.0-second cross-layer feature windows from Edge-IIoTset PCAPs
and merges them with master_dataset_v2.csv into data/processed/master_dataset_v3.csv.

Unified 9-Class Taxonomy (0..8):
  0: NORMAL
  1: FDI (Cyber-Physical Spoofing)
  2: DOS_FLOOD (MQTT/TCP/HTTP/UDP/ICMP/SlowITe DoS/DDoS)
  3: MALFORMED_INJECTION (Malformed MQTT + SQLi + XSS + Uploading)
  4: BRUTEFORCE (MQTT Brute-Force + Password Attacks)
  5: RECON_SCAN (Port Scan + OS Fingerprinting + Vuln Scanner)
  6: MITM (ARP Spoofing + DNS MITM)
  7: MALWARE_BACKDOOR (Backdoor + Ransomware)
  8: SENSOR_FAULT (Hardware / Calibration Fault)
"""

import os
import sys
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.features.ingest_mqttset import extract_pcap_windows

EDGE_ROOT = os.path.join(PROJECT_ROOT, "datasets", "edge_iiotset", "Edge-IIoTset dataset")
PROC_DIR = os.path.join(PROJECT_ROOT, "data", "processed")

EDGE_PCAPS = [
    ("Normal traffic/phValue/phValue.pcap", 0, "EDGE_PH_NORM", 80000),
    ("Normal traffic/Water_Level/Water_Level.pcap", 0, "EDGE_WL_NORM", 80000),
    ("Normal traffic/Modbus/Modbus.pcap", 0, "EDGE_MODBUS_NORM", 80000),
    ("Attack traffic/DDoS TCP SYN Flood Attacks.pcap", 2, "EDGE_DDOS_SYN", 100000),
    ("Attack traffic/DDoS HTTP Flood Attacks.pcap", 2, "EDGE_DDOS_HTTP", 100000),
    ("Attack traffic/DDoS UDP Flood Attacks.pcap", 2, "EDGE_DDOS_UDP", 100000),
    ("Attack traffic/DDoS ICMP Flood Attacks.pcap", 2, "EDGE_DDOS_ICMP", 100000),
    ("Attack traffic/SQL injection attack.pcap", 3, "EDGE_SQLI", None),
    ("Attack traffic/XSS attacks.pcap", 3, "EDGE_XSS", None),
    ("Attack traffic/Uploading attack.pcap", 3, "EDGE_UPLOAD", None),
    ("Attack traffic/Password attacks.pcap", 4, "EDGE_PASSWORD", 100000),
    ("Attack traffic/Port Scanning attack.pcap", 5, "EDGE_PORTSCAN", None),
    ("Attack traffic/OS Fingerprinting attack.pcap", 5, "EDGE_OSFP", None),
    ("Attack traffic/Vulnerability scanner attack.pcap", 5, "EDGE_VULNSCAN", 100000),
    ("Attack traffic/MITM (ARP spoofing + DNS) Attack.pcap", 6, "EDGE_MITM", None),
    ("Attack traffic/Backdoor_attack.pcap", 7, "EDGE_BACKDOOR", None),
    ("Attack traffic/Ransomware attack.pcap", 7, "EDGE_RANSOMWARE", None),
]


# [Function] main: handles main
def main():
    """Ingests Edge-IIoTset SQLi/Backdoor/PortScan flows into the unified feature schema."""
    rng = np.random.default_rng(123)
    v2_path = os.path.join(PROC_DIR, "master_dataset_v2.csv")
    df_v2 = pd.read_csv(v2_path)
    # Remap SENSOR_FAULT in v2 from 5 -> 8
    df_v2.loc[df_v2["label"] == 5, "label"] = 8
    print(f"Loaded master_dataset_v2.csv: {len(df_v2)} rows")

    dfs = [df_v2]
    for rel_path, label, tag, max_pkts in EDGE_PCAPS:
        fpath = os.path.join(EDGE_ROOT, rel_path)
        # Check: if not os.path.exists(fpath)
        if not os.path.exists(fpath):
            print(f"[WARN] Missing {fpath}")
            continue
        df_p = extract_pcap_windows(fpath, label, tag, max_packets=max_pkts, rng=rng)
        print(f"Extracted {os.path.basename(fpath)} -> {len(df_p)} windows (label={label})")
        dfs.append(df_p)

    merged = pd.concat(dfs, ignore_index=True)
    out_path = os.path.join(PROC_DIR, "master_dataset_v3.csv")
    merged.to_csv(out_path, index=False)
    print(f"\n[SUCCESS] Saved {out_path}: {merged.shape[0]} rows x {merged.shape[1]} cols")
    print("Class Distribution:")
    print(merged["label"].value_counts().sort_index())


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
