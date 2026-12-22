"""
Objective 3 - Phase 3 / Layer 1: Feature Engineering Engine.
Extracts 6 multi-modal feature groups (19 ML features) from aligned 1.0s windows:
1. Network / flow dynamics (5)
2. Protocol distribution ratios (3)
3. Physical process state & rate-of-change (6)
4. Cross-source network-to-telemetry timing relation (1)
5. Data quality and missingness indicators (1)
6. L2 ARP & DNS integrity features (3): arp_pkt_rate, mac_ip_mismatch_count, dns_anomaly_rate
"""

import os
import json
import pandas as pd
import numpy as np

PH_MIN, PH_MAX = 6.5, 8.5
TDS_MIN, TDS_MAX = 100.0, 1200.0


# [Class] FeatureExtractor: defines component state and methods
class FeatureExtractor:
    """Computes the 19 cyber-physical, protocol, and L2 ARP/DNS features per 1s window."""
    # [Function] __init__: handles init  
    def __init__(self, run_id: str, data_dir: str, label: int = 0):
        """Initialize FeatureExtractor state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.run_id = run_id
        self.data_dir = data_dir
        self.proc_dir = os.path.join(data_dir, "processed")
        self.label = int(label)

    # [Function] extract_features: handles extract features
    def extract_features(self) -> pd.DataFrame:
        """Execute FeatureExtractor.extract_features — handles extract features. Called by: run_features.py."""
        windows_file = os.path.join(self.proc_dir, f"aligned_windows_{self.run_id}.csv")
        events_file = os.path.join(self.proc_dir, f"unified_events_{self.run_id}.jsonl")

        # Check: if not os.path.exists(windows_file)
        if not os.path.exists(windows_file):
            raise FileNotFoundError(f"Aligned windows file not found: {windows_file}")
        # Check: if not os.path.exists(events_file)
        if not os.path.exists(events_file):
            raise FileNotFoundError(f"Unified events file not found: {events_file}")

        df_win = pd.read_csv(windows_file)

        with open(events_file, "r", encoding="utf-8") as f:
            all_events = [json.loads(line) for line in f if line.strip()]

        feature_rows = []
        prev_ph = None
        prev_tds = None

        for _, row in df_win.iterrows():
            w_start = row["window_start_utc"]
            w_end = row["window_end_utc"]

            w_events = [e for e in all_events if w_start <= e["timestamp_utc"] < w_end]
            w_telem = [e for e in w_events if e["event_type"] == "telemetry"]
            w_pkts = [e for e in w_events if e["event_type"] == "network_packet"]

            # GROUP 1: Network Flow Dynamics
            duration = max(0.001, w_end - w_start)
            pkt_rate = float(row["packet_count"]) / duration
            byte_rate = float(row["total_bytes"]) / duration
            avg_pkt_size = float(row["avg_packet_size"])

            # Check: if len(w_pkts) > 1
            if len(w_pkts) > 1:
                pkt_times = sorted([p["timestamp_utc"] for p in w_pkts])
                iats = np.diff(pkt_times)
                iat_mean_ms = float(np.mean(iats) * 1000.0)
                iat_std_ms = float(np.std(iats) * 1000.0)
            else:
                iat_mean_ms = 0.0
                iat_std_ms = 0.0

            # GROUP 2: Protocol Distribution Ratios
            total_proto_pkts = max(1, row["mqtt_packets"] + row["http_packets"] + row["coap_packets"])
            pct_mqtt = round(float(row["mqtt_packets"]) / total_proto_pkts, 4)
            pct_http = round(float(row["http_packets"]) / total_proto_pkts, 4)
            pct_coap = round(float(row["coap_packets"]) / total_proto_pkts, 4)

            # GROUP 3: Physical Process & Domain Bounds
            ph_readings = [float(e["payload_or_value"]) for e in w_telem if "ph_sensor" in e["device_id"]]
            tds_readings = [float(e["payload_or_value"]) for e in w_telem if "tds_sensor" in e["device_id"]]

            curr_ph = float(np.mean(ph_readings)) if ph_readings else (prev_ph if prev_ph is not None else 7.35)
            curr_tds = float(np.mean(tds_readings)) if tds_readings else (prev_tds if prev_tds is not None else 420.0)

            ph_delta = round(curr_ph - prev_ph, 4) if prev_ph is not None else 0.0
            tds_delta = round(curr_tds - prev_tds, 2) if prev_tds is not None else 0.0
            prev_ph = curr_ph
            prev_tds = curr_tds

            is_ph_out = (curr_ph < PH_MIN) or (curr_ph > PH_MAX)
            is_tds_out = (curr_tds < TDS_MIN) or (curr_tds > TDS_MAX)
            is_out_of_bounds = 1 if (is_ph_out or is_tds_out) else 0

            dev_ph = max(0.0, PH_MIN - curr_ph, curr_ph - PH_MAX) / (PH_MAX - PH_MIN)
            dev_tds = max(0.0, TDS_MIN - curr_tds, curr_tds - TDS_MAX) / (TDS_MAX - TDS_MIN)
            process_deviation_score = round(float(dev_ph + dev_tds), 4)

            # GROUP 4: Cross-Source Network-to-Physical Timing
            if w_pkts and w_telem:
                telem_times = [t["timestamp_utc"] for t in w_telem]
                pkt_times = [p["timestamp_utc"] for p in w_pkts]
                cross_delay_ms = round(abs(np.mean(pkt_times) - np.mean(telem_times)) * 1000.0, 2)
            else:
                cross_delay_ms = 0.0

            # GROUP 5: Data Quality & Missingness
            missing_sensor_flag = 1 if len(w_telem) == 0 else 0

            # GROUP 6: L2 ARP & DNS Integrity Features
            arp_pkt_rate = round(float(row.get("arp_packets", 0)) / duration, 2)
            mac_ip_mismatch_count = int(row.get("mac_ip_mismatch_count", 0))
            dns_anomaly_rate = round(float(row.get("dns_anomaly_count", 0)) / duration, 2)

            feature_rows.append({
                "window_id": row["window_id"],
                "window_start_utc": row["window_start_utc"],
                # Group 1: Flow
                "pkt_rate": round(pkt_rate, 2),
                "byte_rate": round(byte_rate, 2),
                "avg_pkt_size": round(avg_pkt_size, 2),
                "iat_mean_ms": round(iat_mean_ms, 2),
                "iat_std_ms": round(iat_std_ms, 2),
                # Group 2: Protocol mix
                "pct_mqtt": pct_mqtt,
                "pct_http": pct_http,
                "pct_coap": pct_coap,
                # Group 3: Process & Bounds
                "val_ph": round(curr_ph, 2),
                "val_tds": round(curr_tds, 1),
                "ph_delta": ph_delta,
                "tds_delta": tds_delta,
                "is_out_of_bounds": is_out_of_bounds,
                "process_deviation_score": process_deviation_score,
                # Group 4: Cross-source timing
                "cross_delay_ms": cross_delay_ms,
                # Group 5: Data quality
                "missing_sensor_flag": missing_sensor_flag,
                # Group 6: L2 ARP & DNS integrity
                "arp_pkt_rate": arp_pkt_rate,
                "mac_ip_mismatch_count": mac_ip_mismatch_count,
                "dns_anomaly_rate": dns_anomaly_rate,
                # Ground-truth label
                "label": self.label,
            })

        df_features = pd.DataFrame(feature_rows)
        out_path = os.path.join(self.proc_dir, f"feature_matrix_{self.run_id}.csv")
        df_features.to_csv(out_path, index=False)
        return df_features
