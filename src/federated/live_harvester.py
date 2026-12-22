"""
Automated Live FL Data Harvester.
Extracts validated 16-feature training windows (X, y) from SQLite `security_events`
and `analyst_feedback` so FL clients can train continuously on new deployments
without requiring pre-built static .npz partitions.
"""

import json
import sqlite3
from typing import Optional, Tuple
import numpy as np
from src.config import CONFIG

FEATURE_16_COLS = [
    "pkt_rate", "byte_rate", "avg_pkt_size", "iat_mean_ms", "iat_std_ms",
    "pct_mqtt", "pct_http", "pct_coap",
    "val_ph", "val_tds", "ph_delta", "tds_delta",
    "is_out_of_bounds", "process_deviation_score",
    "cross_delay_ms", "missing_sensor_flag",
]

VERDICT_TO_CLASS = {
    "NORMAL": 0,
    "CRITICAL_FDI": 1,
    "FDI": 1,
    "DOS_FLOOD": 2,
    "DOS": 2,
    "L2_DNS_MITM": 3,
    "MITM": 3,
    "SQLI": 4,
    "PAYLOAD_SIGNATURE_MATCH": 4,
    "BACKDOOR": 5,
    "PORT_SCAN": 6,
    "UNKNOWN_ZERO_DAY": 7,
    "MAINTENANCE_FAULT": 8,
    "SENSOR_FAULT": 8,
}


# [Function] harvest_live_dataset: handles harvest live dataset
def harvest_live_dataset(
    db_path: Optional[str] = None,
    vgw_id: Optional[str] = None,
    max_rows: int = 10000,
    max_per_class: int = 1500,
) -> Tuple[np.ndarray, np.ndarray]:
    """Builds class-balanced (X, y) arrays from live audit windows + analyst feedback."""
    path = db_path or CONFIG.sqlite_path
    with sqlite3.connect(path) as conn:
        conn.row_factory = sqlite3.Row
        fb_map = {}
        try:
            for r in conn.execute("SELECT window_id, analyst_label FROM analyst_feedback ORDER BY id ASC"):
                fb_map[r["window_id"]] = r["analyst_label"]
        except Exception:
            pass

        query = (
            "SELECT window_id, vgw_id, fused_verdict, fused_risk, layer1_json "
            "FROM security_events WHERE layer1_json IS NOT NULL "
        )
        params = []
        # Check: if vgw_id
        if vgw_id:
            query += "AND vgw_id = ? "
            params.append(vgw_id)
        query += "ORDER BY id DESC LIMIT ?"
        params.append(int(max_rows))

        per_class_counts = {}
        X_list, y_list = [], []
        for row in conn.execute(query, params):
            wid = row["window_id"]
            verdict = (row["fused_verdict"] or "NORMAL").upper()
            risk = float(row["fused_risk"] or 0.0)

            # Prioritize analyst-confirmed labels over automated verdicts
            fb = fb_map.get(wid)
            # Check: if fb == 'FALSE_POSITIVE'
            if fb == "FALSE_POSITIVE":
                cls = 0
            # Else-if: if fb == 'CONFIRM_FAULT'
            elif fb == "CONFIRM_FAULT":
                cls = 8
            # Else-if: if verdict in VERDICT_TO_CLASS and (verdict == 'NORMAL' or risk >= 0.7 or fb i...
            elif verdict in VERDICT_TO_CLASS and (verdict == "NORMAL" or risk >= 0.70 or fb in ("CONFIRM_ATTACK", "APPROVE_L2_ACTION")):
                cls = VERDICT_TO_CLASS[verdict]
            else:
                continue

            # Check: if per_class_counts.get(cls, 0) >= max_per_class
            if per_class_counts.get(cls, 0) >= max_per_class:
                continue
            try:
                l1 = json.loads(row["layer1_json"])
                vec = [float(l1.get(c, 0.0)) for c in FEATURE_16_COLS]
            except Exception:
                continue

            X_list.append(vec)
            y_list.append(cls)
            per_class_counts[cls] = per_class_counts.get(cls, 0) + 1

    # Check: if not X_list
    if not X_list:
        return np.zeros((0, len(FEATURE_16_COLS)), dtype=np.float32), np.zeros((0,), dtype=np.int64)
    return np.array(X_list, dtype=np.float32), np.array(y_list, dtype=np.int64)


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    X, y = harvest_live_dataset()
    uniq, cnts = np.unique(y, return_counts=True) if len(y) else ([], [])
    print("Harvested live dataset:", X.shape, dict(zip(uniq.tolist() if len(uniq) else [], cnts.tolist() if len(cnts) else [])))
