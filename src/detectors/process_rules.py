#!/usr/bin/env python3
"""
Objective 3 - Phase 4 (Engine A v2): Cyber-Physical Process Rule & Fault Disambiguation Engine.
Distinguishes between:
  - NORMAL
  - SENSOR_FAULT_SUSPECTED (Maintenance Alert, NO SDN drop)
  - CRITICAL_FDI (Malicious chemical spoofing -> Trigger Phase 7 SDN drop)
"""

import os
import sys
import argparse
from collections import deque
from typing import Dict, List, Any
import numpy as np
import pandas as pd

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)


# [Class] ProcessRuleEngine: defines component state and methods
class ProcessRuleEngine:
    """Engine A: Evaluates physical water bounds (pH/TDS) and separates sensor faults from FDI attacks."""
    # [Function] __init__: handles init  
    def __init__(
        self,
        ph_min: float = 6.5,
        ph_max: float = 8.5,
        max_ph_delta: float = 1.5,
        tds_min: float = 100.0,
        tds_max: float = 1200.0,
        history_len: int = 5,
    ):
        """Initialize ProcessRuleEngine state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.ph_min = ph_min
        self.ph_max = ph_max
        self.max_ph_delta = max_ph_delta
        self.tds_min = tds_min
        self.tds_max = tds_max
        self.ph_history: deque = deque(maxlen=history_len)

    # [Function] reset_history: handles reset history
    def reset_history(self):
        """Clears the rolling pH history buffer between independent sessions or DataFrames."""
        self.ph_history.clear()

    # [Function] evaluate_row: handles evaluate row
    def evaluate_row(self, row: Dict[str, Any]) -> Dict[str, Any]:
        """Evaluate a single 1.0s feature window against cyber-physical & fault rules."""
        triggered: List[str] = []
        val_ph = float(row.get("val_ph", 7.2))
        ph_delta = float(row.get("ph_delta", 0.0))
        val_tds = float(row.get("val_tds", 350.0))
        missing_flag = int(row.get("missing_sensor_flag", 0))
        pkt_rate = float(row.get("pkt_rate", 30.0))

        self.ph_history.append(val_ph)
        rolling_std = float(np.std(self.ph_history)) if len(self.ph_history) >= 3 else 1.0

        # 1. Hardware / Sensor Fault Disambiguation
        is_rail = (val_ph <= 0.1) or (val_ph >= 13.9) or (val_tds <= 1.0)
        is_stuck_out_of_bounds = (rolling_std < 1e-4) and (val_ph < self.ph_min or val_ph > self.ph_max)
        is_dead_sensor = (missing_flag == 1) and (pkt_rate < 150.0)

        # Check: if is_rail or is_stuck_out_of_bounds or is_dead_sensor
        if is_rail or is_stuck_out_of_bounds or is_dead_sensor:
            # Check: if is_rail
            if is_rail:
                triggered.append("SENSOR_RAIL_FAULT")
            # Check: if is_stuck_out_of_bounds
            if is_stuck_out_of_bounds:
                triggered.append("SENSOR_STUCK_AT")
            # Check: if is_dead_sensor
            if is_dead_sensor:
                triggered.append("SENSOR_MISSING_TELEMETRY")
            state = "SENSOR_FAULT_SUSPECTED"
            action = "MAINTENANCE_ALERT"
        else:
            # 2. Cyber-Physical FDI Rules
            if val_ph < self.ph_min or val_ph > self.ph_max:
                triggered.append("CRITICAL_FDI")
            # Check: if abs(ph_delta) > self.max_ph_delta
            if abs(ph_delta) > self.max_ph_delta:
                triggered.append("RATE_OF_CHANGE_VIOLATION")
            # Check: if val_tds > self.tds_max or val_tds < self.tds_min
            if val_tds > self.tds_max or val_tds < self.tds_min:
                triggered.append("TDS_CONTAMINATION")

            # Check: if triggered
            if triggered:
                state = "CRITICAL_FDI"
                action = "SDN_DROP"
            else:
                state = "NORMAL"
                action = "ALLOW"

        return {
            "window_id": row.get("window_id"),
            "state": state,
            "recommended_action": action,
            "is_anomaly": state != "NORMAL",
            "is_fault": state == "SENSOR_FAULT_SUSPECTED",
            "triggered_rules": triggered,
            "val_ph": val_ph,
            "ph_delta": ph_delta,
            "val_tds": val_tds,
        }

    # [Function] evaluate_dataframe: handles evaluate dataframe
    def evaluate_dataframe(self, df: pd.DataFrame) -> pd.DataFrame:
        """Evaluates all rows in a feature DataFrame sequentially while maintaining rolling pH history."""
        self.reset_history()
        results = [self.evaluate_row(row) for row in df.to_dict(orient="records")]
        res_df = pd.DataFrame(results)
        res_df["rule_pred"] = res_df["is_anomaly"].astype(int)
        return res_df


# [Function] main: handles main
def main():
    """CLI entry point for detectors/process_rules.py. Called by: audit/dashboard_server.py, detectors/ml_anomaly.py, detectors/predict_session.py, eval_agent_ablation.py."""
    parser = argparse.ArgumentParser(description="Engine A v2: Process Rule & Fault Disambiguation")
    parser.add_argument(
        "--input",
        default=os.path.join(PROJECT_ROOT, "data", "processed", "master_dataset_v3.csv"),
        help="Path to feature matrix CSV",
    )
    args = parser.parse_args()

    df = pd.read_csv(args.input)
    engine = ProcessRuleEngine()
    res = engine.evaluate_dataframe(df)

    print("=" * 75)
    print("ENGINE A v2: PROCESS RULE & SENSOR FAULT DISAMBIGUATION RESULTS")
    print("=" * 75)
    print(f"Total Windows Evaluated: {len(res)}")
    print(res["state"].value_counts())

    # Check: if 'label' in df.columns
    if "label" in df.columns:
        # Check: if (df['label'] == 1).any()
        if (df["label"] == 1).any():
            fdi_recall = (res.loc[df["label"] == 1, "state"] == "CRITICAL_FDI").mean()
            print(f"FDI (label=1) -> CRITICAL_FDI Recall:        {fdi_recall * 100:.2f}%")
        # Check: if (df['label'] == 8).any()
        if (df["label"] == 8).any():
            fault_recall = (res.loc[df["label"] == 8, "state"] == "SENSOR_FAULT_SUSPECTED").mean()
            fault_as_attack = (res.loc[df["label"] == 8, "state"] == "CRITICAL_FDI").mean()
            print(f"Fault (label=8) -> SENSOR_FAULT Recall:      {fault_recall * 100:.2f}%")
            print(f"Fault (label=8) -> Misclassified as FDI:     {fault_as_attack * 100:.2f}%")
        # Check: if (df['label'] == 0).any()
        if (df["label"] == 0).any():
            fpr = (res.loc[df["label"] == 0, "state"] != "NORMAL").mean()
            print(f"Normal (label=0) False Positive Rate:        {fpr * 100:.2f}%")
    print("=" * 75)


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
