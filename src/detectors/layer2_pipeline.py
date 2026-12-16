"""
Layer 2 Unified Pipeline: Virtual Gateways + Engine A (Physics) + Engine B (Protocol/L2 + Multi-Hash) + Engine C (ML).
Consumes Layer 1 19-feature windows (and optional application payload) and emits multi-agent reports for Layer 3.
"""

import os
from typing import Dict, Any, List, Optional
import joblib
import numpy as np
import pandas as pd

from .vgw_router import VirtualGatewayRouter
from .process_rules import ProcessRuleEngine
from .protocol_rules import ProtocolRuleEngine
from .multihash_similarity import ConfidenceAwareMultiHash
from .ml_anomaly import CLASS_NAMES, predict_hybrid

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_MODELS_DIR = os.path.join(PROJECT_ROOT, "data", "models")

BASELINE_16_FEATURES = [
    "pkt_rate", "byte_rate", "avg_pkt_size", "iat_mean_ms", "iat_std_ms",
    "pct_mqtt", "pct_http", "pct_coap",
    "val_ph", "val_tds", "ph_delta", "tds_delta",
    "is_out_of_bounds", "process_deviation_score",
    "cross_delay_ms", "missing_sensor_flag",
]


class Layer2Pipeline:
    """Runs vGW routing plus Engine A (Physics), Engine B (Protocol+MultiHash), and Engine C (Hybrid ML)."""
    def __init__(self, models_dir: str = DEFAULT_MODELS_DIR, use_hgb: bool = True):
        # Virtual gateway router (vGW-1/2/3) and deterministic/ML detection engines
        self.router = VirtualGatewayRouter()
        self.engine_a = ProcessRuleEngine()
        self.engine_b = ProtocolRuleEngine()
        self.multihash = ConfidenceAwareMultiHash(match_threshold=0.55)

        # Load pre-trained StandardScaler, zero-day Isolation Forest, and supervised classifier (HGB/RF)
        self.scaler = joblib.load(os.path.join(models_dir, "scaler.joblib"))
        self.iso_forest = joblib.load(os.path.join(models_dir, "isolation_forest.joblib"))
        clf_name = "hist_gradient_boosting.joblib" if use_hgb else "random_forest.joblib"
        self.clf = joblib.load(os.path.join(models_dir, clf_name))
        self.clf_name = clf_name

    def evaluate_window(
        self,
        row: Dict[str, Any],
        source_id: str = "192.168.0.21",
        protocol: str = "MQTT",
        payload_sample: Optional[str] = None,
    ) -> Dict[str, Any]:
        vgw_id = self.router.assign_vgw(source_id=source_id, protocol=protocol)

        # Engine A: Cyber-physical rules
        res_a = self.engine_a.evaluate_row(row)

        # Engine B: Protocol + L2 ARP/DNS rules + Confidence-Aware Multi-Hash
        res_b = self.engine_b.evaluate_row(row)
        mh_res = self.multihash.evaluate_payload(payload_sample)
        res_b["multihash"] = mh_res
        if mh_res["is_match"]:
            res_b["triggered_rules"].append(f"MULTIHASH_{mh_res['matched_signature']}")
            res_b["is_anomaly"] = True
            res_b["severity"] = round(max(float(res_b["severity"]), float(mh_res["fused_similarity"]) * float(mh_res["hash_confidence"])), 4)
            if res_b["state"] == "NORMAL":
                res_b["state"] = "PAYLOAD_SIGNATURE_MATCH"

        # Engine C: 2-Stage Hybrid ML (IsolationForest + HGB/RF)
        x_vec = np.array([[float(row.get(col, 0.0)) for col in BASELINE_16_FEATURES]], dtype=float)
        x_scaled = self.scaler.transform(x_vec)
        labels = predict_hybrid(x_scaled, self.iso_forest, self.clf, conf_threshold=0.80)
        ml_label = labels[0]
        probs = self.clf.predict_proba(x_scaled)[0]
        max_prob = float(np.max(probs))
        iso_raw = self.iso_forest.predict(x_scaled)[0]
        # Suppress scale-induced volume alerts from Engine C when Engine A & calibrated Engine B confirm NORMAL
        suppressed_by_cal = False
        if (
            "active_node_count" in row
            and res_a["state"] == "NORMAL"
            and res_b["state"] == "NORMAL"
            and ml_label in ("MITM", "DOS", "UNKNOWN_ZERO_DAY")
        ):
            suppressed_by_cal = True
            ml_label = "NORMAL"

        res_c = {
            "label": ml_label,
            "confidence": round(max_prob, 4),
            "iso_outlier": bool(iso_raw == -1),
            "is_anomaly": ml_label != "NORMAL",
            "suppressed_by_calibration": suppressed_by_cal,
            "model": self.clf_name,
        }

        return {
            "window_id": row.get("window_id"),
            "vgw_id": vgw_id,
            "source_id": source_id,
            "engine_a": res_a,
            "engine_b": res_b,
            "engine_c": res_c,
        }

    def evaluate_dataframe(self, df: pd.DataFrame, source_id: str = "192.168.0.21", protocol: str = "MQTT") -> List[Dict[str, Any]]:
        self.engine_a.reset_history()
        return [self.evaluate_window(row, source_id=source_id, protocol=protocol) for row in df.to_dict(orient="records")]
