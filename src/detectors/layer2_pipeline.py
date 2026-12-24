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
    # Physical telemetry slots (ch1, ch2, ch1_delta, ch2_delta); water uses pH/TDS directly
    "val_ph", "val_tds", "ph_delta", "tds_delta",
    "is_out_of_bounds", "process_deviation_score",
    "cross_delay_ms", "missing_sensor_flag",
]

# Maps non-water IoT/CPS domains into the 4 normalized physical telemetry slots
# (ch1 -> val_ph slot [center ~7.0], ch2 -> val_tds slot [center ~350.0])
DOMAIN_CHANNEL_MAP = {
    "water": {"ch1": ("val_ph", 7.0, 1.0), "ch2": ("val_tds", 350.0, 150.0), "d1": "ph_delta", "d2": "tds_delta"},
    "hydroponics": {"ch1": ("ph", 6.2, 0.8), "ch2": ("ec", 1.8, 0.6), "d1": "ph_delta", "d2": "ec_delta"},
    "iaq": {"ch1": ("co2", 600.0, 250.0), "ch2": ("pm25", 15.0, 15.0), "d1": "co2_delta", "d2": "pm25_delta"},
    "oaq": {"ch1": ("pm25", 25.0, 25.0), "ch2": ("voc", 150.0, 100.0), "d1": "pm25_delta", "d2": "voc_delta"},
}


# [Function] map_domain_features: handles map domain features
def map_domain_features(row: Dict[str, Any], domain: str = "water") -> Dict[str, Any]:
    """Maps domain-specific sensor channels into the 4 physical slots without altering water rows."""
    dom = (domain or "water").lower()
    # Check: if dom == 'water' or ('val_ph' in row and 'val_tds' in row)
    if dom == "water" or ("val_ph" in row and "val_tds" in row):
        return row
    spec = DOMAIN_CHANNEL_MAP.get(dom)
    # Check: if not spec
    if not spec:
        return row
    mapped = dict(row)
    c1_k, c1_mu, c1_sd = spec["ch1"]
    c2_k, c2_mu, c2_sd = spec["ch2"]
    # Check: if c1_k in row
    if c1_k in row:
        z1 = (float(row[c1_k]) - c1_mu) / max(1e-6, c1_sd)
        mapped["val_ph"] = 7.0 + z1
        mapped["ph_delta"] = float(row.get(spec["d1"], 0.0)) / max(1e-6, c1_sd)
    # Check: if c2_k in row
    if c2_k in row:
        z2 = (float(row[c2_k]) - c2_mu) / max(1e-6, c2_sd)
        mapped["val_tds"] = 350.0 + z2 * 150.0
        mapped["tds_delta"] = float(row.get(spec["d2"], 0.0)) / max(1e-6, c2_sd) * 150.0
    return mapped


# [Class] Layer2Pipeline: defines component state and methods
class Layer2Pipeline:
    """Layer2Pipeline component in detectors/layer2_pipeline.py. Called by: eval_agent_ablation.py, pipeline_runner.py."""
    # [Function] __init__: handles init  
    def __init__(self, models_dir: str = DEFAULT_MODELS_DIR, use_hgb: bool = True):
        """Initialize Layer2Pipeline state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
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
        self.models_dir = models_dir
        self.fl_model = None
        self.fl_model_path = None
        self._fl_mtime = 0.0
        self._load_or_reload_fl_model()

    # [Function] _load_or_reload_fl_model: handles load or reload fl model
    def _load_or_reload_fl_model(self):
        """Hot-reload the latest FedTAPS / FL global MLP checkpoint if present or updated on disk. Called by: Layer2Pipeline.__init__, Layer2Pipeline.evaluate_window."""
        import torch
        from src.federated.fl_model import CPSAnomalyMLP

        candidates = [
            "federated_global_mlp_fedtaps.pt",
            "federated_global_mlp_fedprox_topk.pt",
            "federated_global_mlp.pt",
        ]
        chosen = None
        for cname in candidates:
            cp = os.path.join(self.models_dir, cname)
            # Check: if os.path.exists(cp)
            if os.path.exists(cp):
                chosen = cp
                break
        # Check: if not chosen
        if not chosen:
            return
        mtime = os.path.getmtime(chosen)
        # Check: if self.fl_model is not None and chosen == self.fl_model_path and (mtime <= se...
        if self.fl_model is not None and chosen == self.fl_model_path and mtime <= self._fl_mtime:
            return
        sd = torch.load(chosen, map_location="cpu", weights_only=True)
        out_dim = int(sd["net.4.weight"].shape[0]) if "net.4.weight" in sd else len(CLASS_NAMES)
        in_dim = int(sd["net.0.weight"].shape[1]) if "net.0.weight" in sd else len(BASELINE_16_FEATURES)
        m = CPSAnomalyMLP(input_dim=in_dim, num_classes=out_dim)
        m.load_state_dict(sd)
        m.eval()
        self.fl_model = m
        self.fl_model_path = chosen
        self._fl_mtime = mtime

    # [Function] evaluate_window: handles evaluate window
    def evaluate_window(
        self,
        row: Dict[str, Any],
        source_id: str = "192.168.0.21",
        protocol: str = "MQTT",
        payload_sample: Optional[str] = None,
        domain: str = "water",
    ) -> Dict[str, Any]:
        """Execute Layer2Pipeline.evaluate_window (row, source_id, protocol, payload_sample, domain) — handles evaluate window. Called by: eval_agent_ablation.py, pipeline_runner.py."""
        row = map_domain_features(row, domain=domain)
        vgw_id = self.router.assign_vgw(source_id=source_id, protocol=protocol)

        # Engine A: Cyber-physical rules
        res_a = self.engine_a.evaluate_row(row)

        # Engine B: Protocol + L2 ARP/DNS rules + Confidence-Aware Multi-Hash
        res_b = self.engine_b.evaluate_row(row)
        mh_res = self.multihash.evaluate_payload(payload_sample)
        res_b["multihash"] = mh_res
        # Check: if mh_res['is_match']
        if mh_res["is_match"]:
            res_b["triggered_rules"].append(f"MULTIHASH_{mh_res['matched_signature']}")
            res_b["is_anomaly"] = True
            res_b["severity"] = round(max(float(res_b["severity"]), float(mh_res["fused_similarity"]) * float(mh_res["hash_confidence"])), 4)
            # Check: if res_b['state'] == 'NORMAL'
            if res_b["state"] == "NORMAL":
                res_b["state"] = "PAYLOAD_SIGNATURE_MATCH"

        # Engine C: 2-Stage Hybrid ML (IsolationForest + HGB/RF + hot-reloaded FedTAPS FL_MLP)
        self._load_or_reload_fl_model()
        x_vec = np.array([[float(row.get(col, 0.0)) for col in BASELINE_16_FEATURES]], dtype=float)
        x_scaled = self.scaler.transform(x_vec)
        probs = self.clf.predict_proba(x_scaled)[0]
        model_label = self.clf_name
        # Check: if self.fl_model is not None
        if self.fl_model is not None:
            import torch
            with torch.no_grad():
                fl_logits = self.fl_model(torch.tensor(x_scaled, dtype=torch.float32))
                fl_probs = torch.softmax(fl_logits, dim=1).numpy()[0]
            # Check: if len(fl_probs) == len(probs)
            if len(fl_probs) == len(probs):
                probs = 0.70 * probs + 0.30 * fl_probs
                idx_best = int(np.argmax(probs))
                # Check: if ml_label != 'UNKNOWN_ZERO_DAY' and idx_best < len(CLASS_NAMES)
                if ml_label != "UNKNOWN_ZERO_DAY" and idx_best < len(CLASS_NAMES):
                    ml_label = CLASS_NAMES[idx_best]
            model_label = f"{self.clf_name}+FL_MLP"
        max_prob = float(np.max(probs))
        top_idx = int(np.argmax(probs))
        iso_raw = self.iso_forest.predict(x_scaled)[0]
        if max_prob >= 0.80:
            ml_label = CLASS_NAMES.get(top_idx, f"CLASS_{top_idx}")
        elif iso_raw == -1:
            ml_label = "UNKNOWN_ZERO_DAY"
        elif top_idx != 0:
            ml_label = "SUSPICIOUS_LOW_CONF"
        else:
            ml_label = "NORMAL"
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
            "fl_model_active": self.fl_model is not None,
            "model": model_label,
        }

        return {
            "window_id": row.get("window_id"),
            "vgw_id": vgw_id,
            "source_id": source_id,
            "engine_a": res_a,
            "engine_b": res_b,
            "engine_c": res_c,
        }

    # [Function] evaluate_dataframe: handles evaluate dataframe
    def evaluate_dataframe(self, df: pd.DataFrame, source_id: str = "192.168.0.21", protocol: str = "MQTT") -> List[Dict[str, Any]]:
        """Execute Layer2Pipeline.evaluate_dataframe (df, source_id, protocol) — handles evaluate dataframe. Called by: detectors/predict_session.py, detectors/process_rules.py."""
        self.engine_a.reset_history()
        return [self.evaluate_window(row, source_id=source_id, protocol=protocol) for row in df.to_dict(orient="records")]
