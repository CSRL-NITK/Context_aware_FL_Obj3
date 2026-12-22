"""
Full Multi-Agent Architecture Leave-One-Agent-Out Ablation Study:
  Tests the real Objective 3 pipeline (Engine A Physical, Engine B Network+MultiHash,
  Engine C Hybrid ML, Layer 3 AlertFusionEngine, Layer 4 DecisionEngine) under:
    1. Full System (All Agents ON)
    2. Without Physical Agent (Engine A OFF)
    3. Without Network Agent (Engine B OFF)
    4. Without Application & ML Agent (Engine C OFF)
    5. Without Layer 3 Consensus/Fault-Disambiguation Fusion (raw max single-engine risk)
"""

import json
import os
import sys
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
from sklearn.model_selection import train_test_split

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
# Check: if PROJECT_ROOT not in sys.path
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.detectors.layer2_pipeline import Layer2Pipeline, BASELINE_16_FEATURES
from src.controller.fusion import AlertFusionEngine

DATASET_PATH = os.path.join(PROJECT_ROOT, "data", "processed", "master_dataset_v5.csv")
MODELS_DIR = os.path.join(PROJECT_ROOT, "data", "models")
OUT_JSON = os.path.join(MODELS_DIR, "agent_ablation_results.json")

# Ground-truth binary / 3-way mapping:
#   label == 0 -> NORMAL (0)
#   label == 6 -> SENSOR_FAULT (2)
#   other labels -> CYBER_ATTACK (1)
def true_category(lbl: int) -> str:
    """Execute true_category (lbl) — handles true category. Internal helper / entry point."""
    # Check: if lbl == 0
    if lbl == 0:
        return "NORMAL"
    # Check: if lbl == 6
    if lbl == 6:
        return "FAULT"
    return "ATTACK"


# [Function] build_eval_set: handles build eval set
def build_eval_set(sample_n: int = 2200, seed: int = 42):
    """Execute build_eval_set (sample_n, seed) — handles build eval set. Internal helper / entry point."""
    df = pd.read_csv(DATASET_PATH)
    _, df_test = train_test_split(df, test_size=0.25, random_state=42, stratify=df["label"])
    # Stratified sample from test split
    _, df_sub = train_test_split(df_test, test_size=min(sample_n, len(df_test)), random_state=seed, stratify=df_test["label"])
    rows = df_sub.to_dict(orient="records")
    records = []
    for r in rows:
        lbl = int(r["label"])
        r["arp_spoof_count"] = 0
        r["dns_anomaly_score"] = 0.0
        records.append({"row": r, "payload": None, "true_cat": true_category(lbl), "kind": "dataset"})

    # Add 60 targeted cross-layer probes (20 L2 MITM, 20 Payload Backdoor, 20 Physical Sensor Fault)
    base_norm = dict(df[df["label"] == 0].iloc[0].to_dict())
    base_norm["arp_spoof_count"] = 0
    base_norm["dns_anomaly_score"] = 0.0

    for _ in range(20):
        r = dict(base_norm)
        r["arp_spoof_count"] = 5
        r["dns_anomaly_score"] = 0.85
        records.append({"row": r, "payload": None, "true_cat": "ATTACK", "kind": "l2_mitm"})

    for _ in range(20):
        r = dict(base_norm)
        records.append({"row": r, "payload": "cmd=exec('/bin/sh'); payload_backdoor_shell_9912", "true_cat": "ATTACK", "kind": "payload_backdoor"})

    for _ in range(20):
        r = dict(base_norm)
        r["missing_sensor_flag"] = 1
        r["val_ph"] = 0.0
        r["is_out_of_bounds"] = 1
        records.append({"row": r, "payload": None, "true_cat": "FAULT", "kind": "phys_fault"})

    return records


# [Function] run_ablation_config: handles run ablation config
def run_ablation_config(pipe: Layer2Pipeline, records, *, use_a=True, use_b=True, use_c=True, use_l3=True):
    """Execute run_ablation_config (pipe, records) — handles run ablation config. Internal helper / entry point."""
    pipe.engine_a.reset_history()
    fusion = AlertFusionEngine()
    y_true_bin = []  # 1 = threat/fault anomaly, 0 = normal (or 3-class macro)
    y_pred_bin = []
    y_true_3 = []
    y_pred_3 = []
    fault_total = 0
    fault_correct = 0

    t_start = time.perf_counter()
    for item in records:
        res = pipe.evaluate_window(item["row"], source_id="192.168.0.30", protocol="MQTT", payload_sample=item["payload"])
        # Check: if not use_a
        if not use_a:
            res["engine_a"] = {"state": "NORMAL", "is_anomaly": False, "is_fault": False, "triggered_rules": []}
        # Check: if not use_b
        if not use_b:
            res["engine_b"] = {"state": "NORMAL", "is_anomaly": False, "severity": 0.0, "triggered_rules": [], "multihash": {"is_match": False}}
        # Check: if not use_c
        if not use_c:
            res["engine_c"] = {"label": "NORMAL", "confidence": 0.0, "iso_outlier": False, "is_anomaly": False, "model": "disabled"}

        # Check: if use_l3
        if use_l3:
            fused = fusion.fuse(res)
            verdict = fused["fused_verdict"]
            # Check: if verdict == 'MAINTENANCE_FAULT'
            if verdict == "MAINTENANCE_FAULT":
                pred_3 = "FAULT"
            # Else-if: if verdict in ('NORMAL', 'SUSPICIOUS_LOW_CONF')
            elif verdict in ("NORMAL", "SUSPICIOUS_LOW_CONF"):
                pred_3 = "NORMAL"
            else:
                pred_3 = "ATTACK"
        else:
            # Without Layer 3 Fusion: raw single-engine OR trigger (no fault-vs-cyber disambiguation)
            ea, eb, ec = res["engine_a"], res["engine_b"], res["engine_c"]
            # Check: if ea.get('is_anomaly') or ea.get('is_fault') or eb.get('is_anomaly') or ec.ge...
            if ea.get("is_anomaly") or ea.get("is_fault") or eb.get("is_anomaly") or ec.get("is_anomaly"):
                pred_3 = "ATTACK"
            else:
                pred_3 = "NORMAL"

        tc = item["true_cat"]
        y_true_3.append(tc)
        y_pred_3.append(pred_3)
        y_true_bin.append(1 if tc == "ATTACK" else 0)
        y_pred_bin.append(1 if pred_3 == "ATTACK" else 0)
        # Check: if tc == 'FAULT'
        if tc == "FAULT":
            fault_total += 1
            # Check: if pred_3 == 'FAULT'
            if pred_3 == "FAULT":
                fault_correct += 1

    elapsed_ms = (time.perf_counter() - t_start) * 1000.0
    n = len(records)
    acc_3 = float(accuracy_score(y_true_3, y_pred_3))
    macro_f1_3 = float(f1_score(y_true_3, y_pred_3, average="macro", zero_division=0))
    atk_prec = float(precision_score(y_true_bin, y_pred_bin, zero_division=0))
    atk_rec = float(recall_score(y_true_bin, y_pred_bin, zero_division=0))
    atk_f1 = float(f1_score(y_true_bin, y_pred_bin, zero_division=0))

    # FPR = non-attack windows (NORMAL + FAULT) falsely flagged as ATTACK
    non_atk = [i for i, yt in enumerate(y_true_bin) if yt == 0]
    fpr = float(sum(1 for i in non_atk if y_pred_bin[i] == 1) / max(1, len(non_atk)))
    fault_disamb = float(fault_correct / max(1, fault_total))

    return {
        "accuracy_3class": round(acc_3 * 100, 2),
        "macro_f1_3class": round(macro_f1_3, 4),
        "attack_precision": round(atk_prec * 100, 2),
        "attack_recall": round(atk_rec * 100, 2),
        "attack_f1": round(atk_f1, 4),
        "false_positive_rate": round(fpr * 100, 2),
        "fault_disambig_acc": round(fault_disamb * 100, 2),
        "latency_ms_per_win": round(elapsed_ms / n, 3),
    }


# [Function] main: handles main
def main():
    """CLI entry point for eval_agent_ablation.py. Called by: audit/dashboard_server.py, detectors/ml_anomaly.py, detectors/predict_session.py, detectors/process_rules.py."""
    pipe = Layer2Pipeline(models_dir=MODELS_DIR, use_hgb=True)
    records = build_eval_set(sample_n=2200, seed=42)
    print(f"Loaded {len(records)} evaluation windows (stratified test + cross-layer probes)")

    configs = [
        ("Full System (All Agents ON)", dict(use_a=True, use_b=True, use_c=True, use_l3=True)),
        ("Without Physical Agent (Engine A OFF)", dict(use_a=False, use_b=True, use_c=True, use_l3=True)),
        ("Without Network Agent (Engine B OFF)", dict(use_a=True, use_b=False, use_c=True, use_l3=True)),
        ("Without App/ML Agent (Engine C OFF)", dict(use_a=True, use_b=True, use_c=False, use_l3=True)),
        ("Without Layer 3 Fusion/Disambig", dict(use_a=True, use_b=True, use_c=True, use_l3=False)),
    ]

    results = {}
    for label, kw in configs:
        res = run_ablation_config(pipe, records, **kw)
        results[label] = res
        print(
            f"  {label:38s} | Acc={res['accuracy_3class']:5.2f}% | 3-F1={res['macro_f1_3class']:.4f} | "
            f"AtkRec={res['attack_recall']:5.2f}% | FPR={res['false_positive_rate']:5.2f}% | "
            f"FaultDisamb={res['fault_disambig_acc']:5.2f}% | {res['latency_ms_per_win']} ms/win"
        )

    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump({"num_windows": len(records), "configs": results}, f, indent=2)
    print("Saved agent ablation ->", OUT_JSON)


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
