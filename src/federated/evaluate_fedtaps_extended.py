"""
FedTAPS Extended Evaluation Suite:
  1. 3-Seed Stability (seeds=[42, 7, 99], mean +/- std) across all 5 scenarios
  2. Moderate Non-IID (alpha=0.5) Hyperparameter Sweep (mu_max, topk_ratio, trust_gamma)
  3. Gateway Scalability (K = 3, 10, 20, 50)
  4. Gateway Dropout / Reboot Recovery (client 2 reboots at Round 7)
  5. Rare-Attack Retention (trusted T=0.95) vs. Poisoned Quarantine (T=0.15)
"""

import json
import os
import sys
import time
import numpy as np
import torch
from sklearn.metrics import accuracy_score, f1_score, recall_score

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# Check: if PROJECT_ROOT not in sys.path
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.federated.fl_model import WaterAnomalyMLP
from src.federated.fedtaps import FedTAPSClient, fedtaps_aggregate
from src.federated.benchmark_fedtaps import (
    load_data, split_iid, split_dirichlet, run_method, run_fedsparq_style, set_seed, evaluate
)

OUT_JSON = os.path.join(PROJECT_ROOT, "data", "models", "fedtaps_extended_results.json")


# [Function] run_dropout_test: handles run dropout test
def run_dropout_test(splits, trusts, X_test_t, y_test, input_dim, num_classes, rounds=15, seed=42):
    """Simulates vGW-2 crashing & rebooting at Round 7 (missing R7, resetting residual, rejoining R8)."""
    set_seed(seed)
    model = WaterAnomalyMLP(input_dim, num_classes)
    global_sd = {k: v.detach().clone() for k, v in model.state_dict().items()}
    global_delta_prev = None
    clients = [FedTAPSClient(f"vGW-{i+1}", splits[i][0], splits[i][1], trust_score=trusts[i]) for i in range(len(splits))]
    hist = []
    for r in range(1, rounds + 1):
        updates = []
        for ci, cl in enumerate(clients):
            # Check: if r == 7 and ci == 1
            if r == 7 and ci == 1:
                cl.reset_state()  # Dropped & rebooted mid-training
                continue
            u = cl.local_train(
                model, global_sd, global_delta_prev,
                mu_max=0.08, fixed_mu=None, topk_ratio=0.25,
                trust_gate=0.4, local_epochs=2, batch_size=256, lr=0.005,
                use_fp16=True, use_trust_gated_ef=True,
            )
            updates.append(u)
        global_sd, global_delta_prev = fedtaps_aggregate(global_sd, updates, use_trust=True, trust_gate=0.4, trust_gamma=2.0)
        model.load_state_dict(global_sd)
        acc, f1 = evaluate(model, X_test_t, y_test)
        hist.append({"round": r, "acc": acc, "f1": f1})
    return hist


# [Function] run_rare_attack_test: handles run rare attack test
def run_rare_attack_test(X_train, y_train, X_test_t, y_test, input_dim, num_classes, rare_class=4, trust_vgw3=0.95, poison_vgw3=False, seed=42):
    """Places 90% of `rare_class` exclusively on vGW-3 to test trusted rare-attack retention vs poisoned quarantine."""
    rng = np.random.default_rng(seed)
    rare_idx = np.where(y_train == rare_class)[0]
    other_idx = np.where(y_train != rare_class)[0]
    rng.shuffle(rare_idx)
    rng.shuffle(other_idx)

    # Give 90% of rare_class to vGW-3, 10% split to vGW-1/2; split other classes evenly
    cut_rare = int(0.90 * len(rare_idx))
    o_parts = np.array_split(other_idx, 3)
    r_rem = np.array_split(rare_idx[cut_rare:], 2)
    idx1 = np.concatenate([o_parts[0], r_rem[0]])
    idx2 = np.concatenate([o_parts[1], r_rem[1]])
    idx3 = np.concatenate([o_parts[2], rare_idx[:cut_rare]])
    splits = [(X_train[idx1], y_train[idx1]), (X_train[idx2], y_train[idx2]), (X_train[idx3], y_train[idx3])]
    trusts = [0.98, 0.96, trust_vgw3]

    set_seed(seed)
    model = WaterAnomalyMLP(input_dim, num_classes)
    global_sd = {k: v.detach().clone() for k, v in model.state_dict().items()}
    global_delta_prev = None
    clients = [FedTAPSClient(f"vGW-{i+1}", splits[i][0], splits[i][1], trust_score=trusts[i]) for i in range(3)]

    for r in range(1, 16):
        updates = []
        for ci, cl in enumerate(clients):
            pm = "sign_flip" if (poison_vgw3 and ci == 2) else None
            u = cl.local_train(
                model, global_sd, global_delta_prev,
                mu_max=0.08, fixed_mu=None, topk_ratio=0.25,
                trust_gate=0.4, local_epochs=2, batch_size=256, lr=0.005,
                use_fp16=True, use_trust_gated_ef=True, poison_mode=pm,
            )
            updates.append(u)
        global_sd, global_delta_prev = fedtaps_aggregate(global_sd, updates, use_trust=True, trust_gate=0.4, trust_gamma=2.0)
        model.load_state_dict(global_sd)

    model.eval()
    with torch.no_grad():
        preds = torch.argmax(model(X_test_t), dim=1).numpy()
    acc = float(accuracy_score(y_test, preds))
    f1 = float(f1_score(y_test, preds, average="macro", zero_division=0))
    rare_mask = (y_test == rare_class)
    rare_rec = float(np.mean(preds[rare_mask] == rare_class)) if rare_mask.any() else 0.0
    return {"acc": round(acc, 4), "macro_f1": round(f1, 4), "rare_class_recall": round(rare_rec, 4)}


# [Function] main: handles main
def main():
    """CLI entry point for federated/evaluate_fedtaps_extended.py. Called by: audit/dashboard_server.py, detectors/ml_anomaly.py, detectors/predict_session.py, detectors/process_rules.py."""
    t0 = time.time()
    X_train, X_test, y_train, y_test, input_dim, num_classes = load_data()
    X_test_t = torch.tensor(X_test, dtype=torch.float32)

    # 1. 3-Seed Stability
    seeds = [42, 7, 99]
    scenario_defs = [
        ("IID", lambda s: split_iid(X_train, y_train, 3, s), [1.0, 0.98, 0.96], None, None),
        ("Non-IID (alpha=0.5)", lambda s: split_dirichlet(X_train, y_train, 3, 0.5, s), [1.0, 0.98, 0.95], None, None),
        ("Non-IID Severe (alpha=0.1)", lambda s: split_dirichlet(X_train, y_train, 3, 0.1, s), [1.0, 0.98, 0.95], None, None),
        ("Non-IID + LabelFlip Poison", lambda s: split_dirichlet(X_train, y_train, 3, 0.5, s), [0.95, 0.92, 0.15], 2, "label_flip"),
        ("Non-IID + SignFlip Byzantine", lambda s: split_dirichlet(X_train, y_train, 3, 0.5, s), [0.95, 0.92, 0.15], 2, "sign_flip"),
    ]

    multi_seed = {}
    print("=== [1/5] 3-SEED STABILITY (seeds=42, 7, 99; 15 rounds each) ===")
    for s_name, split_fn, trusts, p_cli, p_mode in scenario_defs:
        per_method = {"FedAvg": [], "FedProx+EF-TopK": [], "FedSparQ-style": [], "FedTAPS (Ours)": []}
        for sd in seeds:
            splits = split_fn(sd)
            fa = run_method("FedAvg", splits, trusts, X_test_t, y_test, input_dim, num_classes,
                            rounds=15, fixed_mu=0.0, topk_ratio=1.0, use_fp16=False,
                            use_trust=False, use_trust_gated_ef=False, poison_client=p_cli, poison_mode=p_mode, seed=sd)
            per_method["FedAvg"].append(fa)
            fp = run_method("FedProx+EF-TopK", splits, trusts, X_test_t, y_test, input_dim, num_classes,
                            rounds=15, fixed_mu=0.05, topk_ratio=0.25, use_fp16=False,
                            use_trust=False, use_trust_gated_ef=False, poison_client=p_cli, poison_mode=p_mode, seed=sd)
            per_method["FedProx+EF-TopK"].append(fp)
            fs = run_fedsparq_style(splits, X_test_t, y_test, input_dim, num_classes,
                                    rounds=15, mu=0.05, beta=0.9, momentum=0.01,
                                    poison_client=p_cli, poison_mode=p_mode, seed=sd)
            per_method["FedSparQ-style"].append(fs)
            ft = run_method("FedTAPS", splits, trusts, X_test_t, y_test, input_dim, num_classes,
                            rounds=15, fixed_mu=None, mu_max=0.08, topk_ratio=0.25, use_fp16=True,
                            use_trust=True, use_trust_gated_ef=True, trust_gate=0.4,
                            poison_client=p_cli, poison_mode=p_mode, seed=sd)
            per_method["FedTAPS (Ours)"].append(ft)

        multi_seed[s_name] = {}
        print(f"Scenario: {s_name}")
        for m_name, runs in per_method.items():
            accs = [r["final_acc"] * 100 for r in runs]
            f1s = [r["final_f1"] for r in runs]
            multi_seed[s_name][m_name] = {
                "acc_mean": round(float(np.mean(accs)), 2),
                "acc_std": round(float(np.std(accs)), 2),
                "f1_mean": round(float(np.mean(f1s)), 4),
                "f1_std": round(float(np.std(f1s)), 4),
            }
            print(f"  {m_name:18s}: Acc={np.mean(accs):5.2f} +/- {np.std(accs):4.2f}% | F1={np.mean(f1s):.4f} +/- {np.std(f1s):.4f}")

    # 2. Moderate Non-IID (alpha=0.5) Tuning Sweep
    print("\n=== [2/5] MODERATE NON-IID (alpha=0.5) TUNING SWEEP ===")
    splits_05 = split_dirichlet(X_train, y_train, 3, 0.5, 42)
    sweep = []
    for mu_m in [0.04, 0.06, 0.08]:
        for tk in [0.25, 0.35]:
            r = run_method("FedTAPS-tune", splits_05, [1.0, 0.98, 0.95], X_test_t, y_test, input_dim, num_classes,
                           rounds=15, fixed_mu=None, mu_max=mu_m, topk_ratio=tk, use_fp16=True,
                           use_trust=True, use_trust_gated_ef=True, trust_gate=0.4, seed=42)
            row = {"mu_max": mu_m, "topk_ratio": tk, "final_acc": round(r["final_acc"] * 100, 2),
                   "final_f1": r["final_f1"], "total_bytes": r["total_bytes"], "compression": r["compression_ratio"]}
            sweep.append(row)
            print(f"  mu_max={mu_m}, topk={tk}: Acc={row['final_acc']}%, F1={row['final_f1']}, Comp={row['compression']}x")

    # 3. Scalability Test (K = 3, 10, 20, 50)
    print("\n=== [3/5] GATEWAY SCALABILITY TEST (K = 3, 10, 20, 50) ===")
    scalability = []
    for K in [3, 10, 20, 50]:
        splits_k = split_dirichlet(X_train, y_train, K, 0.5, 42)
        trusts_k = [0.95] * K
        ts = time.time()
        rk = run_method(f"FedTAPS-K{K}", splits_k, trusts_k, X_test_t, y_test, input_dim, num_classes,
                        rounds=15, fixed_mu=None, mu_max=0.06, topk_ratio=0.25, use_fp16=True,
                        use_trust=True, use_trust_gated_ef=True, trust_gate=0.4, seed=42)
        elapsed = time.time() - ts
        item = {"K": K, "final_acc": round(rk["final_acc"] * 100, 2), "final_f1": rk["final_f1"],
                "total_bytes": rk["total_bytes"], "per_round_sec": round(elapsed / 15.0, 3)}
        scalability.append(item)
        print(f"  K={K:2d} | Acc={item['final_acc']}% | F1={item['final_f1']} | RoundTime={item['per_round_sec']}s | Bytes={item['total_bytes']}")

    # 4. Dropout / Reboot Recovery Test (Round 7 crash & rejoin)
    print("\n=== [4/5] GATEWAY DROPOUT / REBOOT RECOVERY (Round 7) ===")
    drop_hist = run_dropout_test(splits_05, [1.0, 0.98, 0.95], X_test_t, y_test, input_dim, num_classes, rounds=15, seed=42)
    print(f"  R6(pre)={drop_hist[5]['acc']*100:.2f}% -> R7(drop)={drop_hist[6]['acc']*100:.2f}% -> R8(rejoin)={drop_hist[7]['acc']*100:.2f}% -> R15(final)={drop_hist[-1]['acc']*100:.2f}%")

    # 5. Rare-Attack Retention vs. Poisoning Quarantine
    print("\n=== [5/5] RARE-ATTACK RETENTION (T=0.95) VS POISONED (T=0.15) ===")
    rare_trusted = run_rare_attack_test(X_train, y_train, X_test_t, y_test, input_dim, num_classes, rare_class=4, trust_vgw3=0.95, poison_vgw3=False)
    rare_poison = run_rare_attack_test(X_train, y_train, X_test_t, y_test, input_dim, num_classes, rare_class=4, trust_vgw3=0.15, poison_vgw3=True)
    print(f"  Trusted Rare Station  (T=0.95): Acc={rare_trusted['acc']*100:.2f}%, F1={rare_trusted['macro_f1']}, RareClassRecall={rare_trusted['rare_class_recall']*100:.2f}%")
    print(f"  Poisoned Gateway      (T=0.15): Acc={rare_poison['acc']*100:.2f}%, F1={rare_poison['macro_f1']}, RareClassRecall={rare_poison['rare_class_recall']*100:.2f}%")

    out = {
        "multi_seed": multi_seed,
        "sweep_alpha05": sweep,
        "scalability": scalability,
        "dropout_history": drop_hist,
        "rare_attack": {"trusted": rare_trusted, "poisoned": rare_poison},
        "elapsed_sec": round(time.time() - t0, 2),
    }
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2)
    print(f"\nSaved extended evaluation -> {OUT_JSON} ({out['elapsed_sec']}s)")


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
