"""
Controlled 15-round benchmark comparing:
  - FedAvg (baseline, dense float32)
  - FedProx + EF-TopK (current Objective 3 model, fixed mu=0.05, TopK 25%)
  - FedSparQ-style (fixed mu=0.05, EMA threshold + fp16 + EF + unweighted + momentum)
  - FedTAPS (ours: per-client adaptive mu + external Layer-3 trust + trust-gated EF-TopK+fp16)
  - Ablations of FedTAPS (no adaptive mu, no trust weighting, no trust-gated EF)

Scenarios (K=3 gateways, 15 rounds each, seed=42):
  1. IID
  2. Non-IID (Dirichlet alpha=0.5)
  3. Non-IID Severe (Dirichlet alpha=0.1)
  4. Non-IID (alpha=0.5) + Label-Flip Poisoning (1 compromised gateway, T=0.15)
  5. Non-IID (alpha=0.5) + Sign-Flip Byzantine Attack (1 compromised gateway, T=0.15)
"""

import json
import os
import sys
import time
from typing import Dict, List, Tuple, Optional

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# Check: if PROJECT_ROOT not in sys.path
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.federated.fl_model import WaterAnomalyMLP
from src.federated.fedtaps import FedTAPSClient, fedtaps_aggregate

NON_FEATURE_COLS = {"window_id", "window_start_utc", "label"}
DATASET_PATH = os.path.join(PROJECT_ROOT, "data", "processed", "master_dataset_v5.csv")
MODELS_DIR = os.path.join(PROJECT_ROOT, "data", "models")
OUT_JSON = os.path.join(MODELS_DIR, "fedtaps_benchmark_results.json")


# [Function] set_seed: handles set seed
def set_seed(seed: int = 42):
    """Execute set_seed (seed) — handles set seed. Called by: federated/evaluate_fedtaps_extended.py."""
    np.random.seed(seed)
    torch.manual_seed(seed)


# [Function] load_data: handles load data
def load_data():
    """Execute load_data — handles load data. Called by: federated/evaluate_fedtaps_extended.py."""
    df = pd.read_csv(DATASET_PATH)
    feature_cols = [c for c in df.columns if c not in NON_FEATURE_COLS and pd.api.types.is_numeric_dtype(df[c])]
    X = df[feature_cols].fillna(0.0).values
    y = df["label"].astype(int).values
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)
    scaler = joblib.load(os.path.join(MODELS_DIR, "scaler.joblib"))
    X_train = scaler.transform(X_train).astype(np.float32)
    X_test = scaler.transform(X_test).astype(np.float32)
    return X_train, X_test, y_train, y_test, len(feature_cols), int(y.max() + 1)


# [Function] split_iid: handles split iid
def split_iid(X, y, k=3, seed=42):
    """Execute split_iid (X, y, k, seed) — handles split iid. Called by: federated/evaluate_fedtaps_extended.py."""
    rng = np.random.default_rng(seed)
    idx = rng.permutation(len(y))
    parts = np.array_split(idx, k)
    return [(X[p], y[p]) for p in parts]


# [Function] split_dirichlet: handles split dirichlet
def split_dirichlet(X, y, k=3, alpha=0.5, seed=42):
    """Execute split_dirichlet (X, y, k, alpha, seed) — handles split dirichlet. Called by: federated/evaluate_fedtaps_extended.py."""
    rng = np.random.default_rng(seed)
    client_idxs = [[] for _ in range(k)]
    classes = np.unique(y)
    for c in classes:
        c_idx = np.where(y == c)[0]
        rng.shuffle(c_idx)
        props = rng.dirichlet([alpha] * k)
        counts = (props * len(c_idx)).astype(int)
        # Ensure all assigned
        diff = len(c_idx) - counts.sum()
        for i in range(diff):
            counts[i % k] += 1
        start = 0
        for i in range(k):
            end = start + counts[i]
            client_idxs[i].extend(c_idx[start:end].tolist())
            start = end
    # Guarantee no empty client
    for i in range(k):
        # Check: if len(client_idxs[i]) < 16
        if len(client_idxs[i]) < 16:
            donor = int(np.argmax([len(c) for c in client_idxs]))
            move = client_idxs[donor][:32]
            client_idxs[donor] = client_idxs[donor][32:]
            client_idxs[i].extend(move)
    return [(X[np.array(ci)], y[np.array(ci)]) for ci in client_idxs]


# [Function] evaluate: handles evaluate
def evaluate(model, X_test_t, y_test):
    """Execute evaluate (model, X_test_t, y_test) — handles evaluate. Called by: controller/decision_engine.py, federated/evaluate_fedtaps_extended.py."""
    model.eval()
    with torch.no_grad():
        preds = torch.argmax(model(X_test_t), dim=1).numpy()
    acc = float(accuracy_score(y_test, preds))
    f1 = float(f1_score(y_test, preds, average="macro", zero_division=0))
    return round(acc, 4), round(f1, 4)


# [Function] run_fedsparq_style: handles run fedsparq style
def run_fedsparq_style(
    splits, X_test_t, y_test, input_dim, num_classes,
    rounds=15, mu=0.05, beta=0.9, momentum=0.01,
    poison_client: Optional[int] = None, poison_mode: Optional[str] = None, seed=42,
):
    """ faithful lightweight FedSparQ-style baseline (EMA threshold + fp16 + unweighted avg + momentum). """
    set_seed(seed)
    model = WaterAnomalyMLP(input_dim, num_classes)
    global_sd = {k: v.detach().clone() for k, v in model.state_dict().items()}
    v_buf = {k: torch.zeros_like(v) for k, v in global_sd.items()}
    k_clients = len(splits)
    residuals = [None] * k_clients
    taus = [{} for _ in range(k_clients)]
    total_bytes = 0
    total_dense = 0
    hist = []
    rng = np.random.default_rng(seed + 100)

    for r in range(1, rounds + 1):
        recon_deltas = []
        for ci, (Xc, yc) in enumerate(splits):
            c_model = WaterAnomalyMLP(input_dim, num_classes)
            c_model.load_state_dict({k: v.detach().clone() for k, v in global_sd.items()})
            frozen = {k: v.detach().clone() for k, v in c_model.named_parameters()}
            y_loc = yc
            pm = poison_mode if (poison_client == ci) else None
            # Check: if pm == 'label_flip'
            if pm == "label_flip":
                y_loc = (num_classes - 1 - yc) % num_classes
            X_ct = torch.tensor(Xc, dtype=torch.float32)
            y_ct = torch.tensor(y_loc, dtype=torch.long)
            n_loc = len(y_loc)
            opt = torch.optim.Adam(c_model.parameters(), lr=0.005)
            crit = torch.nn.CrossEntropyLoss()
            c_model.train()
            for _ in range(2):
                perm = torch.randperm(n_loc)
                for s in range(0, n_loc, 256):
                    b = perm[s:s + 256]
                    opt.zero_grad()
                    loss = crit(c_model(X_ct[b]), y_ct[b])
                    # Check: if mu > 0
                    if mu > 0:
                        prox = sum(torch.sum((p - frozen[n]) ** 2) for n, p in c_model.named_parameters())
                        loss = loss + 0.5 * mu * prox
                    loss.backward()
                    opt.step()

            recon = {}
            new_res = {}
            for k, v in c_model.state_dict().items():
                d = (v.detach().float() - global_sd[k].detach().float())
                # Check: if pm == 'sign_flip'
                if pm == "sign_flip":
                    d = -4.0 * d
                total_dense += d.numel() * 4
                comp = d if (residuals[ci] is None) else (d + residuals[ci][k])
                s_bar = float(torch.mean(torch.abs(comp)).item())
                prev_tau = taus[ci].get(k, s_bar)
                tau = beta * prev_tau + (1.0 - beta) * s_bar
                taus[ci][k] = tau
                mask = torch.abs(comp) >= tau
                kept_idx = torch.where(mask.reshape(-1))[0]
                # Check: if kept_idx.numel() == 0
                if kept_idx.numel() == 0:
                    kept_idx = torch.argmax(torch.abs(comp.reshape(-1))).reshape(1)
                vals_fp16 = comp.reshape(-1)[kept_idx].cpu().numpy().astype(np.float16)
                # 4B index + 2B fp16 value per kept entry (per FedSparQ Section IV-C)
                total_bytes += int(kept_idx.numel() * 6)
                rec_flat = torch.zeros(comp.numel(), dtype=torch.float32)
                rec_flat[kept_idx] = torch.from_numpy(vals_fp16.astype(np.float32))
                rec_t = rec_flat.reshape(comp.shape)
                recon[k] = rec_t
                new_res[k] = (comp - rec_t).detach().clone()
            residuals[ci] = new_res
            recon_deltas.append(recon)

        # Unweighted mean + server momentum (per FedSparQ Alg 2)
        new_global = {}
        for k in global_sd.keys():
            g = sum(rd[k] for rd in recon_deltas) / float(k_clients)
            v_buf[k] = momentum * v_buf[k] + g
            new_global[k] = global_sd[k] + v_buf[k]
        global_sd = new_global
        model.load_state_dict(global_sd)
        acc, f1 = evaluate(model, X_test_t, y_test)
        hist.append({"round": r, "acc": acc, "f1": f1})

    return {
        "final_acc": hist[-1]["acc"],
        "final_f1": hist[-1]["f1"],
        "best_acc": max(h["acc"] for h in hist),
        "total_bytes": total_bytes,
        "compression_ratio": round(total_dense / max(1, total_bytes), 2),
        "history": hist,
    }


# [Function] run_method: handles run method
def run_method(
    name: str, splits, trusts: List[float], X_test_t, y_test, input_dim, num_classes,
    *, rounds=15, fixed_mu=None, mu_max=0.08, topk_ratio=0.25,
    use_fp16=True, use_trust=True, use_trust_gated_ef=True, trust_gate=0.4,
    poison_client: Optional[int] = None, poison_mode: Optional[str] = None, seed=42,
):
    """Execute run_method (name, splits, trusts, X_test_t, y_test) — handles run method. Called by: federated/evaluate_fedtaps_extended.py."""
    set_seed(seed)
    model = WaterAnomalyMLP(input_dim, num_classes)
    global_sd = {k: v.detach().clone() for k, v in model.state_dict().items()}
    global_delta_prev = None
    clients = [
        FedTAPSClient(f"vGW-{i+1}", splits[i][0], splits[i][1], trust_score=trusts[i])
        for i in range(len(splits))
    ]
    total_bytes = 0
    total_dense = 0
    hist = []
    rng = np.random.default_rng(seed + 100)

    for r in range(1, rounds + 1):
        updates = []
        for ci, cl in enumerate(clients):
            pm = poison_mode if (poison_client == ci) else None
            u = cl.local_train(
                model, global_sd, global_delta_prev,
                mu_max=mu_max, fixed_mu=fixed_mu, topk_ratio=topk_ratio,
                trust_gate=trust_gate, local_epochs=2, batch_size=256, lr=0.005,
                use_fp16=use_fp16, use_trust_gated_ef=use_trust_gated_ef,
                poison_mode=pm, rng=rng,
            )
            total_bytes += int(u["bytes_sent"])
            total_dense += int(u["bytes_dense"])
            updates.append(u)

        global_sd, global_delta_prev = fedtaps_aggregate(
            global_sd, updates, use_trust=use_trust, trust_gate=trust_gate, trust_gamma=2.0,
        )
        model.load_state_dict(global_sd)
        acc, f1 = evaluate(model, X_test_t, y_test)
        avg_mu = round(float(np.mean([u["mu"] for u in updates])), 4)
        hist.append({"round": r, "acc": acc, "f1": f1, "avg_mu": avg_mu})

    return {
        "final_acc": hist[-1]["acc"],
        "final_f1": hist[-1]["f1"],
        "best_acc": max(h["acc"] for h in hist),
        "total_bytes": total_bytes,
        "compression_ratio": round(total_dense / max(1, total_bytes), 2),
        "history": hist,
    }


# [Function] main: handles main
def main():
    """CLI entry point for federated/benchmark_fedtaps.py. Called by: audit/dashboard_server.py, detectors/ml_anomaly.py, detectors/predict_session.py, detectors/process_rules.py."""
    t0 = time.time()
    X_train, X_test, y_train, y_test, input_dim, num_classes = load_data()
    X_test_t = torch.tensor(X_test, dtype=torch.float32)
    print(f"Dataset loaded: train={len(y_train)}, test={len(y_test)}, dim={input_dim}, classes={num_classes}")

    scenarios = [
        ("IID", split_iid(X_train, y_train, 3, 42), [1.0, 0.98, 0.96], None, None),
        ("Non-IID (alpha=0.5)", split_dirichlet(X_train, y_train, 3, 0.5, 42), [1.0, 0.98, 0.95], None, None),
        ("Non-IID Severe (alpha=0.1)", split_dirichlet(X_train, y_train, 3, 0.1, 42), [1.0, 0.98, 0.95], None, None),
        ("Non-IID + LabelFlip Poison", split_dirichlet(X_train, y_train, 3, 0.5, 42), [0.95, 0.92, 0.15], 2, "label_flip"),
        ("Non-IID + SignFlip Byzantine", split_dirichlet(X_train, y_train, 3, 0.5, 42), [0.95, 0.92, 0.15], 2, "sign_flip"),
    ]

    results = {}
    for s_name, splits, trusts, p_cli, p_mode in scenarios:
        print(f"\n=== Scenario: {s_name} (sizes={[len(s[1]) for s in splits]}, trusts={trusts}) ===")
        s_res = {}

        s_res["FedAvg"] = run_method(
            "FedAvg", splits, trusts, X_test_t, y_test, input_dim, num_classes,
            rounds=15, fixed_mu=0.0, topk_ratio=1.0, use_fp16=False,
            use_trust=False, use_trust_gated_ef=False,
            poison_client=p_cli, poison_mode=p_mode, seed=42,
        )
        # Adjust FedAvg to pure dense bytes (no index overhead)
        pure_dense = int(sum(p.numel() for p in WaterAnomalyMLP(input_dim, num_classes).parameters()) * 4 * 3 * 15)
        s_res["FedAvg"]["total_bytes"] = pure_dense
        s_res["FedAvg"]["compression_ratio"] = 1.0

        s_res["FedProx+EF-TopK"] = run_method(
            "FedProx+EF-TopK", splits, trusts, X_test_t, y_test, input_dim, num_classes,
            rounds=15, fixed_mu=0.05, topk_ratio=0.25, use_fp16=False,
            use_trust=False, use_trust_gated_ef=False,
            poison_client=p_cli, poison_mode=p_mode, seed=42,
        )

        s_res["FedSparQ-style"] = run_fedsparq_style(
            splits, X_test_t, y_test, input_dim, num_classes,
            rounds=15, mu=0.05, beta=0.9, momentum=0.01,
            poison_client=p_cli, poison_mode=p_mode, seed=42,
        )

        s_res["FedTAPS (Ours)"] = run_method(
            "FedTAPS", splits, trusts, X_test_t, y_test, input_dim, num_classes,
            rounds=15, fixed_mu=None, mu_max=0.08, topk_ratio=0.25, use_fp16=True,
            use_trust=True, use_trust_gated_ef=True, trust_gate=0.4,
            poison_client=p_cli, poison_mode=p_mode, seed=42,
        )

        # Ablations on attack/non-IID scenarios (and IID for completeness)
        s_res["Abl: No Adaptive mu"] = run_method(
            "Abl1", splits, trusts, X_test_t, y_test, input_dim, num_classes,
            rounds=15, fixed_mu=0.05, topk_ratio=0.25, use_fp16=True,
            use_trust=True, use_trust_gated_ef=True, trust_gate=0.4,
            poison_client=p_cli, poison_mode=p_mode, seed=42,
        )
        s_res["Abl: No Trust Weight"] = run_method(
            "Abl2", splits, trusts, X_test_t, y_test, input_dim, num_classes,
            rounds=15, fixed_mu=None, mu_max=0.08, topk_ratio=0.25, use_fp16=True,
            use_trust=False, use_trust_gated_ef=True, trust_gate=0.4,
            poison_client=p_cli, poison_mode=p_mode, seed=42,
        )

        for m_name, m_r in s_res.items():
            print(
                f"  {m_name:22s} | Acc={m_r['final_acc']*100:6.2f}% | "
                f"F1={m_r['final_f1']:.4f} | Best={m_r['best_acc']*100:6.2f}% | "
                f"Bytes={m_r['total_bytes']:7d} ({m_r['compression_ratio']:.2f}x)"
            )
        results[s_name] = s_res

    os.makedirs(MODELS_DIR, exist_ok=True)
    with open(OUT_JSON, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print(f"\nSaved full results -> {OUT_JSON} in {time.time() - t0:.1f}s")


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
