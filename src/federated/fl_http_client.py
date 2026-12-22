"""
Layer 6 / Right Column: Networked FL Client supporting FedProx (mu) + Top-k Sparsification.
Runs on Physical Edge Pi (192.168.0.30) as vGW-1 and Virtual Gateways (192.168.0.21) as vGW-2/vGW-3.
"""

import json
import time
import socket
import argparse
import urllib.request
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import TensorDataset, DataLoader


# [Class] WaterAnomalyMLP: defines component state and methods
class WaterAnomalyMLP(nn.Module):
    """Lightweight 3-layer MLP shared across non-IID Federated Learning gateways."""
    # [Function] __init__: handles init  
    def __init__(self, input_dim: int, num_classes: int = 9):
        """Initialize WaterAnomalyMLP state, configuration, and runtime dependencies. Called by: federated/fl_http_server.py, federated/fl_model.py."""
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.ReLU(),
            nn.Linear(16, num_classes),
        )

    # [Function] forward: handles forward
    def forward(self, x):
        """Run the forward neural network pass from input tensor x to class logits. Internal helper / entry point."""
        return self.net(x)


# [Function] http_get: handles http get
def http_get(url: str):
    """Execute http_get (url) — handles http get. Internal helper / entry point."""
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


# [Function] http_post: handles http post
def http_post(url: str, obj: dict):
    """Execute http_post (url, obj) — handles http post. Internal helper / entry point."""
    data = json.dumps(obj).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode("utf-8"))


# [Function] main: handles main
def main():
    """Runs local FedProx training and uploads Top-k sparsified weight deltas to the FL coordinator."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", default="http://192.168.0.21:8765")
    parser.add_argument("--client-id", required=True)
    parser.add_argument("--data-source", choices=["live", "npz"], default="npz")
    parser.add_argument("--data-npz", default="")
    parser.add_argument("--vgw-id", default=None)
    parser.add_argument("--epochs", type=int, default=2)
    parser.add_argument("--rounds", type=int, default=15)
    parser.add_argument("--lr", type=float, default=0.005)
    parser.add_argument("--trust-score", type=float, default=1.0)
    args = parser.parse_args()

    X_local = None
    y_local = None
    # Check: if args.data_source == 'live'
    if args.data_source == "live":
        from src.federated.live_harvester import harvest_live_dataset
        X_local, y_local = harvest_live_dataset(vgw_id=args.vgw_id)
        # Check: if len(X_local) < 50 and args.data_npz
        if len(X_local) < 50 and args.data_npz:
            print(f"[{args.client_id}] Live buffer has {len(X_local)} rows (<50); falling back to {args.data_npz}", flush=True)
            X_local = None
    # Check: if X_local is None
    if X_local is None:
        # Check: if not args.data_npz
        if not args.data_npz:
            raise SystemExit("--data-npz required when live buffer is empty")
        arr = np.load(args.data_npz)
        X_local = arr["X"].astype(np.float32)
        y_local = arr["y"].astype(np.int64)
    host = socket.gethostname()
    # Error-feedback residual buffer preserves clipped Top-k updates across rounds
    residuals = {}
    last_local_delta = None

    # [Function] _cosine: handles cosine
    def _cosine(d1, d2):
        """Execute _cosine (d1, d2) — handles cosine. Internal helper / entry point."""
        # Check: if not d1 or not d2
        if not d1 or not d2:
            return 0.0
        v1 = torch.cat([d1[k].reshape(-1) for k in d1.keys()])
        v2 = torch.cat([d2[k].reshape(-1) for k in d1.keys()])
        n1, n2 = float(torch.norm(v1).item()), float(torch.norm(v2).item())
        # Check: if n1 < 1e-12 or n2 < 1e-12
        if n1 < 1e-12 or n2 < 1e-12:
            return 0.0
        return float(torch.dot(v1, v2).item() / (n1 * n2))

    for target_round in range(1, args.rounds + 1):
        while True:
            g = http_get(f"{args.server}/global_model")
            # Check: if g['round'] >= target_round
            if g["round"] >= target_round:
                break
            time.sleep(0.3)

        algo = str(g.get("algorithm", "fedtaps")).lower()
        topk = float(g.get("topk", 0.25))
        trust_score = float(args.trust_score)
        trust_gate = float(g.get("trust_gate", 0.40))
        # Check: if algo == 'fedtaps'
        if algo == "fedtaps":
            mu_max = float(g.get("mu_max", 0.08))
            g_prev_raw = g.get("global_delta_prev")
            g_prev = {k: torch.tensor(v, dtype=torch.float32) for k, v in g_prev_raw.items()} if g_prev_raw else None
            # Check: if last_local_delta is None or g_prev is None
            if last_local_delta is None or g_prev is None:
                mu = 0.5 * mu_max
            else:
                cs = _cosine(last_local_delta, g_prev)
                mu = float(mu_max * (1.0 - max(0.0, min(1.0, cs))))
        else:
            mu = float(g.get("mu", 0.05))
        mean = np.array(g["scaler_mean"], dtype=np.float32)
        scale = np.array(g["scaler_scale"], dtype=np.float32)
        X_scaled = (X_local - mean) / np.where(scale == 0, 1.0, scale)

        model = WaterAnomalyMLP(g["input_dim"], g["num_classes"])
        global_sd = {k: torch.tensor(v, dtype=torch.float32) for k, v in g["state_dict"].items()}
        model.load_state_dict(global_sd)

        ds = TensorDataset(torch.tensor(X_scaled), torch.tensor(y_local))
        dl = DataLoader(ds, batch_size=256, shuffle=True)
        opt = torch.optim.Adam(model.parameters(), lr=args.lr)
        loss_fn = nn.CrossEntropyLoss()

        model.train()
        last_loss = 0.0
        for _ in range(args.epochs):
            for xb, yb in dl:
                opt.zero_grad()
                out = model(xb)
                loss = loss_fn(out, yb)
                # FedProx / FedTAPS proximal regularization against frozen global weights
                if mu > 0.0:
                    prox = 0.0
                    for name, param in model.named_parameters():
                        prox = prox + torch.sum((param - global_sd[name]) ** 2)
                    loss = loss + 0.5 * mu * prox
                loss.backward()
                opt.step()
                last_loss = float(loss.item())

        model.eval()
        with torch.no_grad():
            preds = torch.argmax(model(torch.tensor(X_scaled)), dim=1).numpy()
            local_acc = float(np.mean(preds == y_local))

        # Trust-gated EF-TopK + float16 (FedTAPS) or legacy EF-TopK
        sparse_deltas = {}
        new_last_delta = {}
        bytes_dense = 0
        bytes_sparse = 0
        for k, v in model.state_dict().items():
            raw_t = (v.detach().cpu() - global_sd[k]).float()
            new_last_delta[k] = raw_t.clone()
            raw_delta = raw_t.numpy().ravel()
            # Check: if algo == 'fedtaps'
            if algo == "fedtaps":
                # Check: if trust_score < trust_gate
                if trust_score < trust_gate:
                    eff_delta = raw_delta
                else:
                    eff_delta = raw_delta + trust_score * residuals.get(k, np.zeros_like(raw_delta))
            else:
                eff_delta = raw_delta + residuals.get(k, np.zeros_like(raw_delta))
            n_total = eff_delta.size
            k_keep = max(1, int(np.ceil(n_total * topk)))
            top_idx = np.argpartition(np.abs(eff_delta), -k_keep)[-k_keep:]
            # Check: if algo == 'fedtaps'
            if algo == "fedtaps":
                top_val_fp16 = eff_delta[top_idx].astype(np.float16)
                top_val_deq = top_val_fp16.astype(np.float32)
                sent = np.zeros_like(eff_delta)
                sent[top_idx] = top_val_deq
                residuals[k] = np.zeros_like(eff_delta) if trust_score < trust_gate else (eff_delta - sent)
                sparse_deltas[k] = {"idx": top_idx.tolist(), "val": top_val_deq.tolist()}
                bytes_dense += n_total * 4
                bytes_sparse += k_keep * 4  # uint16 index + float16 value
            else:
                top_val = eff_delta[top_idx]
                sent = np.zeros_like(eff_delta)
                sent[top_idx] = top_val
                residuals[k] = eff_delta - sent
                sparse_deltas[k] = {"idx": top_idx.tolist(), "val": np.round(top_val, 6).tolist()}
                bytes_dense += n_total * 4
                bytes_sparse += (n_total * 4) if topk >= 0.999 else (k_keep * 8)

        last_local_delta = new_last_delta
        # Check: if algo == 'fedtaps'
        if algo == "fedtaps":
            bytes_sparse += 4  # 4-byte trust_score float

        resp = http_post(f"{args.server}/submit_update", {
            "client_id": args.client_id,
            "host": host,
            "round": target_round,
            "num_samples": int(len(X_local)),
            "trust_score": trust_score,
            "adaptive_mu": round(mu, 5),
            "local_loss": round(last_loss, 4),
            "local_acc": round(local_acc, 4),
            "bytes_dense": int(bytes_dense),
            "bytes_sparse": int(bytes_sparse),
            "sparse_deltas": sparse_deltas,
        })
        print(f"[{args.client_id}@{host}] Round {target_round} ({algo.upper()} mu={mu:.4f}, T={trust_score:.2f}, TopK={topk}): local_acc={local_acc:.4f}, bytes={bytes_sparse}/{bytes_dense}, resp={resp['status']}", flush=True)


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
