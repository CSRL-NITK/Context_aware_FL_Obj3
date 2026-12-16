"""
Layer 6 / Right Column: Networked Federated Learning Server (FedAvg & FedProx + Top-k Sparsification).
Runs on Centralized Controller (192.168.0.21:8765) and aggregates updates from:
  - Physical FL Client 1: vGW-1 on 192.168.0.30 (hydro-vision-01)
  - Virtual FL Clients 2 & 3: vGW-2 and vGW-3 on 192.168.0.21
Tracks exact bytes_dense vs bytes_sparse per round for FL Trilemma evaluation.
"""

import os
import sys
import json
import time
import threading
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Any, List
import numpy as np
import pandas as pd
import joblib
import torch
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.federated.fl_model import WaterAnomalyMLP
from src.audit.audit_store import AuditStore

NON_FEATURE_COLS = {"window_id", "window_start_utc", "label"}


class FLCoordinator:
    """Central Federated Learning coordinator supporting FedAvg and FedProx+Top-k sparse updates."""
    def __init__(self, dataset_path: str, models_dir: str, expected_clients: int = 3, max_rounds: int = 3, mu: float = 0.05, topk: float = 0.25):
        self.lock = threading.Lock()
        self.expected_clients = expected_clients
        self.max_rounds = max_rounds
        self.mu = mu
        self.topk = topk
        self.current_round = 1
        self.round_updates: Dict[str, Dict[str, Any]] = {}
        self.history: List[Dict[str, Any]] = []
        self.audit = AuditStore()

        df = pd.read_csv(dataset_path)
        self.feature_cols = [c for c in df.columns if c not in NON_FEATURE_COLS and pd.api.types.is_numeric_dtype(df[c])]
        X = df[self.feature_cols].fillna(0.0).values
        y = df["label"].astype(int).values
        _, X_test, _, y_test = train_test_split(X, y, test_size=0.25, random_state=42, stratify=y)

        self.scaler = joblib.load(os.path.join(models_dir, "scaler.joblib"))
        self.X_test_t = torch.tensor(self.scaler.transform(X_test), dtype=torch.float32)
        self.y_test = y_test
        self.input_dim = len(self.feature_cols)
        self.num_classes = int(max(y) + 1)
        self.model = WaterAnomalyMLP(self.input_dim, self.num_classes)
        self.save_path = os.path.join(models_dir, "federated_global_mlp_fedprox_topk.pt")

    def serialize_weights(self) -> Dict[str, Any]:
        return {k: v.cpu().numpy().tolist() for k, v in self.model.state_dict().items()}

    def get_global_payload(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "round": self.current_round,
                "max_rounds": self.max_rounds,
                "mu": self.mu,
                "topk": self.topk,
                "input_dim": self.input_dim,
                "num_classes": self.num_classes,
                "scaler_mean": self.scaler.mean_.tolist(),
                "scaler_scale": self.scaler.scale_.tolist(),
                "state_dict": self.serialize_weights(),
            }

    def evaluate_global(self):
        self.model.eval()
        with torch.no_grad():
            logits = self.model(self.X_test_t)
            preds = torch.argmax(logits, dim=1).numpy()
        acc = float(accuracy_score(self.y_test, preds))
        f1 = float(f1_score(self.y_test, preds, average="macro", zero_division=0))
        return round(acc, 4), round(f1, 4)

    def _reconstruct_client_state(self, u: Dict[str, Any]) -> Dict[str, torch.Tensor]:
        base_sd = self.model.state_dict()
        if "sparse_deltas" in u:
            reconstructed = {}
            for k, base_t in base_sd.items():
                sp = u["sparse_deltas"][k]
                flat_delta = np.zeros(base_t.numel(), dtype=np.float32)
                idx = np.array(sp["idx"], dtype=np.int64)
                val = np.array(sp["val"], dtype=np.float32)
                if len(idx) > 0:
                    flat_delta[idx] = val
                reconstructed[k] = base_t + torch.tensor(flat_delta.reshape(base_t.shape), dtype=torch.float32)
            return reconstructed
        return {k: torch.tensor(v, dtype=torch.float32) for k, v in u["state_dict"].items()}

    def submit_update(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        with self.lock:
            cid = payload["client_id"]
            r = int(payload["round"])
            if r != self.current_round:
                return {"status": "STALE_ROUND", "current_round": self.current_round}

            self.round_updates[cid] = payload
            received = len(self.round_updates)
            aggregated = False
            metrics = None

            if received >= self.expected_clients:
                total_samples = sum(int(u["num_samples"]) for u in self.round_updates.values())
                bytes_dense = sum(int(u.get("bytes_dense", 0)) for u in self.round_updates.values())
                bytes_sparse = sum(int(u.get("bytes_sparse", 0)) for u in self.round_updates.values())
                client_states = {cid_k: self._reconstruct_client_state(u) for cid_k, u in self.round_updates.items()}

                avg_state = {}
                for k in self.model.state_dict().keys():
                    acc_tensor = None
                    for cid_k, u in self.round_updates.items():
                        w = client_states[cid_k][k] * (int(u["num_samples"]) / total_samples)
                        acc_tensor = w if acc_tensor is None else (acc_tensor + w)
                    avg_state[k] = acc_tensor

                self.model.load_state_dict(avg_state)
                acc, f1 = self.evaluate_global()
                clients_list = sorted(self.round_updates.keys())
                algo = f"FedProx(mu={self.mu})+TopK({int(self.topk*100)}%)"
                self.audit.log_fl_round(
                    self.current_round, clients_list, total_samples, acc, f1,
                    algorithm=algo, mu=self.mu, topk_ratio=self.topk,
                    bytes_dense=bytes_dense, bytes_sparse=bytes_sparse,
                )
                torch.save(self.model.state_dict(), self.save_path)

                comp = round(bytes_dense / max(1, bytes_sparse), 2) if bytes_sparse > 0 else 1.0
                metrics = {
                    "round": self.current_round, "algorithm": algo, "clients": clients_list,
                    "total_samples": total_samples, "bytes_dense": bytes_dense, "bytes_sparse": bytes_sparse,
                    "compression_ratio": comp, "global_acc": acc, "global_macro_f1": f1,
                }
                self.history.append(metrics)
                print(f"[FL-SERVER] Round {self.current_round} {algo} | bytes={bytes_sparse}/{bytes_dense} ({comp}x) | acc={acc} | macro_f1={f1}", flush=True)

                self.round_updates.clear()
                self.current_round += 1
                aggregated = True

            return {"status": "ACCEPTED", "received": received, "aggregated": aggregated, "metrics": metrics, "next_round": self.current_round}


def make_handler(coord: FLCoordinator):
    """Creates the HTTP request handler for /health, /model, and /submit_update."""
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def _send(self, code: int, obj: Dict[str, Any]):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path == "/status":
                with coord.lock:
                    self._send(200, {"current_round": coord.current_round, "max_rounds": coord.max_rounds, "history": coord.history})
            elif self.path == "/global_model":
                self._send(200, coord.get_global_payload())
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self):
            if self.path == "/submit_update":
                length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                res = coord.submit_update(payload)
                self._send(200, res)
            else:
                self._send(404, {"error": "not found"})
    return Handler


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--clients", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--mu", type=float, default=0.05)
    parser.add_argument("--topk", type=float, default=0.25)
    parser.add_argument("--dataset", default=os.path.join(PROJECT_ROOT, "data", "processed", "master_dataset_v5.csv"))
    parser.add_argument("--models-dir", default=os.path.join(PROJECT_ROOT, "data", "models"))
    args = parser.parse_args()

    coord = FLCoordinator(args.dataset, args.models_dir, expected_clients=args.clients, max_rounds=args.rounds, mu=args.mu, topk=args.topk)
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(coord))
    print(f"[FL-SERVER] Listening on {args.host}:{args.port} (FedProx mu={args.mu}, TopK={args.topk}, clients={args.clients}, rounds={args.rounds})", flush=True)
    while coord.current_round <= args.rounds:
        srv.handle_request()
    t_end = time.time() + 2.0
    srv.timeout = 0.5
    while time.time() < t_end:
        srv.handle_request()
    print("[FL-SERVER] Finished all rounds cleanly.", flush=True)


if __name__ == "__main__":
    main()
