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
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Any, List
import numpy as np
import pandas as pd
import joblib
import torch
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, f1_score

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
# Check: if PROJECT_ROOT not in sys.path
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.federated.fl_model import WaterAnomalyMLP
from src.audit.audit_store import AuditStore

NON_FEATURE_COLS = {"window_id", "window_start_utc", "label"}


# [Class] FLCoordinator: defines component state and methods
class FLCoordinator:
    """Central Federated Learning coordinator.
    Default algorithm is FedTAPS (live). Legacy FedAvg and FedProx modes remain
    in the codebase (disabled unless explicitly selected via --algorithm).
    """
    # [Function] __init__: handles init  
    def __init__(
        self, dataset_path: str, models_dir: str, expected_clients: int = 3,
        max_rounds: int = 15, mu: float = 0.05, topk: float = 0.25,
        audit_db: str = None, save_path: str = None,
        algorithm: str = "fedtaps", mu_max: float = 0.08,
        trust_gate: float = 0.40, trust_gamma: float = 2.0,
    ):
        """Initialize FLCoordinator state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_model.py."""
        self.lock = threading.Lock()
        self.expected_clients = expected_clients
        self.max_rounds = max_rounds
        self.algorithm = algorithm.lower()
        self.mu = mu
        self.mu_max = mu_max
        self.topk = topk
        self.trust_gate = trust_gate
        self.trust_gamma = trust_gamma
        self.current_round = 1
        self.round_updates: Dict[str, Dict[str, Any]] = {}
        self.history: List[Dict[str, Any]] = []
        self.global_delta_prev = None
        self.audit = AuditStore(db_path=audit_db) if audit_db else AuditStore()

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
        default_name = "federated_global_mlp_fedtaps.pt" if self.algorithm == "fedtaps" else "federated_global_mlp_fedprox_topk.pt"
        self.save_path = save_path or os.path.join(models_dir, default_name)

    # [Function] serialize_weights: handles serialize weights
    def serialize_weights(self) -> Dict[str, Any]:
        """Execute FLCoordinator.serialize_weights — handles serialize weights. Internal helper / entry point."""
        return {k: v.cpu().numpy().tolist() for k, v in self.model.state_dict().items()}

    # [Function] get_global_payload: handles get global payload
    def get_global_payload(self) -> Dict[str, Any]:
        """Execute FLCoordinator.get_global_payload — handles get global payload. Internal helper / entry point."""
        with self.lock:
            payload = {
                "round": self.current_round,
                "max_rounds": self.max_rounds,
                "algorithm": self.algorithm,
                "mu": self.mu,
                "mu_max": self.mu_max,
                "topk": self.topk,
                "trust_gate": self.trust_gate,
                "input_dim": self.input_dim,
                "num_classes": self.num_classes,
                "scaler_mean": self.scaler.mean_.tolist(),
                "scaler_scale": self.scaler.scale_.tolist(),
                "state_dict": self.serialize_weights(),
            }
            # Check: if self.algorithm == 'fedtaps' and self.global_delta_prev is not None
            if self.algorithm == "fedtaps" and self.global_delta_prev is not None:
                payload["global_delta_prev"] = {
                    k: v.cpu().numpy().tolist() for k, v in self.global_delta_prev.items()
                }
            return payload

    # [Function] evaluate_global: handles evaluate global
    def evaluate_global(self):
        """Execute FLCoordinator.evaluate_global — handles evaluate global. Internal helper / entry point."""
        self.model.eval()
        with torch.no_grad():
            logits = self.model(self.X_test_t)
            preds = torch.argmax(logits, dim=1).numpy()
        acc = float(accuracy_score(self.y_test, preds))
        f1 = float(f1_score(self.y_test, preds, average="macro", zero_division=0))
        return round(acc, 4), round(f1, 4)

    # [Function] _reconstruct_client_state: handles reconstruct client state
    def _reconstruct_client_state(self, u: Dict[str, Any]) -> Dict[str, torch.Tensor]:
        """Execute FLCoordinator._reconstruct_client_state (u) — handles reconstruct client state. Internal helper / entry point."""
        base_sd = self.model.state_dict()
        # Check: if 'sparse_deltas' in u
        if "sparse_deltas" in u:
            reconstructed = {}
            for k, base_t in base_sd.items():
                sp = u["sparse_deltas"][k]
                flat_delta = np.zeros(base_t.numel(), dtype=np.float32)
                idx = np.array(sp["idx"], dtype=np.int64)
                val = np.array(sp["val"], dtype=np.float32)
                # Check: if len(idx) > 0
                if len(idx) > 0:
                    flat_delta[idx] = val
                reconstructed[k] = base_t + torch.tensor(flat_delta.reshape(base_t.shape), dtype=torch.float32)
            return reconstructed
        return {k: torch.tensor(v, dtype=torch.float32) for k, v in u["state_dict"].items()}

    # [Function] submit_update: handles submit update
    def submit_update(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Execute FLCoordinator.submit_update (payload) — handles submit update. Internal helper / entry point."""
        with self.lock:
            cid = payload["client_id"]
            r = int(payload["round"])
            # Check: if r != self.current_round
            if r != self.current_round:
                return {"status": "STALE_ROUND", "current_round": self.current_round}

            self.round_updates[cid] = payload
            received = len(self.round_updates)
            aggregated = False
            metrics = None

            # Check: if received >= self.expected_clients
            if received >= self.expected_clients:
                total_samples = sum(int(u["num_samples"]) for u in self.round_updates.values())
                bytes_dense = sum(int(u.get("bytes_dense", 0)) for u in self.round_updates.values())
                bytes_sparse = sum(int(u.get("bytes_sparse", 0)) for u in self.round_updates.values())
                client_states = {cid_k: self._reconstruct_client_state(u) for cid_k, u in self.round_updates.items()}
                base_sd = {k: v.detach().clone() for k, v in self.model.state_dict().items()}

                # Check: if self.algorithm == 'fedtaps'
                if self.algorithm == "fedtaps":
                    # Stateless Trust + Sample Weighted Aggregation (Layer-3 trust gated)
                    eff_weights = {}
                    for cid_k, u in self.round_updates.items():
                        n_i = float(u["num_samples"])
                        t_i = float(u.get("trust_score", 1.0))
                        # Check: if t_i < self.trust_gate
                        if t_i < self.trust_gate:
                            eff_weights[cid_k] = 0.0
                        else:
                            eff_weights[cid_k] = n_i * (max(0.0, t_i) ** self.trust_gamma)
                    sum_w = sum(eff_weights.values())
                    # Check: if sum_w <= 1e-12
                    if sum_w <= 1e-12:
                        best_cid = max(self.round_updates.keys(), key=lambda c: float(self.round_updates[c].get("trust_score", 0.0)))
                        eff_weights = {c: (1.0 if c == best_cid else 0.0) for c in self.round_updates.keys()}
                        sum_w = 1.0

                    avg_state = {}
                    global_delta = {}
                    for k in base_sd.keys():
                        acc_d = torch.zeros_like(base_sd[k], dtype=torch.float32)
                        for cid_k, w_val in eff_weights.items():
                            # Check: if w_val > 0.0
                            if w_val > 0.0:
                                acc_d = acc_d + (w_val / sum_w) * (client_states[cid_k][k] - base_sd[k])
                        global_delta[k] = acc_d
                        avg_state[k] = base_sd[k] + acc_d
                    self.global_delta_prev = global_delta
                    avg_mu = round(float(np.mean([float(u.get("adaptive_mu", self.mu_max * 0.5)) for u in self.round_updates.values()])), 4)
                    algo = f"FedTAPS(mu_avg={avg_mu})+EF-TopK({int(self.topk*100)}%)+fp16"
                    logged_mu = avg_mu
                else:
                    # Legacy FedAvg / FedProx path (disabled by default; kept aside for rollback)
                    avg_state = {}
                    for k in base_sd.keys():
                        acc_tensor = None
                        for cid_k, u in self.round_updates.items():
                            w = client_states[cid_k][k] * (int(u["num_samples"]) / total_samples)
                            acc_tensor = w if acc_tensor is None else (acc_tensor + w)
                        avg_state[k] = acc_tensor
                    algo = "FedAvg" if (self.algorithm == "fedavg" or (self.mu == 0.0 and self.topk >= 0.999)) else f"FedProx(mu={self.mu})+TopK({int(self.topk*100)}%)"
                    logged_mu = self.mu

                self.model.load_state_dict(avg_state)
                acc, f1 = self.evaluate_global()
                clients_list = sorted(self.round_updates.keys())
                self.audit.log_fl_round(
                    self.current_round, clients_list, total_samples, acc, f1,
                    algorithm=algo, mu=logged_mu, topk_ratio=self.topk,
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



# [Class] EdgeAggregator: defines component state and methods
class EdgeAggregator(FLCoordinator):
    """Tier-2 Hierarchical FL Zone Aggregator: aggregates K local Tier-1 rounds, then uploads EF-TopK zone delta to Tier-3."""
    # [Function] __init__: handles init  
    def __init__(self, zone_id: str, upstream_url: str, dataset_path: str, models_dir: str,
                 expected_clients: int = 2, global_rounds: int = 3, edge_rounds: int = 2,
                 mu: float = 0.01, topk: float = 0.25):
        """Initialize EdgeAggregator state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_model.py."""
        super().__init__(dataset_path, models_dir, expected_clients=expected_clients,
                         max_rounds=global_rounds * edge_rounds, mu=mu, topk=topk)
        self.zone_id = zone_id
        self.upstream_url = upstream_url.rstrip("/")
        self.global_rounds = global_rounds
        self.edge_rounds = edge_rounds
        self.residuals = {}
        self.base_sd = None
        self.current_global_round = 1
        self._pull_upstream(1)

    # [Function] _pull_upstream: handles pull upstream
    def _pull_upstream(self, target_global_round: int):
        """Execute EdgeAggregator._pull_upstream (target_global_round) — handles pull upstream. Internal helper / entry point."""
        while True:
            try:
                with urllib.request.urlopen(f"{self.upstream_url}/global_model", timeout=15) as r:
                    g = json.loads(r.read().decode("utf-8"))
                # Check: if int(g.get('round', 0)) >= target_global_round
                if int(g.get("round", 0)) >= target_global_round:
                    sd = {k: torch.tensor(v, dtype=torch.float32) for k, v in g["state_dict"].items()}
                    self.model.load_state_dict(sd)
                    self.base_sd = {k: v.clone() for k, v in sd.items()}
                    return
            except Exception:
                pass
            time.sleep(0.3)

    # [Function] submit_update: handles submit update
    def submit_update(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Execute EdgeAggregator.submit_update (payload) — handles submit update. Internal helper / entry point."""
        with self.lock:
            cid = payload["client_id"]
            r = int(payload["round"])
            # Check: if r != self.current_round
            if r != self.current_round:
                return {"status": "STALE_ROUND", "current_round": self.current_round}
            self.round_updates[cid] = payload
            received = len(self.round_updates)
            aggregated = False

            # Check: if received >= self.expected_clients
            if received >= self.expected_clients:
                total_samples = sum(int(u["num_samples"]) for u in self.round_updates.values())
                client_states = {ck: self._reconstruct_client_state(u) for ck, u in self.round_updates.items()}
                avg_state = {}
                for k in self.model.state_dict().keys():
                    acc_t = None
                    for ck, u in self.round_updates.items():
                        w = client_states[ck][k] * (int(u["num_samples"]) / total_samples)
                        acc_t = w if acc_t is None else (acc_t + w)
                    avg_state[k] = acc_t
                self.model.load_state_dict(avg_state)

                # Every K edge_rounds, forward zone-compressed EF-TopK delta upstream to Tier-3
                if self.current_round % self.edge_rounds == 0:
                    sparse_deltas = {}
                    bytes_dense = 0
                    bytes_sparse = 0
                    for k, v in self.model.state_dict().items():
                        raw_d = (v.detach().cpu() - self.base_sd[k]).numpy().ravel()
                        eff_d = raw_d + self.residuals.get(k, np.zeros_like(raw_d))
                        n_tot = eff_d.size
                        k_keep = max(1, int(np.ceil(n_tot * self.topk)))
                        idx = np.argpartition(np.abs(eff_d), -k_keep)[-k_keep:]
                        val = eff_d[idx]
                        sent = np.zeros_like(eff_d)
                        sent[idx] = val
                        self.residuals[k] = eff_d - sent
                        sparse_deltas[k] = {"idx": idx.tolist(), "val": np.round(val, 6).tolist()}
                        bytes_dense += n_tot * 4
                        bytes_sparse += k_keep * 8

                    up_payload = json.dumps({
                        "client_id": self.zone_id,
                        "host": self.zone_id,
                        "round": self.current_global_round,
                        "num_samples": int(total_samples),
                        "bytes_dense": int(bytes_dense),
                        "bytes_sparse": int(bytes_sparse),
                        "sparse_deltas": sparse_deltas,
                    }).encode("utf-8")
                    req = urllib.request.Request(
                        f"{self.upstream_url}/submit_update",
                        data=up_payload,
                        headers={"Content-Type": "application/json"},
                        method="POST",
                    )
                    with urllib.request.urlopen(req, timeout=60) as r2:
                        resp = json.loads(r2.read().decode("utf-8"))
                    print(f"[EDGE-AGG:{self.zone_id}] Global Round {self.current_global_round} pushed upstream -> {resp['status']}", flush=True)
                    self.current_global_round += 1
                    # Check: if self.current_global_round <= self.global_rounds
                    if self.current_global_round <= self.global_rounds:
                        self._pull_upstream(self.current_global_round)

                self.round_updates.clear()
                self.current_round += 1
                aggregated = True

            return {"status": "ACCEPTED", "received": received, "aggregated": aggregated, "metrics": None, "next_round": self.current_round}


# [Function] make_handler: handles make handler
def make_handler(coord: FLCoordinator):
    """Creates the HTTP request handler for /health, /model, and /submit_update."""
    # [Class] Handler: defines component state and methods
    class Handler(BaseHTTPRequestHandler):
        """Handler component in federated/fl_http_server.py. Internal helper / entry point."""
        # [Function] log_message: handles log message
        def log_message(self, format, *args):
            """Suppress default BaseHTTPRequestHandler stderr request logging. Internal helper / entry point."""
            pass

        # [Function] _send: handles send
        def _send(self, code: int, obj: Dict[str, Any]):
            """Serialize and send an HTTP response with status code and headers. Called by: audit/dashboard_server.py."""
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        # [Function] do_GET: handles do GET
        def do_GET(self):
            """Handle HTTP GET requests for status, pages, and API endpoints. Internal helper / entry point."""
            # Check: if self.path == '/status'
            if self.path == "/status":
                with coord.lock:
                    self._send(200, {"current_round": coord.current_round, "max_rounds": coord.max_rounds, "history": coord.history})
            # Else-if: if self.path == '/global_model'
            elif self.path == "/global_model":
                self._send(200, coord.get_global_payload())
            else:
                self._send(404, {"error": "not found"})

        # [Function] do_POST: handles do POST
        def do_POST(self):
            """Handle HTTP POST requests and dispatch JSON payloads. Internal helper / entry point."""
            # Check: if self.path == '/submit_update'
            if self.path == "/submit_update":
                length = int(self.headers.get("Content-Length", 0))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                res = coord.submit_update(payload)
                self._send(200, res)
            else:
                self._send(404, {"error": "not found"})
    return Handler


# [Function] main: handles main
def main():
    """CLI entry point for federated/fl_http_server.py. Called by: audit/dashboard_server.py, detectors/ml_anomaly.py, detectors/predict_session.py, detectors/process_rules.py."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--clients", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=15)
    parser.add_argument("--algorithm", choices=["fedtaps", "fedprox", "fedavg"], default="fedtaps")
    parser.add_argument("--mu", type=float, default=0.05)
    parser.add_argument("--mu-max", type=float, default=0.08)
    parser.add_argument("--topk", type=float, default=0.25)
    parser.add_argument("--trust-gate", type=float, default=0.40)
    parser.add_argument("--trust-gamma", type=float, default=2.0)
    parser.add_argument("--dataset", default=os.path.join(PROJECT_ROOT, "data", "processed", "master_dataset_v5.csv"))
    parser.add_argument("--models-dir", default=os.path.join(PROJECT_ROOT, "data", "models"))
    parser.add_argument("--mode", choices=["coordinator", "edge_aggregator"], default="coordinator")
    parser.add_argument("--upstream", default="http://127.0.0.1:8765")
    parser.add_argument("--zone-id", default="vGW-1")
    parser.add_argument("--edge-rounds", type=int, default=2)
    parser.add_argument("--audit-db", default=None)
    parser.add_argument("--save-path", default=None)
    args = parser.parse_args()

    # Check: if args.mode == 'edge_aggregator'
    if args.mode == "edge_aggregator":
        coord = EdgeAggregator(
            args.zone_id, args.upstream, args.dataset, args.models_dir,
            expected_clients=args.clients, global_rounds=args.rounds,
            edge_rounds=args.edge_rounds, mu=args.mu, topk=args.topk,
        )
        max_r = args.rounds * args.edge_rounds
        print(f"[EDGE-AGG:{args.zone_id}] Listening on {args.host}:{args.port} -> upstream {args.upstream} (edge_rounds={args.edge_rounds}, global_rounds={args.rounds})", flush=True)
    else:
        coord = FLCoordinator(
            args.dataset, args.models_dir, expected_clients=args.clients, max_rounds=args.rounds,
            mu=args.mu, topk=args.topk, audit_db=args.audit_db, save_path=args.save_path,
            algorithm=args.algorithm, mu_max=args.mu_max,
            trust_gate=args.trust_gate, trust_gamma=args.trust_gamma,
        )
        max_r = args.rounds
        print(f"[FL-SERVER] Listening on {args.host}:{args.port} (LIVE={args.algorithm.upper()}, mu_max={args.mu_max}, TopK={args.topk}, trust_gate={args.trust_gate}, clients={args.clients}, rounds={args.rounds})", flush=True)

    ThreadingHTTPServer.allow_reuse_address = True
    srv = ThreadingHTTPServer((args.host, args.port), make_handler(coord))
    srv.timeout = 0.5
    while coord.current_round <= max_r:
        srv.handle_request()
    t_end = time.time() + 2.0
    srv.timeout = 0.5
    while time.time() < t_end:
        srv.handle_request()
    print("[FL-SERVER] Finished all rounds cleanly.", flush=True)


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    main()
