"""
FedTAPS: Federated Trust-Adaptive Proximal Sparsification.

Lightweight, stateless FL protocol tailored for small-K, cross-protocol
cyber-physical IoT intrusion detection (Objective 3).

Key components:
  1. Per-gateway adaptive proximal coefficient mu_{i,t} (switches smoothly
     between FedAvg speed on IID/aligned updates and FedProx stability on
     skewed/non-IID updates using cosine alignment with the previous global delta).
  2. External Layer-3 cyber-physical Trust Score T_{i,t} for server weighting,
     allowing the coordinator to distinguish legitimate rare non-IID attacks
     (high divergence + high trust) from poisoned/compromised gateways
     (low trust), even when K is small (e.g., K = 3 vGWs).
  3. Trust-gated EF-TopK + float16 compression with TRUE full-error residual
     accumulation (both sparsification and quantization error), decaying or
     resetting residuals when client trust drops.
  4. Stateless server recovery: no persistent control variates or dual vectors
     are required across gateway dropouts or restarts.
"""

from typing import Dict, Tuple, List, Optional
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset


# [Function] _flatten_deltas: handles flatten deltas
def _flatten_deltas(delta_sd: Dict[str, torch.Tensor]) -> torch.Tensor:
    """Execute _flatten_deltas (delta_sd) — handles flatten deltas. Internal helper / entry point."""
    return torch.cat([v.detach().reshape(-1) for v in delta_sd.values()])


# [Function] cosine_alignment: handles cosine alignment
def cosine_alignment(a: Optional[Dict[str, torch.Tensor]], b: Optional[Dict[str, torch.Tensor]]) -> float:
    """Returns cosine similarity in [-1, 1] between two state-dict delta dicts."""
    # Check: if not a or not b
    if not a or not b:
        return 0.0
    va = _flatten_deltas(a)
    vb = _flatten_deltas(b)
    na = float(torch.norm(va).item())
    nb = float(torch.norm(vb).item())
    # Check: if na < 1e-12 or nb < 1e-12
    if na < 1e-12 or nb < 1e-12:
        return 0.0
    return float(torch.dot(va, vb).item() / (na * nb))


# [Function] compute_adaptive_mu: handles compute adaptive mu
def compute_adaptive_mu(
    local_delta_prev: Optional[Dict[str, torch.Tensor]],
    global_delta_prev: Optional[Dict[str, torch.Tensor]],
    mu_max: float = 0.08,
) -> float:
    """
    Smoothly adapts mu in [0, mu_max]:
      - cosine == 1.0 (IID / aligned) -> mu == 0.0 (FedAvg speed)
      - cosine <= 0.0 (non-IID / divergent) -> mu == mu_max (FedProx stability)
    """
    # Check: if local_delta_prev is None or global_delta_prev is None
    if local_delta_prev is None or global_delta_prev is None:
        return 0.5 * mu_max
    cos_sim = cosine_alignment(local_delta_prev, global_delta_prev)
    return float(mu_max * (1.0 - max(0.0, min(1.0, cos_sim))))


# [Function] compress_ef_topk_fp16: handles compress ef topk fp16
def compress_ef_topk_fp16(
    delta_sd: Dict[str, torch.Tensor],
    residual_sd: Optional[Dict[str, torch.Tensor]],
    topk_ratio: float = 0.25,
    trust_score: float = 1.0,
    trust_gate: float = 0.4,
    use_fp16: bool = True,
    use_trust_gated_ef: bool = True,
) -> Tuple[Dict[str, Dict[str, np.ndarray]], Dict[str, torch.Tensor], int, int]:
    """
    Compresses delta_sd using Top-K sparsification (+ optional float16 quantization)
    with true full-error residual accumulation (sparsification + quantization error).

    When use_trust_gated_ef is True:
      - If trust_score < trust_gate, residual is RESET (prevents poisoned/stale leakage).
      - Otherwise residual is scaled by trust_score before compensating the delta.

    Returns:
      sparse_payload, new_residual_sd, bytes_dense, bytes_compressed
    """
    payload: Dict[str, Dict[str, np.ndarray]] = {}
    new_residual: Dict[str, torch.Tensor] = {}
    bytes_dense = 0
    bytes_compressed = 0

    for k, d in delta_sd.items():
        d_f = d.detach().float()
        numel = d_f.numel()
        bytes_dense += numel * 4  # float32 dense

        # Check: if use_trust_gated_ef
        if use_trust_gated_ef:
            # Check: if trust_score < trust_gate or residual_sd is None or k not in residual_sd
            if trust_score < trust_gate or residual_sd is None or k not in residual_sd:
                comp = d_f
            else:
                comp = d_f + trust_score * residual_sd[k].detach().float()
        else:
            # Check: if residual_sd is None or k not in residual_sd
            if residual_sd is None or k not in residual_sd:
                comp = d_f
            else:
                comp = d_f + residual_sd[k].detach().float()

        flat = comp.reshape(-1)
        # Check: if topk_ratio >= 1.0
        if topk_ratio >= 1.0:
            idx = np.arange(numel, dtype=np.uint16 if numel < 65535 else np.uint32)
            vals_t = flat
        else:
            k_keep = max(1, int(np.ceil(numel * topk_ratio)))
            _, top_idx = torch.topk(torch.abs(flat), k_keep)
            idx = top_idx.cpu().numpy().astype(np.uint16 if numel < 65535 else np.uint32)
            vals_t = flat[top_idx]

        # Check: if use_fp16
        if use_fp16:
            vals_np = vals_t.cpu().numpy().astype(np.float16)
            vals_deq = torch.from_numpy(vals_np.astype(np.float32))
            bytes_compressed += int(vals_np.nbytes + idx.nbytes)
        else:
            vals_np = vals_t.cpu().numpy().astype(np.float32)
            vals_deq = torch.from_numpy(vals_np)
            bytes_compressed += int(vals_np.nbytes + idx.nbytes)

        # Reconstruct exact dequantized update (zeros at dropped entries)
        recon_flat = torch.zeros_like(flat)
        recon_flat[torch.from_numpy(idx.astype(np.int64))] = vals_deq
        recon = recon_flat.reshape(d_f.shape)

        # True full compression error residual (dropped + fp16 rounding)
        if use_trust_gated_ef and trust_score < trust_gate:
            new_residual[k] = torch.zeros_like(d_f)
        else:
            new_residual[k] = (comp - recon).detach().clone()

        payload[k] = {"idx": idx, "val": vals_np}

    return payload, new_residual, bytes_dense, bytes_compressed


# [Function] decompress_payload: handles decompress payload
def decompress_payload(
    payload: Dict[str, Dict[str, np.ndarray]],
    template_sd: Dict[str, torch.Tensor],
) -> Dict[str, torch.Tensor]:
    """Reconstructs dense float32 delta dict from sparse payload."""
    out: Dict[str, torch.Tensor] = {}
    for k, ref in template_sd.items():
        flat = torch.zeros(ref.numel(), dtype=torch.float32)
        entry = payload[k]
        idx = torch.from_numpy(entry["idx"].astype(np.int64))
        val = torch.from_numpy(entry["val"].astype(np.float32))
        flat[idx] = val
        out[k] = flat.reshape(ref.shape)
    return out


# [Class] FedTAPSClient: defines component state and methods
class FedTAPSClient:
    """Lightweight stateful edge client (only 1 residual dict, stateless-safe on reboot)."""

    # [Function] __init__: handles init  
    def __init__(self, client_id: str, X: np.ndarray, y: np.ndarray, trust_score: float = 1.0):
        """Initialize FedTAPSClient state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.client_id = client_id
        self.X = X
        self.y = y
        self.num_samples = int(len(y))
        self.trust_score = float(trust_score)
        self.residual_sd: Optional[Dict[str, torch.Tensor]] = None
        self.last_delta: Optional[Dict[str, torch.Tensor]] = None
        self.last_mu: float = 0.0

    # [Function] reset_state: handles reset state
    def reset_state(self):
        """Safe recovery after gateway restart/dropout."""
        self.residual_sd = None
        self.last_delta = None

    # [Function] local_train: handles local train
    def local_train(
        self,
        model: nn.Module,
        global_sd: Dict[str, torch.Tensor],
        global_delta_prev: Optional[Dict[str, torch.Tensor]],
        *,
        mu_max: float = 0.08,
        fixed_mu: Optional[float] = None,
        topk_ratio: float = 0.25,
        trust_gate: float = 0.4,
        local_epochs: int = 2,
        batch_size: int = 128,
        lr: float = 0.005,
        use_fp16: bool = True,
        use_trust_gated_ef: bool = True,
        poison_mode: Optional[str] = None,
        rng: Optional[np.random.Generator] = None,
    ) -> Dict[str, object]:
        """Execute FedTAPSClient.local_train (model, global_sd, global_delta_prev) — handles local train. Called by: federated/benchmark_fedtaps.py, federated/evaluate_fedtaps_extended.py."""
        model.load_state_dict({k: v.detach().clone() for k, v in global_sd.items()})
        frozen_global = {k: v.detach().clone() for k, v in model.named_parameters()}

        # Choose adaptive mu or fixed mu (for ablation/baselines)
        if fixed_mu is not None:
            mu = float(fixed_mu)
        else:
            mu = compute_adaptive_mu(self.last_delta, global_delta_prev, mu_max=mu_max)
        self.last_mu = mu

        # Optional label-flipping poisoning simulation
        y_local = self.y
        # Check: if poison_mode == 'label_flip'
        if poison_mode == "label_flip":
            num_cls = int(model.net[-1].out_features)
            y_local = (num_cls - 1 - self.y) % num_cls

        X_t = torch.tensor(self.X, dtype=torch.float32)
        y_t = torch.tensor(y_local, dtype=torch.long)
        n_loc = len(y_local)
        opt = torch.optim.Adam(model.parameters(), lr=lr)
        criterion = nn.CrossEntropyLoss()

        model.train()
        for _ in range(local_epochs):
            perm = torch.randperm(n_loc)
            for s in range(0, n_loc, batch_size):
                idx = perm[s:s + batch_size]
                xb, yb = X_t[idx], y_t[idx]
                opt.zero_grad()
                loss = criterion(model(xb), yb)
                # Check: if mu > 0.0
                if mu > 0.0:
                    prox = 0.0
                    for name, param in model.named_parameters():
                        prox = prox + torch.sum((param - frozen_global[name]) ** 2)
                    loss = loss + 0.5 * mu * prox
                loss.backward()
                opt.step()

        delta_sd: Dict[str, torch.Tensor] = {}
        for k, v in model.state_dict().items():
            d = (v.detach().float() - global_sd[k].detach().float())
            # Check: if poison_mode == 'gaussian_noise'
            if poison_mode == "gaussian_noise":
                scale = max(float(torch.std(d).item()), 0.05) * 6.0
                g_rng = rng if rng is not None else np.random.default_rng()
                noise = torch.from_numpy(g_rng.normal(0.0, scale, size=d.shape).astype(np.float32))
                d = d + noise
            # Else-if: if poison_mode == 'sign_flip'
            elif poison_mode == "sign_flip":
                d = -4.0 * d
            delta_sd[k] = d

        self.last_delta = {k: v.detach().clone() for k, v in delta_sd.items()}

        sparse_payload, new_res, bytes_dense, bytes_comp = compress_ef_topk_fp16(
            delta_sd,
            self.residual_sd,
            topk_ratio=topk_ratio,
            trust_score=self.trust_score,
            trust_gate=trust_gate,
            use_fp16=use_fp16,
            use_trust_gated_ef=use_trust_gated_ef,
        )
        self.residual_sd = new_res

        return {
            "client_id": self.client_id,
            "num_samples": self.num_samples,
            "trust_score": self.trust_score,
            "mu": round(mu, 5),
            "bytes_dense": bytes_dense,
            "bytes_sent": bytes_comp + 4,  # +4 bytes for trust_score float
            "payload": sparse_payload,
        }


# [Function] fedtaps_aggregate: handles fedtaps aggregate
def fedtaps_aggregate(
    global_sd: Dict[str, torch.Tensor],
    updates: List[Dict[str, object]],
    *,
    use_trust: bool = True,
    trust_gate: float = 0.4,
    trust_gamma: float = 2.0,
) -> Tuple[Dict[str, torch.Tensor], Dict[str, torch.Tensor]]:
    """
    Stateless Trust + Sample Weighted Aggregation:
      alpha_i = n_i * T_i^gamma / sum(n_j * T_j^gamma)  for trusted clients (T_i >= trust_gate).
    """
    weights: List[float] = []
    for u in updates:
        n_i = float(u["num_samples"])
        t_i = float(u["trust_score"]) if use_trust else 1.0
        # Check: if use_trust and t_i < trust_gate
        if use_trust and t_i < trust_gate:
            weights.append(0.0)
        else:
            weights.append(n_i * (max(0.0, t_i) ** trust_gamma))

    total_w = sum(weights)
    # Check: if total_w <= 1e-12
    if total_w <= 1e-12:
        # Fallback: pick highest-trust update only
        best_idx = int(np.argmax([float(u["trust_score"]) for u in updates]))
        weights = [1.0 if i == best_idx else 0.0 for i in range(len(updates))]
        total_w = 1.0

    deltas = [decompress_payload(u["payload"], global_sd) for u in updates]
    avg_delta: Dict[str, torch.Tensor] = {}
    new_global: Dict[str, torch.Tensor] = {}

    for k in global_sd.keys():
        acc = torch.zeros_like(global_sd[k], dtype=torch.float32)
        for w, d in zip(weights, deltas):
            # Check: if w > 0.0
            if w > 0.0:
                acc = acc + (w / total_w) * d[k]
        avg_delta[k] = acc
        new_global[k] = global_sd[k].detach().float() + acc

    return new_global, avg_delta
