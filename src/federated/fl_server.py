#!/usr/bin/env python3
"""
Objective 3 - Phase 9: Federated Learning Central Aggregation Server (FedAvg).
Aggregates model weights from distributed edge water stations without centralizing raw data.
"""

import os
import sys
import json
import argparse
from typing import List, Tuple, Dict
import numpy as np
import pandas as pd
import torch
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, f1_score

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, PROJECT_ROOT)

from src.detectors.ml_anomaly import get_feature_columns
from src.federated.fl_model import WaterAnomalyMLP
from src.federated.fl_client import EdgeStationClient


# [Function] fedavg: handles fedavg
def fedavg(updates: List[Tuple[Dict[str, torch.Tensor], int]]) -> Dict[str, torch.Tensor]:
    """Execute fedavg (updates) — handles fedavg. Internal helper / entry point."""
    total_samples = sum(n for _, n in updates)
    avg_weights: Dict[str, torch.Tensor] = {}
    keys = updates[0][0].keys()
    for k in keys:
        weighted = sum(weights[k].float() * (n / total_samples) for weights, n in updates)
        avg_weights[k] = weighted
    return avg_weights


# [Function] run_federated_simulation: handles run federated simulation
def run_federated_simulation(dataset_path: str, num_clients: int = 3, rounds: int = 10, local_epochs: int = 5):
    """Execute run_federated_simulation (dataset_path, num_clients, rounds, local_epochs) — handles run federated simulation. Internal helper / entry point."""
    torch.manual_seed(42)
    np.random.seed(42)

    df = pd.read_csv(dataset_path)
    feature_cols = get_feature_columns(df)
    X = df[feature_cols].fillna(0.0).values
    y = df["label"].astype(int).values
    num_classes = int(max(3, len(np.unique(y))))

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y if len(np.unique(y)) > 1 else None
    )

    scaler = StandardScaler()
    X_train = scaler.fit_transform(X_train)
    X_test = scaler.transform(X_test)

    # Partition training data across edge stations (stratified shards)
    indices = np.arange(len(X_train))
    np.random.shuffle(indices)
    shards = np.array_split(indices, num_clients)
    station_names = ["station_intake", "station_filtration", "station_distribution"]

    clients = [
        EdgeStationClient(
            station_id=station_names[i] if i < len(station_names) else f"station_{i+1}",
            X_train=X_train[shard],
            y_train=y_train[shard],
            input_dim=X_train.shape[1],
            num_classes=num_classes,
        )
        for i, shard in enumerate(shards)
    ]

    global_model = WaterAnomalyMLP(input_dim=X_train.shape[1], num_classes=num_classes)
    global_weights = {k: v.detach().clone() for k, v in global_model.state_dict().items()}

    print("=" * 70)
    print(f"PHASE 9: FEDERATED LEARNING SIMULATION (FedAvg, {num_clients} Edge Stations, {rounds} Rounds)")
    print("=" * 70)

    history = []
    for r in range(1, rounds + 1):
        updates = []
        losses = []
        for c in clients:
            w_local, n_samples, loss = c.train_round(global_weights, epochs=local_epochs)
            updates.append((w_local, n_samples))
            losses.append(loss)

        global_weights = fedavg(updates)
        global_model.load_state_dict(global_weights)
        global_model.eval()
        with torch.no_grad():
            logits = global_model(torch.tensor(X_test, dtype=torch.float32))
            preds = torch.argmax(logits, dim=1).numpy()

        acc = accuracy_score(y_test, preds)
        f1 = f1_score(y_test, preds, average="weighted", zero_division=0)
        history.append({"round": r, "avg_client_loss": round(float(np.mean(losses)), 4), "global_acc": round(float(acc), 4), "global_f1": round(float(f1), 4)})
        print(f"Round {r:02d}/{rounds:02d} | Avg Loss: {np.mean(losses):.4f} | Global Test Acc: {acc:.4f} | F1: {f1:.4f}")

    out_dir = os.path.join(PROJECT_ROOT, "data", "models")
    os.makedirs(out_dir, exist_ok=True)
    torch.save(global_weights, os.path.join(out_dir, "federated_global_mlp.pt"))
    with open(os.path.join(out_dir, "federated_history.json"), "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2)

    print("=" * 70)
    print(f"Final Global Model Accuracy: {history[-1]['global_acc']:.4f} | Weighted F1: {history[-1]['global_f1']:.4f}")
    print("=" * 70)
    return history


# Check: if __name__ == '__main__'
if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Phase 9 Federated Learning Simulation")
    parser.add_argument(
        "--dataset",
        default=os.path.join(PROJECT_ROOT, "data", "processed", "master_dataset.csv"),
        help="Path to master_dataset.csv",
    )
    parser.add_argument("--clients", type=int, default=3)
    parser.add_argument("--rounds", type=int, default=10)
    args = parser.parse_args()
    run_federated_simulation(args.dataset, num_clients=args.clients, rounds=args.rounds)
