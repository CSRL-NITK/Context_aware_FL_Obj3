"""
Objective 3 - Phase 9: Federated Learning Edge Client.
Trains a local PyTorch MLP on a single edge water station's slice of data
and returns only model parameter weights (no raw telemetry leaves the station).
"""

from typing import Dict, Tuple
import torch
import torch.nn as nn
from torch.utils.data import TensorDataset, DataLoader

from src.federated.fl_model import WaterAnomalyMLP


# [Class] EdgeStationClient: defines component state and methods
class EdgeStationClient:
    """EdgeStationClient component in federated/fl_client.py. Called by: federated/fl_server.py."""
    # [Function] __init__: handles init  
    def __init__(self, station_id: str, X_train, y_train, input_dim: int, num_classes: int = 3):
        """Initialize EdgeStationClient state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py, federated/fl_model.py."""
        self.station_id = station_id
        self.num_samples = len(X_train)
        ds = TensorDataset(
            torch.tensor(X_train, dtype=torch.float32),
            torch.tensor(y_train, dtype=torch.long),
        )
        self.loader = DataLoader(ds, batch_size=32, shuffle=True)
        self.model = WaterAnomalyMLP(input_dim=input_dim, num_classes=num_classes)

    # [Function] train_round: handles train round
    def train_round(
        self, global_weights: Dict[str, torch.Tensor], epochs: int = 5, lr: float = 1e-3
    ) -> Tuple[Dict[str, torch.Tensor], int, float]:
        """Execute EdgeStationClient.train_round (global_weights, epochs, lr) — handles train round. Called by: federated/fl_server.py."""
        self.model.load_state_dict(global_weights)
        self.model.train()
        optimizer = torch.optim.Adam(self.model.parameters(), lr=lr)
        criterion = nn.CrossEntropyLoss()

        last_loss = 0.0
        for _ in range(epochs):
            for xb, yb in self.loader:
                optimizer.zero_grad()
                logits = self.model(xb)
                loss = criterion(logits, yb)
                loss.backward()
                optimizer.step()
                last_loss = float(loss.item())

        return {k: v.detach().clone() for k, v in self.model.state_dict().items()}, self.num_samples, last_loss
