"""
Shared PyTorch MLP model for Objective 3 Phase 9 Federated Learning (FedAvg).
"""

import torch
import torch.nn as nn


# [Class] CPSAnomalyMLP: defines component state and methods
class CPSAnomalyMLP(nn.Module):
    """Lightweight 3-layer MLP shared across cross-protocol IoT/CPS gateways (FedTAPS)."""

    # [Function] __init__: handles init  
    def __init__(self, input_dim: int, num_classes: int = 3):
        """Initialize CPSAnomalyMLP state, configuration, and runtime dependencies. Called by: federated/fl_http_client.py, federated/fl_http_server.py."""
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


# Backward-compatible alias so existing saved checkpoints & imports keep working
WaterAnomalyMLP = CPSAnomalyMLP
