"""
Shared PyTorch MLP model for Objective 3 Phase 9 Federated Learning (FedAvg).
"""

import torch
import torch.nn as nn


class WaterAnomalyMLP(nn.Module):
    def __init__(self, input_dim: int, num_classes: int = 3):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.ReLU(),
            nn.Linear(16, num_classes),
        )

    def forward(self, x):
        return self.net(x)
