"""
ml/autoencoder.py
=================
Lightweight CPU-only PyTorch Autoencoder architectures shared between
Pipeline A (Sysmon 10-feature behavioral telemetry) and Pipeline B
(CIC-MalMem-2022 memory forensics).
"""

from __future__ import annotations

import torch
import torch.nn as nn


class SysmonAutoencoder(nn.Module):
    """
    Symmetric bottleneck autoencoder for 10-dimensional Sysmon behavioral vectors.
    Architecture: 10 -> 6 -> 3 -> 6 -> 10 (ReLU hidden layers, linear output).
    """

    def __init__(self, input_dim: int = 10) -> None:
        super().__init__()
        self.input_dim = input_dim
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 6),
            nn.ReLU(),
            nn.Linear(6, 3),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(3, 6),
            nn.ReLU(),
            nn.Linear(6, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


class MalMemAutoencoder(nn.Module):
    """
    Symmetric bottleneck autoencoder for CIC-MalMem-2022 memory forensics vectors.
    Architecture: input_dim -> 32 -> 16 -> 8 -> 16 -> 32 -> input_dim.
    """

    def __init__(self, input_dim: int) -> None:
        super().__init__()
        self.input_dim = input_dim
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, 32),
            nn.ReLU(),
            nn.Linear(32, 16),
            nn.ReLU(),
            nn.Linear(16, 8),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(8, 16),
            nn.ReLU(),
            nn.Linear(16, 32),
            nn.ReLU(),
            nn.Linear(32, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))
