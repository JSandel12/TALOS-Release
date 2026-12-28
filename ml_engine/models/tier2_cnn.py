"""Tier 2: Multi-Scale Character Sequence 1D-CNN with Masked Pooling (ONNX runtime; lazy PyTorch training class)."""

import json
import numpy as np
from typing import Tuple


class CharVocabulary:
    def __init__(self, max_length: int = 512):
        self.max_length = max_length
        self.pad_token = 0
        self.unk_token = 1
        self.char_to_idx = {"<PAD>": 0, "<UNK>": 1}
        for i, code in enumerate(range(32, 127), start=2):
            self.char_to_idx[chr(code)] = i

    def encode(self, text: str) -> np.ndarray:
        """Converts text into a fixed-length character integer array."""
        seq = np.zeros(self.max_length, dtype=np.int64)
        for i, ch in enumerate(text[: self.max_length]):
            seq[i] = self.char_to_idx.get(ch, self.unk_token)
        return seq

    def save(self, filepath: str):
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump({"max_length": self.max_length, "vocab": self.char_to_idx}, f, indent=2)

    @classmethod
    def load(cls, filepath: str) -> "CharVocabulary":
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        vocab = cls(max_length=data.get("max_length", 512))
        vocab.char_to_idx = data["vocab"]
        return vocab


def _build_cnn_class():
    import torch
    import torch.nn as nn
    import torch.nn.functional as F

    class MultiScaleCharCNN(nn.Module):
        def __init__(
            self,
            vocab_size: int = 256,
            embedding_dim: int = 64,
            num_filters: int = 128,
            filter_sizes: Tuple[int, ...] = (3, 5, 7, 9),
            dropout: float = 0.30,
            num_classes: int = 2
        ):
            super().__init__()
            self.embedding = nn.Embedding(vocab_size, embedding_dim, padding_idx=0)
            self.convs = nn.ModuleList([
                nn.Sequential(
                    nn.Conv1d(in_channels=embedding_dim, out_channels=num_filters, kernel_size=fs, padding=fs // 2),
                    nn.BatchNorm1d(num_filters),
                    nn.ReLU()
                )
                for fs in filter_sizes
            ])
            total_features = num_filters * len(filter_sizes)
            self.bn_dense = nn.BatchNorm1d(total_features)
            self.dropout = nn.Dropout(dropout)
            self.fc1 = nn.Linear(total_features, 128)
            self.fc2 = nn.Linear(128, num_classes)

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            mask = (x != 0).unsqueeze(1)
            embedded = self.embedding(x).transpose(1, 2)
            pooled_outputs = []
            for conv in self.convs:
                c = conv(embedded)
                c_masked = c.masked_fill(~mask, -1e9)
                p = F.adaptive_max_pool1d(c_masked, output_size=1).squeeze(-1)
                p = torch.where(p < -1e8, torch.zeros_like(p), p)
                pooled_outputs.append(p)
            cat = torch.cat(pooled_outputs, dim=1)
            cat = self.bn_dense(cat)
            cat = self.dropout(cat)
            dense = F.relu(self.fc1(cat))
            dense = self.dropout(dense)
            return self.fc2(dense)

    return MultiScaleCharCNN


def __getattr__(name: str):
    if name == "MultiScaleCharCNN":
        cls = _build_cnn_class()
        globals()["MultiScaleCharCNN"] = cls
        return cls
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
