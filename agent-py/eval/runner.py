"""Evaluation harness: precision, recall, and false-positive rate."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Metrics:
    precision: float
    recall: float
    false_positive_rate: float


def compute(tp: int, fp: int, fn: int, tn: int) -> Metrics:
    """Compute metrics from confusion counts."""
    precision = tp / (tp + fp) if tp + fp else 1.0
    recall = tp / (tp + fn) if tp + fn else 1.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return Metrics(precision, recall, fpr)
