from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True, slots=True)
class CorpusMetrics:
    true_positives: int
    false_positives: int
    false_negatives: int

    @property
    def precision(self) -> float:
        denominator = self.true_positives + self.false_positives
        return self.true_positives / denominator if denominator else 1.0

    @property
    def recall(self) -> float:
        denominator = self.true_positives + self.false_negatives
        return self.true_positives / denominator if denominator else 1.0

    @property
    def f1(self) -> float:
        denominator = self.precision + self.recall
        return 2 * self.precision * self.recall / denominator if denominator else 0.0


def classification_metrics(expected: Iterable[str], observed: Iterable[str]) -> CorpusMetrics:
    """Calculate exact-set metrics for a named, versioned deterministic corpus."""
    expected_set = set(expected)
    observed_set = set(observed)
    return CorpusMetrics(
        true_positives=len(expected_set & observed_set),
        false_positives=len(observed_set - expected_set),
        false_negatives=len(expected_set - observed_set),
    )
