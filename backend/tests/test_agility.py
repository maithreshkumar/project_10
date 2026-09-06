import pytest

from qrypta.agility.scoring import WEIGHTS, score_agility


def test_locked_agility_weights() -> None:
    assert sum(WEIGHTS.values()) == 1
    assert score_agility({name: 80 for name in WEIGHTS}).score == 80


def test_agility_requires_every_dimension() -> None:
    with pytest.raises(ValueError):
        score_agility({"algorithm_abstraction": 100})

