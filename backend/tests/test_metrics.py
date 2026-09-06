from qrypta.discovery.metrics import classification_metrics


def test_classification_metrics_are_exact_and_not_marketing_claims() -> None:
    metrics = classification_metrics(
        {"python:RSA-SHA256:SIGN", "java:RSA:ENCRYPT", "python:AES-ECB:ENCRYPT"},
        {"python:RSA-SHA256:SIGN", "java:RSA:ENCRYPT", "python:SHA-1:HASH"},
    )
    assert metrics.true_positives == 2
    assert metrics.false_positives == 1
    assert metrics.false_negatives == 1
    assert metrics.precision == 2 / 3
    assert metrics.recall == 2 / 3
    assert metrics.f1 == 2 / 3


def test_empty_corpus_has_defined_precision_and_recall() -> None:
    metrics = classification_metrics([], [])
    assert metrics.precision == 1.0
    assert metrics.recall == 1.0
    assert metrics.f1 == 1.0
