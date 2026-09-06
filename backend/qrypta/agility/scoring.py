from dataclasses import dataclass


WEIGHTS = {
    "algorithm_abstraction": .20,
    "configuration_flexibility": .15,
    "api_library_coupling": .15,
    "data_schema_flexibility": .15,
    "protocol_flexibility": .10,
    "key_management_flexibility": .10,
    "dependency_provider_flexibility": .10,
    "test_migration_readiness": .05,
}


@dataclass(frozen=True, slots=True)
class AgilityAssessment:
    score: int
    dimensions: dict[str, int]
    weights: dict[str, float]


def score_agility(dimensions: dict[str, int]) -> AgilityAssessment:
    missing = set(WEIGHTS) - set(dimensions)
    extra = set(dimensions) - set(WEIGHTS)
    if missing or extra:
        raise ValueError(f"dimension mismatch; missing={sorted(missing)}, extra={sorted(extra)}")
    if any(value < 0 or value > 100 for value in dimensions.values()):
        raise ValueError("agility dimensions must be between 0 and 100")
    score = round(sum(dimensions[name] * weight for name, weight in WEIGHTS.items()))
    return AgilityAssessment(score, dict(dimensions), dict(WEIGHTS))

