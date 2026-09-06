from dataclasses import dataclass

from qrypta.domain import SecurityPurpose


@dataclass(frozen=True, slots=True)
class PlanStep:
    id: str
    title: str
    depends_on: tuple[str, ...]


def build_plan(purpose: SecurityPurpose, has_hardcoded_algorithm: bool, has_schema_blocker: bool) -> tuple[PlanStep, ...]:
    steps: list[PlanStep] = []
    if has_hardcoded_algorithm:
        steps.append(PlanStep("abstract", "Introduce an algorithm-neutral provider interface", ()))
    if has_schema_blocker:
        steps.append(PlanStep("schema", "Remove key, signature, and certificate size assumptions", ()))
    foundations = tuple(step.id for step in steps)
    target = "ML-KEM capable key establishment" if purpose in {SecurityPurpose.KEY_ESTABLISHMENT, SecurityPurpose.TLS_KEY_ESTABLISHMENT} else "ML-DSA or SLH-DSA capable signing" if purpose == SecurityPurpose.DIGITAL_SIGNATURE else "policy-approved replacement"
    steps.append(PlanStep("provider", f"Upgrade libraries and providers for {target}", foundations))
    steps.append(PlanStep("transition", "Enable dual-stack or hybrid transition mode as policy requires", ("provider",)))
    steps.append(PlanStep("validate", "Run compatibility, negative, and rollback tests", ("transition",)))
    steps.append(PlanStep("prefer", "Prefer the PQC-capable configuration", ("validate",)))
    steps.append(PlanStep("retire", "Disable classical-only use and retire legacy keys", ("prefer",)))
    return tuple(steps)

