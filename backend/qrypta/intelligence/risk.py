from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from decimal import Decimal, ROUND_HALF_UP
from importlib.resources import files
from typing import Any

from qrypta.domain import CryptoOccurrence, EvidenceClass, QuantumStatus, SecurityPurpose

RISK_MODEL_VERSION = "2027.01"
RULE_SET_VERSION = "2027.01"
RECOMMENDATION_MODEL_VERSION = "2027.01"


@dataclass(frozen=True, slots=True)
class MoscaResult:
    protection_years: float
    migration_years: float
    threat_horizon_years: float
    exposed: bool
    margin_years: float


@dataclass(frozen=True, slots=True)
class RecommendationCandidate:
    candidate: str
    standards_status: str
    purpose_match: str
    library_support: str
    protocol_support: str
    compatibility_status: str
    reason: str
    confidence: int
    standards_organization: str = "NIST"
    standard_document: str = ""
    policy_status: str = "GENERAL"
    benchmark_evidence: str = "NOT_MEASURED"


@dataclass(frozen=True, slots=True)
class RiskAssessment:
    quantum_status: QuantumStatus
    classical_status: str
    risk_family: str
    technical_exposure: int | None
    timeline_urgency: int | None
    business_impact: int | None
    exposure: int | None
    raw_score: float | None
    priority: int | None
    severity: str
    hndl_status: str
    hndl_applicable: bool
    hndl_reason: str
    risk_type: str
    recommendations: tuple[str, ...]
    recommendation_candidates: tuple[RecommendationCandidate, ...]
    explanation: dict[str, str]
    context_assumptions: tuple[str, ...]
    is_finding: bool
    review_required: bool
    risk_model_version: str
    knowledge_base_version: str
    rule_set_version: str


def _knowledge() -> dict[str, Any]:
    path = files("qrypta.intelligence").joinpath("knowledge_base.json")
    return json.loads(path.read_text(encoding="utf-8"))


def knowledge_base_version() -> str:
    return str(_knowledge()["version"])


def standards_registry_version() -> str:
    return str(_knowledge()["standards_registry_version"])


def mosca(protection_years: float, migration_years: float, threat_horizon_years: float) -> MoscaResult:
    if min(protection_years, migration_years, threat_horizon_years) < 0:
        raise ValueError("Mosca inputs must be non-negative")
    margin = protection_years + migration_years - threat_horizon_years
    return MoscaResult(protection_years, migration_years, threat_horizon_years, margin > 0, margin)


def severity_band(score: int) -> str:
    if score < 0 or score > 100:
        raise ValueError("priority must be between 0 and 100")
    return "LOW" if score < 25 else "MEDIUM" if score < 50 else "HIGH" if score < 75 else "VERY_HIGH" if score < 90 else "CRITICAL"


def calculate_priority(technical_exposure: float, timeline_urgency: float, business_impact: float, exposure: float) -> tuple[float, int, str]:
    values = (technical_exposure, timeline_urgency, business_impact, exposure)
    if any(value < 0 or value > 100 for value in values):
        raise ValueError("priority dimensions must be between 0 and 100")
    raw = sum(Decimal(str(value)) * weight for value, weight in zip(values, (Decimal("0.35"), Decimal("0.30"), Decimal("0.25"), Decimal("0.10"))))
    display = int(raw.quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    return float(raw), display, severity_band(display)


def migration_priority(technical_exposure: float, timeline_urgency: float, business_impact: float, exposure: float) -> tuple[int, str]:
    _, display, severity = calculate_priority(technical_exposure, timeline_urgency, business_impact, exposure)
    return display, severity


def _record_for(occurrence: CryptoOccurrence, knowledge: dict[str, Any]) -> dict[str, Any] | None:
    algorithms = knowledge["algorithms"]
    return algorithms.get(occurrence.algorithm_variant) or algorithms.get(occurrence.algorithm_family)


def _is_inventory_only_asset(occurrence: CryptoOccurrence) -> bool:
    return occurrence.evidence_class == EvidenceClass.CAPABILITY or occurrence.primitive in {
        "PROTOCOL_VERSION", "MIGRATION_BLOCKER", "CRYPTO_PROVIDER", "CRYPTO_LIBRARY", "RANDOM",
        "CIPHER_SUITE", "HYBRID_KEY_AGREEMENT",
    }


def _risk_type(occurrence: CryptoOccurrence, record: dict[str, Any], hndl_status: str) -> str:
    if record.get("risk_type"):
        return str(record["risk_type"])
    if occurrence.purpose == SecurityPurpose.DIGITAL_SIGNATURE:
        return "FUTURE_SOFTWARE_FORGERY" if occurrence.metadata.get("artifact_role") == "firmware" else "FUTURE_SIGNATURE_FORGERY"
    if occurrence.purpose == SecurityPurpose.CERTIFICATE_AUTHENTICATION:
        return "FUTURE_AUTHENTICATION_FORGERY"
    if occurrence.purpose == SecurityPurpose.CERTIFICATE_SIGNATURE:
        return "FUTURE_CERTIFICATE_FORGERY"
    if occurrence.purpose in {SecurityPurpose.PUBLIC_KEY_ENCRYPTION, SecurityPurpose.KEY_ESTABLISHMENT, SecurityPurpose.TLS_KEY_ESTABLISHMENT}:
        return "HNDL_EXPOSURE" if hndl_status == "APPLICABLE" else "FUTURE_CONFIDENTIALITY_BREAK"
    return "QUANTUM_VULNERABLE_PUBLIC_KEY_CRYPTOGRAPHY"


def _hndl(occurrence: CryptoOccurrence, quantum_status: QuantumStatus) -> tuple[str, bool, str, int, tuple[str, ...]]:
    if occurrence.purpose == SecurityPurpose.UNKNOWN and quantum_status == QuantumStatus.QUANTUM_VULNERABLE:
        return (
            "UNDETERMINED", False,
            "The public-key operation was confirmed, but its security purpose could not be established. Confidentiality relevance and data lifetime must be determined before HNDL can be assessed.",
            40, ("Timeline urgency defaults to 40 while the security purpose is undetermined.",),
        )
    if occurrence.algorithm_variant == "AES-ECB":
        return (
            "NOT_APPLICABLE", False,
            "This finding concerns a current classical symmetric-encryption mode weakness. ECB leaks plaintext structure and provides no authentication; the primary risk is not Shor-vulnerable public-key confidentiality.",
            40, (),
        )
    confidentiality_use = occurrence.purpose in {
        SecurityPurpose.KEY_ESTABLISHMENT, SecurityPurpose.TLS_KEY_ESTABLISHMENT, SecurityPurpose.PUBLIC_KEY_ENCRYPTION,
    }
    if not confidentiality_use or quantum_status != QuantumStatus.QUANTUM_VULNERABLE:
        return "NOT_APPLICABLE", False, "The detected use does not protect long-lived confidentiality.", 40, ()
    lifetime = occurrence.metadata.get("data_lifetime_years")
    migration = occurrence.metadata.get("migration_time_years")
    horizon = occurrence.metadata.get("quantum_threat_horizon_years")
    if not all(isinstance(value, (int, float)) for value in (lifetime, migration, horizon)):
        return (
            "INSUFFICIENT_CONTEXT", False,
            "Confidentiality use is present, but protection lifetime, migration time, and threat horizon are not all known.",
            40, ("Timeline urgency defaults to 40 until X, Y, and Z are configured.",),
        )
    result = mosca(float(lifetime), float(migration), float(horizon))
    urgency = 90 if result.margin_years >= 5 else 80 if result.exposed else 35
    if result.exposed:
        return "APPLICABLE", True, f"X + Y exceeds Z by {result.margin_years:g} years for a confidentiality-relevant use.", urgency, ()
    return "NOT_CURRENTLY_EXPOSED", False, f"X + Y does not exceed Z (margin {result.margin_years:g} years).", urgency, ()


def _recommendations(record: dict[str, Any], purpose: SecurityPurpose, knowledge: dict[str, Any], organization_policy: str | None = None) -> tuple[RecommendationCandidate, ...]:
    profile = knowledge.get("policy_profiles", {}).get(organization_policy or "", {})
    keys = profile.get("recommendation_keys", {}).get(purpose.value) or record.get("migration", {}).get(purpose.value, ())
    catalog = knowledge.get("recommendations", {})
    return tuple(RecommendationCandidate(**catalog[key]) for key in keys if key in catalog)


def _exposure_score(occurrence: CryptoOccurrence) -> int:
    explicit = occurrence.metadata.get("deployment_exposure")
    if isinstance(explicit, (int, float)):
        return max(0, min(100, int(explicit)))
    if occurrence.metadata.get("internet_facing") is True:
        return 75
    if occurrence.metadata.get("internal_only") is True:
        return 30
    return 50


def assess_occurrence(occurrence: CryptoOccurrence) -> RiskAssessment:
    knowledge = _knowledge()
    kb_version = str(knowledge["version"])
    if occurrence.primitive in {"PRIVATE_KEY_MATERIAL", "PUBLIC_KEY_MATERIAL"}:
        record = _record_for(occurrence, knowledge)
        quantum = QuantumStatus(record["quantum_status"]) if record else QuantumStatus.UNKNOWN
        classical = str(record.get("classical_status", "UNKNOWN")) if record else "UNKNOWN"
        return RiskAssessment(
            quantum, classical, "INVENTORY_ONLY", 0, 0, 0, 0, None, None, "NONE",
            "UNASSESSED", False, "Algorithmic status is known, but operational risk requires a linked deployment purpose.",
            "INVENTORY_ONLY", (), (), {
                "why_flagged": "Parsed key material is retained as inventory without creating an operational vulnerability finding.",
                "why_risk_type": "Algorithmic quantum susceptibility is separate from deployment risk.",
                "why_recommendation": "Link the key to its certificate, protocol, or application use before selecting a migration.",
            }, (), False, False, RISK_MODEL_VERSION, kb_version, RULE_SET_VERSION,
        )
    if _is_inventory_only_asset(occurrence):
        return RiskAssessment(
            QuantumStatus.UNKNOWN, "NOT_ASSESSED", "INVENTORY_ONLY", 0, 0, 0, 0, None, None, "NONE",
            "NOT_APPLICABLE", False, "Asset category is inventory context and is not scored as a cryptographic algorithm.",
            "INVENTORY_ONLY", (), (), {
                "why_flagged": "This asset is retained as inventory context and does not create an actionable finding.",
                "why_risk_type": "Providers, protocol versions, schema constraints, random-function categories, and unlinked key material are not algorithms.",
                "why_recommendation": "No migration recommendation is made without an assessed algorithm use.",
            }, (), False, False, RISK_MODEL_VERSION, kb_version, RULE_SET_VERSION,
        )
    record = _record_for(occurrence, knowledge)
    if not record:
        justified = occurrence.evidence_class in {EvidenceClass.CONFIRMED_USAGE, EvidenceClass.CONFIGURED}
        return RiskAssessment(
            QuantumStatus.UNKNOWN, "UNKNOWN", "REVIEW_REQUIRED", None, None, None, _exposure_score(occurrence),
            None, None, "REVIEW", "INSUFFICIENT_CONTEXT", False,
            "The algorithm is unknown, so confidentiality and HNDL applicability cannot be inferred.",
            "UNASSESSED", (), (), {
                "why_flagged": "Evidence indicates cryptographic behavior, but the deterministic knowledge base cannot identify the algorithm.",
                "why_risk_type": "Unknown mathematics must be reviewed rather than assigned a fabricated quantum risk.",
                "why_recommendation": "Identify the algorithm, parameters, provider, and purpose before selecting a migration target.",
            }, ("Technical risk is unassessed; detection confidence remains separate.",), justified, justified,
            RISK_MODEL_VERSION, kb_version, RULE_SET_VERSION,
        )
    quantum_status = QuantumStatus(record["quantum_status"])
    classical_status = str(record.get("classical_status", "ACCEPTABLE"))
    if occurrence.algorithm_family == "RSA" and occurrence.algorithm_variant in {None, "RSA"} and occurrence.key_size is None:
        classical_status = "UNKNOWN"
    finding = bool(record.get("finding", quantum_status == QuantumStatus.QUANTUM_VULNERABLE))
    risk_family = str(record.get("risk_family", "QUANTUM_MIGRATION" if quantum_status == QuantumStatus.QUANTUM_VULNERABLE else "INVENTORY_ONLY"))
    hndl_status, hndl_applicable, hndl_reason, timeline, assumptions = _hndl(occurrence, quantum_status)
    risk_type = _risk_type(occurrence, record, hndl_status) if finding else "INVENTORY_ONLY"
    if risk_family == "MIXED_CLASSICAL_QUANTUM":
        timeline = max(timeline, 74)
        assumptions += ("Timeline urgency is raised because this occurrence is already classically weak.",)
    policy = occurrence.metadata.get("organization_policy")
    candidates = _recommendations(record, occurrence.purpose, knowledge, str(policy) if policy else None)
    technical = int(record.get("technical_exposure", 0))
    business = occurrence.metadata.get("business_impact")
    if not isinstance(business, (int, float)):
        business = 50
        assumptions += ("Business impact defaults to 50 until organization context is configured.",)
    exposure = occurrence.metadata.get("exposure_score")
    if not isinstance(exposure, (int, float)):
        exposure = _exposure_score(occurrence)
        assumptions += ("Exposure defaults to 50 because deployment context is unavailable." if exposure == 50 else f"Exposure is {exposure} from explicit deployment context.",)
    if finding:
        raw_score, priority, severity = calculate_priority(technical, timeline, float(business), float(exposure))
    else:
        raw_score, priority, severity = None, None, "NONE"
    attack = str(record.get("attack") or "no known quantum break")
    return RiskAssessment(
        quantum_status, classical_status, risk_family, technical, timeline, int(business), int(exposure), raw_score, priority, severity,
        hndl_status, hndl_applicable, hndl_reason, risk_type,
        tuple(candidate.candidate for candidate in candidates), candidates, {
            "why_flagged": str(record.get("why_flagged", f"{occurrence.algorithm_variant or occurrence.algorithm_family} is classified using {attack}.")),
            "why_purpose": "The detector could not establish whether this operation signs, encrypts, authenticates, or establishes keys." if occurrence.purpose == SecurityPurpose.UNKNOWN else f"Parser and configuration semantics classify this occurrence as {occurrence.purpose.value}.",
            "why_risk_type": f"The inferred purpose is {occurrence.purpose.value}; this maps to {risk_type} rather than a generic algorithm label.",
            "why_hndl": hndl_reason,
            "why_score": f"Raw score {raw_score:g} = technical {technical}×35% + timeline {timeline}×30% + business {int(business)}×25% + exposure {int(exposure)}×10%; ROUND_HALF_UP displays {priority}." if raw_score is not None else "This inventory item is not assigned a migration-priority score.",
            "why_recommendation": "Review the operation purpose before selecting an ML-KEM or signature-family migration." if occurrence.purpose == SecurityPurpose.UNKNOWN else "Candidates are purpose-matched and retain explicit standards and compatibility qualifications.",
        }, assumptions, finding, occurrence.confidence < 80 or (finding and occurrence.purpose == SecurityPurpose.UNKNOWN), RISK_MODEL_VERSION, kb_version, RULE_SET_VERSION,
    )


def assessment_payload(assessment: RiskAssessment) -> dict[str, Any]:
    payload = asdict(assessment)
    payload["quantum_status"] = assessment.quantum_status.value
    payload["recommendations"] = list(assessment.recommendations)
    payload["recommendation_candidates"] = [asdict(candidate) for candidate in assessment.recommendation_candidates]
    payload["context_assumptions"] = list(assessment.context_assumptions)
    return payload
