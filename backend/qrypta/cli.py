import argparse
import json
from pathlib import Path

from qrypta.discovery import DiscoveryEngine
from qrypta.intelligence import assess_occurrence


def main() -> None:
    parser = argparse.ArgumentParser(prog="qrypta", description="Deterministic cryptographic discovery scanner")
    parser.add_argument("path", type=Path)
    parser.add_argument("--fail-priority", type=int, default=75)
    args = parser.parse_args()
    result = DiscoveryEngine().scan_directory(args.path)
    output = []
    for occurrence in result.occurrences:
        risk = assess_occurrence(occurrence)
        output.append({"algorithm": occurrence.algorithm_variant or occurrence.algorithm_family, "purpose": occurrence.purpose, "evidence_class": occurrence.evidence_class, "confidence": occurrence.confidence, "source": occurrence.evidence.source_file, "line": occurrence.evidence.start_line, "quantum_status": risk.quantum_status, "classical_status": risk.classical_status, "risk_family": risk.risk_family, "risk_type": risk.risk_type, "is_finding": risk.is_finding, "priority": risk.migration_priority, "severity": risk.severity, "recommendations": risk.recommendations})
    print(json.dumps({"files_examined": result.files_examined, "occurrences": output, "parser_errors": result.errors}, indent=2))


if __name__ == "__main__":
    main()
