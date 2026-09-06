from __future__ import annotations

import ast
from pathlib import Path

from qrypta.discovery.rules import PYTHON_API_RULES
from qrypta.domain import CryptoOccurrence, Evidence, EvidenceClass, SecurityPurpose


class PythonCryptoVisitor(ast.NodeVisitor):
    def __init__(self, source: str, filename: str) -> None:
        self.source = source
        self.lines = source.splitlines()
        self.filename = filename
        self.aliases: dict[str, str] = {}
        self.constants: dict[str, str | int] = {}
        self.occurrences: list[CryptoOccurrence] = []

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.aliases[alias.asname or alias.name] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        module = node.module or ""
        for alias in node.names:
            self.aliases[alias.asname or alias.name] = f"{module}.{alias.name}".strip(".")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Constant):
            if isinstance(node.value.value, (str, int)):
                self.constants[node.targets[0].id] = node.value.value
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        symbol = self._resolve(self._dotted(node.func))
        for rule in PYTHON_API_RULES:
            if any(symbol == candidate or symbol.endswith(f".{candidate}") for candidate in rule.symbols):
                variant = rule.variant or self._variant(symbol, node)
                is_random = rule.primitive == "RANDOM"
                purpose = self._hash_purpose(node) if rule.variant == "SHA-1" else rule.purpose
                self.occurrences.append(CryptoOccurrence(
                    algorithm_family=rule.algorithm_family,
                    algorithm_variant=variant,
                    primitive=rule.primitive,
                    operation=rule.operation,
                    purpose=purpose,
                    evidence_class=EvidenceClass.CONFIRMED_USAGE,
                    confidence=rule.confidence,
                    evidence=Evidence(
                        source_file=self.filename,
                        start_line=node.lineno,
                        end_line=getattr(node, "end_lineno", node.lineno),
                        excerpt=self._excerpt(node.lineno),
                        rule_id=rule.rule_id,
                    ),
                    provider="Python standard library" if is_random else None,
                    library=symbol.split(".", 1)[0],
                    metadata={"api": symbol} if is_random else {},
                ))
        if symbol in {"jwt.encode", "jwt.decode"}:
            algorithm = self._jwt_algorithm(node)
            if algorithm == "RS256":
                self.occurrences.append(CryptoOccurrence(
                    algorithm_family="RSA", algorithm_variant="RSA-SHA256", primitive="JWT_SIGNATURE",
                    operation="SIGN" if symbol.endswith("encode") else "VERIFY", purpose=SecurityPurpose.DIGITAL_SIGNATURE,
                    evidence_class=EvidenceClass.CONFIRMED_USAGE, confidence=97,
                    evidence=Evidence(self.filename, node.lineno, getattr(node, "end_lineno", node.lineno), self._excerpt(node.lineno), "PY-JWT-RS256"),
                    library="jwt",
                ))
        self.generic_visit(node)

    def _hash_purpose(self, node: ast.Call) -> SecurityPurpose:
        """Use integrity semantics only when the local expression provides evidence."""
        start = max(0, node.lineno - 2)
        end = min(len(self.lines), getattr(node, "end_lineno", node.lineno) + 1)
        context = " ".join(self.lines[start:end]).lower()
        integrity_terms = ("checksum", "integrity", "expected_digest", "verify_digest", "compare_digest")
        return SecurityPurpose.DATA_INTEGRITY if any(term in context for term in integrity_terms) else SecurityPurpose.HASHING

    def _jwt_algorithm(self, node: ast.Call) -> str | None:
        for keyword in node.keywords:
            if keyword.arg not in {"algorithm", "algorithms"}:
                continue
            value = keyword.value
            if isinstance(value, (ast.List, ast.Tuple)) and value.elts:
                value = value.elts[0]
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                return value.value.upper()
            if isinstance(value, ast.Name):
                constant = self.constants.get(value.id)
                return str(constant).upper() if constant is not None else None
        return None

    def _dotted(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            prefix = self._dotted(node.value)
            return f"{prefix}.{node.attr}" if prefix else node.attr
        return ""

    def _resolve(self, symbol: str) -> str:
        head, dot, tail = symbol.partition(".")
        resolved = self.aliases.get(head, head)
        return f"{resolved}{dot}{tail}" if dot else resolved

    def _variant(self, symbol: str, node: ast.Call) -> str | None:
        name = symbol.rsplit(".", 1)[-1].upper()
        digest_variant = {"SHA256": "SHA-256", "SHA384": "SHA-384", "SHA512": "SHA-512"}.get(name)
        if digest_variant:
            return digest_variant
        if symbol.endswith("AESGCM.generate_key"):
            key_bits = self._integer_keyword(node, "bit_length")
            return f"AES-{key_bits}-GCM" if key_bits else "AES-GCM"
        if symbol.endswith("AESGCM"):
            return "AES-GCM"
        if symbol.endswith("AESSIV"):
            return "AES-SIV"
        if symbol.endswith("rsa.generate_private_key"):
            key_bits = self._integer_keyword(node, "key_size")
            return f"RSA-{key_bits}" if key_bits else None
        return None

    @staticmethod
    def _integer_keyword(node: ast.Call, name: str) -> int | None:
        for keyword in node.keywords:
            if keyword.arg == name and isinstance(keyword.value, ast.Constant) and isinstance(keyword.value.value, int):
                return keyword.value.value
        return None

    def _excerpt(self, line: int) -> str:
        return self.lines[line - 1].strip()[:500] if 0 < line <= len(self.lines) else ""


def scan_python(path: Path, relative_name: str) -> tuple[list[CryptoOccurrence], list[str]]:
    try:
        source = path.read_text(encoding="utf-8", errors="strict")
        tree = ast.parse(source, filename=relative_name)
    except (UnicodeError, SyntaxError, OSError) as exc:
        return [], [f"{relative_name}: {type(exc).__name__}"]
    visitor = PythonCryptoVisitor(source, relative_name)
    visitor.visit(tree)
    return visitor.occurrences, []
