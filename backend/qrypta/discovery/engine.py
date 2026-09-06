from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from qrypta.discovery.python_ast import scan_python
from qrypta.discovery.certificates import scan_certificate
from qrypta.discovery.structured import scan_config, scan_dependency_manifest
from qrypta.discovery.source_code import scan_binary, scan_source, scan_sql
from qrypta.discovery.correlation import correlate_occurrences
from qrypta.domain import CryptoOccurrence


@dataclass(slots=True)
class DiscoveryResult:
    occurrences: list[CryptoOccurrence] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    files_examined: int = 0


class DiscoveryEngine:
    config_names = {"nginx.conf", "sshd_config", "openssl.cnf", ".env"}
    config_suffixes = {".json", ".yaml", ".yml", ".toml", ".ini", ".conf", ".env"}
    manifest_names = {"requirements.txt", "pyproject.toml", "poetry.lock", "uv.lock", "pipfile", "pipfile.lock", "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pom.xml", "build.gradle", "build.gradle.kts", "go.mod", "go.sum", "cargo.toml", "cargo.lock", "packages.lock.json", "directory.packages.props", "cmakelists.txt", "vcpkg.json"}
    certificate_suffixes = {".pem", ".crt", ".cer", ".der"}
    source_suffixes = {".js", ".jsx", ".ts", ".tsx", ".java", ".go", ".rs", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs"}
    binary_suffixes = {".exe", ".dll", ".so", ".dylib", ".a", ".o", ".class", ".jar"}

    def scan_directory(self, root: Path) -> DiscoveryResult:
        root = root.resolve(strict=True)
        result = DiscoveryResult()
        for path in root.rglob("*"):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(root).as_posix()
            result.files_examined += 1
            name = path.name.lower()
            if path.suffix.lower() in self.certificate_suffixes:
                found, errors = scan_certificate(path, relative)
            elif path.suffix.lower() == ".py":
                found, errors = scan_python(path, relative)
            elif path.suffix.lower() in self.source_suffixes:
                found, errors = scan_source(path, relative)
            elif path.suffix.lower() == ".sql":
                found, errors = scan_sql(path, relative)
            elif name in self.manifest_names:
                found, errors = scan_dependency_manifest(path, relative)
                if path.suffix.lower() in self.config_suffixes:
                    config_found, config_errors = scan_config(path, relative)
                    found += config_found
                    errors += config_errors
            elif name in self.config_names or path.suffix.lower() in self.config_suffixes:
                found, errors = scan_config(path, relative)
            else:
                found, errors = scan_binary(path, relative) if path.suffix.lower() in self.binary_suffixes or not path.suffix else ([], [])
            result.occurrences.extend(found)
            result.errors.extend(errors)
        result.occurrences = correlate_occurrences(result.occurrences)
        return result
