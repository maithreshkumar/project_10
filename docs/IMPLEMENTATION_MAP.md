# Implementation map

Status meanings: **implemented** is executable code in this repository; **foundation** is a working contract with adapters still to add; **planned** has no complete implementation yet.

| Finalized area | Status | Current implementation | Next production slice |
|---|---|---|---|
| React/TypeScript/Vite UI | Implemented | Dark-first responsive posture dashboard, scan configuration, search, risk visualizations | Bind all widgets to API, add inventory/detail/graph routes |
| FastAPI/Pydantic/SQLAlchemy/MySQL | Foundation | Tenant-scoped project, scan, occurrence, dashboard APIs and normalized models | Complete models, Alembic initial revision, pagination and filtering |
| Celery/Redis/SSE | Implemented slice | Dedicated static-analysis route, state machine, cancellation, retries, state-backed SSE | Redis event fan-out, resumable shards, benchmark queue |
| MinIO | Implemented slice | Private object retrieval by key into isolated workspace | Upload session API, retention, versioning, presigned-download policy |
| Safe ingestion | Implemented slice | ZIP/TAR traversal, link, device, count, size, and ratio defenses | OCI whiteout handling, Git mirror allowlisting, antivirus adapter |
| Source discovery | Foundation | Python AST, import aliases, constants, evidence, purpose classification | Tree-sitter adapters for JS/TS, Java, Go, C/C++, C#, Rust; data flow and call graph |
| Dependency discovery | Foundation | Non-executing manifest capability recognition | Format-native lockfile parsers and transitive graph |
| Configuration discovery | Foundation | Safe JSON/TOML/YAML and line-oriented rules | Nginx, Apache, OpenSSH, Java security, Kubernetes, VPN adapters |
| Certificates/key stores | Foundation | `cryptography` PEM/DER X.509 adapter; separate public-key/signature evidence; metadata-only private-key detection | PKCS#12 and pyjks adapters, chains, SAN and extension UI |
| Binary discovery | Planned | Worker isolation contract | LIEF PE/ELF/Mach-O adapter, imports/symbols/OIDs/constants |
| Container discovery | Planned | Safe tar substrate | OCI manifest/layer reconstruction with whiteouts and scanner reuse |
| TLS discovery | Planned | Permission boundary in UI/API architecture | DNS-rebinding-safe HTTPS probe with approved-range policy |
| Correlated asset graph | Foundation | Normalized occurrence storage and explicit stage | Relationship model, identity rules, deduplication, traversal API |
| Versioned crypto intelligence | Implemented slice | Purpose-aware JSON knowledge base and deterministic classifications | Signed updates, standards references, policy overlays |
| Mosca XYZ and HNDL | Implemented | Configurable strict `X + Y > Z`; HNDL excluded from signature-only uses | Persist organizational scenarios and per-asset lifetimes |
| Migration priority | Implemented | Locked 35/30/25/10 formula and exact severity bands | Policy-tunable weight versioning |
| Crypto-agility | Foundation | Locked eight-dimension weighted scoring with strict input validation | Evidence extraction, assessment records, dimension drill-down |
| Migration planning | Implemented slice | Purpose-aware dependency DAG | Blocker evidence, blast-radius traversal, approval workflow |
| PQC laboratory | Planned | Queue boundary reserved | OpenSSL 3.5+ native C harness, profiles, environment capture, ACVP vectors |
| CBOM, policy, baseline, drift | Planned | Navigation and module boundaries | CycloneDX import/export, signed policies, immutable baselines |
| Reports/integrations | Planned | CLI JSON output | PDF/JSON/SARIF, CI gate, webhooks, ticketing adapters |
| Enterprise security | Foundation | JWT validation, RBAC hook, org/project query scoping, generic errors, private networks | OIDC/SAML, SCIM, MFA, API tokens, audit hash chain, rate limits |
| Observability and QA | Foundation | Health endpoint and semantic/security tests | OpenTelemetry, Prometheus, fuzzing, integration and authorization matrix |

## Non-negotiable invariants

1. Uploaded code, binaries, and containers are never executed.
2. MySQL is authoritative; Redis is transient coordination only.
3. All persistent and cached keys are tenant-scoped.
4. Detection confidence never changes business impact or technical risk.
5. `CAPABILITY`, `CONFIGURED`, `INDIRECT_USAGE`, and `CONFIRMED_USAGE` remain distinct.
6. Recommendations are selected by security purpose; signature RSA never maps to ML-KEM.
7. The CRQC horizon is an explicit scenario input, never a hard-coded prediction.
8. Parser failure results in `PARTIAL` or `FAILED`, never “no findings.”
9. Raw private keys and secrets never enter logs, reports, API responses, or finding evidence.
10. Rule, scanner, knowledge-base, policy, and benchmark versions travel with their results.
