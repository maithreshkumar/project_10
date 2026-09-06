# Threat model and release gates

Qrypta accepts hostile repositories, archives, binaries, certificates, container layers, configuration, and network targets. Its release gate therefore covers these control families:

- object-, function-, and property-level authorization across every project, scan, occurrence, report, policy, and artifact query
- authentication/session rotation, scoped automation tokens, server-side RBAC, CSRF and strict CORS
- parameterized SQL and argument-array subprocess execution with no shell interpolation
- SSRF prevention after DNS resolution, redirect revalidation, private/metadata range blocking, and approved target policy
- path traversal, hardlink/symlink escape, ZIP/TAR bombs, sparse-file, count, byte, parser CPU, and wall-clock limits
- isolated rootless workers with no Docker socket, no unnecessary network egress, read-only roots, dropped capabilities, and no-new-privileges
- private MinIO buckets, immutable object identity, short-lived authorized downloads, and no raw secret/private-key retention
- authenticated private Redis/MySQL networks, registered JSON-only Celery tasks, tenant-scoped cache keys, and versioned cache identity
- safe YAML and XML, React escaping, CSP, export formula escaping, structured logs, and fail-closed exceptional states
- pinned and verified dependencies, trusted registries, SBOMs, signed rule/knowledge updates, CI secret isolation, and no unverified AI-suggested packages
- immutable audited policy/baseline/suppression changes with dedicated permissions and historical versions

Every control needs a negative test proving that the forbidden action fails. A successful happy-path test is not evidence of an effective security boundary.

