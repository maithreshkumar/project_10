from __future__ import annotations

import hashlib
import asyncio
import tempfile
from pathlib import Path

from celery import Celery
from minio import Minio
from sqlalchemy import select

from qrypta.config import get_settings
from qrypta.database import SessionFactory, engine
from qrypta.discovery import DiscoveryEngine
from qrypta.domain import ScanState
from qrypta.ingestion import ArchiveLimits, safe_extract
from qrypta.intelligence import assessment_payload, assess_occurrence, knowledge_base_version
from qrypta.intelligence.risk import RISK_MODEL_VERSION, RULE_SET_VERSION, RECOMMENDATION_MODEL_VERSION, standards_registry_version
from qrypta.models import ArtifactUpload, Occurrence, Scan

settings = get_settings()
celery = Celery("qrypta", broker=settings.redis_url, backend=settings.redis_url)
celery.conf.update(task_serializer="json", accept_content=["json"], result_serializer="json", task_acks_late=True, worker_prefetch_multiplier=1, task_routes={"qrypta.worker.execute_scan": {"queue": "static-analysis"}})


async def _state(scan_id: str, organization_id: str, state: ScanState, detail: str, current: int = 0, total: int = 0) -> Scan:
    async with SessionFactory() as session:
        scan = await session.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == organization_id).with_for_update())
        if scan is None:
            raise RuntimeError("scan not found")
        if scan.state == ScanState.CANCELLED:
            raise RuntimeError("scan cancelled")
        scan.state, scan.stage_detail = state, detail
        scan.progress_current, scan.progress_total = current, total
        await session.commit()
        await session.refresh(scan)
        return scan


@celery.task(bind=True, autoretry_for=(OSError,), retry_backoff=True, max_retries=3)
def execute_scan(self, scan_id: str, organization_id: str, upload_id: str) -> dict:
    return asyncio.run(_execute_scan(scan_id, organization_id, upload_id))


async def _execute_scan(scan_id: str, organization_id: str, upload_id: str) -> dict:
    minio = Minio(settings.minio_endpoint, access_key=settings.minio_access_key, secret_key=settings.minio_secret_key.get_secret_value(), secure=settings.environment == "production")
    limits = ArchiveLimits(settings.max_archive_files, settings.max_expanded_bytes, settings.max_compression_ratio)
    try:
        async with SessionFactory() as session:
            row = await session.execute(
                select(Scan, ArtifactUpload).join(ArtifactUpload, Scan.artifact_id == ArtifactUpload.id).where(
                    Scan.id == scan_id,
                    Scan.organization_id == organization_id,
                    ArtifactUpload.id == upload_id,
                    ArtifactUpload.organization_id == organization_id,
                    ArtifactUpload.project_id == Scan.project_id,
                )
            )
            linked = row.one_or_none()
            if linked is None:
                raise RuntimeError("authorized scan artifact not found")
            scan_record, upload = linked
            if upload.status.value != "COMPLETED" or not upload.sha256 or upload.uploaded_size != upload.total_size:
                raise RuntimeError("scan artifact is not complete")
            object_key = upload.object_key
            bucket = upload.minio_bucket
            expected_sha256 = upload.sha256
            expected_size = upload.total_size
        with tempfile.TemporaryDirectory(prefix=f"qrypta-{scan_id[:8]}-") as workspace_raw:
            workspace = Path(workspace_raw).resolve()
            artifact = workspace / "artifact"
            await _state(scan_id, organization_id, ScanState.INGESTING, "Downloading immutable artifact")
            stat = minio.stat_object(bucket, object_key)
            if stat.size != expected_size:
                raise RuntimeError("scan artifact size mismatch")
            minio.fget_object(bucket, object_key, str(artifact))
            hasher = hashlib.sha256()
            with artifact.open("rb") as artifact_stream:
                while chunk := artifact_stream.read(1024 * 1024):
                    hasher.update(chunk)
            digest = hasher.hexdigest()
            if digest != expected_sha256:
                raise RuntimeError("scan artifact integrity mismatch")
            source = workspace / "source"
            safe_extract(artifact, source, limits)
            await _state(scan_id, organization_id, ScanState.DISCOVERING, "Parsing files without execution")
            result = DiscoveryEngine().scan_directory(source)
            await _persist(scan_id, organization_id, digest, result)
            return {"scan_id": scan_id, "occurrences": len(result.occurrences), "partial_errors": len(result.errors)}
    except RuntimeError as exc:
        if "cancelled" in str(exc):
            return {"scan_id": scan_id, "cancelled": True}
        await _fail(scan_id, organization_id)
        raise
    except Exception:
        await _fail(scan_id, organization_id)
        raise
    finally:
        # Celery creates a fresh asyncio loop per task. Empty the worker process's
        # connection pool before that loop closes so no asyncmy connection is
        # reused by a later task on a different loop.
        await engine.dispose()


async def _persist(scan_id: str, organization_id: str, digest: str, result) -> None:
    await _state(scan_id, organization_id, ScanState.ANALYZING, "Normalizing cryptographic evidence", result.files_examined, result.files_examined)
    async with SessionFactory() as session:
        scan = await session.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == organization_id).with_for_update())
        if scan is None or scan.state == ScanState.CANCELLED:
            return
        scan.state = ScanState.CORRELATING
        scan.stage_detail = "Correlating evidence and removing duplicates"
        scan.artifact_sha256 = digest
        scan.rule_version = RULE_SET_VERSION
        kb_version = knowledge_base_version()
        for item in result.occurrences:
            metadata = dict(item.metadata)
            for key, value in {
                "provider": item.provider, "library": item.library, "key_size": item.key_size,
                "curve": item.curve, "mode": item.mode, "padding": item.padding,
                "digest": item.digest, "protocol": item.protocol,
            }.items():
                if value is not None:
                    metadata[key] = value
            stable_identity = str(metadata.get("finding_fingerprint") or f"{item.evidence.source_file}|{item.algorithm_variant or item.algorithm_family}|{item.purpose.value}|{item.evidence.rule_id}")
            metadata["finding_fingerprint"] = hashlib.sha256(f"{scan.project_id}|{stable_identity}".encode("utf-8")).hexdigest()
            metadata["risk_assessment"] = assessment_payload(assess_occurrence(item))
            metadata["risk_model_version"] = RISK_MODEL_VERSION
            metadata["knowledge_base_version"] = kb_version
            metadata["rule_set_version"] = RULE_SET_VERSION
            metadata["standards_registry_version"] = standards_registry_version()
            metadata["recommendation_model_version"] = RECOMMENDATION_MODEL_VERSION
            session.add(Occurrence(organization_id=organization_id, scan_id=scan_id, algorithm_family=item.algorithm_family, algorithm_variant=item.algorithm_variant, primitive=item.primitive, operation=item.operation, purpose=item.purpose, evidence_class=item.evidence_class, confidence=item.confidence, source_file=item.evidence.source_file, start_line=item.evidence.start_line, end_line=item.evidence.end_line, excerpt=item.evidence.excerpt, rule_id=item.evidence.rule_id, metadata_json=metadata))
        await session.commit()
    await _state(scan_id, organization_id, ScanState.RISK_ASSESSMENT, "Applying versioned quantum-risk knowledge")
    await _state(scan_id, organization_id, ScanState.MIGRATION_ANALYSIS, "Building migration dependency graph")
    final = ScanState.PARTIAL if result.errors else ScanState.COMPLETED
    await _state(scan_id, organization_id, final, "Completed with parser warnings" if result.errors else "Scan completed", result.files_examined, result.files_examined)


async def _fail(scan_id: str, organization_id: str) -> None:
    try:
        async with SessionFactory() as session:
            scan = await session.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == organization_id).with_for_update())
            if scan and scan.state != ScanState.CANCELLED:
                scan.state, scan.stage_detail = ScanState.FAILED, "Scan failed; no safe result was inferred"
                await session.commit()
    except Exception:
        pass
