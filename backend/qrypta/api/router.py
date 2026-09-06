from __future__ import annotations

import asyncio
import hashlib
import json
import re
import tempfile
import unicodedata
import uuid
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import StreamingResponse
from fastapi.concurrency import run_in_threadpool
from sqlalchemy import and_, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.requests import ClientDisconnect

from qrypta.database import SessionFactory, get_session
from qrypta.domain import CryptoOccurrence, Evidence, ScanState, SecurityPurpose, UploadStatus
from qrypta.intelligence import assessment_payload, assess_occurrence, knowledge_base_version
from qrypta.migration import build_plan
from qrypta.models import ArtifactUpload, AuditEvent, Occurrence, Policy, Project, Scan
from qrypta.schemas import OccurrenceRead, PolicyCreate, PolicyRead, ProjectCreate, ProjectRead, ScanCreate, ScanRead, UploadCreate, UploadRead
from qrypta.security import Principal, current_principal
from qrypta.config import get_settings
from qrypta.storage import object_store
from qrypta.worker import execute_scan

router = APIRouter(prefix="/api/v1")


async def require_project(session: AsyncSession, organization_id: str, project_id: str) -> Project:
    project = await session.scalar(select(Project).where(Project.id == project_id, Project.organization_id == organization_id))
    if project is None:
        raise HTTPException(status_code=404, detail="project not found")
    return project


async def effective_scan_id(session: AsyncSession, organization_id: str, project_id: str, requested: str | None = None) -> str | None:
    await require_project(session, organization_id, project_id)
    if requested:
        scan = await session.scalar(select(Scan.id).where(Scan.id == requested, Scan.organization_id == organization_id, Scan.project_id == project_id))
        if scan is None:
            raise HTTPException(status_code=404, detail="scan not found")
        return scan
    return await session.scalar(
        select(Scan.id)
        .where(
            Scan.organization_id == organization_id,
            Scan.project_id == project_id,
            Scan.state.in_([ScanState.COMPLETED, ScanState.PARTIAL]),
        )
        .order_by(Scan.created_at.desc())
        .limit(1)
    )


def audit(principal: Principal, action: str, target_type: str, target_id: str, **details) -> AuditEvent:
    return AuditEvent(organization_id=principal.organization_id, actor_id=principal.subject, action=action, target_type=target_type, target_id=target_id, details=details)


def sanitize_filename(value: str) -> str:
    normalized = unicodedata.normalize("NFKC", value).replace("\\", "/")
    basename = normalized.rsplit("/", 1)[-1].strip().strip(".")
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", basename).strip("._-")
    return (safe or "artifact")[-180:]


def project_slug(value: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", unicodedata.normalize("NFKC", value).lower()).strip("-")
    return (slug or "project")[:80]


def artifact_object_key(principal: Principal, project: Project, upload_id: str, filename: str) -> str:
    return (
        f"organizations/{principal.organization_id}/projects/{project_slug(project.name)}--{project.id}/"
        f"scans/{upload_id}/uploads/{uuid.uuid4()}__{filename}"
    )


async def mark_upload_failed(upload_id: str, organization_id: str, detail: str, uploaded_size: int) -> None:
    async with SessionFactory() as session:
        upload = await session.scalar(select(ArtifactUpload).where(ArtifactUpload.id == upload_id, ArtifactUpload.organization_id == organization_id).with_for_update())
        if upload is not None and upload.status != UploadStatus.COMPLETED:
            upload.status = UploadStatus.FAILED
            upload.uploaded_size = max(0, uploaded_size)
            upload.error_detail = detail[:255]
            await session.commit()


async def start_completed_upload(upload: ArtifactUpload, principal: Principal, session: AsyncSession) -> Scan:
    if upload.status != UploadStatus.COMPLETED or not upload.sha256 or upload.uploaded_size != upload.total_size:
        raise HTTPException(status_code=409, detail="upload is not complete")
    existing = await session.scalar(select(Scan).where(Scan.artifact_id == upload.id, Scan.organization_id == principal.organization_id, Scan.project_id == upload.project_id))
    if existing is not None:
        if existing.state == ScanState.FAILED and existing.stage_detail == "Scan could not be queued":
            existing.state = ScanState.QUEUED
            existing.stage_detail = "Waiting for ingestion worker"
            session.add(audit(principal, "scan.queue.retried", "scan", existing.id, project_id=upload.project_id, upload_id=upload.id))
            await session.commit()
            await session.refresh(existing)
            try:
                execute_scan.apply_async(args=[existing.id, principal.organization_id, upload.id], queue="static-analysis")
            except Exception as exc:
                existing.state = ScanState.FAILED
                existing.stage_detail = "Scan could not be queued"
                await session.commit()
                raise HTTPException(status_code=503, detail="scan could not be queued") from exc
        return existing
    try:
        stat = await run_in_threadpool(object_store().stat_object, upload.minio_bucket, upload.object_key)
    except Exception as exc:
        raise HTTPException(status_code=409, detail="uploaded object is unavailable") from exc
    if stat.size != upload.total_size:
        raise HTTPException(status_code=409, detail="uploaded object size does not match")
    scan = Scan(
        id=upload.id,
        organization_id=principal.organization_id,
        project_id=upload.project_id,
        artifact_id=upload.id,
        artifact_sha256=upload.sha256,
        state=ScanState.QUEUED,
        stage_detail="Waiting for ingestion worker",
    )
    upload.scan_id = scan.id
    session.add(scan)
    await session.flush()
    session.add(audit(principal, "scan.queued", "scan", scan.id, project_id=upload.project_id, upload_id=upload.id))
    await session.commit()
    await session.refresh(scan)
    try:
        execute_scan.apply_async(args=[scan.id, principal.organization_id, upload.id], queue="static-analysis")
    except Exception as exc:
        scan.state = ScanState.FAILED
        scan.stage_detail = "Scan could not be queued"
        await session.commit()
        raise HTTPException(status_code=503, detail="scan could not be queued") from exc
    return scan


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok", "service": "qrypta-api"}


@router.post("/projects", response_model=ProjectRead, status_code=status.HTTP_201_CREATED)
async def create_project(payload: ProjectCreate, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> Project:
    principal.require("project:create")
    existing = await session.scalar(select(Project.id).where(Project.organization_id == principal.organization_id, Project.name == payload.name))
    if existing is not None:
        raise HTTPException(status_code=409, detail="A project with this name already exists")
    project = Project(organization_id=principal.organization_id, name=payload.name, description=payload.description)
    session.add(project)
    await session.flush()
    session.add(audit(principal, "project.created", "project", project.id, name=project.name))
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(status_code=409, detail="A project with this name already exists") from exc
    await session.refresh(project)
    return project


@router.get("/projects", response_model=list[ProjectRead])
async def list_projects(principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> list[Project]:
    rows = await session.scalars(select(Project).where(Project.organization_id == principal.organization_id).order_by(Project.created_at.desc()))
    return list(rows)


@router.post("/scans", response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
async def create_scan(payload: ScanCreate, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> Scan:
    principal.require("scan:create")
    await require_project(session, principal.organization_id, payload.project_id)
    upload = await session.scalar(
        select(ArtifactUpload).where(
            ArtifactUpload.id == payload.upload_id,
            ArtifactUpload.organization_id == principal.organization_id,
            ArtifactUpload.project_id == payload.project_id,
        ).with_for_update()
    )
    if upload is None:
        raise HTTPException(status_code=404, detail="upload not found")
    return await start_completed_upload(upload, principal, session)


@router.post("/uploads", response_model=UploadRead, status_code=status.HTTP_201_CREATED)
async def create_upload(payload: UploadCreate, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> ArtifactUpload:
    principal.require("artifact:create")
    project = await require_project(session, principal.organization_id, payload.project_id)
    settings = get_settings()
    if payload.total_size > settings.max_upload_bytes:
        raise HTTPException(status_code=413, detail="upload size limit exceeded")
    sanitized = sanitize_filename(payload.original_filename)
    if not sanitized.lower().endswith((".zip", ".tar", ".tar.gz", ".tgz", ".gz")):
        raise HTTPException(status_code=415, detail="unsupported archive type")
    upload = ArtifactUpload(
        organization_id=principal.organization_id,
        project_id=project.id,
        original_filename=payload.original_filename,
        sanitized_filename=sanitized,
        minio_bucket=settings.minio_bucket,
        object_key="pending",
        content_type=payload.content_type,
        total_size=payload.total_size,
        uploaded_size=0,
        status=UploadStatus.PENDING,
    )
    session.add(upload)
    await session.flush()
    upload.object_key = artifact_object_key(principal, project, upload.id, sanitized)
    session.add(audit(principal, "artifact.upload.created", "artifact", upload.id, project_id=project.id, filename=sanitized))
    await session.commit()
    await session.refresh(upload)
    return upload


@router.put("/uploads/{upload_id}/content", response_model=UploadRead)
async def upload_content(upload_id: str, project_id: str, request: Request, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> ArtifactUpload:
    principal.require("artifact:create")
    await require_project(session, principal.organization_id, project_id)
    upload = await session.scalar(
        select(ArtifactUpload).where(
            ArtifactUpload.id == upload_id,
            ArtifactUpload.organization_id == principal.organization_id,
            ArtifactUpload.project_id == project_id,
        ).with_for_update()
    )
    if upload is None:
        raise HTTPException(status_code=404, detail="upload not found")
    if upload.status != UploadStatus.PENDING:
        raise HTTPException(status_code=409, detail="upload is not pending")
    content_length = request.headers.get("content-length")
    if content_length and int(content_length) != upload.total_size:
        upload.status, upload.error_detail = UploadStatus.FAILED, "request size does not match upload session"
        await session.commit()
        raise HTTPException(status_code=422, detail="request size does not match upload session")
    upload.status, upload.uploaded_size, upload.error_detail = UploadStatus.UPLOADING, 0, None
    await session.commit()
    digest = hashlib.sha256()
    size = 0
    settings = get_settings()
    suffix = Path(upload.sanitized_filename).suffix[:16]
    staged_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(prefix="qrypta-upload-", suffix=suffix, delete=False) as staged:
            staged_path = Path(staged.name)
            async for chunk in request.stream():
                if not chunk:
                    continue
                size += len(chunk)
                if size > settings.max_upload_bytes or size > upload.total_size:
                    raise HTTPException(status_code=413, detail="upload size limit exceeded")
                digest.update(chunk)
                staged.write(chunk)
                if size - upload.uploaded_size >= 1024 * 1024:
                    upload.uploaded_size = size
                    await session.commit()
        if size != upload.total_size:
            raise HTTPException(status_code=422, detail="uploaded size does not match expected size")
        await run_in_threadpool(
            object_store().fput_object,
            upload.minio_bucket,
            upload.object_key,
            str(staged_path),
            upload.content_type or "application/octet-stream",
        )
        stat = await run_in_threadpool(object_store().stat_object, upload.minio_bucket, upload.object_key)
        if stat.size != upload.total_size:
            raise HTTPException(status_code=502, detail="object storage size verification failed")
        upload.uploaded_size = size
        upload.sha256 = digest.hexdigest()
        upload.status = UploadStatus.COMPLETED
        upload.completed_at = datetime.now(UTC)
        upload.error_detail = None
        session.add(audit(principal, "artifact.upload.completed", "artifact", upload.id, project_id=project_id, object_key=upload.object_key, sha256=upload.sha256, size=size))
        await session.commit()
        await session.refresh(upload)
        return upload
    except asyncio.CancelledError:
        await asyncio.shield(mark_upload_failed(upload.id, principal.organization_id, "upload interrupted", size))
        raise
    except ClientDisconnect as exc:
        await mark_upload_failed(upload.id, principal.organization_id, "upload interrupted", size)
        raise HTTPException(status_code=499, detail="upload interrupted") from exc
    except HTTPException as exc:
        await mark_upload_failed(upload.id, principal.organization_id, exc.detail, size)
        raise
    except Exception as exc:
        await mark_upload_failed(upload.id, principal.organization_id, "object storage upload failed", size)
        raise HTTPException(status_code=503, detail="upload failed") from exc
    finally:
        if staged_path is not None:
            staged_path.unlink(missing_ok=True)


@router.post("/uploads/{upload_id}/retry", response_model=UploadRead)
async def retry_upload(upload_id: str, project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> ArtifactUpload:
    principal.require("artifact:create")
    project = await require_project(session, principal.organization_id, project_id)
    upload = await session.scalar(select(ArtifactUpload).where(ArtifactUpload.id == upload_id, ArtifactUpload.organization_id == principal.organization_id, ArtifactUpload.project_id == project_id).with_for_update())
    if upload is None:
        raise HTTPException(status_code=404, detail="upload not found")
    if upload.status not in {UploadStatus.FAILED, UploadStatus.CANCELLED}:
        raise HTTPException(status_code=409, detail="only failed or cancelled uploads can be retried")
    upload.object_key = artifact_object_key(principal, project, upload.id, upload.sanitized_filename)
    upload.status = UploadStatus.PENDING
    upload.uploaded_size = 0
    upload.sha256 = None
    upload.error_detail = None
    upload.completed_at = None
    session.add(audit(principal, "artifact.upload.retry", "artifact", upload.id, project_id=project_id))
    await session.commit()
    await session.refresh(upload)
    return upload


@router.get("/uploads", response_model=list[UploadRead])
async def list_uploads(project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> list[ArtifactUpload]:
    await require_project(session, principal.organization_id, project_id)
    rows = await session.scalars(select(ArtifactUpload).where(ArtifactUpload.organization_id == principal.organization_id, ArtifactUpload.project_id == project_id).order_by(ArtifactUpload.created_at.desc()).limit(100))
    return list(rows)


@router.post("/uploads/{upload_id}/start-scan", response_model=ScanRead, status_code=status.HTTP_202_ACCEPTED)
async def start_upload_scan(upload_id: str, project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> Scan:
    principal.require("scan:create")
    await require_project(session, principal.organization_id, project_id)
    upload = await session.scalar(select(ArtifactUpload).where(ArtifactUpload.id == upload_id, ArtifactUpload.organization_id == principal.organization_id, ArtifactUpload.project_id == project_id).with_for_update())
    if upload is None:
        raise HTTPException(status_code=404, detail="upload not found")
    return await start_completed_upload(upload, principal, session)


@router.get("/scans", response_model=list[ScanRead])
async def list_scans(project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> list[Scan]:
    await require_project(session, principal.organization_id, project_id)
    statement = select(Scan).where(Scan.organization_id == principal.organization_id, Scan.project_id == project_id)
    rows = await session.scalars(statement.order_by(Scan.created_at.desc()).limit(100))
    return list(rows)


@router.get("/occurrences", response_model=list[OccurrenceRead])
async def inventory(project_id: str, scan_id: str | None = None, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> list[Occurrence]:
    selected_scan = await effective_scan_id(session, principal.organization_id, project_id, scan_id)
    if selected_scan is None:
        return []
    statement = select(Occurrence).where(
        Occurrence.organization_id == principal.organization_id,
        Occurrence.scan_id == selected_scan,
        Occurrence.primitive != "MIGRATION_BLOCKER",
    )
    rows = await session.scalars(statement.order_by(Occurrence.created_at.desc()).limit(500))
    return list(rows)


@router.get("/migration/blockers", response_model=list[OccurrenceRead])
async def migration_blockers(project_id: str, scan_id: str | None = None, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> list[Occurrence]:
    selected_scan = await effective_scan_id(session, principal.organization_id, project_id, scan_id)
    if selected_scan is None:
        return []
    rows = await session.scalars(
        select(Occurrence).where(
            Occurrence.organization_id == principal.organization_id,
            Occurrence.scan_id == selected_scan,
            Occurrence.primitive == "MIGRATION_BLOCKER",
        ).order_by(Occurrence.created_at.desc())
    )
    return list(rows)


@router.get("/risk")
async def risk_inventory(project_id: str, scan_id: str | None = None, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> dict:
    selected_scan = await effective_scan_id(session, principal.organization_id, project_id, scan_id)
    if selected_scan is None:
        return {"count": 0, "inventory_count": 0, "excluded_count": 0, "findings": []}
    statement = select(Occurrence).where(
        Occurrence.organization_id == principal.organization_id,
        Occurrence.scan_id == selected_scan,
        Occurrence.primitive != "MIGRATION_BLOCKER",
    )
    rows = list(await session.scalars(statement.order_by(Occurrence.created_at.desc()).limit(500)))
    findings = []
    for row in rows:
        metadata = row.metadata_json or {}
        domain_occurrence = CryptoOccurrence(
            row.algorithm_family, row.algorithm_variant, row.primitive, row.operation, row.purpose,
            row.evidence_class, row.confidence,
            Evidence(row.source_file, row.start_line, row.end_line, row.excerpt, row.rule_id),
            provider=metadata.get("provider"), library=metadata.get("library"),
            key_size=metadata.get("key_size"), curve=metadata.get("curve"),
            mode=metadata.get("mode"), padding=metadata.get("padding"),
            digest=metadata.get("digest"), protocol=metadata.get("protocol"), metadata=metadata,
        )
        assessment = assess_occurrence(domain_occurrence)
        payload = metadata.get("risk_assessment") or assessment_payload(assessment)
        if not payload["is_finding"]:
            continue
        findings.append({
            "occurrence_id": row.id, "algorithm": row.display_name, "asset_type": row.asset_type,
            "purpose": row.purpose, "source_file": row.source_file, "line": row.start_line,
            "evidence": row.evidence_sources, "evidence_count": row.evidence_count, "confidence": row.confidence,
            **payload,
        })
    return {
        "count": len(findings), "inventory_count": len(rows), "excluded_count": len(rows) - len(findings),
        "findings": findings,
        "scoring": {"technical_exposure": .35, "timeline_urgency": .30, "business_impact": .25, "exposure": .10},
    }


@router.post("/migration/plan")
async def migration_plan(project_id: str, purpose: SecurityPurpose, hardcoded_algorithm: bool = True, schema_blocker: bool = False, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> dict:
    principal.require("migration:plan")
    await require_project(session, principal.organization_id, project_id)
    return {"purpose": purpose, "steps": [asdict(step) for step in build_plan(purpose, hardcoded_algorithm, schema_blocker)]}


@router.get("/policies", response_model=list[PolicyRead])
async def list_policies(principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> list[Policy]:
    return list(await session.scalars(select(Policy).where(Policy.organization_id == principal.organization_id).order_by(Policy.created_at.desc())))


@router.post("/policies", response_model=PolicyRead, status_code=status.HTTP_201_CREATED)
async def create_policy(payload: PolicyCreate, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> Policy:
    principal.require("policy:create")
    policy = Policy(organization_id=principal.organization_id, **payload.model_dump())
    session.add(policy)
    await session.flush()
    session.add(audit(principal, "policy.created", "policy", policy.id, name=policy.name))
    await session.commit()
    await session.refresh(policy)
    return policy


@router.get("/audit")
async def audit_log(project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> list[dict]:
    await require_project(session, principal.organization_id, project_id)
    rows = list(await session.scalars(
        select(AuditEvent).where(
            AuditEvent.organization_id == principal.organization_id,
            or_(
                and_(AuditEvent.target_type == "project", AuditEvent.target_id == project_id),
                AuditEvent.details["project_id"].as_string() == project_id,
            ),
        ).order_by(AuditEvent.created_at.desc()).limit(200)
    ))
    return [{"id": row.id, "actor_id": row.actor_id, "action": row.action, "target_type": row.target_type, "target_id": row.target_id, "details": row.details, "created_at": row.created_at} for row in rows]


@router.get("/cbom")
async def export_cbom(project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> dict:
    selected_scan = await effective_scan_id(session, principal.organization_id, project_id)
    rows = [] if selected_scan is None else list(await session.scalars(select(Occurrence).where(Occurrence.organization_id == principal.organization_id, Occurrence.scan_id == selected_scan, Occurrence.primitive != "MIGRATION_BLOCKER").limit(5000)))
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1, "metadata": {"component": {"type": "application", "name": "Qrypta cryptographic inventory"}}, "cryptoProperties": [{"assetType": row.asset_type.lower(), "algorithmProperties": {"primitive": row.primitive, "parameterSetIdentifier": row.algorithm_variant or row.algorithm_family}, "evidence": {"occurrences": [{"location": f"{source['source_file']}:{source['start_line']}"} for source in row.evidence_sources]}} for row in rows]}


@router.get("/scans/{scan_id}", response_model=ScanRead)
async def get_scan(scan_id: str, project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> Scan:
    await require_project(session, principal.organization_id, project_id)
    scan = await session.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == principal.organization_id, Scan.project_id == project_id))
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    return scan


@router.post("/scans/{scan_id}/cancel", response_model=ScanRead)
async def cancel_scan(scan_id: str, project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> Scan:
    principal.require("scan:cancel")
    await require_project(session, principal.organization_id, project_id)
    scan = await session.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == principal.organization_id, Scan.project_id == project_id))
    if scan is None:
        raise HTTPException(status_code=404, detail="scan not found")
    if scan.state in {ScanState.COMPLETED, ScanState.PARTIAL, ScanState.FAILED, ScanState.CANCELLED}:
        raise HTTPException(status_code=409, detail="scan is already terminal")
    scan.state = ScanState.CANCELLED
    scan.cancelled_at = datetime.now(UTC)
    scan.stage_detail = "Cancellation requested"
    await session.commit()
    await session.refresh(scan)
    return scan


@router.get("/scans/{scan_id}/occurrences", response_model=list[OccurrenceRead])
async def list_occurrences(scan_id: str, project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> list[Occurrence]:
    await require_project(session, principal.organization_id, project_id)
    allowed = await session.scalar(select(Scan.id).where(Scan.id == scan_id, Scan.organization_id == principal.organization_id, Scan.project_id == project_id))
    if allowed is None:
        raise HTTPException(status_code=404, detail="scan not found")
    rows = await session.scalars(select(Occurrence).where(Occurrence.scan_id == scan_id, Occurrence.organization_id == principal.organization_id).order_by(Occurrence.confidence.desc()))
    return list(rows)


@router.get("/scans/{scan_id}/events")
async def scan_events(scan_id: str, project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> StreamingResponse:
    await require_project(session, principal.organization_id, project_id)
    allowed = await session.scalar(select(Scan.id).where(Scan.id == scan_id, Scan.organization_id == principal.organization_id, Scan.project_id == project_id))
    if allowed is None:
        raise HTTPException(status_code=404, detail="scan not found")
    async def event_stream():
        terminal = {ScanState.COMPLETED, ScanState.PARTIAL, ScanState.FAILED, ScanState.CANCELLED}
        last: tuple | None = None
        while True:
            async for session in get_session():
                scan = await session.scalar(select(Scan).where(Scan.id == scan_id, Scan.organization_id == principal.organization_id, Scan.project_id == project_id))
                if scan is None:
                    yield "event: error\ndata: {\"detail\":\"scan not found\"}\n\n"
                    return
                snapshot = (scan.state, scan.progress_current, scan.progress_total, scan.stage_detail)
                if snapshot != last:
                    payload = {"state": scan.state, "current": scan.progress_current, "total": scan.progress_total, "detail": scan.stage_detail}
                    yield f"event: progress\ndata: {json.dumps(payload)}\n\n"
                    last = snapshot
                if scan.state in terminal:
                    return
            await asyncio.sleep(1)
    return StreamingResponse(event_stream(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})


@router.get("/dashboard")
async def dashboard(project_id: str, principal: Principal = Depends(current_principal), session: AsyncSession = Depends(get_session)) -> dict:
    selected_scan = await effective_scan_id(session, principal.organization_id, project_id)
    occurrence_rows = [] if selected_scan is None else list(await session.scalars(select(Occurrence).where(Occurrence.organization_id == principal.organization_id, Occurrence.scan_id == selected_scan, Occurrence.primitive != "MIGRATION_BLOCKER")))
    total = len(occurrence_rows)
    vulnerable = 0
    for row in occurrence_rows:
        metadata = row.metadata_json or {}
        assessment = assess_occurrence(CryptoOccurrence(row.algorithm_family, row.algorithm_variant, row.primitive, row.operation, row.purpose, row.evidence_class, row.confidence, Evidence(row.source_file, row.start_line, row.end_line, row.excerpt, row.rule_id), metadata=metadata))
        vulnerable += int(assessment.is_finding and assessment.quantum_status == "QUANTUM_VULNERABLE")
    latest = await session.scalar(select(Scan).where(Scan.organization_id == principal.organization_id, Scan.project_id == project_id).order_by(Scan.created_at.desc()).limit(1))
    return {"crypto_assets": total, "quantum_vulnerable": vulnerable, "latest_scan": ScanRead.model_validate(latest).model_dump(mode="json") if latest else None, "knowledge_base_version": knowledge_base_version()}
