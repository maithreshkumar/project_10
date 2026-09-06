import asyncio

import pytest
from fastapi import HTTPException

from qrypta.api.router import artifact_object_key, sanitize_filename, start_completed_upload
from qrypta.domain import UploadStatus
from qrypta.models import ArtifactUpload, Project
from qrypta.security import Principal


def test_unsafe_filename_is_reduced_to_a_safe_basename() -> None:
    assert sanitize_filename("../../qrypta mock (1).zip") == "qrypta_mock_1_.zip"
    assert "/" not in sanitize_filename("..\\..\\test.zip")


def test_structured_object_keys_are_traceable_and_collision_resistant() -> None:
    principal = Principal("user", "org-01", frozenset({"admin"}))
    project = Project(id="project-01", organization_id="org-01", name="Test 2")
    first = artifact_object_key(principal, project, "scan-01", "test.zip")
    second = artifact_object_key(principal, project, "scan-01", "test.zip")
    assert first.startswith("organizations/org-01/projects/test-2--project-01/scans/scan-01/uploads/")
    assert first.endswith("__test.zip")
    assert first != second


def test_scan_cannot_start_from_an_incomplete_upload() -> None:
    upload = ArtifactUpload(
        id="upload-01", organization_id="org-01", project_id="project-01",
        original_filename="test.zip", sanitized_filename="test.zip",
        minio_bucket="private", object_key="pending", total_size=100,
        uploaded_size=50, status=UploadStatus.UPLOADING,
    )
    principal = Principal("user", "org-01", frozenset({"admin"}))
    with pytest.raises(HTTPException) as error:
        asyncio.run(start_completed_upload(upload, principal, None))  # type: ignore[arg-type]
    assert error.value.status_code == 409
