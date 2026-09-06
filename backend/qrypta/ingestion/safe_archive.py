from __future__ import annotations

import shutil
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath


class UnsafeArchive(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class ArchiveLimits:
    max_files: int = 100_000
    max_expanded_bytes: int = 2 * 1024 * 1024 * 1024
    max_compression_ratio: int = 200


def _target(destination: Path, member_name: str) -> Path:
    portable = PurePosixPath(member_name.replace("\\", "/"))
    if portable.is_absolute() or ".." in portable.parts or portable.drive:
        raise UnsafeArchive(f"unsafe archive path: {member_name!r}")
    target = (destination / Path(*portable.parts)).resolve()
    base = destination.resolve()
    if target != base and base not in target.parents:
        raise UnsafeArchive(f"archive path escapes workspace: {member_name!r}")
    return target


def safe_extract(archive: Path, destination: Path, limits: ArchiveLimits = ArchiveLimits()) -> None:
    destination.mkdir(parents=True, exist_ok=True)
    if zipfile.is_zipfile(archive):
        _extract_zip(archive, destination, limits)
        return
    if tarfile.is_tarfile(archive):
        _extract_tar(archive, destination, limits)
        return
    raise UnsafeArchive("unsupported archive format")


def _extract_zip(archive: Path, destination: Path, limits: ArchiveLimits) -> None:
    with zipfile.ZipFile(archive) as source:
        members = source.infolist()
        if len(members) > limits.max_files:
            raise UnsafeArchive("archive file-count limit exceeded")
        expanded = sum(member.file_size for member in members)
        compressed = max(1, sum(member.compress_size for member in members))
        if expanded > limits.max_expanded_bytes or expanded / compressed > limits.max_compression_ratio:
            raise UnsafeArchive("archive expansion limit exceeded")
        for member in members:
            mode = member.external_attr >> 16
            if (mode & 0o170000) == 0o120000:
                raise UnsafeArchive("archive symlinks are not accepted")
            target = _target(destination, member.filename)
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with source.open(member) as src, target.open("xb") as dst:
                shutil.copyfileobj(src, dst, length=1024 * 1024)


def _extract_tar(archive: Path, destination: Path, limits: ArchiveLimits) -> None:
    with tarfile.open(archive, mode="r:*") as source:
        members = source.getmembers()
        if len(members) > limits.max_files:
            raise UnsafeArchive("archive file-count limit exceeded")
        if any(member.issym() or member.islnk() or member.isdev() for member in members):
            raise UnsafeArchive("archive links and device nodes are not accepted")
        expanded = sum(member.size for member in members if member.isfile())
        if expanded > limits.max_expanded_bytes:
            raise UnsafeArchive("archive expansion limit exceeded")
        for member in members:
            target = _target(destination, member.name)
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif member.isfile():
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = source.extractfile(member)
                if extracted is None:
                    raise UnsafeArchive(f"cannot read {member.name!r}")
                with extracted, target.open("xb") as dst:
                    shutil.copyfileobj(extracted, dst, length=1024 * 1024)

