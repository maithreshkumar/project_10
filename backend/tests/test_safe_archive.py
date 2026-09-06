import io
import zipfile
from pathlib import Path

import pytest

from qrypta.ingestion.safe_archive import UnsafeArchive, safe_extract


def test_zip_slip_is_rejected(tmp_path: Path) -> None:
    archive = tmp_path / "bad.zip"
    with zipfile.ZipFile(archive, "w") as out:
        out.writestr("../escape.txt", "owned")
    with pytest.raises(UnsafeArchive):
        safe_extract(archive, tmp_path / "output")
    assert not (tmp_path / "escape.txt").exists()


def test_safe_zip_extracts(tmp_path: Path) -> None:
    archive = tmp_path / "good.zip"
    with zipfile.ZipFile(archive, "w") as out:
        out.writestr("src/app.py", "import hashlib\nhashlib.sha256(b'x')")
    destination = tmp_path / "output"
    safe_extract(archive, destination)
    assert (destination / "src" / "app.py").is_file()

