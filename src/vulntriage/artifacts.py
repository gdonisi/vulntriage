"""Filesystem helpers for run directories and published metadata."""

import json
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile
from uuid import uuid4


def create_run_dir(root: Path, timestamp: str) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    while True:
        directory = root / f"{timestamp}-{uuid4().hex[:12]}"
        try:
            directory.mkdir()
        except FileExistsError:
            continue
        return directory


@contextmanager
def atomic_text(path: Path):
    with NamedTemporaryFile(
        mode="w", encoding="utf-8", newline="", dir=path.parent, delete=False
    ) as temporary:
        temporary_path = Path(temporary.name)
        try:
            yield temporary
            temporary.close()
            temporary_path.replace(path)
        finally:
            temporary.close()
            temporary_path.unlink(missing_ok=True)


def write_json(path: Path, data: dict) -> None:
    with atomic_text(path) as stream:
        json.dump(data, stream, indent=2, allow_nan=False)
