"""Pytest configuration helpers."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session")
def trustdiff_binary(repo_root: Path) -> Path | None:
    import sys

    names = ("trustdiff.exe", "trustdiff") if sys.platform.startswith("win") else ("trustdiff", "trustdiff.exe")
    go = shutil.which("go")
    if go is None:
        return None
    bin_dir = repo_root / "bin"
    bin_dir.mkdir(exist_ok=True)
    out = bin_dir / ("trustdiff.exe" if sys.platform.startswith("win") else "trustdiff")
    proc = subprocess.run(
        [go, "build", "-o", str(out), "./cmd/trustdiff"],
        cwd=repo_root / "engine-go",
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        for name in names:
            p = bin_dir / name
            if p.is_file():
                return p
        return None
    return out if out.is_file() else None