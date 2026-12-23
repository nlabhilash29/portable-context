"""Shared fixtures. Skip live rulesync so dry-run paths stay deterministic."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

JORDAN = Path(__file__).resolve().parents[1] / "examples" / "jordan-vale"


@pytest.fixture(autouse=True)
def _skip_live_rulesync(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PCTX_SKIP_RULESYNC", "1")


@pytest.fixture
def jordan(tmp_path: Path) -> Path:
    dest = tmp_path / "jordan-vale"
    shutil.copytree(JORDAN, dest, ignore=shutil.ignore_patterns("CORE.md", "render", ".rulesync"))
    return dest
