"""Locate framework data files (schema, skills, templates) in a clone or an install."""

from __future__ import annotations

import os
from pathlib import Path


def _looks_like_framework_root(path: Path) -> bool:
    return (path / "skills" / "portable-context" / "SKILL.md").is_file() and (
        path / "schema" / "portable-context.schema.json"
    ).is_file()


def framework_root() -> Path:
    env = os.environ.get("PCTX_FRAMEWORK_ROOT")
    if env:
        root = Path(env).expanduser().resolve()
        if _looks_like_framework_root(root):
            return root

    here = Path(__file__).resolve()
    for candidate in (here.parent, *here.parents):
        if _looks_like_framework_root(candidate):
            return candidate

    cwd = Path.cwd().resolve()
    for candidate in (cwd, *cwd.parents):
        if _looks_like_framework_root(candidate):
            return candidate

    # Installed wheel: hatch force-include maps repo dirs → portable_context/data/
    data = here.parent / "data"
    if (data / "skills" / "portable-context" / "SKILL.md").is_file():
        return data

    raise FileNotFoundError(
        "Could not locate Portable Context framework files "
        "(schema/, skills/). Set PCTX_FRAMEWORK_ROOT or install the package."
    )


def data_path(*parts: str) -> Path:
    root = framework_root()
    # When running from a git clone, files live at repo root.
    # When installed, framework_root() is the package data/ dir.
    path = root.joinpath(*parts)
    if path.exists():
        return path
    nested = root / "data" / Path(*parts)
    if nested.exists():
        return nested
    return path


def default_home() -> Path:
    env = os.environ.get("PCTX_PATH") or os.environ.get("PCTX_HOME")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".portable-context"


def user_config_dir() -> Path:
    xdg = os.environ.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "portable-context"
    return Path.home() / ".config" / "portable-context"
