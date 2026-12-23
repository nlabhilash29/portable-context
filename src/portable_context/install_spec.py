"""Git install URL for the framework. Not published on PyPI."""

from __future__ import annotations

from portable_context import __version__

GITHUB_REPO = "nlabhilash29/portable-context"
REF_PLACEHOLDER = "<ref>"
GIT_BASE = f"git+https://github.com/{GITHUB_REPO}"


def framework_git_ref() -> str:
    """Installed package version as a git ref (tag ``v0.1.0`` at merge)."""
    return f"v{__version__}"


def pip_git_spec(*, extra: str | None = None, ref: str | None = None) -> str:
    """PEP 508 direct git URL. ``extra`` is e.g. ``mcp``."""
    pkg = f"portable-context[{extra}]" if extra else "portable-context"
    return f"{pkg} @ {GIT_BASE}@{ref or framework_git_ref()}"


def pip_git_install_command(*, extra: str | None = None, ref: str | None = None) -> str:
    return f'pip install "{pip_git_spec(extra=extra, ref=ref)}"'
