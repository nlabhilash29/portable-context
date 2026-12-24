"""Clone/fetch an instance repo and compile + install. No LLM."""

from __future__ import annotations

import base64
import os
import shutil
import subprocess
import sys
from pathlib import Path

from portable_context.compile import compile_instance
from portable_context.install import SUPPORTED_HARNESSES, install
from portable_context.paths import default_home, user_config_dir


def load_user_repo() -> str | None:
    env = os.environ.get("PCTX_REPO")
    if env:
        return env.strip()
    cfg = user_config_dir() / "config.yaml"
    if cfg.is_file():
        import yaml

        data = yaml.safe_load(cfg.read_text(encoding="utf-8")) or {}
        if isinstance(data, dict) and data.get("repo"):
            return str(data["repo"])
    return None


def _run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, check=False, capture_output=True, text=True, **kwargs)


def _is_github_url(url: str) -> bool:
    lowered = url.lower()
    return "github.com" in lowered


def _github_auth_args(token: str | None, *, url: str | None = None) -> list[str]:
    """In-memory Basic auth, scoped to github.com. Never writes the token into .git/config."""
    if not token:
        return []
    if url is not None and not _is_github_url(url):
        return []
    kind = "x-access-" + "token"
    blob = base64.b64encode((kind + ":" + token).encode("ascii")).decode("ascii")
    prefix = "Authorization: " + "Basic "
    return ["-c", "http.https://github.com/.extraHeader=" + prefix + blob]


def _git(
    dest: Path | None,
    args: list[str],
    *,
    token: str | None = None,
    url: str | None = None,
) -> subprocess.CompletedProcess[str]:
    cmd: list[str] = ["git"]
    if dest is not None:
        cmd.extend(["-C", str(dest)])
    cmd.extend(_github_auth_args(token, url=url))
    cmd.extend(args)
    return _run(cmd)


def _warn_ff_only(dest: Path, stderr: str) -> None:
    extra = (stderr or "").strip()
    msg = (
        f"warning: git pull --ff-only failed; compiling existing local HEAD at {dest}."
    )
    if extra:
        msg += f"\n{extra}"
    print(msg, file=sys.stderr)


def clone_or_fetch(repo: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    token = os.environ.get("PCTX_GITHUB_TOKEN")
    if (dest / ".git").is_dir():
        fetched = _git(dest, ["fetch", "--all", "--prune"], token=token)
        if fetched.returncode != 0:
            err = (fetched.stderr or "").replace(token or "\x00", "")
            raise SystemExit(f"git fetch failed: {err.strip()}")
        pulled = _git(dest, ["pull", "--ff-only"], token=token)
        if pulled.returncode != 0:
            _warn_ff_only(dest, pulled.stderr)
            return
        return

    if shutil.which("gh"):
        result = _run(["gh", "repo", "clone", repo, str(dest)])
        if result.returncode == 0:
            return

    https = repo if repo.startswith("git@") or repo.startswith("http") else f"https://github.com/{repo}.git"

    clone_auth = token if https.startswith("https://") and _is_github_url(https) else None
    result = _git(None, ["clone", https, str(dest)], token=clone_auth, url=https)
    if result.returncode == 0:
        return

    ssh = ("git@" + "github.com:" + repo + ".git") if "/" in repo and not repo.startswith("git@") else repo
    result = _run(["git", "clone", ssh, str(dest)])
    if result.returncode != 0:
        err = (result.stderr or "").replace(token or "\x00", "")
        raise SystemExit(
            "could not clone instance repo. Authenticate with `gh auth login` or SSH keys, "
            f"or set PCTX_GITHUB_TOKEN. Last error: {err.strip()}"
        )


def enabled_harnesses(instance_root: Path, requested: list[str] | None) -> list[str]:
    if requested:
        return list(requested)
    import yaml

    cfg_path = instance_root / "context.yaml"
    if cfg_path.is_file():
        data = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
        harnesses = (data.get("harnesses") or {}) if isinstance(data, dict) else {}
        enabled = [name for name, spec in harnesses.items() if (spec or {}).get("enabled") and name in SUPPORTED_HARNESSES]
        if enabled:
            return enabled
        default = data.get("default_harness")
        if default in SUPPORTED_HARNESSES:
            return [default]
    return ["cursor"]


def pull(
    *,
    repo: str | None = None,
    instance_path: Path | None = None,
    home: Path | None = None,
    harnesses: list[str] | None = None,
    dry_run: bool = False,
    skip_install: bool = False,
) -> tuple[Path, list[Path]]:
    if instance_path:
        from portable_context.bundle import refuse_symlinks

        raw = Path(instance_path).expanduser()
        refuse_symlinks(raw)
        root = raw.resolve()
        if not root.is_dir():
            raise SystemExit(f"instance path not found: {root}")
    else:
        repo = repo or load_user_repo()
        dest = (home or default_home()).expanduser()
        if repo:
            if not dry_run:
                clone_or_fetch(repo, dest)
            elif not dest.is_dir():
                raise SystemExit(f"dry-run pull needs an existing clone at {dest} or pass --path")
            root = dest
        elif dest.is_dir() and (dest / "context.yaml").is_file():
            if not dry_run and (dest / ".git").is_dir():
                token = os.environ.get("PCTX_GITHUB_TOKEN")
                _git(dest, ["fetch", "--all", "--prune"], token=token)
                pulled = _git(dest, ["pull", "--ff-only"], token=token)
                if pulled.returncode != 0:
                    _warn_ff_only(dest, pulled.stderr)
            root = dest
        else:
            raise SystemExit(
                "pass --path to a local instance, --repo owner/name, or set PCTX_REPO"
            )

    written_compile = compile_instance(root)
    installed: list[Path] = []
    if not skip_install:
        names = enabled_harnesses(root, harnesses)
        installed = install(root, harnesses=names, dry_run=dry_run)
    return root, list(written_compile.values()) + installed
