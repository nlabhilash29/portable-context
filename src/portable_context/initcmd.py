"""Create a new private instance from templates/instance."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from portable_context.install_spec import REF_PLACEHOLDER, framework_git_ref
from portable_context.paths import data_path, default_home


def _copy_template(dest: Path) -> list[str]:
    src = data_path("templates", "instance")
    if not src.is_dir():
        raise FileNotFoundError(f"instance template missing: {src}")
    written: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src):
        rel_dir = Path(dirpath).relative_to(src)
        target_dir = dest / rel_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in filenames:
            path = Path(dirpath) / name
            target = target_dir / name
            if name == ".gitkeep":
                if not target.exists():
                    target.write_text("", encoding="utf-8")
            else:
                shutil.copy2(path, target)
            written.append(target.relative_to(dest).as_posix())
    return written


def init_instance(
    *,
    dest: Path | None = None,
    repo: str | None = None,
    force: bool = False,
) -> Path:
    dest = (dest or default_home()).expanduser()
    from portable_context.bundle import refuse_symlinks

    refuse_symlinks(dest)
    dest = dest.resolve()
    if dest.exists() and any(dest.iterdir()) and not force:
        raise SystemExit(f"refusing to init into non-empty directory {dest} (pass --force to overwrite template files)")
    dest.mkdir(parents=True, exist_ok=True)
    _copy_template(dest)

    wf_dir = dest / ".github" / "workflows"
    if wf_dir.is_dir():
        for workflow in sorted(wf_dir.glob("*.yml")):
            text = workflow.read_text(encoding="utf-8")
            updated = text.replace(f"@{REF_PLACEHOLDER}", f"@{framework_git_ref()}")
            if updated != text:
                workflow.write_text(updated, encoding="utf-8")

    context = dest / "context.yaml"
    if context.is_file() and repo:
        text = context.read_text(encoding="utf-8")
        remote = f"https://github.com/{repo}.git"
        text = text.replace("remote: \"\"", f'remote: "{remote}"', 1)
        if "name: my-context" in text:
            text = text.replace("name: my-context", f"name: {repo.split('/')[-1]}", 1)
        context.write_text(text, encoding="utf-8")

    git_dir = dest / ".git"
    if not git_dir.exists():
        subprocess.run(["git", "init"], cwd=dest, check=False, capture_output=True)
    if repo:
        url = f"https://github.com/{repo}.git"
        subprocess.run(["git", "remote", "remove", "origin"], cwd=dest, capture_output=True)
        subprocess.run(["git", "remote", "add", "origin", url], cwd=dest, check=False, capture_output=True)

    readme = dest / "README.md"
    if readme.is_file() and repo:
        text = readme.read_text(encoding="utf-8")
        text = text.replace("YOU/my-context", repo)
        readme.write_text(text, encoding="utf-8")

    return dest


def _template_rel_paths() -> list[str]:
    src = data_path("templates", "instance")
    return sorted(
        p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file()
    )


def _run_git(path: Path, args: list[str], *, fail: str) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(
        ["git", "-C", str(path), *args],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        err = (result.stderr or result.stdout or fail).strip()
        raise SystemExit(f"{fail}: {err}")
    return result


def _ensure_initial_commit(path: Path) -> None:
    head = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    if head.returncode == 0:
        return
    from portable_context.scan import scan_tree

    findings = scan_tree(path)
    if findings:
        raise SystemExit(
            "privacy scan failed before initial commit:\n"
            + "\n".join(f.format() for f in findings)
        )
    _run_git(path, ["init"], fail="git init failed")
    for rel in _template_rel_paths():
        target = path / rel
        if target.is_file():
            _run_git(path, ["add", "--", rel], fail=f"git add failed: {rel}")
    _run_git(
        path,
        [
            "-c",
            "user.email=pctx@example.com",
            "-c",
            "user.name=portable-context",
            "commit",
            "-m",
            "Initial portable-context instance",
        ],
        fail="git commit failed",
    )


def create_private_github_repo(path: Path, repo: str) -> None:
    """Create a private GitHub repo from the instance via ``gh``. Never used for the public template."""
    head = subprocess.run(
        ["git", "-C", str(path), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
    )
    if head.returncode == 0:
        raise SystemExit(
            "refusing --github: the instance already has git commits. "
            "Scan history (`pctx scan`) and push by hand."
        )
    if shutil.which("gh") is None:
        raise SystemExit(
            "gh is not installed. Install GitHub CLI, then: "
            f"gh repo create {repo} --private --source {path} --push"
        )
    _ensure_initial_commit(path)
    result = subprocess.run(
        ["gh", "repo", "create", repo, "--private", "--source", str(path), "--push"],
        cwd=path,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        err = (result.stderr or result.stdout or "gh repo create failed").strip()
        raise SystemExit(err)
