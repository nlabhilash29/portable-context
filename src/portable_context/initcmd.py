"""Create a new private instance from templates/instance."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

from portable_context.install_spec import REF_PLACEHOLDER, framework_git_ref
from portable_context.paths import data_path, default_home


def _copy_template(dest: Path) -> None:
    src = data_path("templates", "instance")
    if not src.is_dir():
        raise FileNotFoundError(f"instance template missing: {src}")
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
                continue
            shutil.copy2(path, target)


def init_instance(
    *,
    dest: Path | None = None,
    repo: str | None = None,
    private: bool = True,
    force: bool = False,
) -> Path:
    dest = (dest or default_home()).expanduser().resolve()
    if dest.exists() and any(dest.iterdir()) and not force:
        raise SystemExit(f"refusing to init into non-empty directory {dest} (pass --force to overwrite template files)")
    dest.mkdir(parents=True, exist_ok=True)
    _copy_template(dest)

    workflow = dest / ".github" / "workflows" / "privacy.yml"
    if workflow.is_file():
        text = workflow.read_text(encoding="utf-8")
        text = text.replace(f"@{REF_PLACEHOLDER}", f"@{framework_git_ref()}")
        workflow.write_text(text, encoding="utf-8")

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

    # privacy: this instance is personal. Do not mention that in generated facts.
    _ = (private, os.environ.get("PCTX_REPO"))
    return dest
