"""Owner ``pctx pull --allow-private``: instance_only local export, fail closed."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from portable_context.bundle import (
    BundleError,
    PCTX_PRIVATE_HEADER,
    pull_projects,
)
from portable_context.cli import main
from portable_context.mcp_tools import get_project_context

from tests.test_project_bundles import _write_project
from tests.test_mcp_http import _client, _rpc, _session


NATIVE_HARNESSES = ("claude-project", "chatgpt-project", "grok", "grok-bot")

HARNESS_OUTPUT = {
    "claude-project": Path("claude-project") / "private-lab" / "instructions.md",
    "chatgpt-project": Path("chatgpt-project") / "private-lab" / "instructions.txt",
    "grok": Path("grok-project") / "private-lab" / "instructions.md",
    "grok-bot": Path("skills") / "private-lab" / "SKILL.md",
}


def _blob(root: Path) -> str:
    chunks: list[str] = []
    if not root.exists():
        return ""
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            chunks.append(path.read_text(encoding="utf-8"))
    return "\n".join(chunks)


def _cli_blob(result) -> str:  # type: ignore[no-untyped-def]
    return (result.output or "") + (result.stderr or "") + str(result.exception or "")


def test_allow_private_exports_instance_only_for_each_harness(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    for harness in NATIVE_HARNESSES:
        dest = tmp_path / f"out-{harness}"
        written = pull_projects(
            jordan,
            ["private-lab"],
            dest,
            harnesses=[harness],
            allow_private=True,
        )
        target = dest / HARNESS_OUTPUT[harness]
        assert target.is_file(), harness
        text = target.read_text(encoding="utf-8")
        assert "PrivateLabMarker" in text
        assert PCTX_PRIVATE_HEADER in text
        assert (dest / ".gitignore").read_text(encoding="utf-8") == "*\n"
        assert written
        assert dest_git_free(dest)

    dest = tmp_path / "out-workdir"
    pull_projects(jordan, ["private-lab"], dest, allow_private=True)
    agents = (dest / "AGENTS.md").read_text(encoding="utf-8")
    assert "PrivateLabMarker" in agents
    assert PCTX_PRIVATE_HEADER in agents
    assert (dest / "CLAUDE.md").is_file()
    assert (dest / ".cursor" / "rules" / "portable-context.md").is_file()


def dest_git_free(dest: Path) -> bool:
    current = dest.resolve()
    for candidate in (current, *current.parents):
        if (candidate / ".git").exists():
            return False
    return True


def test_cli_allow_private_warns_and_writes(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "cli-out"
    result = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--harness",
            "claude-project",
            "--dest",
            str(dest),
        ],
    )
    blob = _cli_blob(result)
    assert result.exit_code == 0, blob
    assert (dest / "claude-project" / "private-lab" / "instructions.md").is_file()
    assert "private-lab" in blob
    assert str(dest) in blob or dest.name in blob
    assert "do not commit or share" in blob.lower() or "private" in blob.lower()


def test_allow_private_requires_dest(jordan: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    result = CliRunner().invoke(
        main,
        ["pull", "private-lab", "--path", str(jordan), "--allow-private"],
    )
    blob = _cli_blob(result).lower()
    assert result.exit_code != 0
    assert "--dest" in blob
    cwd_agents = Path.cwd() / "AGENTS.md"
    assert not cwd_agents.exists() or "PrivateLabMarker" not in cwd_agents.read_text(
        encoding="utf-8"
    )


def test_allow_private_refuses_git_working_tree(jordan: Path, tmp_path: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    repo = tmp_path / "worktree"
    repo.mkdir()
    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    dest = repo / "out"
    with pytest.raises(BundleError, match="git working tree"):
        pull_projects(
            jordan, ["private-lab"], dest, allow_private=True, harnesses=["claude-project"]
        )
    assert not dest.exists()
    result = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--dest",
            str(dest),
        ],
    )
    assert result.exit_code != 0
    assert "git working tree" in _cli_blob(result).lower()
    assert not dest.exists()


def test_allow_private_refuses_symlink_dest(jordan: Path, tmp_path: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    real = tmp_path / "real-out"
    real.mkdir()
    link = tmp_path / "link-out"
    link.symlink_to(real)
    with pytest.raises(BundleError, match="symlink"):
        pull_projects(jordan, ["private-lab"], link, allow_private=True)
    assert not (real / "AGENTS.md").exists()
    wrap = tmp_path / "wrap"
    wrap.symlink_to(real)
    nested = wrap / "nested"
    with pytest.raises(BundleError, match="symlink"):
        pull_projects(jordan, ["private-lab"], nested, allow_private=True)
    assert not nested.exists()


def test_allow_private_refuses_dest_inside_instance(jordan: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = jordan / "private-out"
    with pytest.raises(BundleError, match="instance repo"):
        pull_projects(jordan, ["private-lab"], dest, allow_private=True)
    assert not dest.exists()


def test_allow_private_still_refuses_deny_projects(jordan: Path, tmp_path: Path) -> None:
    _write_project(jordan, "client-x", privacy="instance_only", body="ClientXMarker")
    cfg = yaml.safe_load((jordan / "context.yaml").read_text(encoding="utf-8"))
    cfg.setdefault("privacy", {})["deny_projects"] = ["client-x"]
    (jordan / "context.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    dest = tmp_path / "deny-out"
    with pytest.raises(BundleError, match="denied"):
        pull_projects(jordan, ["client-x"], dest, allow_private=True)
    assert "ClientXMarker" not in _blob(dest)


def test_allow_private_scan_finding_writes_nothing(jordan: Path, tmp_path: Path) -> None:
    token = "sk-proj-" + ("abcd" * 8)
    _write_project(
        jordan,
        "private-lab",
        privacy="instance_only",
        body=f"PrivateLabMarker {token}",
    )
    dest = tmp_path / "scan-out"
    with pytest.raises(BundleError, match="privacy scan failed"):
        pull_projects(
            jordan, ["private-lab"], dest, allow_private=True, harnesses=["grok"]
        )
    assert not dest.exists() or not any(dest.rglob("*"))


def test_allow_private_omits_unnamed_attached_instance_only(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    man = jordan / "projects" / "atlas" / "manifest.yaml"
    data = yaml.safe_load(man.read_text(encoding="utf-8"))
    data["attach"] = ["private-lab"]
    man.write_text(yaml.safe_dump(data), encoding="utf-8")

    dest = tmp_path / "attach-out"
    pull_projects(jordan, ["atlas"], dest, allow_private=True)
    blob = _blob(dest)
    assert "PrivateLabMarker" not in blob
    assert "omitted" in blob.lower()

    dest2 = tmp_path / "attach-named"
    pull_projects(jordan, ["atlas", "private-lab"], dest2, allow_private=True)
    named = _blob(dest2)
    assert "PrivateLabMarker" in named


def test_without_flag_instance_only_still_refused(jordan: Path, tmp_path: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "no-flag"
    with pytest.raises(BundleError, match="privacy: public_ok"):
        pull_projects(jordan, ["private-lab"], dest)
    result = CliRunner().invoke(
        main,
        ["pull", "private-lab", "--path", str(jordan), "--dest", str(dest)],
    )
    assert result.exit_code != 0
    assert "instance_only" in _cli_blob(result)


def test_allow_private_cannot_be_set_by_config_or_env(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    cfg_path = jordan / "context.yaml"
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    cfg["allow_private"] = True
    cfg.setdefault("privacy", {})["allow_private"] = True
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    monkeypatch.setenv("PCTX_ALLOW_PRIVATE", "1")
    monkeypatch.setenv("ALLOW_PRIVATE", "1")
    dest = tmp_path / "cfg-out"
    result = CliRunner().invoke(
        main,
        ["pull", "private-lab", "--path", str(jordan), "--dest", str(dest)],
    )
    assert result.exit_code != 0
    blob = _cli_blob(result)
    assert "instance_only" in blob or "unknown" in blob.lower()
    help_text = CliRunner().invoke(main, ["pull", "--help"]).output
    assert "--allow-private" in help_text
    assert "PCTX_ALLOW_PRIVATE" not in help_text


def test_http_mcp_still_refuses_instance_only(jordan: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    with _client(jordan) as client:
        _session(client)
        refused = _rpc(
            client,
            "tools/call",
            {"name": "get_project_context", "arguments": {"project": "private-lab"}},
            id=11,
        )
        blob = str(refused).lower()
        assert "instance_only" in blob or "error" in blob or "isError" in str(refused)
        assert "PrivateLabMarker" not in str(refused)
    local = get_project_context(jordan, "private-lab")
    assert "PrivateLabMarker" in local["rendered"]
    assert PCTX_PRIVATE_HEADER not in local["rendered"]


def test_allow_private_keeps_existing_gitignore(jordan: Path, tmp_path: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "has-ignore"
    dest.mkdir()
    (dest / ".gitignore").write_text("keep-me\n", encoding="utf-8")
    pull_projects(
        jordan, ["private-lab"], dest, allow_private=True, harnesses=["grok-bot"]
    )
    assert (dest / ".gitignore").read_text(encoding="utf-8") == "keep-me\n"


def test_allow_private_refused_pull_cleans_stale_outputs(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "stale-out"
    pull_projects(
        jordan,
        ["private-lab"],
        dest,
        harnesses=["claude-project"],
        allow_private=True,
    )
    user = dest / "claude-project" / "private-lab" / "keep.md"
    user.write_text("KeepMeXYZ\n", encoding="utf-8")
    cfg = yaml.safe_load((jordan / "context.yaml").read_text(encoding="utf-8"))
    cfg.setdefault("privacy", {})["deny_projects"] = ["private-lab"]
    (jordan / "context.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    with pytest.raises(BundleError, match="denied"):
        pull_projects(
            jordan,
            ["private-lab"],
            dest,
            harnesses=["claude-project"],
            allow_private=True,
        )
    assert not (dest / "claude-project" / "private-lab" / "instructions.md").exists()
    assert user.is_file()


def _git_init_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "init"], cwd=path, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.email", "owner@example.com"],
        cwd=path,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.name", "Owner"],
        cwd=path,
        check=True,
        capture_output=True,
    )
    (path / "README.md").write_text("synthetic\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=path, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "init"],
        cwd=path,
        check=True,
        capture_output=True,
    )


def test_allow_private_refuses_dotdot_dest_into_git_repo(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    repo = tmp_path / "repo"
    _git_init_repo(repo)
    missing = tmp_path / "nope"
    assert not missing.exists()

    abs_dest = f"{tmp_path}/nope/../repo/cli"
    with pytest.raises(BundleError, match="git working tree"):
        pull_projects(jordan, ["private-lab"], Path(abs_dest), allow_private=True)
    assert not (repo / "cli").exists()
    abs_cli = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--dest",
            abs_dest,
        ],
    )
    assert abs_cli.exit_code != 0
    assert "git working tree" in _cli_blob(abs_cli).lower()
    assert not (repo / "cli").exists()

    monkeypatch.chdir(tmp_path)
    rel_dest = "nope/../repo/o4"
    with pytest.raises(BundleError, match="git working tree"):
        pull_projects(jordan, ["private-lab"], Path(rel_dest), allow_private=True)
    assert not (repo / "o4").exists()
    rel_cli = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--dest",
            rel_dest,
        ],
    )
    assert rel_cli.exit_code != 0
    assert "git working tree" in _cli_blob(rel_cli).lower()
    assert not (repo / "o4").exists()


def test_allow_private_refuses_when_git_env_set(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "env-out"
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR"):
        monkeypatch.setenv(name, str(tmp_path / "somewhere"))
        with pytest.raises(BundleError, match="unset GIT_DIR"):
            pull_projects(jordan, ["private-lab"], dest, allow_private=True)
        result = CliRunner().invoke(
            main,
            [
                "pull",
                "private-lab",
                "--path",
                str(jordan),
                "--allow-private",
                "--dest",
                str(dest),
            ],
        )
        assert result.exit_code != 0
        blob = _cli_blob(result)
        assert "unset GIT_DIR" in blob
        assert not dest.exists()
        monkeypatch.delenv(name, raising=False)


def test_allow_private_gitignore_exclusive_create_keeps_racer(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from portable_context import bundle as bundle_mod

    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "race-out"
    dest.mkdir()
    real_open = os.open

    def racing_open(path, flags, mode=0o777, *args, **kwargs):  # type: ignore[no-untyped-def]
        target = Path(path)
        if target.name == ".gitignore" and flags & os.O_EXCL:
            target.write_text("keep-race\n", encoding="utf-8")
            raise FileExistsError(path)
        return real_open(path, flags, mode, *args, **kwargs)

    monkeypatch.setattr(bundle_mod.os, "open", racing_open)
    pull_projects(
        jordan, ["private-lab"], dest, allow_private=True, harnesses=["grok-bot"]
    )
    assert (dest / ".gitignore").read_text(encoding="utf-8") == "keep-race\n"
    assert (dest / "skills" / "private-lab" / "SKILL.md").is_file()


def test_allow_private_refuses_nonregular_gitignore(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")

    dest_dir = tmp_path / "ignore-dir"
    dest_dir.mkdir()
    (dest_dir / ".gitignore").mkdir()
    with pytest.raises(BundleError, match="not a regular file"):
        pull_projects(jordan, ["private-lab"], dest_dir, allow_private=True)
    assert not (dest_dir / "AGENTS.md").exists()

    dest_link = tmp_path / "ignore-link"
    dest_link.mkdir()
    target = tmp_path / "ignore-target"
    target.write_text("*\n", encoding="utf-8")
    (dest_link / ".gitignore").symlink_to(target)
    with pytest.raises(BundleError, match="symlink|not a regular file"):
        pull_projects(jordan, ["private-lab"], dest_link, allow_private=True)
    assert not (dest_link / "AGENTS.md").exists()


def test_allow_private_refuses_file_url_dest(jordan: Path, tmp_path: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    raw = "file:///tmp/pctx-private-out"
    result = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--dest",
            raw,
        ],
    )
    blob = _cli_blob(result).lower()
    assert result.exit_code != 0
    assert "local --dest" in blob or "refusing" in blob
    collapsed = Path(raw)
    assert not collapsed.exists()
    assert not (tmp_path / "pctx-private-out").exists()
    cwd_hit = Path.cwd() / "file:"
    assert not cwd_hit.exists()


def test_allow_private_refuses_case_variant_instance_dest(
    jordan: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from portable_context import bundle as bundle_mod

    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    monkeypatch.setattr(bundle_mod, "_fs_case_insensitive", lambda _anchor: True)
    variant = jordan.parent / jordan.name.swapcase() / "private-out"
    with pytest.raises(BundleError, match="instance repo"):
        pull_projects(jordan, ["private-lab"], variant, allow_private=True)
    assert not (jordan / "private-out").exists()
    if variant.parent.exists():
        assert not variant.exists()


def test_allow_private_refuses_linked_worktree_and_gitfile(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    main_repo = tmp_path / "main-repo"
    _git_init_repo(main_repo)
    linked = tmp_path / "linked-wt"
    subprocess.run(
        ["git", "worktree", "add", str(linked)],
        cwd=main_repo,
        check=True,
        capture_output=True,
    )
    assert (linked / ".git").is_file()
    dest = linked / "out"
    with pytest.raises(BundleError, match="git working tree"):
        pull_projects(jordan, ["private-lab"], dest, allow_private=True)
    assert not dest.exists()

    submodule = tmp_path / "sub-style"
    submodule.mkdir()
    (submodule / ".git").write_text("gitdir: ../main-repo/.git/modules/sub\n", encoding="utf-8")
    dest2 = submodule / "out"
    with pytest.raises(BundleError, match="git working tree"):
        pull_projects(jordan, ["private-lab"], dest2, allow_private=True)
    assert not dest2.exists()


def test_allow_private_refuses_nested_git_under_dest(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")

    dest = tmp_path / "n3"
    nested = dest / "claude-project"
    nested.mkdir(parents=True)
    subprocess.run(["git", "init"], cwd=nested, check=True, capture_output=True)
    with pytest.raises(BundleError, match="git repo"):
        pull_projects(
            jordan,
            ["private-lab"],
            dest,
            allow_private=True,
            harnesses=["claude-project"],
        )
    assert not (nested / "private-lab" / "instructions.md").exists()
    cli = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--harness",
            "claude-project",
            "--dest",
            str(dest),
        ],
    )
    assert cli.exit_code != 0
    assert "git" in _cli_blob(cli).lower()
    assert not (nested / "private-lab" / "instructions.md").exists()

    dest_b = tmp_path / "n3b"
    nested_b = dest_b / "claude-project" / "private-lab"
    nested_b.mkdir(parents=True)
    subprocess.run(["git", "init"], cwd=nested_b, check=True, capture_output=True)
    with pytest.raises(BundleError, match="git repo"):
        pull_projects(
            jordan,
            ["private-lab"],
            dest_b,
            allow_private=True,
            harnesses=["claude-project"],
        )
    assert not (nested_b / "instructions.md").exists()


def _make_bare_repo(path: Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    (path / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (path / "objects").mkdir()
    (path / "refs").mkdir()


def test_allow_private_refuses_bare_repo_dest_ancestor_and_nested(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")

    bare_dest = tmp_path / "bare-dest"
    _make_bare_repo(bare_dest)
    with pytest.raises(BundleError, match="git"):
        pull_projects(jordan, ["private-lab"], bare_dest, allow_private=True)
    assert not (bare_dest / "AGENTS.md").exists()

    bare_parent = tmp_path / "bare-parent"
    _make_bare_repo(bare_parent)
    dest = bare_parent / "out"
    with pytest.raises(BundleError, match="git"):
        pull_projects(jordan, ["private-lab"], dest, allow_private=True)
    assert not dest.exists()

    dest_nested = tmp_path / "bare-under"
    dest_nested.mkdir()
    _make_bare_repo(dest_nested / "hidden-bare")
    with pytest.raises(BundleError, match="git"):
        pull_projects(jordan, ["private-lab"], dest_nested, allow_private=True)
    assert not (dest_nested / "AGENTS.md").exists()


def test_allow_private_refuses_file_dest_and_file_parent(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")

    file_dest = tmp_path / "not-a-dir"
    file_dest.write_text("keep\n", encoding="utf-8")
    with pytest.raises(BundleError, match="must be a directory"):
        pull_projects(jordan, ["private-lab"], file_dest, allow_private=True)
    assert file_dest.read_text(encoding="utf-8") == "keep\n"
    cli_file = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--dest",
            str(file_dest),
        ],
    )
    assert cli_file.exit_code != 0
    blob = _cli_blob(cli_file)
    assert "directory" in blob.lower()
    assert "Traceback" not in blob
    assert "FileExistsError" not in blob
    assert "NotADirectoryError" not in blob

    parent_file = tmp_path / "parent-file"
    parent_file.write_text("keep-parent\n", encoding="utf-8")
    nested = parent_file / "out"
    with pytest.raises(BundleError, match="not a directory"):
        pull_projects(jordan, ["private-lab"], nested, allow_private=True)
    assert parent_file.read_text(encoding="utf-8") == "keep-parent\n"
    cli_parent = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--dest",
            str(nested),
        ],
    )
    assert cli_parent.exit_code != 0
    parent_blob = _cli_blob(cli_parent)
    assert "directory" in parent_blob.lower()
    assert "Traceback" not in parent_blob
    assert "NotADirectoryError" not in parent_blob


def test_allow_private_refuses_case_variant_git_entry(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "case-git"
    nested = dest / "claude-project"
    nested.mkdir(parents=True)
    (nested / ".Git").write_text("gitdir: ../hidden.git\n", encoding="utf-8")
    with pytest.raises(BundleError, match="git repo"):
        pull_projects(
            jordan,
            ["private-lab"],
            dest,
            allow_private=True,
            harnesses=["claude-project"],
        )
    assert not (nested / "private-lab" / "instructions.md").exists()


def test_allow_private_refuses_unlistable_subdir(
    jordan: Path, tmp_path: Path
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root can list mode-000 directories")
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "unlistable"
    blocked = dest / "blocked"
    nested = blocked / "hidden-repo"
    nested.mkdir(parents=True)
    subprocess.run(["git", "init"], cwd=nested, check=True, capture_output=True)
    blocked.chmod(0)
    try:
        with pytest.raises(BundleError, match="cannot list directory"):
            pull_projects(jordan, ["private-lab"], dest, allow_private=True)
        assert not (dest / "AGENTS.md").exists()
        cli = CliRunner().invoke(
            main,
            [
                "pull",
                "private-lab",
                "--path",
                str(jordan),
                "--allow-private",
                "--dest",
                str(dest),
            ],
        )
        blob = _cli_blob(cli)
        assert cli.exit_code != 0
        assert "Traceback" not in blob
        assert "cannot list directory" in blob.lower() or "refusing" in blob.lower()
    finally:
        blocked.chmod(0o755)


def test_allow_private_mode_444_dir_is_clean_error(
    jordan: Path, tmp_path: Path
) -> None:
    if os.geteuid() == 0:
        pytest.skip("root bypasses directory mode bits")
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "mode444"
    locked = dest / "locked"
    dest.mkdir()
    locked.mkdir()
    (locked / "note.txt").write_text("inside\n", encoding="utf-8")
    locked.chmod(0o444)
    try:
        with pytest.raises(BundleError, match="cannot list directory|cannot stat"):
            pull_projects(jordan, ["private-lab"], dest, allow_private=True)
        cli = CliRunner().invoke(
            main,
            [
                "pull",
                "private-lab",
                "--path",
                str(jordan),
                "--allow-private",
                "--dest",
                str(dest),
            ],
        )
        blob = _cli_blob(cli)
        assert cli.exit_code != 0
        assert "Traceback" not in blob
        assert "PermissionError" not in blob
    finally:
        locked.chmod(0o755)


def test_allow_private_warns_when_gitignore_does_not_ignore_all(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    dest = tmp_path / "partial-ignore"
    dest.mkdir()
    (dest / ".gitignore").write_text("*.tmp\n", encoding="utf-8")
    result = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--harness",
            "grok-bot",
            "--dest",
            str(dest),
        ],
    )
    blob = _cli_blob(result)
    assert result.exit_code == 0, blob
    assert (dest / ".gitignore").read_text(encoding="utf-8") == "*.tmp\n"
    assert "may not ignore" in blob.lower()

    dest_ok = tmp_path / "star-ignore"
    dest_ok.mkdir()
    (dest_ok / ".gitignore").write_text("/*\n", encoding="utf-8")
    ok = CliRunner().invoke(
        main,
        [
            "pull",
            "private-lab",
            "--path",
            str(jordan),
            "--allow-private",
            "--harness",
            "grok-bot",
            "--dest",
            str(dest_ok),
        ],
    )
    ok_blob = _cli_blob(ok)
    assert ok.exit_code == 0, ok_blob
    assert (dest_ok / ".gitignore").read_text(encoding="utf-8") == "/*\n"
    assert "may not ignore" not in ok_blob.lower()


def test_allow_private_keeps_header_under_tiny_knowledge_budget(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(
        jordan,
        "private-lab",
        privacy="instance_only",
        body="PrivateLabMarker " + ("context-bytes " * 40),
    )
    man = jordan / "projects" / "private-lab" / "manifest.yaml"
    data = yaml.safe_load(man.read_text(encoding="utf-8"))
    data["budgets"] = {"knowledge_max_bytes": 120}
    man.write_text(yaml.safe_dump(data), encoding="utf-8")
    dest = tmp_path / "tiny-budget"
    pull_projects(
        jordan,
        ["private-lab"],
        dest,
        allow_private=True,
        harnesses=["claude-project"],
    )
    copied = dest / "claude-project" / "private-lab" / "files" / "context.md"
    assert copied.is_file()
    text = copied.read_text(encoding="utf-8")
    assert PCTX_PRIVATE_HEADER in text


def test_allow_private_header_survives_instance_compile_budgets(
    jordan: Path, tmp_path: Path
) -> None:
    """PRIVATE header still fits when compile knobs shrink dest budgets."""
    cfg_path = jordan / "context.yaml"
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    data.setdefault("compile", {})["agents_max_bytes"] = 512
    data["compile"]["chatgpt_project_max_chars"] = 512
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    _write_project(
        jordan,
        "private-lab",
        privacy="instance_only",
        body="PrivateLabMarker " + ("pad " * 200),
    )
    dest = tmp_path / "compile-knobs"
    pull_projects(
        jordan,
        ["private-lab"],
        dest,
        allow_private=True,
        harnesses=["cursor", "chatgpt-project"],
    )
    agents = (dest / "AGENTS.md").read_text(encoding="utf-8")
    assert PCTX_PRIVATE_HEADER in agents
    assert len(agents.encode("utf-8")) <= 512
    chatgpt = (
        dest / "chatgpt-project" / "private-lab" / "instructions.txt"
    ).read_text(encoding="utf-8")
    assert PCTX_PRIVATE_HEADER in chatgpt
    assert len(chatgpt) <= 512


def test_allow_private_refuses_unreadable_gitignore_before_write(
    jordan: Path, tmp_path: Path
) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")

    dest_perm = tmp_path / "ignore-noperm"
    dest_perm.mkdir()
    ignore = dest_perm / ".gitignore"
    ignore.write_text("*\n", encoding="utf-8")
    if os.geteuid() != 0:
        ignore.chmod(0)
        try:
            with pytest.raises(BundleError, match="cannot read dest .gitignore"):
                pull_projects(
                    jordan,
                    ["private-lab"],
                    dest_perm,
                    allow_private=True,
                    harnesses=["claude-project"],
                )
            assert not (dest_perm / "claude-project").exists()
        finally:
            ignore.chmod(0o644)

    dest_bin = tmp_path / "ignore-not-utf8"
    dest_bin.mkdir()
    (dest_bin / ".gitignore").write_bytes(b"*\xff\xfe not utf-8\n")
    with pytest.raises(BundleError, match="not valid UTF-8"):
        pull_projects(
            jordan,
            ["private-lab"],
            dest_bin,
            allow_private=True,
            harnesses=["claude-project"],
        )
    assert not (dest_bin / "claude-project").exists()
