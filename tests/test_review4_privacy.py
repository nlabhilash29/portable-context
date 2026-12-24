"""Review #4: CORE bundle isolation, live CORE, dest wipe, init --github, CLI symlink gate."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.bundle import BundleError, pull_projects, save_manifest, load_manifest
from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.initcmd import create_private_github_repo, init_instance
from portable_context.mcp_tools import get_core, get_project_context


def _concept(path: Path, *, type_name: str, ident: str, title: str, extra: str, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "---\n"
        f"type: {type_name}\nid: {ident}\ntitle: {title}\n"
        f"permalink: {ident.replace('.', '-')}\nstatus: active\n"
        "privacy: public_ok\ngenerated: false\nverified: true\n"
        f"{extra}"
        "---\n\n"
        f"{body}\n",
        encoding="utf-8",
    )


def test_core_drops_all_concept_types_from_non_exportable_bundle(jordan: Path) -> None:
    man = load_manifest(jordan, "onboarding")
    man.privacy = "instance_only"
    save_manifest(jordan, man)
    _concept(
        jordan / "projects" / "onboarding" / "knowledge" / "p.md",
        type_name="preference",
        ident="pref.onboard-secret",
        title="Onboard pref",
        extra="core: true\npin: true\n",
        body="OnboardPrefCanaryXYZ",
    )
    _concept(
        jordan / "projects" / "onboarding" / "knowledge" / "b.md",
        type_name="behavior_rule",
        ident="behavior.onboard-secret",
        title="Onboard rule",
        extra="core: true\n",
        body="OnboardRuleCanaryXYZ",
    )
    _concept(
        jordan / "projects" / "onboarding" / "lesson-x.md",
        type_name="lesson",
        ident="lesson.onboard-secret",
        title="Onboard lesson",
        extra="core: true\n",
        body="OnboardLessonCanaryXYZ",
    )
    _concept(
        jordan / "projects" / "onboarding" / "decisions" / "secret.md",
        type_name="decision",
        ident="decision.onboard-secret",
        title="Onboard decision",
        extra="pin: true\ncreated_at: 2026-12-01\n",
        body="OnboardDecisionCanaryXYZ",
    )
    compile_instance(jordan)
    core = (jordan / "CORE.md").read_text(encoding="utf-8")
    assert "OnboardPrefCanaryXYZ" not in core
    assert "OnboardRuleCanaryXYZ" not in core
    assert "OnboardLessonCanaryXYZ" not in core
    assert "OnboardDecisionCanaryXYZ" not in core
    assert "Onboard pref" not in core
    assert "Onboard rule" not in core


def test_get_core_and_pull_compile_live_never_read_disk(jordan: Path, tmp_path: Path) -> None:
    compile_instance(jordan)
    (jordan / "CORE.md").write_text("# STALE_CORE_CANARY\n", encoding="utf-8")
    _concept(
        jordan / "profile" / "fresh-core.md",
        type_name="fact",
        ident="fact.fresh-core",
        title="Fresh core",
        extra="core: true\n",
        body="FreshCoreCanaryXYZ",
    )
    text = get_core(jordan)
    assert "STALE_CORE_CANARY" not in text
    assert "FreshCoreCanaryXYZ" in text
    assert (jordan / "CORE.md").read_text(encoding="utf-8") == "# STALE_CORE_CANARY\n"
    rendered = get_project_context(jordan, "atlas")["rendered"]
    assert "STALE_CORE_CANARY" not in rendered
    assert "FreshCoreCanaryXYZ" in rendered
    dest = tmp_path / "out"
    pull_projects(jordan, ["atlas"], dest)
    agents = (dest / "AGENTS.md").read_text(encoding="utf-8")
    assert "STALE_CORE_CANARY" not in agents
    assert "FreshCoreCanaryXYZ" in agents


def test_pull_deletes_owned_dest_slug_dirs(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "out"
    stale = dest / "claude-project" / "atlas" / "files" / "stale.md"
    stale.parent.mkdir(parents=True)
    stale.write_text("StalePullCanaryXYZ\n", encoding="utf-8")
    other = dest / "claude-project" / "other" / "files" / "keep.md"
    other.parent.mkdir(parents=True)
    other.write_text("KeepOtherCanaryXYZ\n", encoding="utf-8")
    pull_projects(jordan, ["atlas"], dest, harnesses=["claude-project"])
    assert not stale.exists()
    assert "StalePullCanaryXYZ" not in (dest / "claude-project" / "atlas" / "instructions.md").read_text(
        encoding="utf-8"
    )
    assert other.is_file()
    assert other.read_text(encoding="utf-8") == "KeepOtherCanaryXYZ\n"


def test_init_github_refuses_existing_commits(tmp_path: Path) -> None:
    dest = tmp_path / "inst"
    init_instance(dest=dest)
    subprocess.run(["git", "-C", str(dest), "init"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(dest), "add", "-A"], check=True, capture_output=True)
    committed = subprocess.run(
        [
            "git",
            "-C",
            str(dest),
            "-c",
            "user.email=pctx@example.com",
            "-c",
            "user.name=portable-context",
            "commit",
            "-m",
            "prior history",
        ],
        capture_output=True,
        text=True,
    )
    assert committed.returncode == 0, committed.stderr
    with pytest.raises(SystemExit, match="already has git commits"):
        create_private_github_repo(dest, "you/my-context")


def test_every_cli_subcommand_refuses_symlinked_instance(jordan: Path, tmp_path: Path) -> None:
    (tmp_path / "outside").write_text("x\n", encoding="utf-8")
    (jordan / "leak.link").symlink_to(tmp_path / "outside")
    src = tmp_path / "imp"
    src.mkdir()
    (src / "README.md").write_text("# Fine\n\nImported notes.\n", encoding="utf-8")
    session = tmp_path / "session.txt"
    session.write_text("Fine notes.\n", encoding="utf-8")
    dest = tmp_path / "out"
    cases = [
        ["init", "--path", str(jordan), "--force"],
        ["pull", "atlas", "--path", str(jordan), "--dest", str(dest)],
        ["compile", "--path", str(jordan)],
        ["install", "--path", str(jordan), "--dry-run"],
        ["scan", "--path", str(jordan)],
        ["import", "--from", str(src), "--slug", "x", "--path", str(jordan)],
        ["link", "atlas", "--into", "onboarding", "--path", str(jordan)],
        [
            "inbox",
            "propose",
            "--path",
            str(jordan),
            "--type",
            "lesson",
            "--id",
            "lesson.cli-sym",
            "--title",
            "T",
            "--body",
            "Fine notes.",
        ],
        ["inbox", "apply", "--path", str(jordan), "--all"],
        ["inbox", "import", str(session), "--path", str(jordan), "--project", "atlas"],
        ["inbox", "list", "--path", str(jordan)],
        ["inbox", "review", "--path", str(jordan), "--approve", "lesson.cli-sym"],
        ["distill", "--path", str(session), "--instance", str(jordan)],
        ["hook", "enqueue", "--path", str(jordan), "--harness", "cursor"],
        ["mcp", "--path", str(jordan)],
        ["sync", "--path", str(jordan)],
        ["sync", "schedule", "--check", "--path", str(jordan)],
        ["sources", "list", "--path", str(jordan)],
        ["sources", "run", "--path", str(jordan)],
        ["sources", "schedule", "--path", str(jordan)],
        [
            "sources",
            "add",
            "--path",
            str(jordan),
            "--tool",
            "claude-code",
            "--root",
            str(src),
            "--project",
            "atlas",
        ],
        ["sources", "remove", "x", "--path", str(jordan)],
    ]
    covered = {
        tuple(args[:2]) if args[0] in {"inbox", "hook", "sources"} else args[0] for args in cases
    }
    assert set(main.commands) == {
        "init",
        "pull",
        "compile",
        "install",
        "scan",
        "import",
        "link",
        "inbox",
        "distill",
        "hook",
        "mcp",
        "sync",
        "sources",
    }
    assert set(main.commands["inbox"].commands) == {
        "propose",
        "apply",
        "import",
        "list",
        "review",
    }
    assert set(main.commands["hook"].commands) == {"enqueue"}
    assert set(main.commands["sync"].commands) == {"schedule"}
    assert set(main.commands["sources"].commands) == {
        "add",
        "list",
        "remove",
        "run",
        "schedule",
    }
    assert "init" in covered
    assert "mcp" in covered
    runner = CliRunner()
    for args in cases:
        result = runner.invoke(main, args)
        blob = (
            result.output + (result.stderr or "") + str(result.exception or "")
        ).lower()
        assert result.exit_code != 0, args
        assert "symlink" in blob, args
