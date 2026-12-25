"""Project context bundles: layout, pull, privacy, native harnesses, inbox import."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from portable_context.bundle import (
    BundleError,
    CHATGPT_PROJECT_INSTRUCTIONS_MAX_CHARS,
    import_bundle,
    link_projects,
    list_project_slugs,
    pull_projects,
    render_bundle_markdown,
)
from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.concept import load_concepts
from portable_context.inbox import import_conversation, list_inbox
from portable_context.mcp_tools import (
    get_project_context,
    list_projects,
    read_note,
    search_context,
)
from portable_context.scan import scan_tree


def _write_project(root: Path, slug: str, *, privacy: str = "public_ok", body: str = "") -> None:
    folder = root / "projects" / slug
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "context.md").write_text(
        "---\n"
        f"type: project\nid: project.{slug}\ntitle: {slug.title()}\n"
        f"permalink: project-{slug}\nstatus: active\nprivacy: {privacy}\n"
        "generated: false\nverified: true\ncore: false\n"
        "---\n\n"
        f"{body or f'Goal: synthetic {slug} work.'}\n",
        encoding="utf-8",
    )
    (folder / "manifest.yaml").write_text(
        f"slug: {slug}\ntitle: {slug.title()}\nprivacy: {privacy}\nattach: []\n",
        encoding="utf-8",
    )


def test_import_bundle_maps_knowledge_base(jordan: Path, tmp_path: Path) -> None:
    src = tmp_path / "personal-os" / "atlas"
    src.mkdir(parents=True)
    (src / "context.md").write_text(
        (jordan / "projects" / "atlas" / "context.md").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    (src / "knowledge_base").mkdir()
    (src / "knowledge_base" / "note.md").write_text(
        "# Note\n\nSynthetic taxonomy pointer.\n", encoding="utf-8"
    )
    dest = import_bundle(jordan, src, "imported-atlas", force=True)
    assert (dest / "context.md").is_file()
    assert (dest / "knowledge" / "note.md").is_file()
    assert (dest / "manifest.yaml").is_file()
    assert "imported-atlas" in list_project_slugs(jordan)


def test_import_refuses_secret(jordan: Path, tmp_path: Path) -> None:
    src = tmp_path / "leak"
    src.mkdir()
    token = "sk-proj-" + ("abcd" * 8)
    (src / "context.md").write_text(
        "---\ntype: project\nid: project.leak\ntitle: Leak\n"
        "permalink: project-leak\nstatus: active\nprivacy: public_ok\n"
        "---\n\n"
        f"token {token}\n",
        encoding="utf-8",
    )
    with pytest.raises(BundleError, match="privacy scan failed"):
        import_bundle(jordan, src, "leak-proj")


def test_deny_projects_hidden_from_pull_mcp_compile(jordan: Path) -> None:
    _write_project(jordan, "client-x", body="ClientXMarker never leaves the vault.")
    cfg = yaml.safe_load((jordan / "context.yaml").read_text(encoding="utf-8"))
    cfg.setdefault("privacy", {})["deny_projects"] = ["client-x"]
    (jordan / "context.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")

    assert "client-x" not in list_project_slugs(jordan)
    assert "client-x" in list_project_slugs(jordan, include_denied=True)
    slugs = {row["slug"] for row in list_projects(jordan)}
    assert "client-x" not in slugs
    with pytest.raises(BundleError, match="denied"):
        pull_projects(jordan, ["client-x"], jordan / "out")
    with pytest.raises(PermissionError, match="denied"):
        get_project_context(jordan, "client-x")
    core = compile_instance(jordan)["CORE.md"].read_text(encoding="utf-8")
    assert "ClientXMarker" not in core
    assert "**client-x**" not in core.lower()
    ids = {c.id for c in load_concepts(jordan)}
    assert "project.client-x" not in ids
    assert search_context(jordan, "ClientXMarker", allow_cross_project=True) == []


def test_pctxignore_skips_concepts_not_scan(jordan: Path) -> None:
    secret_note = jordan / "projects" / "atlas" / "knowledge" / "ignored-secret.md"
    secret_note.write_text(
        "# Ignored\n\n" + "pass" "word: " "hunter2" "CorrectHorse" + "\n",
        encoding="utf-8",
    )
    (jordan / "projects" / "atlas" / ".pctxignore").write_text(
        "knowledge/ignored-secret.md\n", encoding="utf-8"
    )
    names = {c.path.name for c in load_concepts(jordan)}
    assert "ignored-secret.md" not in names
    findings = scan_tree(jordan)
    assert any("ignored-secret.md" in f.format() for f in findings)


def test_pull_positional_slugs_writes_dest(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "repo"
    written = pull_projects(jordan, ["atlas"], dest)
    rels = {str(p.relative_to(dest)) for p in written if dest in p.parents or p == dest}
    assert (dest / "AGENTS.md").is_file()
    assert (dest / "CLAUDE.md").is_file()
    assert (dest / ".cursor" / "rules" / "portable-context.md").is_file()
    assert (dest / "render" / "chatgpt-atlas.txt").is_file()
    assert "Atlas" in (dest / "AGENTS.md").read_text(encoding="utf-8")
    assert written
    assert rels


def test_pull_defaults_filter_non_pull_harnesses(jordan: Path, tmp_path: Path) -> None:
    cfg_path = jordan / "context.yaml"
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    data["harnesses"] = {
        "chatgpt": {"enabled": True, "scope": "user"},
        "cursor": {"enabled": True, "scope": "user"},
    }
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    dest = tmp_path / "with-chatgpt"
    written = pull_projects(jordan, ["atlas"], dest)
    assert written
    assert (dest / "AGENTS.md").is_file()
    assert not (dest / "chatgpt-project").exists()

    data["harnesses"] = {"chatgpt": {"enabled": True, "scope": "user"}}
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    dest2 = tmp_path / "chatgpt-only"
    written2 = pull_projects(jordan, ["atlas"], dest2)
    assert written2
    assert (dest2 / "AGENTS.md").is_file()
    assert (dest2 / "CLAUDE.md").is_file()
    assert not (dest2 / "chatgpt-project").exists()


def test_cli_pull_slugs(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "work"
    dest.mkdir()
    result = CliRunner().invoke(
        main, ["pull", "atlas", "--path", str(jordan), "--dest", str(dest)]
    )
    assert result.exit_code == 0, result.output
    assert (dest / "AGENTS.md").is_file()


def test_compile_and_inbox_project_flag(jordan: Path) -> None:
    result = CliRunner().invoke(
        main,
        [
            "inbox",
            "propose",
            "--path",
            str(jordan),
            "--project",
            "atlas",
            "--type",
            "lesson",
            "--id",
            "lesson.bundle-tag",
            "--title",
            "Tagged",
            "--body",
            "Keep warehouse freshness under an hour.",
        ],
    )
    assert result.exit_code == 0, result.output
    items = list_inbox(jordan, project="atlas")
    assert items
    assert "project: atlas" in items[0].read_text(encoding="utf-8")


def test_global_install_help_has_no_project_flag() -> None:
    result = CliRunner().invoke(main, ["install", "--help"])
    assert result.exit_code == 0
    assert "--project" not in result.output
    assert "--dest" not in result.output
    compile_help = CliRunner().invoke(main, ["compile", "--help"])
    assert compile_help.exit_code == 0
    assert "--project" not in compile_help.output


def test_link_attach_readonly(jordan: Path) -> None:
    manifest = link_projects(jordan, "atlas", "onboarding")
    assert "atlas" in manifest.attach
    text = render_bundle_markdown(jordan, ["onboarding"])
    assert "Atlas" in text
    assert "Onboarding" in text or "onboarding" in text.lower()


def test_core_only_session_cannot_search_atlas(jordan: Path) -> None:
    hits = search_context(jordan, "warehouse freshness")
    assert hits == []
    hits = search_context(jordan, "warehouse freshness", project="atlas")
    assert hits
    with pytest.raises((PermissionError, FileNotFoundError)):
        read_note(jordan, "project-atlas")
    text = read_note(jordan, "project-atlas", project="atlas")
    assert "warehouse" in text.lower() or "Atlas" in text


def test_instance_only_refuses_dest_export(jordan: Path, tmp_path: Path) -> None:
    _write_project(jordan, "private-lab", privacy="instance_only", body="PrivateLabMarker")
    with pytest.raises(BundleError, match="privacy: public_ok"):
        pull_projects(jordan, ["private-lab"], tmp_path / "out")


def test_export_refuses_on_findings(jordan: Path, tmp_path: Path) -> None:
    token = "sk-proj-" + ("efgh" * 8)
    leak = jordan / "projects" / "atlas" / "knowledge" / "keys.md"
    leak.write_text(f"# Keys\n\ndo not ship {token}\n", encoding="utf-8")
    with pytest.raises(BundleError, match="privacy scan failed"):
        pull_projects(jordan, ["atlas"], tmp_path / "out")


def test_native_claude_and_chatgpt_and_grok(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "native"
    pull_projects(jordan, ["atlas"], dest, harnesses=["claude-project"])
    assert (dest / "claude-project" / "atlas" / "instructions.md").is_file()
    assert (dest / "claude-project" / "atlas" / "files" / "context.md").is_file()
    assert not (dest / "AGENTS.md").exists()

    dest2 = tmp_path / "gpt"
    pull_projects(jordan, ["atlas"], dest2, harnesses=["chatgpt-project"])
    instructions = (dest2 / "chatgpt-project" / "atlas" / "instructions.txt").read_text(
        encoding="utf-8"
    )
    assert len(instructions) <= CHATGPT_PROJECT_INSTRUCTIONS_MAX_CHARS + 8
    assert (dest2 / "chatgpt-project" / "atlas" / "files" / "event-taxonomy.md").is_file()

    dest3 = tmp_path / "grok"
    pull_projects(jordan, ["atlas"], dest3, harnesses=["grok"])
    grok_inst = dest3 / "grok-project" / "atlas" / "instructions.md"
    assert grok_inst.is_file()
    assert "Atlas" in grok_inst.read_text(encoding="utf-8")
    assert (dest3 / "grok-project" / "atlas" / "files" / "context.md").is_file()

    dest4 = tmp_path / "bot"
    pull_projects(jordan, ["atlas"], dest4, harnesses=["grok-bot"])
    skill = (dest4 / "skills" / "atlas" / "SKILL.md").read_text(encoding="utf-8")
    assert skill.startswith("---")
    assert "name: atlas" in skill
    assert "description:" in skill


def test_cli_native_harness(jordan: Path, tmp_path: Path) -> None:
    dest = tmp_path / "out"
    dest.mkdir()
    result = CliRunner().invoke(
        main,
        [
            "pull",
            "atlas",
            "--path",
            str(jordan),
            "--dest",
            str(dest),
            "--harness",
            "grok-bot",
        ],
    )
    assert result.exit_code == 0, result.output
    assert (dest / "skills" / "atlas" / "SKILL.md").is_file()


def test_inbox_import_redacts_into_inbox_only(jordan: Path, tmp_path: Path) -> None:
    token = "sk-proj-" + ("ijkl" * 8)
    summary = tmp_path / "session.txt"
    summary.write_text(
        "# Session\n\nKeep the funnel YAML. token " + token + "\n",
        encoding="utf-8",
    )
    dest = import_conversation(jordan, summary, project="atlas")
    assert dest.parent.name == "inbox"
    text = dest.read_text(encoding="utf-8")
    assert token not in text
    assert "[REDACTED:openai_api_key]" in text
    assert "project: atlas" in text
    assert not (jordan / "lessons" / "lesson.import-session.md").exists()


def test_cli_inbox_import(jordan: Path, tmp_path: Path) -> None:
    summary = tmp_path / "notes.md"
    summary.write_text("# Wrap\n\nPartners asked for a saved view.\n", encoding="utf-8")
    result = CliRunner().invoke(
        main,
        ["inbox", "import", str(summary), "--path", str(jordan), "--project", "atlas"],
    )
    assert result.exit_code == 0, result.output
    assert "inbox" in result.output


def test_import_readme_and_child_folders(jordan: Path, tmp_path: Path) -> None:
    tree = tmp_path / "notes"
    atlas = tree / "atlas-work"
    onboard = tree / "partner-onboard"
    atlas.mkdir(parents=True)
    onboard.mkdir()
    (atlas / "README.md").write_text("# Atlas notes\n\nFunnel YAML stays frozen.\n", encoding="utf-8")
    (atlas / "spec.md").write_text("# Spec\n\nproduct.shipped is frozen.\n", encoding="utf-8")
    (onboard / "CLAUDE.md").write_text("# Partner onboard\n\nEmpty-state vs checklist.\n", encoding="utf-8")
    result = CliRunner().invoke(
        main, ["import", "--from", str(tree), "--path", str(jordan)]
    )
    assert result.exit_code == 0, result.output
    assert "atlas-work" in result.output
    assert "partner-onboard" in result.output
    dest = jordan / "projects" / "atlas-work"
    assert (dest / "context.md").is_file()
    assert "type: project" in (dest / "context.md").read_text(encoding="utf-8")
    assert (dest / "knowledge" / "spec.md").is_file()
    assert (jordan / "projects" / "partner-onboard" / "context.md").is_file()


def test_import_map_and_dry_run(jordan: Path, tmp_path: Path) -> None:
    src = tmp_path / "misc" / "client-a"
    src.mkdir(parents=True)
    (src / "AGENTS.md").write_text("# Client A\n\nStanding rules for the beta.\n", encoding="utf-8")
    (src / "notes.md").write_text("# Notes\n\nKeep the taxonomy.\n", encoding="utf-8")
    dry = CliRunner().invoke(
        main,
        [
            "import",
            "--from",
            str(tmp_path / "misc"),
            "--path",
            str(jordan),
            "--map",
            f"client-a={src}",
            "--dry-run",
        ],
    )
    assert dry.exit_code == 0, dry.output
    assert "client-a" in dry.output
    assert "scan: clean" in dry.output
    assert "dry-run: no files written" in dry.output
    assert not (jordan / "projects" / "client-a").exists()

    written = CliRunner().invoke(
        main,
        [
            "import",
            "--from",
            str(tmp_path / "misc"),
            "--path",
            str(jordan),
            "--map",
            "client-a=client-a",
        ],
    )
    assert written.exit_code == 0, written.output
    assert (jordan / "projects" / "client-a" / "context.md").is_file()
    assert (jordan / "projects" / "client-a" / "knowledge" / "notes.md").is_file()


def test_import_dry_run_reports_findings(jordan: Path, tmp_path: Path) -> None:
    src = tmp_path / "leaky"
    src.mkdir()
    token = "sk-proj-" + ("mnop" * 8)
    (src / "README.md").write_text(f"# Leak\n\ndo not store {token}\n", encoding="utf-8")
    result = CliRunner().invoke(
        main, ["import", "--from", str(src), "--slug", "leaky", "--path", str(jordan), "--dry-run"]
    )
    assert result.exit_code != 0
    combined = result.output + (result.stderr or "")
    assert "finding" in combined.lower()
    assert not (jordan / "projects" / "leaky").exists()


def test_init_github_requires_repo(tmp_path: Path) -> None:
    result = CliRunner().invoke(main, ["init", "--github", "--path", str(tmp_path / "g")])
    assert result.exit_code != 0
    assert "--github requires --repo" in (result.output + (result.stderr or ""))


def test_init_github_invokes_gh(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd, **kwargs):  # type: ignore[no-untyped-def]
        calls.append(list(cmd))
        from types import SimpleNamespace

        if cmd and cmd[0] == "git" and "rev-parse" in cmd:
            return SimpleNamespace(returncode=1, stdout="", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr("portable_context.initcmd.shutil.which", lambda *_a, **_k: "/usr/bin/gh")
    monkeypatch.setattr("portable_context.initcmd.subprocess.run", fake_run)
    dest = tmp_path / "inst-gh"
    result = CliRunner().invoke(
        main, ["init", "--github", "--repo", "you/my-context", "--path", str(dest)]
    )
    assert result.exit_code == 0, result.output
    assert "created private GitHub repo you/my-context" in result.output
    assert any(c[:3] == ["gh", "repo", "create"] and "--private" in c for c in calls)
    assert not any(c[0] == "git" and "add" in c and "-A" in c for c in calls)
    assert any(c[0] == "git" and "add" in c and "--" in c for c in calls)


def test_budgets_truncate(jordan: Path) -> None:
    manifest = jordan / "projects" / "atlas" / "manifest.yaml"
    data = yaml.safe_load(manifest.read_text(encoding="utf-8"))
    data["budgets"] = {
        "context_max_bytes": 80,
        "knowledge_max_bytes": 80,
        "export_max_bytes": 400,
        "agents_max_bytes": 400,
    }
    manifest.write_text(yaml.safe_dump(data), encoding="utf-8")
    text = render_bundle_markdown(jordan, ["atlas"])
    assert "truncated" in text.lower()
    assert len(text.encode("utf-8")) <= 400
