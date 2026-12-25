"""Daily sync: MCP instructions, pctx sync, template no-op, scan, membership."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.concept import dump_frontmatter, split_frontmatter
from portable_context.inbox import apply_proposal, propose, set_review
from portable_context.mcp_tools import propose_update
from portable_context.sync import SyncError, is_instance_root, run_sync


def _password_line() -> str:
    return "pass" "word: " "hunter2" "CorrectHorse"


def _git_init(root: Path) -> None:
    subprocess.run(["git", "init"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "config", "user.email", "pctx@example.com"], check=True)
    subprocess.run(["git", "-C", str(root), "config", "user.name", "pctx"], check=True)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=root, check=True, capture_output=True)


def _head(root: Path) -> str:
    out = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return out.stdout.strip()


def _approved(jordan: Path, *, ident: str, title: str, body: str, project: str = "atlas", action: str = "add") -> Path:
    return propose(
        jordan,
        meta={
            "type": "lesson",
            "id": ident,
            "title": title,
            "project": project,
            "review": "approved",
        },
        body=body,
        harness="manual",
        action=action,
    )


def test_template_sync_is_noop(tmp_path: Path) -> None:
    empty = tmp_path / "not-an-instance"
    empty.mkdir()
    assert is_instance_root(empty) is False
    runner = CliRunner()
    result = runner.invoke(main, ["sync", "--path", str(empty)])
    assert result.exit_code == 0, result.output
    assert "skip" in result.output
    assert list(empty.iterdir()) == []  # nothing written


def test_framework_root_has_no_instance_marker() -> None:
    assert not Path("context.yaml").is_file()
    runner = CliRunner()
    result = runner.invoke(main, ["sync", "--path", "."])
    assert result.exit_code == 0, result.output
    assert "skip" in result.output


def test_sync_workflow_least_privilege() -> None:
    for rel in (
        ".github/workflows/pctx-sync.yml",
        "templates/instance/.github/workflows/pctx-sync.yml",
    ):
        text = Path(rel).read_text(encoding="utf-8")
        data = yaml.safe_load(text)
        assert data["permissions"] == {"contents": "write"}
        assert "pull-requests" not in (data.get("permissions") or {})
        assert "id-token" not in (data.get("permissions") or {})
        assert "schedule:" in text
        assert "workflow_dispatch:" in text
        assert "context.yaml" in text
        assert "contents: write" in text


def test_instance_sync_workflow_pushes_before_failing_the_job() -> None:
    text = Path("templates/instance/.github/workflows/pctx-sync.yml").read_text(
        encoding="utf-8"
    )
    sync_at = text.index("pctx sync --path")
    push_at = text.index("git push")
    fail_at = text.index("Fail if sync failed")
    assert sync_at < push_at < fail_at
    assert "continue-on-error: true" in text
    assert "id: inbox-sync" in text


def test_auto_approve_off_by_default(jordan: Path) -> None:
    from portable_context.sources import auto_approve_enabled

    assert auto_approve_enabled(jordan) is False
    cfg = yaml.safe_load(Path("templates/instance/context.yaml").read_text(encoding="utf-8"))
    assert cfg["sync"]["auto_approve"] is False


def test_propose_update_pending_not_synced(jordan: Path) -> None:
    dest = propose_update(
        jordan,
        type="lesson",
        id="lesson.mcp-pending",
        title="MCP pending",
        body="We decided the atlas funnel stays YAML.",
        project="atlas",
    )
    meta, _body = split_frontmatter(dest.read_text(encoding="utf-8"))
    assert meta.get("review") == "pending"
    result = run_sync(jordan, commit=False)
    assert result.applied == []
    knowledge = jordan / "projects" / "atlas" / "knowledge" / "lesson.mcp-pending.md"
    assert not knowledge.exists()
    assert dest.is_file()


def test_sync_applies_only_approved(jordan: Path) -> None:
    pending = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.pending-left",
            "title": "Leave me",
            "project": "atlas",
            "review": "pending",
        },
        body="We decided this pending item stays in inbox.",
        harness="sources",
    )
    approved = _approved(
        jordan,
        ident="lesson.approved-in",
        title="Approved in",
        body="We decided approved items merge into atlas.",
    )
    result = run_sync(jordan, commit=False)
    assert any(p.name == "lesson.approved-in.md" for p in result.applied)
    assert pending.is_file()
    assert not approved.exists()
    written = jordan / "projects" / "atlas" / "knowledge" / "lesson.approved-in.md"
    assert written.is_file()
    assert "approved items merge" in written.read_text(encoding="utf-8")


def test_sync_refuses_on_scan_finding(jordan: Path) -> None:
    _git_init(jordan)
    before = _head(jordan)
    (jordan / "profile" / "leak.md").write_text(_password_line() + "\n", encoding="utf-8")
    _approved(
        jordan,
        ident="lesson.should-not-land",
        title="Should not land",
        body="We decided nothing secret goes in.",
    )
    with pytest.raises(SyncError, match="privacy scan failed"):
        run_sync(jordan, commit=True)
    assert _head(jordan) == before
    assert not (jordan / "projects" / "atlas" / "knowledge" / "lesson.should-not-land.md").exists()


def test_sync_no_cross_project_move(jordan: Path) -> None:
    first = _approved(
        jordan,
        ident="lesson.stay-atlas",
        title="Stay atlas",
        body="We decided this lesson belongs to atlas only.",
    )
    apply_proposal(jordan, first)
    dest = jordan / "projects" / "atlas" / "knowledge" / "lesson.stay-atlas.md"
    assert dest.is_file()
    propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.stay-atlas",
            "title": "Stay atlas",
            "project": "onboarding",
            "review": "approved",
        },
        body="Trying to move this into onboarding.",
        harness="manual",
        action="update",
    )
    result = run_sync(jordan, commit=False)
    assert result.applied == []
    assert result.failed
    assert any("bundle" in err for _path, err in result.failed)
    assert dest.is_file()
    assert "atlas only" in dest.read_text(encoding="utf-8")
    assert not (jordan / "projects" / "onboarding" / "knowledge" / "lesson.stay-atlas.md").exists()


def test_sync_dedupes_near_identical(jordan: Path) -> None:
    body = "We decided the warehouse freshness blocker stays at six hours."
    first = _approved(jordan, ident="lesson.dup-a", title="Dup a", body=body)
    apply_proposal(jordan, first)
    dup = _approved(jordan, ident="lesson.dup-b", title="Dup a", body=body)
    result = run_sync(jordan, commit=False)
    assert result.applied == []
    assert result.skipped_dupes
    assert "duplicate(s) archived" in result.message
    assert not dup.exists()
    archived = result.skipped_dupes[0]
    assert archived.is_file()
    assert archived.parent == jordan / "inbox" / "applied"
    assert not (jordan / "projects" / "atlas" / "knowledge" / "lesson.dup-b.md").exists()


def test_sync_archived_duplicate_does_not_revert_later_edit(tmp_path: Path) -> None:
    from portable_context.initcmd import init_instance

    root = init_instance(dest=tmp_path / "inst")
    atlas = root / "projects" / "atlas"
    atlas.mkdir(parents=True)
    (atlas / "context.md").write_text("# Atlas\n", encoding="utf-8")
    _git_init(root)
    tuesdays = "We decided standup stays on Tuesdays for the atlas crew."
    first = _approved(
        root,
        ident="lesson.standup-day",
        title="Standup day",
        body=tuesdays,
    )
    apply_proposal(root, first)
    dest = root / "projects" / "atlas" / "knowledge" / "lesson.standup-day.md"
    assert dest.is_file()
    dup = _approved(
        root,
        ident="lesson.standup-day",
        title="Standup day",
        body=tuesdays,
    )
    first_sync = run_sync(root, commit=True)
    assert first_sync.applied == []
    assert first_sync.skipped_dupes
    assert first_sync.committed is True
    assert "duplicate(s) archived" in first_sync.message
    assert not dup.exists()
    archived = first_sync.skipped_dupes[0]
    assert archived.is_file()
    assert archived.parent == root / "inbox" / "applied"
    names = subprocess.run(
        ["git", "-C", str(root), "show", "--name-only", "--pretty=format:", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert archived.name in names
    thursdays = "We decided standup moves to Thursdays for the atlas crew."
    meta, _old = split_frontmatter(dest.read_text(encoding="utf-8"))
    dest.write_text(dump_frontmatter(meta, thursdays), encoding="utf-8")
    second = run_sync(root, commit=False)
    assert second.applied == []
    assert second.skipped_dupes == []
    written = dest.read_text(encoding="utf-8")
    assert thursdays in written
    assert tuesdays not in written


def test_sync_applies_core_update_not_duplicate(jordan: Path) -> None:
    body = "We decided the atlas weekly recap belongs in CORE."
    first = _approved(
        jordan,
        ident="lesson.core-flag",
        title="Core flag",
        body=body,
    )
    apply_proposal(jordan, first)
    dest = jordan / "projects" / "atlas" / "knowledge" / "lesson.core-flag.md"
    before, _ = split_frontmatter(dest.read_text(encoding="utf-8"))
    assert before.get("core") is not True
    runner = CliRunner()
    proposed = runner.invoke(
        main,
        [
            "inbox",
            "propose",
            "--path",
            str(jordan),
            "--type",
            "lesson",
            "--id",
            "lesson.core-flag",
            "--title",
            "Core flag",
            "--body",
            "",
            "--action",
            "update",
            "--core",
            "--project",
            "atlas",
        ],
    )
    assert proposed.exit_code == 0, proposed.output
    proposal = Path(proposed.output.strip().splitlines()[-1])
    assert proposal.is_file()
    set_review(jordan, proposal.name, "approved")
    result = run_sync(jordan, commit=False)
    assert result.skipped_dupes == []
    assert result.applied
    after, _ = split_frontmatter(dest.read_text(encoding="utf-8"))
    assert after.get("core") is True
    assert body in dest.read_text(encoding="utf-8")


def test_sync_supersede_matching_text_is_not_duplicate(jordan: Path) -> None:
    body = "We decided the atlas naming convention stays as written."
    first = _approved(
        jordan,
        ident="lesson.old-naming",
        title="Naming",
        body=body,
    )
    apply_proposal(jordan, first)
    old = jordan / "projects" / "atlas" / "knowledge" / "lesson.old-naming.md"
    assert old.is_file()
    propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.new-naming",
            "title": "Naming",
            "project": "atlas",
            "review": "approved",
            "supersedes": ["lesson.old-naming"],
        },
        body=body,
        harness="manual",
        action="supersede",
    )
    result = run_sync(jordan, commit=False)
    assert result.skipped_dupes == []
    assert result.applied
    written = jordan / "projects" / "atlas" / "knowledge" / "lesson.new-naming.md"
    assert written.is_file()
    assert body in written.read_text(encoding="utf-8")
    archived = list((jordan / "archive").rglob("*.md"))
    assert any("lesson.old-naming" in p.name or "old-naming" in p.read_text(encoding="utf-8") for p in archived)


def test_sync_trailing_whitespace_is_duplicate(jordan: Path) -> None:
    body = "We decided trailing whitespace is not a new concept."
    first = _approved(
        jordan,
        ident="lesson.trail-ws",
        title="Trail ws",
        body=body,
    )
    apply_proposal(jordan, first)
    dest = jordan / "projects" / "atlas" / "knowledge" / "lesson.trail-ws.md"
    before = dest.read_text(encoding="utf-8")
    padded = _approved(
        jordan,
        ident="lesson.trail-ws",
        title="Trail ws",
        body=body,
        action="update",
    )
    padded.write_text(padded.read_text(encoding="utf-8").rstrip("\n") + "\n\n\n", encoding="utf-8")
    result = run_sync(jordan, commit=False)
    assert result.applied == []
    assert result.skipped_dupes
    assert not padded.exists()
    assert dest.read_text(encoding="utf-8") == before


def test_sync_applies_extended_body_for_existing_id(jordan: Path) -> None:
    body = "We decided the warehouse freshness blocker stays at six hours."
    first = _approved(jordan, ident="lesson.extend-me", title="Freshness", body=body)
    apply_proposal(jordan, first)
    dest = jordan / "projects" / "atlas" / "knowledge" / "lesson.extend-me.md"
    assert dest.is_file()
    extended = body + " We also decided the weekend window is twelve hours."
    _approved(jordan, ident="lesson.extend-me", title="Freshness", body=extended)
    result = run_sync(jordan, commit=False)
    assert result.skipped_dupes == []
    assert result.applied
    assert extended in dest.read_text(encoding="utf-8")


def test_sync_does_not_skip_containment_as_duplicate(jordan: Path) -> None:
    short = "We decided the atlas funnel stays YAML for the rest of the quarter."
    first = _approved(jordan, ident="lesson.contain-a", title="Funnel", body=short)
    apply_proposal(jordan, first)
    longer = short + " We also decided onboarding copies that YAML into CORE."
    _approved(jordan, ident="lesson.contain-b", title="Funnel", body=longer)
    result = run_sync(jordan, commit=False)
    assert result.skipped_dupes == []
    written = jordan / "projects" / "atlas" / "knowledge" / "lesson.contain-b.md"
    assert written.is_file()
    assert longer in written.read_text(encoding="utf-8")


def test_sync_does_not_stage_unrelated_files(jordan: Path) -> None:
    _git_init(jordan)
    junk = jordan / "unrelated-local.txt"
    junk.write_text("this must not be committed by pctx sync\n", encoding="utf-8")
    _approved(
        jordan,
        ident="lesson.git-narrow",
        title="Git narrow",
        body="We decided sync stages only paths it wrote.",
    )
    result = run_sync(jordan, commit=True)
    assert result.committed is True
    names = subprocess.run(
        ["git", "-C", str(jordan), "show", "--name-only", "--pretty=format:", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    assert "unrelated-local.txt" not in names
    assert "lesson.git-narrow.md" in names
    status = subprocess.run(
        ["git", "-C", str(jordan), "status", "--porcelain", "--", "unrelated-local.txt"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    assert status.startswith("??")
    assert junk.is_file()


def test_sync_refuses_without_git_identity_before_apply(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    empty_cfg = tmp_path / "empty.gitconfig"
    empty_cfg.write_text("", encoding="utf-8")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(empty_cfg))
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", str(empty_cfg))
    monkeypatch.setenv("HOME", str(tmp_path / "no-home"))
    (tmp_path / "no-home").mkdir()
    monkeypatch.delenv("GIT_AUTHOR_NAME", raising=False)
    monkeypatch.delenv("GIT_AUTHOR_EMAIL", raising=False)
    monkeypatch.delenv("PCTX_GIT_NAME", raising=False)
    monkeypatch.delenv("PCTX_GIT_EMAIL", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    env = {**os.environ, "GIT_CONFIG_GLOBAL": str(empty_cfg), "GIT_CONFIG_SYSTEM": str(empty_cfg), "HOME": str(tmp_path / "no-home")}
    subprocess.run(["git", "init"], cwd=jordan, check=True, capture_output=True, env=env)
    subprocess.run(
        ["git", "-C", str(jordan), "-c", "user.email=pctx@example.com", "-c", "user.name=pctx", "add", "-A"],
        check=True,
        capture_output=True,
        env=env,
    )
    subprocess.run(
        [
            "git",
            "-C",
            str(jordan),
            "-c",
            "user.email=pctx@example.com",
            "-c",
            "user.name=pctx",
            "commit",
            "-m",
            "init",
        ],
        check=True,
        capture_output=True,
        env=env,
    )
    proposal = _approved(
        jordan,
        ident="lesson.no-ident",
        title="No ident",
        body="We decided identity must exist before apply.",
    )
    with pytest.raises(SyncError, match="user.name"):
        run_sync(jordan, commit=True)
    assert proposal.is_file()
    assert not (jordan / "projects" / "atlas" / "knowledge" / "lesson.no-ident.md").exists()


def test_sync_commits_when_clean(jordan: Path) -> None:
    _git_init(jordan)
    before = _head(jordan)
    _approved(
        jordan,
        ident="lesson.git-land",
        title="Git land",
        body="We decided sync commits only after a clean scan.",
    )
    result = run_sync(jordan, commit=True)
    assert result.committed is True
    assert _head(jordan) != before
    log = subprocess.run(
        ["git", "-C", str(jordan), "log", "-1", "--pretty=%s"],
        check=True,
        capture_output=True,
        text=True,
    )
    assert "pctx sync" in log.stdout


def test_apply_all_respects_review_gate(jordan: Path) -> None:
    pending = jordan / "inbox" / "2026-12-20T1400-cursor.md"
    assert "review: pending" in pending.read_text(encoding="utf-8")
    unreviewed = propose(
        jordan,
        meta={"type": "lesson", "id": "lesson.no-review", "title": "No review", "project": "atlas"},
        body="We decided unreviewed items stay in inbox.",
        harness="manual",
    )
    approved = _approved(
        jordan,
        ident="lesson.apply-all-ok",
        title="Apply all ok",
        body="We decided --all only merges approved proposals.",
    )
    runner = CliRunner()
    result = runner.invoke(main, ["inbox", "apply", "--all", "--path", str(jordan)])
    assert result.exit_code == 0, result.output
    assert "skipped" in result.output
    assert "pending or unreviewed" in result.output
    assert pending.is_file()
    assert unreviewed.is_file()
    assert not approved.exists()
    assert (jordan / "projects" / "atlas" / "knowledge" / "lesson.apply-all-ok.md").is_file()
    dest = apply_proposal(jordan, pending)
    assert dest.is_file()
    assert not pending.exists()


def test_inbox_review_approve_reject(jordan: Path) -> None:
    dest = propose(
        jordan,
        meta={
            "type": "lesson",
            "id": "lesson.review-me",
            "title": "Review me",
            "project": "atlas",
            "review": "pending",
        },
        body="We decided humans approve first.",
        harness="sources",
    )
    runner = CliRunner()
    result = runner.invoke(
        main, ["inbox", "review", "--path", str(jordan), "--approve", "lesson.review-me"]
    )
    assert result.exit_code == 0, result.output
    meta, _ = split_frontmatter(dest.read_text(encoding="utf-8"))
    assert meta.get("review") == "approved"
    result = runner.invoke(
        main, ["inbox", "review", "--path", str(jordan), "--reject", "lesson.review-me"]
    )
    assert result.exit_code == 0, result.output
    meta, _ = split_frontmatter(dest.read_text(encoding="utf-8"))
    assert meta.get("review") == "rejected"


def _two_pending_same_id(jordan: Path) -> tuple[Path, Path]:
    shared = {
        "type": "lesson",
        "id": "lesson.shared-review",
        "title": "Shared review",
        "project": "atlas",
        "review": "pending",
    }
    first = propose(
        jordan,
        meta=dict(shared),
        body="We decided the first shared proposal is skippable.",
        harness="one",
    )
    second = propose(
        jordan,
        meta=dict(shared),
        body="We decided the second shared proposal can be approved.",
        harness="two",
    )
    return first, second


def test_inbox_review_refuses_ambiguous_id(jordan: Path) -> None:
    first, second = _two_pending_same_id(jordan)
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["inbox", "review", "--path", str(jordan), "--approve", "lesson.shared-review"],
    )
    assert result.exit_code != 0
    assert "matches more than one" in result.output
    assert first.name in result.output
    assert second.name in result.output
    assert "Traceback" not in result.output
    meta1, _ = split_frontmatter(first.read_text(encoding="utf-8"))
    meta2, _ = split_frontmatter(second.read_text(encoding="utf-8"))
    assert meta1.get("review") == "pending"
    assert meta2.get("review") == "pending"


def test_inbox_review_filename_and_path_target_one(jordan: Path) -> None:
    first, second = _two_pending_same_id(jordan)
    runner = CliRunner()
    by_name = runner.invoke(
        main, ["inbox", "review", "--path", str(jordan), "--approve", first.name]
    )
    assert by_name.exit_code == 0, by_name.output
    meta1, _ = split_frontmatter(first.read_text(encoding="utf-8"))
    meta2, _ = split_frontmatter(second.read_text(encoding="utf-8"))
    assert meta1.get("review") == "approved"
    assert meta2.get("review") == "pending"
    by_path = runner.invoke(
        main, ["inbox", "review", "--path", str(jordan), "--reject", str(second)]
    )
    assert by_path.exit_code == 0, by_path.output
    meta2, _ = split_frontmatter(second.read_text(encoding="utf-8"))
    assert meta2.get("review") == "rejected"


def test_interactive_review_skip_leaves_sibling_pending(
    jordan: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, second = _two_pending_same_id(jordan)
    answers = iter(["skip", "approve"])
    monkeypatch.setattr("click.prompt", lambda *args, **kwargs: next(answers))

    class FakeStdin:
        def isatty(self) -> bool:
            return True

    monkeypatch.setattr("portable_context.cli.sys.stdin", FakeStdin())
    from portable_context.cli import inbox_review

    inbox_review.callback(
        instance_path=str(jordan),
        approve_ids=(),
        reject_ids=(),
        project="atlas",
    )
    meta1, _ = split_frontmatter(first.read_text(encoding="utf-8"))
    meta2, _ = split_frontmatter(second.read_text(encoding="utf-8"))
    assert meta1.get("review") == "pending"
    assert meta2.get("review") == "approved"


def test_mcp_instructions_field(jordan: Path) -> None:
    pytest.importorskip("mcp")
    from portable_context.mcp_instructions import MCP_WRITEBACK_INSTRUCTIONS
    from portable_context.mcp_server import build_server

    server = build_server(jordan)
    text = server.instructions or ""
    assert text == MCP_WRITEBACK_INSTRUCTIONS
    assert "propose_update" in text
    assert "project" in text
    assert "secret" in text.lower()
    assert "PII" in text or "pii" in text.lower()
    assert "ChatGPT" in text


def test_init_substitutes_sync_workflow_ref(tmp_path: Path) -> None:
    from portable_context.initcmd import init_instance

    dest = init_instance(dest=tmp_path / "inst")
    wf = (dest / ".github" / "workflows" / "pctx-sync.yml").read_text(encoding="utf-8")
    assert "@<ref>" not in wf
    assert "portable-context@" in wf
    assert "contents: write" in wf
    ignore = (dest / ".gitignore").read_text(encoding="utf-8")
    assert "sources.yaml" in ignore
    assert "sources.yaml.lock" in ignore


def test_jordan_gitignore_sources_yaml() -> None:
    ignore = Path("examples/jordan-vale/.gitignore").read_text(encoding="utf-8")
    assert "sources.yaml" in ignore
    assert "sources.yaml.lock" in ignore


def test_sync_and_inbox_apply_skip_denied_and_hidden_slugs(jordan: Path) -> None:
    from portable_context.inbox import BlockedProjectError, apply_proposal
    from tests.test_project_bundles import _write_project

    _write_project(jordan, "secret-a", privacy="instance_only", body="SecretA stays vaulted.")
    _write_project(jordan, "ghost", privacy="public_ok", body="GhostMarker ignored.")
    cfg = yaml.safe_load((jordan / "context.yaml").read_text(encoding="utf-8"))
    cfg.setdefault("privacy", {})["deny_projects"] = ["secret-a"]
    (jordan / "context.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")
    (jordan / ".pctxignore").write_text("projects/ghost\n", encoding="utf-8")

    denied = _approved(
        jordan,
        ident="lesson.denied-secret",
        title="Denied secret",
        body="We decided secret-a stays out of scheduled sync.",
        project="secret-a",
    )
    hidden = _approved(
        jordan,
        ident="lesson.hidden-ghost",
        title="Hidden ghost",
        body="We decided ghost stays behind pctxignore.",
        project="ghost",
    )
    ok = _approved(
        jordan,
        ident="lesson.visible-atlas",
        title="Visible atlas",
        body="We decided atlas still receives approved proposals.",
    )
    with pytest.raises(BlockedProjectError, match="denied"):
        apply_proposal(jordan, denied)
    assert denied.is_file()
    result = run_sync(jordan, commit=False)
    assert any(p.name == "lesson.visible-atlas.md" for p in result.applied)
    skipped_names = {p.name for p, _reason in result.skipped_blocked}
    assert denied.name in skipped_names
    assert hidden.name in skipped_names
    assert denied.is_file()
    assert hidden.is_file()
    assert not (jordan / "projects" / "secret-a" / "knowledge" / "lesson.denied-secret.md").exists()
    assert not (jordan / "projects" / "ghost" / "knowledge" / "lesson.hidden-ghost.md").exists()
    assert (jordan / "projects" / "atlas" / "knowledge" / "lesson.visible-atlas.md").is_file()
    assert "denied or hidden skipped" in (result.message or "")

    runner = CliRunner()
    batch = runner.invoke(main, ["inbox", "apply", "--approved", "--path", str(jordan)])
    assert batch.exit_code == 0, batch.output
    assert "skipped" in batch.output
    assert "denied" in batch.output.lower() or "hidden" in batch.output.lower()
    assert denied.is_file()
    assert hidden.is_file()
    one = runner.invoke(main, ["inbox", "apply", str(denied), "--path", str(jordan)])
    assert one.exit_code != 0
    assert "denied" in (one.output + (one.stderr or "")).lower()
    assert denied.is_file()


def test_docs_no_chatgpt_connector() -> None:
    connectors = Path("docs/connectors.md").read_text(encoding="utf-8")
    readme = Path("README.md").read_text(encoding="utf-8")
    assert "does **not** ship a ChatGPT" in connectors or "does **not** ship a ChatGPT" in readme
    assert "chatgpt-project" in readme
    assert "pctx pull" in connectors and "chatgpt-project" in connectors


def test_sync_prints_failures_and_exits_nonzero(jordan: Path) -> None:
    _approved(
        jordan,
        ident="lesson.ok-apply",
        title="Ok apply",
        body="We decided the good proposal still applies.",
    )
    bad = _approved(
        jordan,
        ident="lesson.unknown-proj",
        title="Unknown proj",
        body="We decided unknown project is a failure.",
        project="no-such-bundle",
    )
    runner = CliRunner()
    result = runner.invoke(main, ["sync", "--path", str(jordan), "--no-commit"])
    assert result.exit_code != 0
    assert "failed" in result.output
    assert "unknown project" in result.output.lower()
    assert (jordan / "projects" / "atlas" / "knowledge" / "lesson.ok-apply.md").is_file()
    assert bad.is_file()


def test_sync_commits_applied_before_reporting_failures(jordan: Path) -> None:
    _git_init(jordan)
    before = _head(jordan)
    _approved(
        jordan,
        ident="lesson.commit-ok",
        title="Commit ok",
        body="We decided applied proposals still commit.",
    )
    _approved(
        jordan,
        ident="lesson.commit-fail",
        title="Commit fail",
        body="We decided this unknown project fails after the commit.",
        project="no-such-bundle",
    )
    result = run_sync(jordan, commit=True)
    assert result.applied
    assert result.failed
    assert result.committed is True
    assert _head(jordan) != before
    assert (jordan / "projects" / "atlas" / "knowledge" / "lesson.commit-ok.md").is_file()
