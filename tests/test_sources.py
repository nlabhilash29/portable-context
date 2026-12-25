"""Local chat-log sources: allowlist, symlink refusal, removal, auto-approve."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.concept import split_frontmatter
from portable_context.inbox import set_review
from portable_context.sources import (
    SourceEntry,
    SourcesError,
    add_source,
    assert_path_allowed,
    auto_approve_enabled,
    detect_candidates,
    load_entries,
    merge_entry_progress,
    read_source_text,
    remove_source,
    run_sources,
)
import portable_context.sources as sources_mod


UNTICKED = "UNTICKED_CANARY_TOKEN_NEVER_READ"
AFTER_REMOVE = "AFTER_REMOVE_CANARY_TOKEN_NEVER_READ"
MID_RUN_SECOND = "MID_RUN_SECOND_FILE_SHOULD_NOT_BE_READ"


def _password_line() -> str:
    return "pass" "word: " "hunter2" "CorrectHorse"


def _session_jsonl(text: str) -> str:
    return json.dumps({"type": "user", "message": {"content": text}}) + "\n"


def test_detect_candidates_names_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    home = tmp_path / "home"
    proj = home / ".claude" / "projects" / "-home-demo-atlas"
    proj.mkdir(parents=True)
    (proj / "sess.jsonl").write_text(_session_jsonl("We decided atlas ships next."), encoding="utf-8")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / ".claude"))
    cands = detect_candidates(home=home)
    assert any(c.tool == "claude-code" and c.root == proj for c in cands)


def test_unticked_path_never_read(jordan: Path, tmp_path: Path) -> None:
    ticked = tmp_path / "ticked"
    other = tmp_path / "other"
    ticked.mkdir()
    other.mkdir()
    (ticked / "ok.jsonl").write_text(
        _session_jsonl("We decided the ticked atlas session is durable."),
        encoding="utf-8",
    )
    (other / "secret.jsonl").write_text(
        _session_jsonl(f"Remember {UNTICKED} as a standing fact."),
        encoding="utf-8",
    )
    add_source(jordan, tool="claude-code", root=ticked, project="atlas")
    allowed = [ticked]
    with pytest.raises(SourcesError, match="allowlist"):
        read_source_text(other / "secret.jsonl", allowed)
    with pytest.raises(SourcesError, match="allowlist"):
        assert_path_allowed(other / "secret.jsonl", allowed)
    written = run_sources(jordan).written
    blob = "\n".join(p.read_text(encoding="utf-8") for p in written)
    assert UNTICKED not in blob
    assert written
    assert "ticked atlas session" in blob


def test_symlink_escaping_ticked_root_refused(jordan: Path, tmp_path: Path) -> None:
    ticked = tmp_path / "ticked"
    outside = tmp_path / "outside"
    ticked.mkdir()
    outside.mkdir()
    target = outside / "escape.jsonl"
    target.write_text(_session_jsonl("We decided this is outside the allowlist."), encoding="utf-8")
    link = ticked / "escape.jsonl"
    link.symlink_to(target)
    add_source(jordan, tool="cursor", root=ticked, project="atlas")
    with pytest.raises(SourcesError, match="symlink"):
        run_sources(jordan)
    inbox = list((jordan / "inbox").glob("*.md"))
    combined = "\n".join(p.read_text(encoding="utf-8") for p in inbox)
    assert "outside the allowlist" not in combined


def test_removal_stops_reads(jordan: Path, tmp_path: Path) -> None:
    root = tmp_path / "sessions"
    root.mkdir()
    (root / "one.jsonl").write_text(
        _session_jsonl("We decided the first atlas session is worth keeping."),
        encoding="utf-8",
    )
    entry = add_source(jordan, tool="codex", root=root, project="atlas", ident="codex-atlas")
    first = run_sources(jordan).written
    assert first
    remove_source(jordan, entry.id)
    runner = CliRunner()
    listed = runner.invoke(main, ["sources", "list", "--path", str(jordan)])
    assert listed.exit_code == 0
    assert "codex-atlas" not in listed.output
    (root / "two.jsonl").write_text(
        _session_jsonl(f"We decided {AFTER_REMOVE} should never be ingested."),
        encoding="utf-8",
    )
    second = run_sources(jordan).written
    assert second == []
    inbox_text = "\n".join(p.read_text(encoding="utf-8") for p in (jordan / "inbox").glob("*.md"))
    assert AFTER_REMOVE not in inbox_text


def test_remove_during_run_does_not_readd(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "sessions"
    root.mkdir()
    (root / "a.jsonl").write_text(
        _session_jsonl("We decided the first mid-run file is durable."),
        encoding="utf-8",
    )
    (root / "b.jsonl").write_text(
        _session_jsonl(f"We decided {MID_RUN_SECOND} must not be ingested."),
        encoding="utf-8",
    )
    add_source(jordan, tool="codex", root=root, project="atlas", ident="mid-run")
    original = sources_mod.read_source_text
    calls = {"n": 0}

    def wrapping(path: Path, allowed):
        calls["n"] += 1
        if calls["n"] == 1:
            remove_source(jordan, "mid-run")
        return original(path, allowed)

    monkeypatch.setattr(sources_mod, "read_source_text", wrapping)
    run_sources(jordan)
    assert "mid-run" not in {e.id for e in load_entries(jordan)}
    yaml_text = (jordan / "sources.yaml").read_text(encoding="utf-8") if (jordan / "sources.yaml").is_file() else ""
    assert "mid-run" not in yaml_text
    inbox_text = "\n".join(p.read_text(encoding="utf-8") for p in (jordan / "inbox").glob("*.md"))
    assert MID_RUN_SECOND not in inbox_text
    assert calls["n"] == 1


def test_concurrent_remove_wins_over_merge(jordan: Path, tmp_path: Path) -> None:
    """File lock around sources.yaml RMW: a stale merge cannot resurrect a removed id."""
    import threading

    root = tmp_path / "sessions"
    root.mkdir()
    (root / "a.jsonl").write_text(
        _session_jsonl("We decided concurrent source removal always wins."),
        encoding="utf-8",
    )
    for i in range(16):
        ident = f"race-{i}"
        entry = add_source(jordan, tool="codex", root=root, project="atlas", ident=ident)
        stale = {
            ident: SourceEntry(
                id=entry.id,
                tool=entry.tool,
                root=entry.root,
                project=entry.project,
                last_run="2099-01-01T00:00:00Z",
                seen=["a.jsonl"],
            )
        }
        barrier = threading.Barrier(2)
        errors: list[BaseException] = []

        def rem() -> None:
            try:
                barrier.wait(timeout=5)
                remove_source(jordan, ident)
            except BaseException as exc:  # noqa: BLE001 — collect for the parent thread
                errors.append(exc)

        def mer() -> None:
            try:
                barrier.wait(timeout=5)
                merge_entry_progress(jordan, stale)
            except BaseException as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=rem), threading.Thread(target=mer)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5)
            assert not thread.is_alive()
        assert not errors
        assert ident not in {e.id for e in load_entries(jordan)}
        yaml_text = (
            (jordan / "sources.yaml").read_text(encoding="utf-8")
            if (jordan / "sources.yaml").is_file()
            else ""
        )
        assert ident not in yaml_text


def test_remove_then_stale_merge_does_not_resurrect(jordan: Path, tmp_path: Path) -> None:
    root = tmp_path / "sessions"
    root.mkdir()
    (root / "a.jsonl").write_text(
        _session_jsonl("We decided a removed source stays gone after a stale merge."),
        encoding="utf-8",
    )
    entry = add_source(jordan, tool="codex", root=root, project="atlas", ident="stale-merge")
    stale = {
        entry.id: SourceEntry(
            id=entry.id,
            tool=entry.tool,
            root=entry.root,
            project=entry.project,
            last_run="2099-01-01T00:00:00Z",
            seen=["a.jsonl"],
        )
    }
    remove_source(jordan, entry.id)
    merge_entry_progress(jordan, stale)
    assert "stale-merge" not in {e.id for e in load_entries(jordan)}


def test_sources_run_pending_not_auto_approved(jordan: Path, tmp_path: Path) -> None:
    root = tmp_path / "cc"
    root.mkdir()
    (root / "s.jsonl").write_text(
        _session_jsonl("We decided auto-approve stays off for atlas."),
        encoding="utf-8",
    )
    add_source(jordan, tool="claude-code", root=root, project="atlas")
    assert auto_approve_enabled(jordan) is False
    written = run_sources(jordan).written
    assert written
    meta, _ = split_frontmatter(written[0].read_text(encoding="utf-8"))
    assert meta.get("review") == "pending"
    assert meta.get("project") == "atlas"
    assert meta.get("status") == "pending"


def test_sources_yaml_auto_approve_is_ignored(jordan: Path, tmp_path: Path) -> None:
    path = jordan / "sources.yaml"
    path.write_text("auto_approve: true\nentries: []\n", encoding="utf-8")
    assert auto_approve_enabled(jordan) is False
    root = tmp_path / "aa"
    root.mkdir()
    (root / "s.jsonl").write_text(
        _session_jsonl("We decided sources.yaml auto_approve is not a switch."),
        encoding="utf-8",
    )
    add_source(jordan, tool="claude-code", root=root, project="atlas")
    doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    assert "auto_approve" not in doc
    written = run_sources(jordan).written
    assert written
    meta, _ = split_frontmatter(written[0].read_text(encoding="utf-8"))
    assert meta.get("review") == "pending"


def test_auto_approve_never_on_scan_findings(jordan: Path, tmp_path: Path) -> None:
    cfg_path = jordan / "context.yaml"
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8")) or {}
    cfg.setdefault("sync", {})["auto_approve"] = True
    cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
    assert auto_approve_enabled(jordan) is True
    root = tmp_path / "hot"
    root.mkdir()
    (root / "hot.jsonl").write_text(
        _session_jsonl("We decided this standing rule and " + _password_line()),
        encoding="utf-8",
    )
    add_source(jordan, tool="claude-code", root=root, project="atlas")
    written = run_sources(jordan).written
    assert written
    meta, _ = split_frontmatter(written[0].read_text(encoding="utf-8"))
    assert meta.get("review") == "pending"


def test_sources_cli_add_list_remove(jordan: Path, tmp_path: Path) -> None:
    root = tmp_path / "cli-src"
    root.mkdir()
    (root / "a.jsonl").write_text(_session_jsonl("We decided CLI add works."), encoding="utf-8")
    runner = CliRunner()
    added = runner.invoke(
        main,
        [
            "sources",
            "add",
            "--path",
            str(jordan),
            "--tool",
            "claude-code",
            "--root",
            str(root),
            "--project",
            "atlas",
            "--id",
            "cli-atlas",
        ],
    )
    assert added.exit_code == 0, added.output
    listed = runner.invoke(main, ["sources", "list", "--path", str(jordan)])
    assert "cli-atlas" in listed.output
    ran = runner.invoke(main, ["sources", "run", "--path", str(jordan)])
    assert ran.exit_code == 0, ran.output
    assert "wrote" in ran.output
    removed = runner.invoke(main, ["sources", "remove", "cli-atlas", "--path", str(jordan)])
    assert removed.exit_code == 0, removed.output
    listed = runner.invoke(main, ["sources", "list", "--path", str(jordan)])
    assert "cli-atlas" not in listed.output


def test_extractive_ids_unique_per_session_both_survive_sync(
    jordan: Path, tmp_path: Path
) -> None:
    root = tmp_path / "sess"
    root.mkdir()
    prefix = "We decided atlas ships next as a standing rule always."
    (root / "a.jsonl").write_text(
        _session_jsonl(prefix + " Session A unique payload here."),
        encoding="utf-8",
    )
    (root / "b.jsonl").write_text(
        _session_jsonl(prefix + " Session B unique payload here."),
        encoding="utf-8",
    )
    add_source(jordan, tool="claude-code", root=root, project="atlas")
    result = run_sources(jordan)
    assert len(result.written) == 2
    ids: list[str] = []
    for path in result.written:
        meta, _body = split_frontmatter(path.read_text(encoding="utf-8"))
        ident = str(meta["id"])
        ids.append(ident)
        set_review(jordan, ident, "approved")
    assert ids[0] != ids[1]
    from portable_context.sync import run_sync

    synced = run_sync(jordan, commit=False)
    assert len(synced.applied) == 2
    assert synced.failed == []
    knowledge = jordan / "projects" / "atlas" / "knowledge"
    assert all((knowledge / f"{ident}.md").is_file() for ident in ids)


def test_unknown_summarizer_type_maps_and_drops_are_reported(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "sess"
    root.mkdir()
    (root / "s.jsonl").write_text(
        _session_jsonl("We decided this session is durable enough to retry."),
        encoding="utf-8",
    )
    add_source(jordan, tool="claude-code", root=root, project="atlas", ident="drop-src")

    def fake_bad(_text: str, **_kwargs: object) -> list[dict]:
        return [
            {
                "type": "insight",
                "id": "Not Valid ID",
                "title": "Bad",
                "body": "We decided this item is dropped.",
                "project": "atlas",
                "status": "pending",
                "privacy": "instance_only",
                "generated": True,
                "verified": False,
            }
        ]

    monkeypatch.setattr(sources_mod, "summarize_session", fake_bad)
    first = run_sources(jordan)
    assert first.written == []
    assert first.dropped
    assert load_entries(jordan)[0].seen == []
    ran = CliRunner().invoke(main, ["sources", "run", "--path", str(jordan)])
    assert ran.exit_code == 0, ran.output
    assert "dropped" in ran.output
    assert load_entries(jordan)[0].seen == []

    def fake_ok(_text: str, **_kwargs: object) -> list[dict]:
        return [
            {
                "type": "insight",
                "id": "lesson.mapped-insight",
                "title": "Mapped",
                "body": "We decided unknown types map to lesson.",
                "project": "atlas",
                "status": "pending",
                "privacy": "instance_only",
                "generated": True,
                "verified": False,
            }
        ]

    monkeypatch.setattr(sources_mod, "summarize_session", fake_ok)
    second = run_sources(jordan)
    assert second.written
    meta, _ = split_frontmatter(second.written[0].read_text(encoding="utf-8"))
    assert meta["type"] == "lesson"
    assert meta["id"] == "lesson.mapped-insight"
    assert load_entries(jordan)[0].seen


def test_long_llm_id_keeps_digest_across_sessions(
    jordan: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from types import SimpleNamespace

    from portable_context.sources import _item_id_hash, _try_llm_items

    long_id = "l" + "x" * 86
    assert len(long_id) == 87
    body = "We decided this long model id must keep its digest."
    monkeypatch.setattr(
        "portable_context.providers.resolve_provider",
        lambda *_a, **_k: SimpleNamespace(),
    )
    monkeypatch.setattr(
        "portable_context.providers.chat",
        lambda *_a, **_k: json.dumps(
            [{"id": long_id, "type": "lesson", "title": "Long", "body": body}]
        ),
    )
    a = _try_llm_items(
        "session a",
        project="atlas",
        source_id="src-one",
        instance_root=jordan,
        seen="a.jsonl:1:10",
        provider="openai",
    )
    b = _try_llm_items(
        "session b",
        project="atlas",
        source_id="src-one",
        instance_root=jordan,
        seen="b.jsonl:1:11",
        provider="openai",
    )
    assert a and b
    id_a, id_b = a[0]["id"], b[0]["id"]
    assert id_a != id_b
    assert id_a.endswith("-" + _item_id_hash("a.jsonl:1:10", body))
    assert id_b.endswith("-" + _item_id_hash("b.jsonl:1:11", body))
    assert len(id_a) == 80
    assert len(id_b) == 80


def test_sources_seen_keeps_more_than_400_files(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = tmp_path / "sess"
    root.mkdir()
    n = 401
    for i in range(n):
        (root / f"s{i:04d}.jsonl").write_text(
            _session_jsonl("We decided this session is durable."),
            encoding="utf-8",
        )
    add_source(jordan, tool="claude-code", root=root, project="atlas", ident="many-seen")

    def fake(_text: str, **kwargs: object) -> list[dict]:
        token = str(kwargs.get("seen") or "x")
        slug = token.split(":")[0].removesuffix(".jsonl")
        return [
            {
                "type": "lesson",
                "id": f"lesson.tok-{slug}",
                "title": "Tok",
                "body": "We decided this session is durable.",
                "project": "atlas",
                "status": "pending",
                "privacy": "instance_only",
                "generated": True,
                "verified": False,
            }
        ]

    monkeypatch.setattr(sources_mod, "summarize_session", fake)
    first = run_sources(jordan)
    assert len(first.written) == n
    assert len(load_entries(jordan)[0].seen) == n
    second = run_sources(jordan)
    assert second.written == []
    assert len(load_entries(jordan)[0].seen) == n
