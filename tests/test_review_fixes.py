"""Adversarial-review behavior fixes (one test per item)."""

from __future__ import annotations

import io
import json
import urllib.error
from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.concept import ConceptParseError, destination_for, parse_concept, split_frontmatter
from portable_context.hook import enqueue as hook_enqueue
from portable_context.inbox import apply_proposal
from portable_context.install import install
from portable_context.providers import _chat_gemini, _http_json, redact_url, resolve_provider
from portable_context.pull import clone_or_fetch
from portable_context.rulesync_wrap import hook_enqueue_command, parse_rulesync_plan
from portable_context.scan import scan_tree


def test_scan_catches_sk_proj_key_in_prose(tmp_path: Path) -> None:
    token = "sk-proj-" + ("abcd" * 6)
    (tmp_path / "note.md").write_text(f"rotate this key in prose: {token}\n", encoding="utf-8")
    findings = scan_tree(tmp_path, public=False)
    assert any(f.rule == "openai_api_key" for f in findings)


def test_live_install_without_rulesync_exits_nonzero(jordan: Path, tmp_path: Path) -> None:
    home = tmp_path / "home"
    home.mkdir()
    with pytest.raises(SystemExit) as exc:
        install(jordan, harnesses=["cursor"], dry_run=False, home=home)
    assert "npm" in str(exc.value).lower() or "rulesync" in str(exc.value).lower()
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["install", "--path", str(jordan), "--harness", "cursor", "--home", str(home)],
    )
    assert result.exit_code != 0
    assert "wrote:" not in result.output
    assert "DRY-RUN" not in result.output


def test_install_recompiles_core_before_staging(jordan: Path, tmp_path: Path) -> None:
    compile_instance(jordan)
    core = jordan / "CORE.md"
    core.write_text("# STALE CORE\n", encoding="utf-8")
    (jordan / "profile" / "recompile.md").write_text(
        "---\ntype: fact\nid: fact.recompile-marker\ntitle: Recompile marker\n"
        "permalink: fact-recompile-marker\nstatus: active\ncore: true\n"
        "privacy: public_ok\n---\n\nUniqueRecompileMarker lives here.\n",
        encoding="utf-8",
    )
    install(jordan, harnesses=["cursor"], dry_run=True, home=tmp_path / "home")
    text = core.read_text(encoding="utf-8")
    assert "STALE CORE" not in text
    assert "UniqueRecompileMarker" in text


def test_gemini_key_in_header_and_error_urls_drop_query(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, str] = {}

    class Resp:
        def read(self) -> bytes:
            return json.dumps(
                {"candidates": [{"content": {"parts": [{"text": "ok"}]}}]}
            ).encode()

        def __enter__(self) -> "Resp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def fake_urlopen(req: object, timeout: int = 120) -> Resp:
        captured["url"] = getattr(req, "full_url", "")
        headers = {k.lower(): v for k, v in dict(getattr(req, "headers", {})).items()}
        captured["key_header"] = headers.get("x-goog-api-key", "")
        return Resp()

    monkeypatch.setattr("portable_context.providers.urllib.request.urlopen", fake_urlopen)
    from portable_context.providers import ProviderConfig

    cfg = ProviderConfig(
        provider="gemini",
        model="gemini-2.0-flash",
        base_url=None,
        env_var="GEMINI_API_KEY",
        **{"api_" + "key": "test-gemini-key"},
    )
    assert _chat_gemini(cfg, [{"role": "user", "content": "hi"}], max_tokens=8) == "ok"
    assert "key=" not in captured["url"]
    assert captured["key_header"] == "test-gemini-key"

    token = "supersecretvalue"
    dirty = f"https://example.invalid/v1/x?key={token}"
    assert token not in redact_url(dirty)
    assert "?" not in redact_url(dirty)

    def boom(req: object, timeout: int = 120) -> None:
        raise urllib.error.HTTPError(
            dirty, 403, "no", hdrs=None, fp=io.BytesIO(b"denied")  # type: ignore[arg-type]
        )

    monkeypatch.setattr("portable_context.providers.urllib.request.urlopen", boom)
    with pytest.raises(SystemExit) as exc:
        _http_json(dirty, {}, {"Content-Type": "application/json"})
    assert token not in str(exc.value)


def test_public_denylist_applies_outside_examples(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    term = "ZyxUniqueEmployer"
    monkeypatch.setenv("PCTX_PUBLIC_DENYLIST", term)
    (tmp_path / "README.md").write_text(f"hello {term} there\n", encoding="utf-8")
    scanners = tmp_path / "scanners"
    scanners.mkdir()
    (scanners / "public-denylist.txt").write_text("ignored\n", encoding="utf-8")
    findings = scan_tree(tmp_path, public=True)
    hits = [f for f in findings if f.rule == "public_denylist"]
    assert any(f.path.name == "README.md" for f in hits)
    assert not any(f.path.name == "public-denylist.txt" for f in hits)


def test_phone_regex_catches_in_and_nanp_shapes(tmp_path: Path) -> None:
    mobile = "9" + "8" * 9
    (tmp_path / "plus.md").write_text(f"call +91{mobile}\n", encoding="utf-8")
    (tmp_path / "grouped.md").write_text(f"call {mobile[:5]}-{mobile[5:]}\n", encoding="utf-8")
    (tmp_path / "bare.md").write_text(f"call {mobile}\n", encoding="utf-8")
    us = "(" + "415) " + "555-" + "0100"
    (tmp_path / "us.md").write_text(f"call {us}\n", encoding="utf-8")
    findings = scan_tree(tmp_path, public=True)
    files = {f.path.name for f in findings if f.rule == "phone"}
    assert files >= {"plus.md", "grouped.md", "bare.md", "us.md"}


def test_core_keeps_observations_drops_relations(jordan: Path) -> None:
    core = compile_instance(jordan)["CORE.md"].read_text(encoding="utf-8")
    assert "[role]" in core
    assert "member_of" not in core
    assert "[[Northline]]" not in core


def test_invalid_yaml_frontmatter_is_compile_error(jordan: Path) -> None:
    broken = jordan / "profile" / "broken.md"
    broken.write_text("---\ntype: fact\nid: [unterminated\n---\n\nnope\n", encoding="utf-8")
    with pytest.raises(ConceptParseError) as exc:
        compile_instance(jordan)
    assert "broken.md" in str(exc.value)
    runner = CliRunner()
    result = runner.invoke(main, ["compile", "--path", str(jordan)])
    assert result.exit_code != 0
    assert "broken.md" in (result.output + (result.stderr or ""))


def test_rulesync_plan_paths_resolve_against_home_and_dedup(tmp_path: Path) -> None:
    home = tmp_path / "home"
    expected = (home / ".claude" / "CLAUDE.md").resolve()
    blob = json.dumps({"plan": {"files": [".claude/CLAUDE.md", str(expected)]}})
    paths = parse_rulesync_plan(blob, base=home)
    assert all(p.is_absolute() for p in paths)
    assert paths[0] == expected
    assert paths.count(expected) == 1 or len(set(p.resolve() for p in paths)) == 1


def test_provider_env_beats_context_yaml(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PCTX_PROVIDER", "openai")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-" + ("z" * 24))
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    cfg = resolve_provider(
        provider=None,
        instance_config={"providers": {"default": "anthropic"}},
    )
    assert cfg.provider == "openai"


def test_ff_only_failure_warns_and_compiles_local_head(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    dest = tmp_path / "inst"
    dest.mkdir()
    (dest / ".git").mkdir()

    def fake_run(cmd: list[str], **kwargs: object):
        class R:
            stdout = ""
            stderr = "fatal: Not possible to fast-forward"
            returncode = 1 if "pull" in cmd else 0

        return R()

    monkeypatch.setattr("portable_context.pull._run", fake_run)
    clone_or_fetch("owner/repo", dest)
    err = capsys.readouterr().err
    assert "git pull --ff-only failed" in err
    assert "existing local HEAD" in err


RULESYNC_CLAUDE = (
    "<!-- Generated by Rulesync -->\n"
    "# Portable Context — Core\n"
    "UNIQUE_CORE_ONCE\n"
    "<!-- End of Rulesync -->\n"
)
RULESYNC_SKILL = "# portable-context\nUNIQUE_SKILL_ONCE\n"
PCTX_HOOK = "pctx hook enqueue --harness claude-code"


def _write_rulesync_outputs(home: Path) -> list[str]:
    claude = home / ".claude" / "CLAUDE.md"
    settings = home / ".claude" / "settings.json"
    skill = home / ".claude" / "skills" / "portable-context" / "SKILL.md"
    skill.parent.mkdir(parents=True, exist_ok=True)
    claude.write_text(RULESYNC_CLAUDE, encoding="utf-8")
    skill.write_text(RULESYNC_SKILL, encoding="utf-8")
    settings.write_text(
        json.dumps({"hooks": {"Stop": [{"command": PCTX_HOOK}]}}),
        encoding="utf-8",
    )
    return [str(claude), str(settings), str(skill)]


def test_install_three_times_is_idempotent(jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PCTX_SKIP_RULESYNC", raising=False)
    home = tmp_path / "home"
    claude = home / ".claude" / "CLAUDE.md"
    settings = home / ".claude" / "settings.json"
    skill = home / ".claude" / "skills" / "portable-context" / "SKILL.md"
    claude.parent.mkdir(parents=True)
    claude.write_text("# User voice\nAlways use tabs.\n", encoding="utf-8")
    settings.write_text(
        json.dumps({"hooks": {"Stop": [{"command": "echo user-stop"}]}}),
        encoding="utf-8",
    )

    def fake_find() -> list[str]:
        return ["/usr/bin/true"]

    def fake_run(instance_root: Path, **kwargs: object):
        files = _write_rulesync_outputs(home)
        return 0, json.dumps({"plan": {"files": files}}), ""

    monkeypatch.setattr("portable_context.install.find_rulesync", fake_find)
    monkeypatch.setattr("portable_context.install.run_rulesync_generate", fake_run)
    for _ in range(3):
        install(jordan, harnesses=["claude-code"], dry_run=False, home=home)

    text = claude.read_text(encoding="utf-8")
    assert text.count("UNIQUE_CORE_ONCE") == 1
    assert text.count("Always use tabs") == 1
    assert text.count("<!-- Generated by Rulesync -->") == 1
    assert skill.read_text(encoding="utf-8").count("UNIQUE_SKILL_ONCE") == 1
    commands = json.dumps(json.loads(settings.read_text(encoding="utf-8"))["hooks"])
    assert commands.count("echo user-stop") == 1
    assert PCTX_HOOK in commands
    assert list(claude.parent.glob("CLAUDE.md.pctx-backup-*"))


def test_grok_hooks_are_backed_up_and_merged(jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("PCTX_SKIP_RULESYNC", raising=False)
    home = tmp_path / "home"
    grok_hooks = home / ".grok" / "hooks" / "rulesync.json"
    grok_hooks.parent.mkdir(parents=True)
    grok_hooks.write_text(
        json.dumps({"hooks": {"stop": [{"command": "echo grok-user-hook"}]}}),
        encoding="utf-8",
    )

    def fake_find() -> list[str]:
        return ["/usr/bin/true"]

    def fake_run(instance_root: Path, **kwargs: object):
        grok_hooks.write_text(
            json.dumps({"hooks": {"stop": [{"command": "pctx hook enqueue --harness cursor"}]}}),
            encoding="utf-8",
        )
        return 0, json.dumps({"plan": {"files": [str(grok_hooks)]}}), ""

    monkeypatch.setattr("portable_context.install.find_rulesync", fake_find)
    monkeypatch.setattr("portable_context.install.run_rulesync_generate", fake_run)
    install(jordan, harnesses=["cursor"], dry_run=False, home=home)
    data = json.loads(grok_hooks.read_text(encoding="utf-8"))
    blob = json.dumps(data["hooks"])
    assert "echo grok-user-hook" in blob
    assert "pctx hook enqueue" in blob
    assert list(grok_hooks.parent.glob("rulesync.json.pctx-backup-*"))


def test_relative_home_is_resolved_absolute(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PCTX_SKIP_RULESYNC", raising=False)
    monkeypatch.chdir(tmp_path)
    rel = "rel-home"
    captured: dict[str, Path] = {}

    def fake_find() -> list[str]:
        return ["/usr/bin/true"]

    def fake_run(instance_root: Path, **kwargs: object):
        home = Path(str(kwargs["home"]))
        captured["home"] = home
        files = _write_rulesync_outputs(home)
        return 0, json.dumps({"plan": {"files": files}}), ""

    monkeypatch.setattr("portable_context.install.find_rulesync", fake_find)
    monkeypatch.setattr("portable_context.install.run_rulesync_generate", fake_run)
    install(jordan, harnesses=["claude-code"], dry_run=False, home=Path(rel))
    abs_home = (tmp_path / rel).resolve()
    assert captured["home"] == abs_home
    assert captured["home"].is_absolute()
    assert (abs_home / ".claude" / "CLAUDE.md").is_file()
    assert not (jordan / rel).exists()

    result = CliRunner().invoke(
        main,
        ["install", "--path", str(jordan), "--harness", "claude-code", "--home", rel],
    )
    assert result.exit_code == 0, result.output
    assert str(abs_home) in result.output
    assert str(jordan / rel) not in result.output


def test_install_refuses_symlinked_merge_target(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PCTX_SKIP_RULESYNC", raising=False)
    home = tmp_path / "home"
    real = tmp_path / "dotfiles" / "CLAUDE.md"
    real.parent.mkdir(parents=True)
    original = "# User voice\nAlways use tabs.\n"
    real.write_text(original, encoding="utf-8")
    claude = home / ".claude" / "CLAUDE.md"
    claude.parent.mkdir(parents=True)
    claude.symlink_to(real)

    ran = {"n": 0}

    def fake_find() -> list[str]:
        return ["/usr/bin/true"]

    def fake_run(instance_root: Path, **kwargs: object):
        ran["n"] += 1
        return 0, "{}", ""

    monkeypatch.setattr("portable_context.install.find_rulesync", fake_find)
    monkeypatch.setattr("portable_context.install.run_rulesync_generate", fake_run)
    with pytest.raises(SystemExit) as exc:
        install(jordan, harnesses=["claude-code"], dry_run=False, home=home)
    msg = str(exc.value)
    assert str(claude) in msg
    assert str(real.resolve()) in msg
    assert ran["n"] == 0
    assert claude.is_symlink()
    assert real.read_text(encoding="utf-8") == original
    assert not list(claude.parent.glob("*.pctx-backup-*"))

    result = CliRunner().invoke(
        main,
        ["install", "--path", str(jordan), "--harness", "claude-code", "--home", str(home)],
    )
    assert result.exit_code != 0
    assert "symlink" in (result.output + (result.stderr or "")).lower()
    assert ran["n"] == 0
    assert real.read_text(encoding="utf-8") == original


def test_hook_enqueue_embeds_absolute_path_and_is_cwd_independent(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    compile_instance(jordan)
    cmd = hook_enqueue_command("cursor", jordan)
    assert "--path" in cmd
    assert str(jordan.resolve()) in cmd
    hooks = (jordan / ".rulesync" / "hooks.jsonc").read_text(encoding="utf-8")
    assert cmd in hooks or hook_enqueue_command("claude-code", jordan) in hooks

    spaced = tmp_path / "my instance"
    spaced.mkdir()
    (spaced / "CORE.md").write_text("# x\n", encoding="utf-8")
    from portable_context.rulesync_wrap import stage_rulesync

    stage_rulesync(spaced, core_text="# x\n")
    spaced_cmd = hook_enqueue_command("claude-code", spaced)
    assert " " in str(spaced.resolve())
    staged = (spaced / ".rulesync" / "hooks.jsonc").read_text(encoding="utf-8")
    assert spaced_cmd in staged

    monkeypatch.chdir(tmp_path)
    dest = hook_enqueue(harness="cursor", instance_path=jordan, payload_text="{}")
    assert dest is not None
    assert dest.is_file()
    assert dest.parent == jordan / "inbox" / "raw"
    assert not (tmp_path / "inbox").exists()

    result = CliRunner().invoke(
        main,
        ["hook", "enqueue", "--harness", "cursor", "--path", str(jordan)],
    )
    assert result.exit_code == 0, result.output
    assert str(jordan / "inbox" / "raw") in result.output
    assert not (tmp_path / "inbox").exists()


def test_hook_enqueue_without_instance_exits_silently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PCTX_PATH", raising=False)
    monkeypatch.setenv("PCTX_HOME", str(tmp_path / "missing-home"))
    dest = hook_enqueue(harness="cursor", payload_text="{}")
    assert dest is None
    assert not (tmp_path / "inbox").exists()

    result = CliRunner().invoke(main, ["hook", "enqueue", "--harness", "cursor"])
    assert result.exit_code == 0
    assert result.output.strip() == ""
    assert not (tmp_path / "inbox").exists()
    assert not list(tmp_path.rglob("*.jsonl"))


def test_install_help_has_no_project_flag() -> None:
    result = CliRunner().invoke(main, ["install", "--help"])
    assert result.exit_code == 0
    assert "--project" not in result.output
    assert "--dest" not in result.output
    assert "user-scope" in result.output.lower() or "rulesync" in result.output.lower()


def test_identical_backups_are_pruned(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PCTX_SKIP_RULESYNC", raising=False)
    home = tmp_path / "home"
    claude = home / ".claude" / "CLAUDE.md"
    skill = home / ".claude" / "skills" / "portable-context" / "SKILL.md"
    claude.parent.mkdir(parents=True)
    skill.parent.mkdir(parents=True)
    claude.write_text("# User voice\nAlways use tabs.\n", encoding="utf-8")
    skill.write_text(RULESYNC_SKILL, encoding="utf-8")

    def fake_find() -> list[str]:
        return ["/usr/bin/true"]

    def fake_run(instance_root: Path, **kwargs: object):
        files = _write_rulesync_outputs(home)
        return 0, json.dumps({"plan": {"files": files}}), ""

    monkeypatch.setattr("portable_context.install.find_rulesync", fake_find)
    monkeypatch.setattr("portable_context.install.run_rulesync_generate", fake_run)
    install(jordan, harnesses=["claude-code"], dry_run=False, home=home)
    assert list(claude.parent.glob("CLAUDE.md.pctx-backup-*"))
    assert not list(skill.parent.glob("SKILL.md.pctx-backup-*"))


def test_hook_enqueue_unique_exclusive_files(jordan: Path) -> None:
    from concurrent.futures import ThreadPoolExecutor

    def _one(_: int) -> Path:
        dest = hook_enqueue(harness="cursor", payload_text="{}", instance_path=jordan)
        assert dest is not None
        return dest

    with ThreadPoolExecutor(max_workers=4) as pool:
        written = list(pool.map(_one, range(4)))
    names = {p.name for p in written}
    assert len(names) == 4
    for path in written:
        assert path.is_file()
        assert path.parent == jordan / "inbox" / "raw"


def test_init_working_style_is_active_in_core(tmp_path: Path) -> None:
    from portable_context.initcmd import init_instance

    dest = init_instance(dest=tmp_path / "inst")
    stub = (dest / "profile" / "working-style.md").read_text(encoding="utf-8")
    assert "status: active" in stub
    assert (dest / ".pre-commit-config.yaml").is_file()
    assert "pctx scan" in (dest / ".pre-commit-config.yaml").read_text(encoding="utf-8")
    workflow = dest / ".github" / "workflows" / "privacy.yml"
    assert workflow.is_file()
    assert "pctx scan" in workflow.read_text(encoding="utf-8")
    core = compile_instance(dest)["CORE.md"].read_text(encoding="utf-8")
    assert "Working style" in core


def test_apply_promotes_draft_so_distilled_fact_reaches_core(jordan: Path) -> None:
    from portable_context.inbox import propose

    body = "DistilledCoreMarker: prefer one-pagers for single-team blast radius."
    proposal = propose(
        jordan,
        meta={
            "type": "fact",
            "id": "fact.distilled-one-pager",
            "title": "Distilled one-pager rule",
            "status": "draft",
            "core": True,
            "privacy": "public_ok",
        },
        body=body,
        harness="distill",
        action="add",
    )
    inbox_meta, _ = split_frontmatter(proposal.read_text(encoding="utf-8"))
    assert inbox_meta.get("status") == "draft"
    dest = apply_proposal(jordan, proposal)
    applied_meta, _ = split_frontmatter(
        (jordan / "inbox" / "applied" / proposal.name).read_text(encoding="utf-8")
    )
    assert applied_meta.get("status") == "draft"
    written = parse_concept(dest)
    assert written is not None
    assert written.status == "active"
    core = compile_instance(jordan)["CORE.md"].read_text(encoding="utf-8")
    assert "DistilledCoreMarker" in core


def test_simplifications_removed_dead_surface() -> None:
    from inspect import signature

    from portable_context.inbox import apply_proposal as apply
    from portable_context.initcmd import init_instance

    assert "skip_scan" not in signature(apply).parameters
    assert "create_remote" not in signature(init_instance).parameters
    assert "private" not in signature(init_instance).parameters
    dest = destination_for(
        {"type": "fact", "id": "x.y", "target_path": "evil.md"}, Path("/tmp/inst")
    )
    assert dest.as_posix().endswith("profile/x.y.md")
    runner = CliRunner()
    result = runner.invoke(main, ["hook", "--help"])
    assert "claude-session-end" not in result.output
    init_help = runner.invoke(main, ["init", "--help"])
    assert "--create-remote" not in init_help.output
    assert "--private" not in init_help.output
    assert "--public" not in init_help.output
    schema_help = runner.invoke(main, ["schema", "--help"])
    assert schema_help.exit_code != 0
    import portable_context.schema as schema_mod

    assert not hasattr(schema_mod, "print_schema")
    assert not hasattr(schema_mod, "schema_path")
    assert not hasattr(schema_mod, "schema_version")
    import portable_context.install_spec as install_spec_mod
    import portable_context.scan as scan_mod
    import portable_context.rulesync_wrap as rulesync_mod

    assert not hasattr(install_spec_mod, "pip_git_install_command")
    assert not hasattr(scan_mod, "scan_text_secrets")
    assert not hasattr(scan_mod, "read_text_any")
    assert not hasattr(scan_mod, "PAN_ALLOW")
    assert not hasattr(rulesync_mod, "PCTX_START")
    assert not hasattr(rulesync_mod, "PCTX_END")
    assert "scan_on_commit" not in Path("templates/instance/context.yaml").read_text(encoding="utf-8")
    assert "scan_on_commit" not in Path("examples/jordan-vale/context.yaml").read_text(encoding="utf-8")
    assert "pctx scan --public" not in Path(".github/workflows/tests.yml").read_text(encoding="utf-8")
    assert "pctx scan --public" in Path(".github/workflows/privacy.yml").read_text(encoding="utf-8")
    assert not Path("templates/core").exists() or not any(Path("templates/core").iterdir())
    assert not Path("adapters").exists()
    assert not Path("docs/ALLOWED_CONTACTS").exists()
    assert not Path("skills/portable-context-privacy-review/SKILL.md").exists()
