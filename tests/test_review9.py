"""Review #9: models, inbox dest/sort, scan gaps, compile gate, leftovers."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.compile import compile_instance
from portable_context.concept import destination_for, split_frontmatter
from portable_context.distill import distill_path
from portable_context.inbox import apply_proposal, list_inbox, propose
from portable_context.initcmd import init_instance
from portable_context.install import install
from portable_context.providers import DEFAULT_MODELS, resolve_provider
from portable_context.rulesync_wrap import merge_hook_maps, split_generated_section
from portable_context.scan import (
    findings_from_text,
    redact,
    scan_tree,
    sensitive_spans,
)


def _rules(text: str) -> set[str]:
    return {f.rule for f in findings_from_text(Path("<mem>"), text)}


def test_default_models_are_cheap_ga_and_synced() -> None:
    assert DEFAULT_MODELS["openai"] == "gpt-6-luna"
    assert DEFAULT_MODELS["anthropic"] == "claude-sonnet-4-6"
    assert DEFAULT_MODELS["gemini"] == "gemini-3.5-flash-lite"
    assert DEFAULT_MODELS["groq"] == "openai/gpt-oss-20b"
    cfg = yaml.safe_load(Path("templates/instance/context.yaml").read_text(encoding="utf-8"))
    providers = cfg["providers"]
    for name, model in DEFAULT_MODELS.items():
        if name == "openai_compatible":
            continue
        assert providers[name]["model"] == model
    jordan = yaml.safe_load(Path("examples/jordan-vale/context.yaml").read_text(encoding="utf-8"))
    assert jordan["providers"]["openai"]["model"] == DEFAULT_MODELS["openai"]
    assert jordan["providers"]["anthropic"]["model"] == DEFAULT_MODELS["anthropic"]


def test_openai_base_url_scope(monkeypatch: pytest.MonkeyPatch) -> None:
    env_url = "https://env.example.invalid/v1"
    yaml_url = "https://yaml.example.invalid/v1"
    monkeypatch.setenv("OPENAI_BASE_URL", env_url)
    monkeypatch.setenv("OPENAI_API_KEY", "sk-" + ("x" * 24))
    monkeypatch.setenv("GROQ_API_KEY", "gsk_" + ("y" * 24))
    monkeypatch.setenv("PCTX_API_KEY", "local-key")
    openai = resolve_provider(provider="openai", instance_config={})
    assert openai.base_url == env_url.rstrip("/")
    groq = resolve_provider(provider="groq", instance_config={})
    assert groq.base_url and "groq.com" in groq.base_url
    assert env_url not in (groq.base_url or "")
    compat_yaml_and_env = resolve_provider(
        provider="openai_compatible",
        instance_config={
            "providers": {"openai_compatible": {"base_url": yaml_url, "model": "llama3.1"}}
        },
    )
    # --base-url > OPENAI_BASE_URL > context.yaml
    assert compat_yaml_and_env.base_url == env_url.rstrip("/")
    compat_flag = resolve_provider(
        provider="openai_compatible",
        base_url="https://flag.example.invalid/v1",
        instance_config={
            "providers": {"openai_compatible": {"base_url": yaml_url, "model": "llama3.1"}}
        },
    )
    assert "flag.example.invalid" in (compat_flag.base_url or "")
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    compat_yaml_only = resolve_provider(
        provider="openai_compatible",
        instance_config={
            "providers": {"openai_compatible": {"base_url": yaml_url, "model": "llama3.1"}}
        },
    )
    assert compat_yaml_only.base_url == yaml_url.rstrip("/")
    monkeypatch.setenv("OPENAI_BASE_URL", env_url)
    compat_env = resolve_provider(provider="openai_compatible", instance_config={})
    assert compat_env.base_url == env_url.rstrip("/")


def test_project_dest_uses_full_id_and_refuses_collision(jordan: Path) -> None:
    with pytest.raises(ValueError, match="project:"):
        destination_for({"type": "project", "id": "proj.acme.web"}, jordan)
    with pytest.raises(ValueError, match="invalid project slug"):
        destination_for(
            {"type": "project", "id": "proj.acme.web", "project": "proj.acme.web"},
            jordan,
        )
    a = destination_for(
        {"type": "project", "id": "proj.acme.web", "project": "atlas"}, jordan
    )
    b = destination_for(
        {"type": "project", "id": "proj.beta.web", "project": "onboarding"}, jordan
    )
    assert a != b
    assert a.as_posix().endswith("projects/atlas/context.md")
    assert b.as_posix().endswith("projects/onboarding/context.md")
    proposal = propose(
        jordan,
        meta={
            "type": "project",
            "id": "proj.gamma.web",
            "title": "Gamma",
            "project": "atlas",
        },
        body="Should not write.\n",
        action="add",
    )
    with pytest.raises(ValueError, match="occupied"):
        apply_proposal(jordan, proposal)


def test_supersede_refuses_existing_id_not_in_supersedes(jordan: Path) -> None:
    lesson = jordan / "projects" / "atlas" / "knowledge" / "lesson.atlas-stay.md"
    lesson.parent.mkdir(parents=True, exist_ok=True)
    lesson.write_text(
        "---\n"
        "type: lesson\nid: lesson.atlas-stay\ntitle: Stay\n"
        "permalink: lesson-atlas-stay\nstatus: active\nprivacy: public_ok\n"
        "generated: false\nverified: true\n"
        "---\n\nStay in atlas.\n",
        encoding="utf-8",
    )
    proposal = propose(
        jordan,
        meta={
            "type": "project",
            "id": "project.atlas",
            "title": "Clash id",
            "project": "atlas",
            "supersedes": ["lesson.atlas-stay"],
        },
        body="Should not write.\n",
        action="supersede",
    )
    with pytest.raises(ValueError, match="already exists"):
        apply_proposal(jordan, proposal)


def test_list_inbox_sorts_timestamp_then_numeric_suffix(jordan: Path) -> None:
    folder = jordan / "inbox"
    folder.mkdir(parents=True, exist_ok=True)
    stamp = "2026-03-01T1200"
    names = [
        f"{stamp}-manual-10.md",
        f"{stamp}-manual.md",
        f"{stamp}-manual-2.md",
        "2026-03-01T1100-manual.md",
    ]
    for name in names:
        (folder / name).write_text(
            "---\ntype: fact\naction: add\nid: fact.sort\ntitle: S\n---\n.\n",
            encoding="utf-8",
        )
    listed = [p.name for p in list_inbox(jordan) if p.name.startswith("2026-03-01")]
    assert listed == [
        "2026-03-01T1100-manual.md",
        f"{stamp}-manual.md",
        f"{stamp}-manual-2.md",
        f"{stamp}-manual-10.md",
    ]


def test_apply_all_reports_failures_and_continues(jordan: Path) -> None:
    inbox = jordan / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    (inbox / "2020-01-01T0000-manual.md").write_text(
        "---\ntype: nope\naction: add\nid: fact.bad\ntitle: Bad\nreview: approved\n---\n.\n",
        encoding="utf-8",
    )
    propose(
        jordan,
        meta={"type": "fact", "id": "fact.apply-all-ok", "title": "Ok", "review": "approved"},
        body="Fine body.\n",
        action="add",
    )
    result = CliRunner().invoke(main, ["inbox", "apply", "--all", "--path", str(jordan)])
    assert result.exit_code != 0
    combined = (result.output or "") + (result.stderr or "")
    assert "failed" in combined.lower()
    assert (jordan / "profile" / "fact.apply-all-ok.md").is_file()


def test_merge_hook_maps_dedups_whole_group() -> None:
    user = {
        "Stop": [
            {"matcher": "*.ts", "hooks": [{"command": "echo lint"}]},
            {"matcher": "*.py", "hooks": [{"command": "echo lint"}]},
            {"command": "pctx hook enqueue --harness claude-code"},
        ]
    }
    generated = {
        "Stop": [
            {"command": "pctx hook enqueue --harness claude-code"},
            {"matcher": "*.ts", "hooks": [{"command": "echo lint"}]},
        ]
    }
    merged = merge_hook_maps(user, generated)
    stop = merged["Stop"]
    assert sum(1 for h in stop if "echo lint" in json.dumps(h)) == 2
    assert sum(1 for h in stop if "pctx hook enqueue" in json.dumps(h)) == 1


def test_install_restores_unmanaged_when_rulesync_fails(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PCTX_SKIP_RULESYNC", raising=False)
    home = tmp_path / "home"
    claude = home / ".claude" / "CLAUDE.md"
    claude.parent.mkdir(parents=True)
    marker = "KeepUserVoice"
    claude.write_text(f"# User\n{marker}\n", encoding="utf-8")

    monkeypatch.setattr("portable_context.install.find_rulesync", lambda: ["/usr/bin/true"])

    def fail_generate(instance_root: Path, **kwargs: object):
        claude.write_text("WIPED\n", encoding="utf-8")
        return 1, "nope", "rulesync exploded"

    monkeypatch.setattr("portable_context.install.run_rulesync_generate", fail_generate)
    with pytest.raises(SystemExit):
        install(jordan, harnesses=["claude-code"], dry_run=False, home=home)
    assert marker in claude.read_text(encoding="utf-8")


def test_token_keys_and_count_plurals_stay_split() -> None:
    val = "abc123xyz" + ("Z" * 20)
    bot = "123456:" + ("AAE" * 10)
    must = [
        "access" + "_token=" + val,
        "GITHUB" + "_TOKEN=" + val,
        "BOT" + "_TOKEN=" + bot,
        "CLOUDFLARE" + "_API_TOKEN=" + val,
        "refresh" + "_token=" + val,
        "access" + "Token=" + val,
        "api" + "Token: " + val,
        "DB" + "_" + "PASS" + "=" + "hunter2",
        "APP" + "_" + "PWD" + "=" + "hunter2",
    ]
    for line in must:
        assert "password_assignment" in _rules(line) or "high_entropy_secret" in _rules(line), line
        assert "hunter2" not in redact(line) or "hunter2" not in line
        assert val not in redact(line)
        assert bot not in redact(line)
    for line in ("max_tokens: 16", "tokens: 8", "bypass=1"):
        assert _rules(line) == set(), line


def test_missed_secret_forms_and_private_repo_gaps() -> None:
    val = "hunter2"
    code = "482913"
    pan = "ABCDE" + "1234" + "F"
    asia = "A" + "SIA" + ("2" * 16)
    stripe = "sk_" + "live_" + ("a" * 24)
    glpat = "glpat-" + ("b" * 24)
    npm = "npm_" + ("c" * 24)
    ya = "ya29." + ("d" * 24)
    bearer = "tok_" + ("e" * 16)
    visa = "4111" + "1111" + "1111" + "1111"
    amex = "3782" + "822463" + "10005"
    acct = "1234" + "5678"
    phone_in = "+91 " + "987" + " 654" + " 3210"
    phone_dash = "987" + "-654-" + "3210"
    e164 = "+" + "14155" + "552671"
    cases = {
        "The OTP for your transaction is " + code: "otp_phrase",
        '"otp": "' + code + '"': "otp_phrase",
        "otp" + "_code=" + code: "otp_phrase",
        "login" + "_otp: " + code: "otp_phrase",
        "pass" + "word is " + val: "password_assignment",
        "--" + "password " + val: "password_assignment",
        "--" + "password" + "=" + val: "password_assignment",
        "| pass" + "word | " + val + " |": "password_assignment",
        "Authorization: Bearer " + bearer: "auth_header",
        "Authorization: Basic " + bearer: "auth_header",
        stripe: "stripe_api_key",
        glpat: "gitlab_pat",
        npm: "npm_token",
        asia: "aws_access_key",
        ya: "google_oauth_token",
        pan.lower(): "pan",
        "Bank account: " + acct: "bank_account",
        "Acct: " + acct: "bank_account",
        "account number is " + acct: "bank_account",
        visa + " 12/27": "card",
        amex[:4] + " " + amex[4:10] + " " + amex[10:] + " 12/27": "card",
        "UID=sa;" + "PWD" + "=" + val + ";": "password_assignment",
        "PWD" + ": " + val: "password_assignment",
        "PWD" + "=" + val: "password_assignment",
        "pass" + 'word: os.getenv("DB_PASSWORD", "' + val + '")': "password_assignment",
        "pass" + 'word: config.get("password", "' + val + '")': "password_assignment",
        phone_in: "phone",
        phone_dash: "phone",
        e164: "phone",
        "foo {pass" + "word:\n  " + val: "password_assignment",
    }
    for blob, rule in cases.items():
        assert rule in _rules(blob), (rule, blob, _rules(blob))
        out = redact(blob)
        assert val not in out
        assert code not in out
        assert visa not in out
        assert amex not in out
        assert acct not in out
        assert bearer not in out
    skip = [
        "export " + "PWD" + "=/home/box",
        "PWD" + "=~/src",
        "PWD" + "=$HOME",
        "PWD" + "=./bin",
        "pass" + "word: os.getenv('X')",
        "max_tokens: 16",
        "git@gitlab.com:group/repo.git",
        "deploy@" + "corp.io" + ":~/src/app",
        "deploy@" + "corp.io" + ":/opt/app",
    ]
    dummy = Path("<mem>")
    for line in skip:
        assert findings_from_text(dummy, line) == [], line
        assert redact(line) == line
    assert "email" in _rules("deploy@" + "corp.io" + ": README")
    assert "email" in _rules("deploy@" + "corp.io" + ":notes")


def test_redact_and_findings_never_print_raw_hit_chars() -> None:
    val = "hunter2"
    chunks = ["pass" + "word=" + val + f"_{i}\n" for i in range(40)]
    text = "".join(chunks)
    spans = sensitive_spans(text)
    assert len(spans) >= 20
    out = redact(text)
    assert val not in out
    for finding in findings_from_text(Path("<mem>"), text):
        assert val not in finding.message
        assert val not in finding.format()
        assert "[REDACTED:" in finding.message


def test_uuid_hex_spans_computed_once_per_view(monkeypatch: pytest.MonkeyPatch) -> None:
    import portable_context.scan as scan_mod

    calls: list[int] = []
    real = scan_mod._uuid_hex_spans

    def wrap(text: str) -> list[tuple[int, int]]:
        calls.append(len(text))
        return real(text)

    monkeypatch.setattr(scan_mod, "_uuid_hex_spans", wrap)
    findings_from_text(Path("<mem>"), "plain text only")
    assert len(calls) == 1
    calls.clear()
    blob = json.dumps({"content": "creds:\nnext"})
    assert "\\n" in blob
    findings_from_text(Path("<mem>"), blob)
    assert len(calls) == 2


def test_card_auth_phone_bank_sep_and_nul_binary() -> None:
    val = "hunter2"
    visa = "4111" + "1111" + "1111" + "1111"
    bearer = "tok_" + ("e" * 16)
    acct = "1234" + "5678"
    nanp = "(" + "415" + ") " + "555" + "-2671"
    plus_nanp = "+1 " + nanp
    uk = "+44 (0)20 " + "7946" + " 0958"
    cases = {
        "2026-12-23 " + visa: "card",
        "12/27 " + visa: "card",
        '"Authorization": "Bearer ' + bearer + '"': "auth_header",
        "{'Authorization': 'Basic " + bearer + "'}": "auth_header",
        '"Authorization" = "Bearer ' + bearer + '"': "auth_header",
        nanp: "phone",
        plus_nanp: "phone",
        uk: "phone",
        "account" + "_number: " + acct: "bank_account",
        '"accountNumber": ' + acct: "bank_account",
        "pass" + "word => " + val: "password_assignment",
        "pass" + "word - " + val: "password_assignment",
    }
    for blob, rule in cases.items():
        assert rule in _rules(blob), (rule, blob, _rules(blob))
        out = redact(blob)
        assert visa not in out
        assert bearer not in out
        assert acct not in out
        assert val not in out
        assert "7946" not in out or rule != "phone"


def test_scan_tree_blocks_binaries_unless_allowed(tmp_path: Path) -> None:
    pdf = tmp_path / "secret.pdf"
    pdf.write_bytes(b"%PDF-1.4 fake")
    zipf = tmp_path / "blob.zip"
    zipf.write_bytes(b"PK\x03\x04")
    heif = tmp_path / "pic.heif"
    heif.write_bytes(b"heif")
    sqlite = tmp_path / "app.sqlite"
    sqlite.write_bytes(b"SQLite")
    pages = tmp_path / "doc.pages"
    pages.write_bytes(b"iwork")
    nulled = tmp_path / "notes.md"
    nulled.write_bytes(b"hello\x00world")
    utf16 = tmp_path / "wide.md"
    utf16.write_bytes(b"\xff\xfe" + "ok".encode("utf-16-le"))
    findings = scan_tree(tmp_path)
    msgs = [f.message for f in findings if f.rule == "blocked_binary"]
    joined = "\n".join(msgs)
    assert "secret.pdf" in joined
    assert "blob.zip" in joined
    assert "pic.heif" in joined
    assert "app.sqlite" in joined
    assert "doc.pages" in joined
    assert "notes.md" in joined
    assert "wide.md" not in joined
    scanners = tmp_path / "scanners"
    scanners.mkdir()
    (scanners / "binary-allow.txt").write_text("secret.pdf\nnotes.md\n", encoding="utf-8")
    findings2 = scan_tree(tmp_path)
    msgs2 = [f.message for f in findings2 if f.rule == "blocked_binary"]
    joined2 = "\n".join(msgs2)
    assert "secret.pdf" not in joined2
    assert "notes.md" not in joined2
    assert "blob.zip" in joined2


def test_instance_template_ci_and_binary_allow_docs() -> None:
    wf = Path("templates/instance/.github/workflows/privacy.yml").read_text(encoding="utf-8")
    assert "pctx scan --path ." in wf
    allow = Path("templates/instance/scanners/binary-allow.txt").read_text(encoding="utf-8")
    assert "pdf" in allow.lower()
    root_allow = Path("scanners/binary-allow.txt").read_text(encoding="utf-8")
    assert not any(
        line.strip() and not line.strip().startswith("#")
        for line in root_allow.splitlines()
    )
    privacy = Path("docs/privacy.md").read_text(encoding="utf-8")
    assert "binary-allow.txt" in privacy
    assert "Compile gate" in privacy
    readme = Path("README.md").read_text(encoding="utf-8")
    assert "pctx compile" in readme
    assert "binary-allow.txt" in readme


def test_init_copies_empty_binary_allow(tmp_path: Path) -> None:
    dest = init_instance(dest=tmp_path / "inst")
    path = dest / "scanners" / "binary-allow.txt"
    assert path.is_file()
    body = path.read_text(encoding="utf-8")
    assert not any(line.strip() and not line.strip().startswith("#") for line in body.splitlines())


def test_compile_scans_before_write(jordan: Path) -> None:
    marker = "CoreMustRemain"
    core_path = jordan / "CORE.md"
    core_path.write_text(marker + "\n", encoding="utf-8")
    leak = jordan / "profile" / "fact.compile-leak.md"
    val = "hunter2"
    leak.write_text(
        "---\n"
        "type: fact\nid: fact.compile-leak\ntitle: Leak\n"
        "status: active\ncreated_at: 2025-01-01\nprivacy: public_ok\n"
        "core: true\n"
        "---\n"
        "pass" + "word: " + val + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="privacy scan failed") as exc:
        compile_instance(jordan)
    msg = str(exc.value)
    assert "CORE.md" in msg
    assert val not in msg
    assert "[REDACTED:" in msg
    assert core_path.read_text(encoding="utf-8") == marker + "\n"
    assert not (jordan / "render" / "chatgpt-custom-instructions.txt").exists()


def test_compile_jordan_stays_clean(jordan: Path) -> None:
    written = compile_instance(jordan)
    assert written["CORE.md"].is_file()


def test_distill_unknown_privacy_and_skips_invalid(
    jordan: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    items = {
        "items": [
            {
                "type": "not-a-type",
                "id": "fact.bad-type",
                "title": "Bad type",
                "body": "skip me",
                "privacy_guess": "public_ok",
            },
            {
                "type": "fact",
                "id": "fact.unknown-priv",
                "title": "Unknown priv",
                "body": "keep me",
                "privacy_guess": "maybe",
            },
        ]
    }
    monkeypatch.setattr(
        "portable_context.distill.resolve_provider",
        lambda **k: object(),
    )
    monkeypatch.setattr(
        "portable_context.distill.chat",
        lambda *a, **k: json.dumps(items),
    )
    src = tmp_path / "t.md"
    src.write_text("talk\n", encoding="utf-8")
    written = distill_path(src, jordan, provider="openai_compatible", base_url="http://127.0.0.1")
    err = capsys.readouterr().err
    assert "skipping invalid" in err
    assert written
    meta, body = split_frontmatter(written[0].read_text(encoding="utf-8"))
    assert meta["id"] == "fact.unknown-priv"
    assert meta["privacy"] == "instance_only"
    assert "keep me" in body
    assert not any("fact.bad-type" in p.read_text(encoding="utf-8") for p in written)


def test_pctx_markers_are_not_a_split_path() -> None:
    text = "keep\n<!-- pctx:start -->\nGEN\n<!-- pctx:end -->\n"
    unmanaged, block = split_generated_section(text)
    assert unmanaged == text
    assert block == ""


def test_skill_privacy_link_is_main() -> None:
    skill = Path("skills/portable-context/SKILL.md").read_text(encoding="utf-8")
    assert "blob/main/docs/privacy.md" in skill
    assert "mvp/framework-v1" not in skill
