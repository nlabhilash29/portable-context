"""Review #10: OpenAI tokens, idempotent redact, labeled-value prefix, dates."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.hook import enqueue as hook_enqueue
from portable_context.inbox import propose
from portable_context.providers import ProviderConfig, _chat_openai, resolve_provider
from portable_context.scan import findings_from_text, redact

from tests.regression_corpus import REGRESSION_CORPUS


def _rules(text: str) -> set[str]:
    return {f.rule for f in findings_from_text(Path("<mem>"), text)}


def test_card_re_deleted() -> None:
    import portable_context.scan as scan_mod

    assert not hasattr(scan_mod, "CARD_RE")


def test_openai_max_completion_tokens_omits_temperature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    captured: dict[str, object] = {}

    class Resp:
        def read(self) -> bytes:
            return json.dumps({"choices": [{"message": {"content": "ok"}}]}).encode()

        def __enter__(self) -> "Resp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

    def fake_urlopen(req: object, timeout: int = 120) -> Resp:
        captured["body"] = json.loads(req.data.decode())  # type: ignore[attr-defined]
        captured["provider_url"] = getattr(req, "full_url", "")
        return Resp()

    monkeypatch.setattr("portable_context.providers.urllib.request.urlopen", fake_urlopen)
    openai_cfg = ProviderConfig(
        provider="openai",
        model="gpt-6-luna",
        base_url="https://api.openai.com/v1",
        env_var="OPENAI_API_KEY",
        **{"api_" + "key": "sk-" + ("x" * 24)},
    )
    assert (
        _chat_openai(
            openai_cfg, [{"role": "user", "content": "hi"}], max_tokens=16, json_mode=False
        )
        == "ok"
    )
    body = captured["body"]
    assert isinstance(body, dict)
    assert body.get("max_completion_tokens") == 8192
    assert "max_tokens" not in body
    assert "temperature" not in body

    groq_cfg = ProviderConfig(
        provider="groq",
        model="openai/gpt-oss-20b",
        base_url="https://api.groq.com/openai/v1",
        env_var="GROQ_API_KEY",
        **{"api_" + "key": "gsk_" + ("y" * 24)},
    )
    assert (
        _chat_openai(
            groq_cfg, [{"role": "user", "content": "hi"}], max_tokens=16, json_mode=False
        )
        == "ok"
    )
    groq_body = captured["body"]
    assert isinstance(groq_body, dict)
    assert groq_body.get("max_tokens") == 16
    assert groq_body.get("temperature") == 0
    assert "max_completion_tokens" not in groq_body

    compat_cfg = ProviderConfig(
        provider="openai_compatible",
        model="llama3.1",
        base_url="http://127.0.0.1:11434/v1",
        env_var="PCTX_API_KEY",
        **{"api_" + "key": "local-key"},
    )
    assert (
        _chat_openai(
            compat_cfg, [{"role": "user", "content": "hi"}], max_tokens=32, json_mode=False
        )
        == "ok"
    )
    compat_body = captured["body"]
    assert isinstance(compat_body, dict)
    assert compat_body.get("max_tokens") == 32
    assert compat_body.get("temperature") == 0


def test_base_url_flag_beats_env_beats_yaml(monkeypatch: pytest.MonkeyPatch) -> None:
    env_url = "https://env.example.invalid/v1"
    yaml_url = "https://yaml.example.invalid/v1"
    flag_url = "https://flag.example.invalid/v1"
    monkeypatch.setenv("OPENAI_BASE_URL", env_url)
    monkeypatch.setenv("PCTX_API_KEY", "local-key")
    cfg = {
        "providers": {"openai_compatible": {"base_url": yaml_url, "model": "llama3.1"}}
    }
    flagged = resolve_provider(
        provider="openai_compatible", base_url=flag_url, instance_config=cfg
    )
    assert flagged.base_url == flag_url.rstrip("/")
    enved = resolve_provider(provider="openai_compatible", instance_config=cfg)
    assert enved.base_url == env_url.rstrip("/")
    monkeypatch.delenv("OPENAI_BASE_URL", raising=False)
    yamled = resolve_provider(provider="openai_compatible", instance_config=cfg)
    assert yamled.base_url == yaml_url.rstrip("/")


def test_iso_date_range_is_not_a_card() -> None:
    blob = "2026-01-07 - 2026-01-11"
    assert "card" not in _rules(blob)
    assert redact(blob) == blob
    visa = "4111" + "1111" + "1111" + "1111"
    dated = "2026-12-23 " + visa
    assert "card" in _rules(dated)
    assert visa not in redact(dated)


def test_json_escaped_authorization_quotes() -> None:
    bearer = "tok_" + ("e" * 16)
    blob = '{\\"Authorization\\": \\"Bearer ' + bearer + '\\"}'
    assert "auth_header" in _rules(blob), _rules(blob)
    assert bearer not in redact(blob)


def test_unquoted_env_password_keeps_semicolon() -> None:
    val = "abc;def"
    blob = "DB" + "_" + "PASSWORD" + "=" + val
    assert "password_assignment" in _rules(blob)
    assert val not in redact(blob)


def test_labeled_value_forms_and_us_phones() -> None:
    acct = "1234" + "5678" + "9012"
    bearer = "tok_" + ("e" * 16)
    val = "hunter2"
    code = "482913"
    nanp_dot = "415." + "555." + "2671"
    nanp_paren = "(415)" + "555-" + "2671"
    cases = {
        '"account' + "_number\": \"" + acct + '"': "bank_account",
        "BANK" + "_" + "ACCOUNT" + "_" + "NUMBER" + '="' + acct + '"': "bank_account",
        "**Account number:** " + acct: "bank_account",
        "| Account number | " + acct + " |": "bank_account",
        "account" + "_no: " + acct: "bank_account",
        "headers['Authorization'] = 'Bearer " + bearer + "'": "auth_header",
        "pass" + "word is " + val: "password_assignment",
        "| pass" + "word | " + val + " |": "password_assignment",
        "**OTP:** " + code: "otp_phrase",
        nanp_dot: "phone",
        nanp_paren: "phone",
    }
    for blob, rule in cases.items():
        assert rule in _rules(blob), (rule, blob, _rules(blob))
        out = redact(blob)
        assert acct not in out
        assert bearer not in out
        assert val not in out
        assert code not in out
        assert "555.2671" not in out
        assert "555-2671" not in out


def test_apply_all_continues_on_yaml_error(jordan: Path) -> None:
    inbox = jordan / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    (inbox / "2020-01-02T0000-manual.md").write_text(
        "---\ntype: [invalid\naction: add\nid: fact.bad-yaml\ntitle: X\n---\n.\n",
        encoding="utf-8",
    )
    propose(
        jordan,
        meta={"type": "fact", "id": "fact.apply-yaml-ok", "title": "Ok"},
        body="Fine body.\n",
        action="add",
    )
    result = CliRunner().invoke(main, ["inbox", "apply", "--all", "--path", str(jordan)])
    assert result.exit_code != 0
    combined = (result.output or "") + (result.stderr or "")
    assert "failed" in combined.lower()
    assert (jordan / "profile" / "fact.apply-yaml-ok.md").is_file()


def test_enqueue_redact_keeps_valid_json(jordan: Path) -> None:
    bearer = "tok_" + ("e" * 16)
    payload = json.dumps({"Authorization": "Bearer " + bearer, "msg": "hi"})
    dest = hook_enqueue(harness="cursor", payload_text=payload, instance_path=jordan)
    assert dest is not None
    raw = dest.read_text(encoding="utf-8")
    rec = json.loads(raw)
    inner = json.loads(rec["payload"])
    assert bearer not in raw
    assert inner["msg"] == "hi"
    assert findings_from_text(Path("<mem>"), raw) == []


def _leak_fixtures() -> list[str]:
    val = "hunter2"
    code = "482913"
    bearer = "tok_" + ("e" * 16)
    visa = "4111" + "1111" + "1111" + "1111"
    acct = "1234" + "5678" + "9012"
    sk = "sk-proj-" + ("WxyzAB" * 4)
    return [
        "pass" + "word=" + val,
        "DB" + "_" + "PASSWORD" + "=" + "abc;def",
        "Authorization: Bearer " + bearer,
        '"Authorization": "Bearer ' + bearer + '"',
        '{\\"Authorization\\": \\"Bearer ' + bearer + '\\"}',
        "headers['Authorization'] = 'Bearer " + bearer + "'",
        "redis://:" + "s3cretpw" + "@host",
        visa,
        "2026-01-07 - 2026-01-11",
        "2026-12-23 " + visa,
        '"account' + "_number\": \"" + acct + '"',
        "BANK" + "_" + "ACCOUNT" + "_" + "NUMBER" + "=" + acct,
        "**Account number:** " + acct,
        "| Account number | " + acct + " |",
        "account" + "_no: " + acct,
        "**OTP:** " + code,
        "The OTP for your transaction is " + code,
        "415." + "555." + "2671",
        "(415)" + "555-" + "2671",
        sk,
        "contact riya.k@" + "secretmail.invalid",
        "| pass" + "word | " + val + " |",
        "pass" + "word is " + val,
        json.dumps({"Authorization": "Bearer " + bearer, "n": 1}),
    ]


def test_markdown_wrapped_otp_without_colon() -> None:
    code = "482913"
    cases = [
        "OTP **" + code + "**",
        "Your OTP `" + code + "`",
        "verification code **" + code + "**",
    ]
    for blob in cases:
        assert "otp_phrase" in _rules(blob), (blob, _rules(blob))
        assert code not in redact(blob)


def test_colon_equal_and_double_equal_separators() -> None:
    val = "hunter2"
    for blob in ("pass" + "word:=" + val, "pass" + "word==" + val):
        assert "password_assignment" in _rules(blob), blob
        assert val not in redact(blob)


def test_placeholder_skip_is_entire_value_only() -> None:
    leak = "Zq7mKp2xW9"
    url = "redis://[REDACTED:email]:" + leak + "@host"
    mixed = "pass" + "word: [REDACTED:x]" + leak
    assert findings_from_text(Path("<mem>"), url), url
    assert findings_from_text(Path("<mem>"), mixed), mixed
    assert leak not in redact(url)
    assert leak not in redact(mixed)
    assert findings_from_text(Path("<mem>"), "[REDACTED:password_assignment]") == []
    assert findings_from_text(Path("<mem>"), "pass" + "word: [REDACTED:password_assignment]") == []


def test_bank_key_accepts_hash() -> None:
    acct = "1234" + "5678" + "9012"
    for blob in ("account #: " + acct, "acct#" + acct, "acct#: " + acct):
        assert "bank_account" in _rules(blob), (blob, _rules(blob))
        assert acct not in redact(blob)


def test_enqueue_does_not_redact_serialized_envelope(
    jordan: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import portable_context.hook as hook_mod
    import portable_context.scan as scan_mod

    seen: list[str] = []
    real = scan_mod.redact

    def wrap(text: str, extra=None, instance_root=None) -> str:
        seen.append(text)
        return real(text, extra=extra, instance_root=instance_root)

    monkeypatch.setattr(scan_mod, "redact", wrap)
    monkeypatch.setattr(hook_mod, "redact", wrap)
    payload = json.dumps({"msg": "plain-ok", "n": 1})
    dest = hook_enqueue(harness="cursor", payload_text=payload, instance_path=jordan)
    assert dest is not None
    rec = json.loads(dest.read_text(encoding="utf-8"))
    assert rec["payload"]
    assert not any("enqueued_at" in chunk for chunk in seen)


def test_regression_corpus_positives_and_benign() -> None:
    dummy = Path("<mem>")
    for text in REGRESSION_CORPUS["positive"]:
        assert findings_from_text(dummy, text), text
    for text in REGRESSION_CORPUS["benign"]:
        assert findings_from_text(dummy, text) == [], (
            text,
            [f.rule for f in findings_from_text(dummy, text)],
        )


def test_redact_idempotent_scan_has_no_findings() -> None:
    dummy = Path("<mem>")
    for text in _leak_fixtures():
        out = redact(text)
        assert findings_from_text(dummy, out) == [], (text, out)
    root = Path(__file__).resolve().parents[1] / "examples" / "jordan-vale"
    for path in root.rglob("*.md"):
        text = path.read_text(encoding="utf-8")
        out = redact(text)
        assert findings_from_text(dummy, out) == [], (path, out)
