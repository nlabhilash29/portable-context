"""Review #12: same-line colons, OTP keys, continuations, excerpts, leftovers."""

from __future__ import annotations

import json
from pathlib import Path

from portable_context.hook import enqueue as hook_enqueue
from portable_context.scan import findings_from_text, redact, redact_data


def _rules(text: str) -> set[str]:
    return {f.rule for f in findings_from_text(Path("<mem>"), text)}


def _assert_flagged(blob: str, secret: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    assert secret not in out, (blob, out)
    for finding in findings:
        assert secret not in finding.excerpt, (blob, finding.excerpt)
        assert secret not in finding.format(), (blob, finding.format())
        assert secret not in finding.message, (blob, finding.message)


def test_same_line_colon_values_are_redacted(jordan: Path) -> None:
    colon_val = "abc:" + "def"
    cases = [
        "pass" + "word: " + colon_val,
        '"pass' + 'word": "' + colon_val + '"',
        "pass" + "word: '" + colon_val + "'",
        "PASS" + "WORD" + "=user:" + "pass",
        "Pass" + "word: Tr0ub4dor:" + "3",
        "wifi pass" + "word: Home:" + "2024x",
        "client_sec" + "ret: abc:" + "123",
        "api_" + "key: " + colon_val,
    ]
    for blob in cases:
        _assert_flagged(blob, blob.split(": ")[-1] if ": " in blob else blob.split("=", 1)[-1])
    payload = {("pass" + "word"): colon_val}
    out = redact_data(payload)
    assert colon_val not in json.dumps(out)
    dest = hook_enqueue(
        harness="cursor", payload_text=json.dumps(payload), instance_path=jordan
    )
    assert dest is not None
    raw = dest.read_text(encoding="utf-8")
    assert colon_val not in raw
    json.loads(raw)
    json.loads(json.loads(raw)["payload"])


def test_verification_code_otp_keys() -> None:
    code = "482" + "913"
    cases = [
        "verification" + "_code: " + code,
        '"verification' + '_code": "' + code + '"',
        json.dumps({("verification" + "Code"): code}),
    ]
    for blob in cases:
        assert "otp_phrase" in _rules(blob), (blob, _rules(blob))
        _assert_flagged(blob, code)


def test_backslash_line_continuation() -> None:
    val = "hunter" + "2x"
    cases = [
        "pass" + "word:\\" + "\n  " + val,
        "pass" + "word = \\" + "\n  '" + val + "'",
        "export " + "PASSWORD" + "=\\" + "\n" + val,
    ]
    for blob in cases:
        _assert_flagged(blob, val)


def test_nested_list_and_fence_excerpts_hide_secret() -> None:
    leak = "Zq7" + "mKp2x"
    cases = [
        "pass" + "word:" + "\n  -\n    " + leak,
        "pass" + "word:" + "\n\t-\n\t\t" + leak,
        "db_" + "pass" + "word:" + "\n  -\n    " + leak,
        "api_" + "key:" + "\n  -\n    " + leak,
        "credentials:\n  pass" + "word:" + "\n    -\n      " + leak,
        "client_sec" + "ret:" + "\n```\n" + leak + "\n```",
    ]
    for blob in cases:
        _assert_flagged(blob, leak)


def test_leftover_after_placeholder_or_literal_is_flagged() -> None:
    leak = "Zq7" + "mKp2x"
    cases = [
        "pass" + "word: [REDACTED:password_assignment]. " + leak,
        "pass" + "word: [REDACTED:password_assignment]| " + leak,
        "pass" + "word: [REDACTED:password_assignment]; " + leak,
        "pass" + "word: [REDACTED:password_assignment], " + leak,
        "| pass" + "word | [REDACTED:password_assignment] | " + leak + " |",
        "pass" + "word: null. " + leak,
        "pass" + "word: false. " + leak,
    ]
    for blob in cases:
        _assert_flagged(blob, leak)


def test_closed_placeholder_and_kwarg_forms_stay_clean() -> None:
    dummy = Path("<mem>")
    for line in (
        "| pass" + "word | [REDACTED:password_assignment] |",
        "pass" + "word: [REDACTED:password_assignment].",
        "connect(" + "password=self.password,timeout=3)",
        "f(" + "password=None,x=1)",
        "pass" + "word:\n  - required",
        "pass" + "word:\n  - optional",
        "pass" + "word:\n- required",
        "pass" + "word:\n  type: string",
    ):
        assert findings_from_text(dummy, line) == [], line


def test_new_regexes_finish_quickly() -> None:
    import time

    blob = ("pass" + "word: " + "\\" * 80 + "\n") * 80 + "plain\n"
    t0 = time.perf_counter()
    findings_from_text(Path("<mem>"), blob)
    assert time.perf_counter() - t0 < 0.5
