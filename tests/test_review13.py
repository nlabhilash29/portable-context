"""Review #13: leftover token-eol, unindented continuations, list block scalars."""

from __future__ import annotations

from pathlib import Path

from portable_context.scan import findings_from_text, redact


def _assert_flagged(blob: str, secret: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    assert secret not in redact(blob), (blob, redact(blob))
    for finding in findings:
        assert secret not in finding.format(), (blob, finding.format())
        assert secret not in finding.message, (blob, finding.message)


def test_leftover_single_token_eol_only() -> None:
    leak = "Zq7" + "mKp2x"
    dummy = Path("<mem>")
    for line in (
        "pass" + "word: required, min 8 chars",
        "pass" + "word: null, see docs",
        "pass" + "word: false, by default",
        "| pass" + "word | required | min 8 chars |",
        "pass" + "word: [REDACTED:password_assignment]. Rotate quarterly",
        "Set pass" + "word: required. Then continue.",
        "pass" + "word: null. [REDACTED:password_assignment]",
    ):
        assert findings_from_text(dummy, line) == [], line
    for blob in (
        "pass" + "word: [REDACTED:password_assignment]. " + leak,
        "pass" + "word: null, " + leak,
        "| pass" + "word | [REDACTED:password_assignment] | " + leak + " |",
        "pass" + "word: false. " + leak,
    ):
        _assert_flagged(blob, leak)


def test_unindented_backslash_continuation() -> None:
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word:\\" + "\n" + leak,
        "pass" + "word: \\" + "\n" + leak,
        "api_" + "key:\\" + "\n" + leak,
    ):
        _assert_flagged(blob, leak)


def test_yaml_list_block_scalar_and_nested_dash() -> None:
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word:" + "\n  - |\n    " + leak,
        "pass" + "word:" + "\n  -\n    >\n      " + leak,
        "pass" + "word:" + "\n  -\n    -\n      " + leak,
    ):
        _assert_flagged(blob, leak)


def test_comma_closes_benign_and_flags_secret() -> None:
    dummy = Path("<mem>")
    val = "hunter" + "2x"
    for line in (
        '{\n  "pass' + 'word": null,\n  "user": "bob"\n}',
        '{"pass' + 'word": null, "x": 1}',
        "pass" + "word: null,",
        "pass" + "word: required,",
        "secret: false,",
        "pass" + "word: [],",
        "pass" + "word: {},",
        "pass" + "word: $DB_PASSWORD,",
        "pass" + "word: ${DB_PASSWORD},",
        "pass" + 'word: os.getenv("PW"),',
        "pass" + "word: <password>,",
        "pass" + "word: config.password,",
        "pass" + "word: [REDACTED:password_assignment],",
        '{"pass' + 'word": "[REDACTED:password_assignment]", "user": "bob"}',
        "pass" + "word: null,}",
        "pass" + "word: null,]",
        "pass" + 'word: null, "content-type": "json"',
    ):
        assert findings_from_text(dummy, line) == [], line
    leak = "Zq7" + "mKp2x"
    for blob in (
        "pass" + "word: " + val + ",",
        '"pass' + 'word": "' + val + '",',
        "pass" + "word: " + val + ", # note",
        "pass" + "word: null, } " + leak,
        "pass" + "word: null, ] " + leak,
        "pass" + "word: [REDACTED:password_assignment], ] " + leak,
    ):
        _assert_flagged(blob, val if val in blob else leak)


def test_new_regexes_finish_quickly() -> None:
    import time

    blob = (("pass" + "word: required, min 8 chars. ") * 4000)[:200_000]
    t0 = time.perf_counter()
    findings_from_text(Path("<mem>"), blob)
    assert time.perf_counter() - t0 < 2.0
