"""Review #28: placeholder-first YAML bodies still scan later leftover creds."""

from __future__ import annotations

from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"


def _assert_flagged(blob: str, *secrets: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    assert redact(out) == out, (blob, out, redact(out))
    for secret in secrets:
        assert secret not in out, (blob, out, secret)
        for finding in findings:
            assert secret not in finding.format(), (blob, finding.format(), secret)
            assert secret not in finding.message, (blob, finding.message, secret)


def test_placeholder_first_block_scalar_flags_later_cred() -> None:
    for blob in (
        "pass" + "word: |-\n  n/a\n  " + _A,
        "pass" + "word: |\n  TBD\n  " + _A,
        "pass" + "word: >\n  unknown\n  " + _A,
        "pass" + "word: |\n  n/a\n  --" + _A + "=1",
        "pass" + "word: |\n  null\n  " + _A,
    ):
        _assert_flagged(blob, _A)


def test_placeholder_first_next_line_sequence_and_fence_flag() -> None:
    for blob in (
        "pass" + "word:\n  n/a\n  " + _A,
        "pass" + "word:\n  - n/a\n  - " + _A,
        "pass" + "word:\n  ```\n  n/a\n  " + _A + "\n  ```",
    ):
        _assert_flagged(blob, _A)


def test_placeholder_only_multiline_bodies_stay_clean() -> None:
    dummy = Path("<mem>")
    for blob in (
        "pass" + "word: |\n  n/a",
        "pass" + "word: |-\n  n/a\n  TBD",
        "pass" + "word: >\n  unknown",
        "pass" + "word: |\n  null\n  TBD",
        "pass" + "word:\n  n/a",
        "pass" + "word:\n  n/a\n  TBD",
        "pass" + "word:\n  - n/a\n  - TBD",
        "pass" + "word:\n  ```\n  n/a\n  ```",
        "pass" + "word:\n  type: string",
        "pass" + "word: |\n  n/a\n  timeout=30",
    ):
        assert findings_from_text(dummy, blob) == [], repr(blob)
