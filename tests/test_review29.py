"""Review #29: fence markers are live; '#' lines in password bodies are content."""

from __future__ import annotations

import time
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


def test_fence_opener_then_hash_cred_in_block() -> None:
    for mark in ("```", "~~~"):
        blob = "pass" + "word: |\n  " + mark + "\n  # " + _A + "\n  x"
        _assert_flagged(blob, _A)


def test_fence_opener_then_hash_cred_next_line() -> None:
    for mark in ("```", "~~~"):
        blob = "pass" + "word:\n  " + mark + "\n  # " + _A + "\n  x"
        _assert_flagged(blob, _A)


def test_fence_opener_then_hash_cred_in_sequence() -> None:
    for mark in ("```", "~~~"):
        blob = "pass" + "word:\n  - " + mark + "\n  - # " + _A
        _assert_flagged(blob, _A)


def test_fence_opener_then_hash_cred_in_fence() -> None:
    for mark in ("```", "~~~"):
        blob = "pass" + "word:\n  " + mark + "\n  # " + _A + "\n  " + mark
        _assert_flagged(blob, _A)


def test_card_spans_many_dates_are_linear() -> None:
    blob = ("2026-12-23\n" * 40000)
    t0 = time.perf_counter()
    findings_from_text(Path("<mem>"), blob)
    assert time.perf_counter() - t0 < 3.0
