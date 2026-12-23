"""Review #18: quoted benign leftover, linear leftover scan on long lines."""

from __future__ import annotations

import time
from pathlib import Path

from portable_context.scan import findings_from_text, redact


def _assert_flagged(blob: str, secret: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    assert secret not in out, (blob, out)
    for finding in findings:
        assert secret not in finding.format(), (blob, finding.format())
        assert secret not in finding.message, (blob, finding.message)


def test_quoted_benign_then_quote_or_closer_leftover() -> None:
    leak = "Zq7" + "mKp2x"
    dummy = Path("<mem>")
    for blob in (
        "pass" + 'word: "TBD" "' + leak + '"',
        "pass" + "word: \"n/a\" '" + leak + "'",
        "pass" + 'word: "?" "' + leak + '"',
        "pass" + 'word: "unknown" "' + leak + '"',
        "**pass" + 'word:** "n/a" "' + leak + '"',
        "pass" + 'word: "TBD" } ' + leak,
        "pass" + 'word: "n/a"} ' + leak,
        '{"pass' + 'word": "TBD"} ' + leak,
        "pass" + 'word: "null" "' + leak + '"',
    ):
        _assert_flagged(blob, leak)
    for line in (
        '{"pass' + 'word": "TBD"}',
        "pass" + 'word: "n/a"}',
        '{"pass' + 'word": null}',
        "pass" + "word: null # see docs",
        "pass" + "word: ***",
        "pass" + "word: null, port 5432",
    ):
        assert findings_from_text(dummy, line) == [], line


def test_repeated_null_assignment_line_is_linear() -> None:
    dummy = Path("<mem>")
    for unit in ("pass" + "word: null ", "pass" + "word: null, "):
        blob = (unit * 20000)[:200_000]
        t0 = time.perf_counter()
        findings_from_text(dummy, blob)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.5, (unit, elapsed)
