"""Review #20: glued closers, closer assign-tail, comment leftover, dummy values."""

from __future__ import annotations

import re
import time
from pathlib import Path

from portable_context.scan import _word_is_credential_like, findings_from_text, redact

_A = "Zq7" + "mKp2x"
_B = "Ab9" + "xKp2m"

_GLUED_BOTH = (
    "pass" + "word: null, }" + _A + " " + _B,
    "pass" + 'word: "TBD" }' + _A + " " + _B,
    "pass" + 'word: "TBD"}' + _A + " " + _B,
    "pass" + "word: null, ]" + _A + " " + _B,
    "pass" + "word: null }" + _A + ", " + _B,
    "pass" + "word: null ." + _A + " " + _B,
    "pass" + 'word: "TBD".' + _A + " " + _B,
    "api_" + 'key="none", }' + _A + " " + _B,
)


def _assert_flagged(blob: str, *secrets: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    for secret in secrets:
        assert secret not in out, (blob, out, secret)
        for finding in findings:
            assert secret not in finding.format(), (blob, finding.format(), secret)
            assert secret not in finding.message, (blob, finding.message, secret)


def test_glued_closer_redacts_every_cred() -> None:
    for blob in _GLUED_BOTH:
        _assert_flagged(blob, _A, _B)


def test_closer_then_noncred_assign_tail_is_clean() -> None:
    dummy = Path("<mem>")
    for line in (
        "pass" + "word: null }" + "\u00a0" + "timeout=30",
        "pass" + 'word: "null" }' + "\u00a0" + "timeout=30",
        "pass" + "word: null } timeout=30",
        "pass" + "word: null }30",
        "pass" + 'word: "TBD", timeout=30',
        "call(" + 'password="TBD", timeout=30)',
    ):
        assert findings_from_text(dummy, line) == [], repr(line)


def test_comment_and_dummy_value_leftover() -> None:
    dummy = Path("<mem>")
    _assert_flagged("pass" + "word: TBD # " + _A, _A)
    assert findings_from_text(dummy, "pass" + "word: null # see docs") == []
    _assert_flagged("pass" + "word: ${PW} " + _A + " " + _B, _A, _B)
    _assert_flagged("pass" + "word: changeme " + _A, _A)
    _assert_flagged("pass" + "word: example " + _A + " " + _B, _A, _B)


def test_fuzz_no_credential_like_token_survives() -> None:
    dummy = Path("<mem>")
    blobs = (
        *_GLUED_BOTH,
        "pass" + "word: TBD # " + _A,
        "pass" + "word: ${PW} " + _A + " " + _B,
        "pass" + "word: changeme " + _A,
        "pass" + "word: example " + _A + " " + _B,
        "pass" + "word: null, " + _A + " " + _B,
        "pass" + 'word: "TBD"' + _A,
        "pass" + "word: null" + "\u00a0" + _A,
    )
    tok_re = re.compile(r"[^\s,;()'\"|#}\]]+")
    for blob in blobs:
        findings = findings_from_text(dummy, blob)
        assert findings, blob
        out = redact(blob)
        messages = " ".join(f.format() + " " + f.message for f in findings)
        for raw in tok_re.findall(blob):
            body = raw.lstrip(")}].")
            if not body or not _word_is_credential_like(body):
                continue
            assert body not in out, (blob, body, out)
            assert body not in messages, (blob, body, messages)


def test_repeated_null_assignment_line_is_linear() -> None:
    dummy = Path("<mem>")
    for unit in ("pass" + "word: null ", "pass" + "word: null, "):
        blob = (unit * 20000)[:200_000]
        t0 = time.perf_counter()
        findings_from_text(dummy, blob)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.5, (unit, elapsed)
