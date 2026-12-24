"""Review #36: always fixpoint; restore skip; union peeled leftover."""

from __future__ import annotations

import json
import random
from pathlib import Path

from portable_context.scan import findings_from_text, redact, sensitive_spans

from tests.test_review34 import (
    _FIXTURE,
    _FIXTURE_48,
    _cover,
    _join_redact,
    _review34_corpus,
    _secret_indices,
)

_A = "Zq7" + "mKp2x"
_PW = "pass" + "word"
_FISH = "sword" + "fish"
_HUNT = "hunt" + "er"
_HORSE = "correct" + "horsebattery"
_SECRETS = (_FISH, _HUNT, _A, _HORSE, "hunter2")
_RED = "[REDACTED:password_assignment]"
_SK_ABC = "sk-" + "abc123XYZ789"
_SK_PROJ = "sk-proj-" + "Q1w2E3r4"


def _assert_gone(blob: str, *needles: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    assert redact(out) == out, (blob, out, redact(out))
    for needle in needles:
        if needle not in blob:
            continue
        assert needle not in out, (blob, out, needle)
        for finding in findings:
            assert needle not in finding.format(), (blob, finding.format(), needle)
            assert needle not in finding.message, (blob, finding.message, needle)


def test_literal_backslash_r_fixpoint_hides_trailing_proj_key() -> None:
    blob = (
        "pass=changeme\t"
        + _SK_PROJ
        + "T5y6U7i8O9p0A1\\r\t\t- n/a\t\t\t"
        + _SK_PROJ
    )
    _assert_gone(blob, _SK_PROJ)


def test_assign_skip_keeps_token_with_literal_cr() -> None:
    hunter_blob = (
        "user_" + "pass=\\n" + _HUNT + "\\r\t\t- n/a\t\t\t" + _A + "\\n- n/a " + _HUNT
    )
    _assert_gone(hunter_blob, _HUNT, _A)

    passwd_blob = (
        "pass" + "wd= \\n"
        + _HUNT
        + "\\r\t\t- n/a\t\t\t"
        + _SK_ABC
        + "\\n- n/a "
        + _A
    )
    _assert_gone(passwd_blob, _HUNT, _SK_ABC, _A)


def test_flag_leftover_unions_peeled_and_glued_marker_run() -> None:
    blob = "  --pwd null  " + _RED + "\\t" + _FISH + "\\t" + _A
    _assert_gone(blob, _FISH, _A)
    starts = {span[0] for span in sensitive_spans(blob)}
    assert 14 in starts, (blob, sensitive_spans(blob))


def test_redact_is_idempotent() -> None:
    blobs = _review34_corpus()
    rng = random.Random(36)
    blobs.extend(
        [
            "pass=changeme\t" + _SK_PROJ + "T5y6U7i8O9p0A1\\r\t\t- n/a\t\t\t" + _SK_PROJ,
            "user_" + "pass=\\n" + _HUNT + "\\r\t\t- n/a\t\t\t" + _A + "\\n- n/a " + _HUNT,
            "pass" + "wd= \\n" + _HUNT + "\\r\t\t- n/a\t\t\t" + _SK_ABC + "\\n- n/a " + _A,
            "  --pwd null  " + _RED + "\\t" + _FISH + "\\t" + _A,
            _PW + ": TBD " + _FISH + "\\n" + _RED,
            _PW + ": *a " + _FISH + "\\r" + _RED,
        ]
    )
    for _ in range(40):
        needle = rng.choice(_SECRETS)
        esc = rng.choice(("\\n", "\\r", "\\t"))
        blobs.append(_PW + ": TBD " + needle + esc + _RED)
        blobs.append(_PW + ": changeme " + needle + esc + _HUNT)
        blobs.append("user_" + "pass=\\n" + needle + "\\r\t" + _A)
    for blob in blobs:
        out = redact(blob)
        assert redact(out) == out, (blob, out, redact(out))


def test_differential_covers_5adff07_and_48ce175_secret_chars() -> None:
    blobs = _review34_corpus()
    expected = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    expected_48 = json.loads(_FIXTURE_48.read_text(encoding="utf-8"))
    assert len(expected) == len(blobs) == len(expected_48)
    dummy = Path("<mem>")
    for blob, old_spans, old_48 in zip(blobs, expected, expected_48, strict=True):
        new_spans = sensitive_spans(blob)
        prior = (_cover(old_spans) | _cover(old_48)) & _secret_indices(blob)
        missing = prior - _cover(new_spans)
        assert not missing, (blob, sorted(missing)[:24], old_spans, old_48, new_spans)
        out = redact(blob)
        assert redact(out) == out, (blob, out, redact(out))
        findings = findings_from_text(dummy, blob)
        old_out = _join_redact(blob, old_spans)
        old_out_48 = _join_redact(blob, old_48)
        for needle in _SECRETS:
            if needle not in blob:
                continue
            if needle not in old_out or needle not in old_out_48:
                assert needle not in out, (blob, out, needle)
            if needle not in out:
                for finding in findings:
                    assert needle not in finding.format(), (blob, finding.format())
                    assert needle not in finding.message, (blob, finding.message)
