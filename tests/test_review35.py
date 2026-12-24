"""Review #35: leftover keeps glued markers; redact() is a fixpoint."""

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


def test_glued_redacted_marker_does_not_hide_leftover_secret() -> None:
    cases = [
        _PW + ": TBD " + _FISH + "\\n" + _RED,
        _PW + ": TBD " + _FISH + "\\r" + _RED,
        _PW + ": *a " + _FISH + "\\n" + _RED,
        _PW + ": changeme " + _FISH + "\\n" + _RED,
        _PW + ": *a " + _FISH + "\\r" + _RED,
        _PW + ": changeme " + _FISH + "\\r" + _RED,
        _PW + ": *a " + _FISH,
        _PW + ": changeme " + _FISH,
    ]
    # Same-line leftovers after *a / changeme, and glued-marker leftovers.
    for blob in cases:
        _assert_gone(blob, _FISH)


def test_block_scalar_fuzz_blobs_are_idempotent_and_hide_hunter() -> None:
    hunter_blob = (
        '\t"' + _PW + '":  | &a null\n  TBD\n  \t# n/a\\nnull\n    ' + _HUNT
    )
    _assert_gone(hunter_blob, _HUNT)

    sk_blob = (
        '  "'
        + _PW
        + '": >2- '
        + _SK_ABC
        + "\n\n"
        + _HORSE
        + "\n\t\t- n/a\t\t\t"
        + _SK_PROJ
    )
    out = redact(sk_blob)
    assert redact(out) == out, (sk_blob, out, redact(out))
    assert _SK_ABC not in out, (sk_blob, out)
    findings = findings_from_text(Path("<mem>"), sk_blob)
    assert findings, sk_blob
    for finding in findings:
        assert _SK_ABC not in finding.format()
        assert _SK_ABC not in finding.message


def test_redact_fixpoint_and_secrets_do_not_survive() -> None:
    blobs = _review34_corpus()
    expected = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    expected_48 = json.loads(_FIXTURE_48.read_text(encoding="utf-8"))
    assert len(expected) == len(blobs) == len(expected_48)
    rng = random.Random(35)
    blobs.extend(
        [
            _PW + ": TBD " + _FISH + "\\n" + _RED,
            _PW + ": TBD " + _FISH + "\\r" + _RED,
            _PW + ": *a " + _FISH + "\\n" + _RED,
            _PW + ": changeme " + _FISH + "\\n" + _RED,
            '\t"' + _PW + '":  | &a null\n  TBD\n  \t# n/a\\nnull\n    ' + _HUNT,
            '  "' + _PW + '": >2- ' + _SK_ABC + "\n\n" + _HORSE + "\n\t\t- n/a\t\t\t" + _SK_PROJ,
        ]
    )
    for _ in range(40):
        needle = rng.choice(_SECRETS)
        esc = rng.choice(("\\n", "\\r", "\\t"))
        blobs.append(_PW + ": TBD " + needle + esc + _RED)
        blobs.append(_PW + ": *a " + needle + esc + _RED)
        blobs.append(_PW + ": changeme " + needle + esc + _RED)
    dummy = Path("<mem>")
    extra_start = len(expected)
    for i, blob in enumerate(blobs):
        out = redact(blob)
        assert redact(out) == out, (blob, out, redact(out))
        findings = findings_from_text(dummy, blob)
        if i < extra_start:
            old_spans = expected[i]
            old_48 = expected_48[i]
            prior = (_cover(old_spans) | _cover(old_48)) & _secret_indices(blob)
            missing = prior - _cover(sensitive_spans(blob))
            assert not missing, (blob, sorted(missing)[:24], old_spans, old_48)
            old_out = _join_redact(blob, old_spans)
            old_out_48 = _join_redact(blob, old_48)
        else:
            old_out = None
            old_out_48 = None
        for needle in _SECRETS:
            if needle not in blob:
                continue
            # Column-0 after a block header is a dedent, not a body line.
            if needle == _HORSE and ("\n\n" + _HORSE + "\n") in blob:
                continue
            must_hide = (
                old_out is None
                or needle not in old_out
                or (old_out_48 is not None and needle not in old_out_48)
                or needle in (_A, "hunter2")
                or "\\n" + _RED in blob
                or "\\r" + _RED in blob
            )
            if must_hide:
                assert needle not in out, (blob, out, needle)
            if needle not in out:
                for finding in findings:
                    assert needle not in finding.format(), (blob, finding.format())
                    assert needle not in finding.message, (blob, finding.message)
