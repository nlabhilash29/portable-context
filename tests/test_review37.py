"""Review #37: whole-document collect when lines are short but the file is large."""

from __future__ import annotations

import json
import random
from pathlib import Path

from portable_context.scan import (
    LINE_SCAN_LIMIT,
    findings_from_text,
    redact,
    sensitive_spans,
)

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
_SK_ABC = "sk-" + "abc123XYZ789"
_EMAIL_MARK = "[REDACTED:email]"
_PW_MARK = "[REDACTED:password_assignment]"
_PAD = "ordinary line of text here\n" * 900


def _assert_gone(blob: str, *needles: str) -> None:
    assert len(blob) > LINE_SCAN_LIMIT, len(blob)
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    assert redact(out) == out, (blob[-120:], out[-120:], redact(out)[-120:])
    for needle in needles:
        if needle not in blob:
            continue
        assert needle not in out, (blob[-160:], out[-160:], needle)
        for finding in findings:
            assert needle not in finding.format(), (finding.format(), needle)
            assert needle not in finding.message, (finding.message, needle)


def test_padded_next_line_password_quoted() -> None:
    blob = _PAD + _PW + ':\n"' + _FISH + '"\nnote: ' + _EMAIL_MARK + "\n"
    _assert_gone(blob, _FISH)


def test_padded_next_line_password_bare() -> None:
    blob = _PAD + _PW + ":\n" + _FISH + "\n" + _EMAIL_MARK + "\n"
    _assert_gone(blob, _FISH)


def test_padded_next_line_otp() -> None:
    blob = _PAD + "ot" + "p:\n123456\n" + _EMAIL_MARK + "\n"
    _assert_gone(blob, "123456")


def test_padded_next_line_api_key() -> None:
    blob = _PAD + "api_" + "key:\n" + _SK_ABC + "\n" + _EMAIL_MARK + "\n"
    _assert_gone(blob, _SK_ABC)


def test_padded_password_eq_json_escape_leftover() -> None:
    blob = (
        _PAD
        + "- PASS"
        + "WORD=\nn/a\\n"
        + _FISH
        + "\n- n/a "
        + _HUNT
        + "\n  "
        + _PW_MARK
        + "\n"
    )
    _assert_gone(blob, _FISH)


def test_padded_prose_mention_then_next_line_password() -> None:
    blob = (
        _PAD
        + "The scanner writes "
        + _EMAIL_MARK
        + " markers.\n"
        + _PW
        + ':\n"'
        + _FISH
        + '"\n'
    )
    _assert_gone(blob, _FISH)


def test_padded_grouped_card_next_to_marker_is_still_redacted() -> None:
    card = "1234 56" + "78 90" + "12 3456"
    blob = _PAD + card + "\nnote: " + _EMAIL_MARK + "\n"
    _assert_gone(blob, card)


def test_padded_redact_is_idempotent() -> None:
    rng = random.Random(37)
    blobs = [
        _PAD + _PW + ':\n"' + _FISH + '"\nnote: ' + _EMAIL_MARK + "\n",
        _PAD + _PW + ":\n" + _FISH + "\n" + _EMAIL_MARK + "\n",
        _PAD + "ot" + "p:\n123456\n" + _EMAIL_MARK + "\n",
        _PAD + "api_" + "key:\n" + _SK_ABC + "\n" + _EMAIL_MARK + "\n",
        _PAD
        + "- PASS"
        + "WORD=\nn/a\\n"
        + _FISH
        + "\n- n/a "
        + _HUNT
        + "\n  "
        + _PW_MARK
        + "\n",
        _PAD
        + "The scanner writes "
        + _EMAIL_MARK
        + " markers.\n"
        + _PW
        + ':\n"'
        + _FISH
        + '"\n',
    ]
    for blob in _review34_corpus()[:20]:
        blobs.append(_PAD + blob + "\nnote: " + _EMAIL_MARK + "\n")
    for _ in range(12):
        needle = rng.choice(_SECRETS)
        blobs.append(_PAD + _PW + ":\n" + needle + "\n" + _EMAIL_MARK + "\n")
    for blob in blobs:
        out = redact(blob)
        assert redact(out) == out, (blob[-160:], out[-160:], redact(out)[-160:])


def test_padded_differential_covers_5adff07_and_48ce175() -> None:
    blobs = _review34_corpus()
    expected = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    expected_48 = json.loads(_FIXTURE_48.read_text(encoding="utf-8"))
    assert len(expected) == len(blobs) == len(expected_48)
    shift = len(_PAD)
    dummy = Path("<mem>")
    suffix = "\nnote: " + _EMAIL_MARK + "\n"
    for blob, old_spans, old_48 in zip(blobs, expected, expected_48, strict=True):
        padded = _PAD + blob + suffix
        assert len(padded) > LINE_SCAN_LIMIT
        new_spans = sensitive_spans(padded)
        prior = set()
        for start, end, *_rest in old_spans:
            prior.update(range(start + shift, end + shift))
        for start, end, *_rest in old_48:
            prior.update(range(start + shift, end + shift))
        secrets = {idx + shift for idx in _secret_indices(blob)}
        missing = (prior & secrets) - _cover(new_spans)
        assert not missing, (blob, sorted(missing)[:24], new_spans[-8:])
        out = redact(padded)
        assert redact(out) == out
        findings = findings_from_text(dummy, padded)
        old_out = _PAD + _join_redact(blob, old_spans) + suffix
        old_out_48 = _PAD + _join_redact(blob, old_48) + suffix
        for needle in _SECRETS:
            if needle not in blob:
                continue
            if needle not in old_out or needle not in old_out_48:
                assert needle not in out, (blob, out[-200:], needle)
            if needle not in out:
                for finding in findings:
                    assert needle not in finding.format()
                    assert needle not in finding.message
