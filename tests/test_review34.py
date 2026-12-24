"""Review #34: leftover split may only add detections; 5adff07 secrets stay gone."""

from __future__ import annotations

import json
import random
from pathlib import Path

from portable_context.scan import findings_from_text, redact, sensitive_spans

_A = "Zq7" + "mKp2x"
_PW = "pass" + "word"
_FISH = "sword" + "fish"
_HUNT = "hunt" + "er"
_HORSE = "correct" + "horsebattery"
_SECRETS = (_FISH, _HUNT, _A, _HORSE, "hunter2")
_FIXTURE = Path(__file__).parent / "fixtures" / "review34_5adff07_spans.json"
_FIXTURE_48 = Path(__file__).parent / "fixtures" / "review36_48ce175_spans.json"


def _review34_corpus() -> list[str]:
    """Fixed seed-34 password blobs: JSON escapes, tabs, CR, tags, nested."""
    rng = random.Random(34)
    fences = ("```", "~~~")
    blobs: list[str] = [
        _PW + ": TBD\t  null\\n\tTBD\n\t " + _FISH,
        "  " + _PW + ": &a\t  - n/a\n    " + _FISH + "\t\tinner: " + _HUNT,
        _PW + ": TBD hunter2\\n" + _HUNT,
        _PW + ": n/a,\\thunter2",
        _PW + ': ""\\n  TBD\\n  ' + _FISH,
        _PW + ": !<tag:x>\n  " + _A,
        _PW + ": |\\n  " + _HORSE,
    ]
    for _ in range(120):
        needle = rng.choice(_SECRETS)
        esc = rng.choice(("\\n", "\\r", "\\t"))
        mark = rng.choice(fences)
        kind = rng.randint(0, 9)
        if kind == 0:
            blobs.append(_PW + ": TBD\t  null" + esc + "\tTBD\n\t " + needle)
        elif kind == 1:
            blobs.append(
                "  " + _PW + ": &a\t  - n/a\n    " + needle + "\t\tinner: " + _HUNT
            )
        elif kind == 2:
            blobs.append(_PW + ": TBD " + needle + esc + _HUNT)
        elif kind == 3:
            blobs.append(_PW + ": n/a," + esc + needle)
        elif kind == 4:
            blobs.append(_PW + ': ""' + esc + "  TBD" + esc + "  " + needle)
        elif kind == 5:
            blobs.append(
                _PW
                + ": &a\t  - n/a"
                + esc
                + "    "
                + needle
                + esc
                + esc
                + "inner: "
                + _HUNT
            )
        elif kind == 6:
            blobs.append(_PW + ":\n  " + mark + "\n  " + needle)
        elif kind == 7:
            blobs.append("- " + _PW + ": |\\n    " + needle + "\\n  user: alice")
        elif kind == 8:
            blobs.append(_PW + ": !!str" + esc + "  " + needle)
        else:
            blobs.append(_PW + ": n/a\n  " + needle + "\n" + esc + "host: db")
    return blobs


def _cover(spans: list) -> set[int]:
    covered: set[int] = set()
    for start, end, *_rest in spans:
        covered.update(range(start, end))
    return covered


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


def test_glued_leftover_and_next_line_body_do_not_leak() -> None:
    cases = [
        _PW + ": TBD\t  null\\n\tTBD\n\t " + _FISH,
        _PW + ": TBD hunter2\\n" + _HUNT,
        _PW + ": n/a,\\t" + "hunter2",
        "  " + _PW + ": &a\t  - n/a\n    " + _FISH + "\t\tinner: " + _HUNT,
        "  " + _PW + ": &a\t  - n/a\\n    " + _FISH + "\\t\\tinner: " + _HUNT,
        _PW + ": TBD\\n" + _FISH,
        _PW + ": null\\n" + _FISH,
        _PW + ": &a\t  - n/a\\n    hunter2\\n\\ninner: " + _HUNT,
    ]
    for blob in cases:
        needles = [s for s in _SECRETS if s in blob]
        _assert_gone(blob, *needles)


def test_review33_idempotence_still_holds() -> None:
    red = "[REDACTED:password_assignment]"
    blobs = [
        "client_sec" + "ret:\n  inner:\n\\n" + red,
        _PW + ":\n  inner:\n\\n" + red,
        _PW + ": n/a\n\\t" + _A + "\n  n/a\n\\n\\n\\n" + red,
        _PW + ': ""\\n  TBD\\n  user: alice',
        _PW + ': ""\\n  - n/a\\r\\n  \\t' + _FISH,
        _PW + ": !<tag:x>\n  " + _FISH,
    ]
    dummy = Path("<mem>")
    for blob in blobs:
        out = redact(blob)
        assert redact(out) == out, (blob, out, redact(out))
        for needle in (_FISH, _A, "alice"):
            if needle in blob:
                assert needle not in out, (blob, out)
                for finding in findings_from_text(dummy, blob):
                    assert needle not in finding.format()
                    assert needle not in finding.message


def _secret_indices(blob: str) -> set[int]:
    idx: set[int] = set()
    for needle in _SECRETS:
        start = 0
        while True:
            found = blob.find(needle, start)
            if found < 0:
                break
            idx.update(range(found, found + len(needle)))
            start = found + 1
    return idx


def test_differential_fuzz_secrets_do_not_survive() -> None:
    blobs = _review34_corpus()
    expected = json.loads(_FIXTURE.read_text(encoding="utf-8"))
    expected_48 = json.loads(_FIXTURE_48.read_text(encoding="utf-8"))
    assert len(expected) == len(blobs) == len(expected_48)
    dummy = Path("<mem>")
    for blob, old_spans, old_48 in zip(blobs, expected, expected_48, strict=True):
        new_spans = sensitive_spans(blob)
        # Trailing JSON ``\\n`` / ``\\r`` / ``\\t`` may sit in a 5adff07 span
        # because that commit ate decoded escapes; #33 left them outside for
        # idempotence. Secret characters 5adff07 *or* 48ce175 redacted must
        # stay covered.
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


def _join_redact(text: str, spans: list) -> str:
    """Apply 5adff07 span coverage with the same replacement marker."""
    if not spans:
        return text
    parts: list[str] = []
    last = 0
    for start, end, *_rest in spans:
        if start < last:
            continue
        parts.append(text[last:start])
        parts.append("[REDACTED:password_assignment]")
        last = max(last, end)
    parts.append(text[last:])
    return "".join(parts)
