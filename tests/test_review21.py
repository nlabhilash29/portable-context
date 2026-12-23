"""Review #21: fail-closed rest-of-line leftover; no id(line) cache."""

from __future__ import annotations

import random
import time
from pathlib import Path

from portable_context.scan import findings_from_text, redact, scan_tree

_A = "Zq7" + "mKp2x"
_B = "Ab9" + "xKp2m"
_C = "Tr0u" + "b4dor3x"


def _assert_flagged(blob: str, *secrets: str) -> None:
    findings = findings_from_text(Path("<mem>"), blob)
    assert findings, blob
    out = redact(blob)
    for secret in secrets:
        assert secret not in out, (blob, out, secret)
        for finding in findings:
            assert secret not in finding.format(), (blob, finding.format(), secret)
            assert secret not in finding.message, (blob, finding.message, secret)


def test_rest_of_line_redacts_every_cred() -> None:
    for blob, secrets in (
        ("pass" + "word: " + _A + "}, " + _B, (_A, _B)),
        ("pass" + "word: changeme], " + _A, (_A,)),
        ("pass" + "word: $PW ." + _C + ' "' + _B + '"', (_C, _B)),
        ("pass" + "word: null, }" + _A + " " + _B, (_A, _B)),
        ("pass" + "word: TBD # " + _A, (_A,)),
        ("pass" + "word: ${PW} " + _A + " " + _B, (_A, _B)),
        ("pass" + 'word: "TBD"' + _A, (_A,)),
        ("pass" + "word: null, " + _A + " " + _B, (_A, _B)),
        ('{"pass' + 'word": null, "old": "' + _A + '", "new": "' + _B + '"}', (_A, _B)),
        ("pass" + "word: null" + "\u00a0" + _A, (_A,)),
        ("client_" + "sec" + "ret: change" + "me.", ()),
        ("pass" + 'word: "TBD", ' + _A + "1", (_A + "1",)),
    ):
        findings = findings_from_text(Path("<mem>"), blob)
        assert findings, blob
        if secrets:
            _assert_flagged(blob, *secrets)


def test_rest_of_line_without_cred_stays_clean() -> None:
    dummy = Path("<mem>")
    for line in (
        "pass" + "word: null, ${HOME}",
        "pass" + "word: null # TODO",
        "pass" + "word: null # see docs",
        "pass" + "word: null } timeout=30",
        "pass" + 'word: "TBD", timeout=30',
        '{"pass' + 'word": "TBD"}',
        "pass" + "word: null, port 5432",
        "pass" + "word: ***",
        "pass" + "word: null" + "\u00a0",
        "pass" + "word: TBD timeout = 30",
        "pass" + "word: null timeout: 30",
        "pass" + "word: null; timeout = 30",
        "pass" + "word: ***, timeout = 30",
        "pass" + 'word: "TBD", timeout=30',
        "call(" + 'password="TBD", timeout=30)',
    ):
        assert findings_from_text(dummy, line) == [], repr(line)


def test_property_no_cred_token_survives_redaction() -> None:
    dummy = Path("<mem>")
    rng = random.Random(21)
    keys = ("pass" + "word", "api_" + "key", "client_" + "secret")
    seps = (": ", "=", " = ", ":")
    benign = ("null", "TBD", '"TBD"', "n/a", "***", "${PW}")
    digit = "987" + "6543"
    secrets = (_A, _B, _C, digit)
    puncts = (", ", " } ", "} ", "]", " .", " # ", " ", "\u00a0", "; ")
    glued = ("\\", "/*", "//", "-", "@", ":")
    for _ in range(80):
        key = rng.choice(keys)
        sep = rng.choice(seps)
        val = rng.choice(benign + secrets)
        glue = "".join(rng.choice(puncts) for _ in range(rng.randint(0, 3)))
        extra_parts: list[str] = []
        leftover: list[str] = []
        for _extra in range(rng.randint(0, 3)):
            tok = rng.choice(secrets)
            leftover.append(tok)
            if tok == digit and rng.random() < 0.5:
                extra_parts.append(rng.choice(glued) + tok)
            else:
                extra_parts.append(tok)
        blob = key + sep + val + glue + " ".join(extra_parts)
        leak_val = val if val in secrets else None
        expect = bool(leftover or leak_val)
        findings = findings_from_text(dummy, blob)
        out = redact(blob)
        assert redact(out) == out, blob
        if expect:
            assert findings, blob
            messages = " ".join(f.format() + " " + f.message for f in findings)
            for tok in leftover + ([leak_val] if leak_val else []):
                assert tok not in out, (blob, tok, out)
                assert tok not in messages, (blob, tok, messages)
        elif not findings:
            continue
        else:
            for s in secrets:
                assert s not in out


def test_same_length_files_all_secret_files_reported(tmp_path: Path) -> None:
    width = 96
    secret_names: list[str] = []
    for i in range(36):
        if i % 3 == 0:
            body = ("pass" + "word: null, " + _A).ljust(width)
            name = f"s{i:02d}.txt"
            secret_names.append(name)
        else:
            body = ("pass" + "word: null, timeout=30").ljust(width)
            name = f"c{i:02d}.txt"
        assert len(body) == width
        (tmp_path / name).write_text(body, encoding="utf-8")
    findings = scan_tree(tmp_path)
    found = {f.path.name for f in findings}
    assert set(secret_names) <= found, (secret_names, found)
    for finding in findings:
        assert _A not in finding.message
        assert _A not in finding.format()


def test_repeated_null_assignment_line_is_linear() -> None:
    dummy = Path("<mem>")
    for unit in ("pass" + "word: null ", "pass" + "word: null, "):
        blob = (unit * 20000)[:200_000]
        t0 = time.perf_counter()
        findings_from_text(dummy, blob)
        elapsed = time.perf_counter() - t0
        assert elapsed < 1.5, (unit, elapsed)
