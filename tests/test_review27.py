"""Review #27: credential-like option names, path/tag option values."""

from __future__ import annotations

from pathlib import Path

from portable_context.scan import findings_from_text, redact

_A = "Zq7" + "mKp2x"
_Q = "Zq7" + "mKp2xQ9"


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


def test_credential_like_option_name_is_flagged() -> None:
    for blob in (
        "pass" + "word: null --" + _A + "=1",
        "pass" + "word: null -" + _A + "=foo",
        "pass" + "word: null --" + _Q + "=out.txt",
        "pass" + "word: null --" + _A + "=",
        '{"api_' + 'key": "null", "b": "--' + _Q + '=x"}',
        "pass" + "word: null @" + _A + "=1",
        "pass" + "word: null @" + _A + "=$PW",
    ):
        leak = _Q if _Q in blob else _A
        _assert_flagged(blob, leak)


def test_excerpt_masks_dash_option_name() -> None:
    blob = "- auth_" + "token = " + _A + " # -" + _A + "=1"
    _assert_flagged(blob, _A)


def test_path_tag_timestamp_option_values_stay_clean() -> None:
    dummy = Path("<mem>")
    for line in (
        "cmd --" + "password null --output=/tmp/out1.txt",
        "cmd --" + "password null --config=/etc/app/out1.txt",
        "cmd --" + "password null --log-file=/var/log/app2.log",
        "cmd --" + "password null --tag=release-2026-12",
        "cmd --" + "password null --image=myrepo/app:1.2.3",
        "cmd --" + "password null --since=2026-12-24T10:00",
        "cmd --" + "password null --output=out1.txt",
        "curl --" + "password null --data @payload1.json",
        "curl --" + "password null -d @body2.json https://example.com",
        "--config=/etc/app/out1.txt",
        "--log-file=/var/log/app2.log",
        "--tag=release-2026-12",
        "--image=myrepo/app:1.2.3",
        "--since=2026-12-24T10:00",
    ):
        assert findings_from_text(dummy, line) == [], repr(line)


def test_option_value_segment_still_flags() -> None:
    for blob in (
        "cmd --" + "password null --tok" + "en=" + _Q,
        "cmd --" + "password null --out=/tmp/" + _Q + ".txt",
        "cmd --" + "password null --output=" + _A,
    ):
        leak = _Q if _Q in blob else _A
        _assert_flagged(blob, leak)
