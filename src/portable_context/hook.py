"""Fast hook enqueue: write inbox/raw JSONL, do not distill (SessionEnd is ~1.5s)."""

from __future__ import annotations

import json
import os
import secrets
import sys
from datetime import datetime, timezone
from pathlib import Path

from portable_context.paths import default_home
from portable_context.scan import load_extra_patterns, redact, redact_data


def _valid_instance(path: Path) -> Path | None:
    from portable_context.bundle import refuse_symlinks

    raw = Path(path).expanduser()
    if not (raw / "context.yaml").is_file():
        return None
    refuse_symlinks(raw)
    return raw.resolve()


def resolve_instance(path: Path | None = None) -> Path | None:
    """Return an instance root that has context.yaml, or None."""
    if path is not None:
        return _valid_instance(path)
    env = os.environ.get("PCTX_PATH") or os.environ.get("PCTX_HOME")
    if env:
        found = _valid_instance(Path(env))
        if found is not None:
            return found
        return None
    cwd = _valid_instance(Path.cwd())
    if cwd is not None:
        return cwd
    return _valid_instance(default_home())


def _exclusive_write(directory: Path, harness: str, payload: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    safe_harness = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in harness) or "unknown"
    last_error: OSError | None = None
    for _ in range(16):
        now = datetime.now(timezone.utc)
        stamp = now.strftime("%Y-%m-%dT%H%M%S%f")
        dest = directory / f"{stamp}-{secrets.token_hex(3)}-{safe_harness}.jsonl"
        try:
            fd = os.open(str(dest), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
        except FileExistsError as exc:
            last_error = exc
            continue
        try:
            os.write(fd, payload.encode("utf-8"))
        finally:
            os.close(fd)
        return dest
    raise RuntimeError(f"could not create unique enqueue file under {directory}: {last_error}")


def enqueue(
    harness: str = "unknown",
    payload_text: str | None = None,
    *,
    instance_path: Path | None = None,
) -> Path | None:
    instance = resolve_instance(instance_path)
    if instance is None:
        return None
    from portable_context.bundle import refuse_symlinks

    refuse_symlinks(instance)
    now = datetime.now(timezone.utc)
    extra = load_extra_patterns(instance)
    if payload_text is None:
        payload_text = sys.stdin.read() if not sys.stdin.isatty() else ""
    parsed = None
    stripped = payload_text.strip()
    if stripped.startswith("{"):
        try:
            loaded = json.loads(payload_text)
        except json.JSONDecodeError:
            loaded = None
        if isinstance(loaded, dict):
            parsed = redact_data(loaded, extra=extra)
            payload_text = json.dumps(parsed)
        else:
            payload_text = redact(payload_text, extra=extra)
    else:
        payload_text = redact(payload_text, extra=extra)
    record = {
        "enqueued_at": now.isoformat(),
        "harness": harness,
        "payload": payload_text,
    }
    if isinstance(parsed, dict):
        record["transcript_path"] = parsed.get("transcript_path") or parsed.get("transcriptPath")
        record["session_id"] = parsed.get("session_id") or parsed.get("sessionId")
        record["json"] = parsed
    blob = json.dumps(record) + "\n"
    # Defence in depth: scan the envelope. Fail closed — write redacted text
    # even if a rule were to break JSON (current rules keep it valid).
    blob = redact(blob, extra=extra)
    return _exclusive_write(instance / "inbox" / "raw", harness, blob)
