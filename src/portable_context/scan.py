"""Regex + entropy + denylist privacy scanner. No LLM calls."""

from __future__ import annotations

import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from portable_context.concept import parse_concept
from portable_context.paths import data_path, framework_root

TEXT_SUFFIXES = {
    ".md",
    ".txt",
    ".yml",
    ".yaml",
    ".json",
    ".jsonl",
    ".toml",
    ".py",
    ".sh",
    ".mdc",
    ".cfg",
    ".ini",
    ".xml",
    ".csv",
}

SKIP_DIR_NAMES = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "dist",
    "build",
    ".eggs",
    "htmlcov",
    "node_modules",
    ".rulesync",
}

_MK = r"[*_`]{0,6}"
_OTP_FILLERS = r"is|was|the|a|an|code|for|login|to|your|my|sent|received"

# Secret-shaped patterns. Prefixes in prose without a long token must not trip CI.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openai_api_key", re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_api_key", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b")),
    ("github_pat", re.compile(r"\bghp_[A-Za-z0-9]{36}\b")),
    ("github_token", re.compile(r"\bgh[ours]_[A-Za-z0-9]{36}\b")),
    ("github_fine_grained_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("groq_api_key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("xai_api_key", re.compile(r"\bxai-[A-Za-z0-9]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?P<kind>(?:(?:RSA|OPENSSH|EC|DSA|ENCRYPTED) )?PRIVATE KEY|"
            r"PGP PRIVATE KEY BLOCK)-----"
            r"(?:\\[nrt]|[\s\S])*?"
            r"(?:-----END (?P=kind)-----|\Z)"
        ),
    ),
    (
        "otp_phrase",
        re.compile(
            "".join(
                [
                    r"(?i)",
                    _MK,
                    r"\b(?:(?:your|my)\s+){0,1}(?:one[ -]?time (?:password|passcode|code)|",
                    r"onetime (?:password|passcode|code)|otp|",
                    r"verification code|verify(?:ification)? code)",
                    _MK,
                    r"(?:[:\s]{1,10}(?:",
                    _OTP_FILLERS,
                    r")){0,3}",
                    r"[:\s]{1,10}",
                    _MK,
                    r"[:\s]{0,10}\d{4,8}\b",
                    _MK,
                ]
            )
        ),
    ),
]

PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
# Labeled Aadhaar with short fillers; unlabeled grouped 4-4-4 is fail-closed.
AADHAAR_LABELED_RE = re.compile(
    r"(?i)(?:aadhaar|uidai)(?:[\s.:-]{0,10}(?:number|no\.?|is|num|id|#)){0,3}[\s.:-]{0,10}"
    r"(?<!\d)(\d{4}[\s-]?\d{4}[\s-]?\d{4}|\d{12})(?!\d)"
)
AADHAAR_GROUPED_RE = re.compile(r"(?<!\d)\d{4}[\s-]\d{4}[\s-]\d{4}(?!\d)")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}\b"
)
ASSET_AT_RE = re.compile(r"(?i)@\d+x\.(?:png|jpe?g|webp|svg|gif)$")
# Digit lookarounds only; UUID / hex-run skip is applied after match.
PHONE_RE = re.compile(
    r"(?:"
    r"(?:(?<!\d)\+?[1-9]\d{0,2}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4})(?!\d)"
    r"|(?<!\d)\(?\+91\)?[\s.-]*\(?[6-9]\d{4}\)?[\s.-]*\d{5}(?!\d)"
    r"|(?<!\d)\+91[\s-]?[6-9]\d{9}(?!\d)"
    r"|(?<!\d)91[\s-]?[6-9]\d{4}[\s-]?\d{5}(?!\d)"
    r"|(?<!\d)[6-9]\d{4}[\s-]\d{5}(?!\d)"
    r"|(?<!\d)[6-9]\d{9}(?!\d)"
    r")"
)
_ASSIGN_KEY = r"password|passwd|pwd|secret_key|api[_-]?key|auth[_-]?token|secret"
_ASSIGN_QUOT = r'(?:\\"|\\\'|"|\')'
_NAME_SEGS = r"(?:[A-Za-z0-9]+[_-]){0,6}[A-Za-z0-9]{0,16}"
_UVAL = r"[^\s,;]+"
ASSIGNED_SECRET_RE = re.compile(
    "".join(
        [
            r"(?i)(?<![A-Za-z0-9])",
            _ASSIGN_QUOT,
            r"?",
            r"(?:",
            _NAME_SEGS,
            r"(?:api[_-]?key|auth[_-]?token|secret_key|secret|password|passwd))",
            _ASSIGN_QUOT,
            r"?",
            r"[ \t]{0,10}[:=][ \t]{0,10}",
            _ASSIGN_QUOT,
            r"?([A-Za-z0-9/+=_\-.]{24,})",
            _ASSIGN_QUOT,
            r"?",
        ]
    )
)
AWS_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?:aws_secret_access_key|secret_access_key)[ \t]{0,10}[:=][ \t]{0,10}['\"]?([A-Za-z0-9/+=]{40})"
)
# Optional JSON/escaped quotes and markdown emphasis/backticks around key and value.
PASSWORD_ASSIGN_RE = re.compile(
    "".join(
        [
            r"(?i)(?<![A-Za-z0-9])",
            r"(?P<lq>",
            _ASSIGN_QUOT,
            r")?",
            _MK,
            r"(?P<fullkey>",
            _NAME_SEGS,
            r"(?:",
            _ASSIGN_KEY,
            r"))",
            _MK,
            r"(?P<rq>",
            _ASSIGN_QUOT,
            r")?",
            r"(?:",
            r"[ \t]{0,10}[:=][ \t]{0,10}(?:\n[ \t]{0,10})?(?P<vq>",
            _ASSIGN_QUOT,
            r")(?P<qval>(?:\\.|[^\n\\])*?)(?P=vq)",
            r"|[ \t]{0,10}[:=][ \t]{0,10}",
            _MK,
            r"[ \t]{0,10}(?P<uval>",
            _UVAL,
            r")",
            _MK,
            r")",
        ]
    )
)
# Empty value on the next line. Key must start the line (Python if-colon stays clean).
PASSWORD_CONTINUE_RE = re.compile(
    "".join(
        [
            r"(?im)^[ \t]{0,10}(?:-[ \t]{0,10})?",
            r"(?P<lq>",
            _ASSIGN_QUOT,
            r")?",
            _MK,
            r"(?P<fullkey>",
            _NAME_SEGS,
            r"(?:",
            _ASSIGN_KEY,
            r"))",
            _MK,
            r"(?P<rq>",
            _ASSIGN_QUOT,
            r")?",
            r"(?:",
            r"[ \t]{0,10}:[ \t]{0,10}\n(?P<yaml_indent>[ \t]+)(?P<yaml_val>(?![A-Za-z_][\w-]*[ \t]*:)[^\s][^\r\n]*)",
            r"|[ \t]{0,10}=[ \t]{0,10}\n[ \t]{0,10}(?P<eq_val>[^\r\n]+)",
            r")",
        ]
    )
)
URL_USERINFO_RE = re.compile(
    r"(?i)\b[a-z][a-z0-9+.-]*://[^:@/\s'\"]+:(?P<pass>[^@/\s'\"]+)@"
)
UUID_RE = re.compile(
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
)
HEX_RUN_RE = re.compile(r"\b[0-9A-Fa-f]{16,}\b")
YAML_JSON_LITERALS = frozenset(
    {"true", "false", "none", "null", "nil", "yes", "no", "~", "[]", "{}", "''", '""'}
)
SCHEMA_WORDS = frozenset(
    {
        "required",
        "optional",
        "enabled",
        "disabled",
        "string",
        "path",
        "env",
        "file",
        "redacted",
        "str",
        "bytes",
        "secretstr",
    }
)
TYPE_ANNOTATION_RE = re.compile(
    r"(?i)^(?:str|string|bytes|secretstr|optional\[[^\]]+\])$"
)
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_ENV_ROOT = r"(?:os|process|env|config|settings|self|req|request|cfg|ctx)"
# Unquoted identifier chains from known roots, or any ident chain followed by (...)/[...].
ENV_ACCESS_RE = re.compile(
    r"^(?:"
    + _ENV_ROOT
    + r"(?:\."
    + _IDENT
    + r")+(?:[\[(].*)?"
    r"|"
    + _IDENT
    + r"(?:\."
    + _IDENT
    + r")+[(\[].*"
    r")$"
)
VAR_REF_RE = re.compile(
    r"^(?:"
    r"\$[A-Z_][A-Z0-9_]*|"
    r"\$\{[A-Za-z_][A-Za-z0-9_]*\}|"
    r"\$\([^)]+\)"
    r")$"
)

PAN_ALLOW = {
    "UTF8",
}

DENYLIST_SKIP_DIRS = {"scanners", ".git"}
DENYLIST_SKIP_NAMES = {
    "public-denylist.txt",
    "public-denylist.local.txt",
}

EXAMPLE_EMAIL_DOMAINS = frozenset({"example.com", "example.net", "example.org"})

LINE_SCAN_LIMIT = 20 * 1024
LINE_WINDOW = 4096
LINE_OVERLAP = 1024


@dataclass
class Finding:
    path: Path
    rule: str
    message: str
    line: int | None = None

    def format(self) -> str:
        loc = f"{self.path}:{self.line}" if self.line else str(self.path)
        return f"{loc}: [{self.rule}] {self.message}"


def _shannon(text: str) -> float:
    n = len(text)
    if n == 0:
        return 0.0
    counts = Counter(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def luhn_ok(digits: str) -> bool:
    total = 0
    alt = False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _denylist_lines(text: str) -> list[str]:
    terms: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        terms.append(line)
    return terms


def load_denylist() -> list[str]:
    """Committed synthetic terms, plus gitignored local file and env."""
    terms: list[str] = []
    seen: set[str] = set()

    def _add(values: list[str]) -> None:
        for term in values:
            key = term.casefold()
            if key in seen:
                continue
            seen.add(key)
            terms.append(term)

    committed = data_path("scanners", "public-denylist.txt")
    if committed.is_file():
        _add(_denylist_lines(committed.read_text(encoding="utf-8")))
    try:
        root = framework_root()
    except FileNotFoundError:
        root = None
    if root is not None:
        local = root / "scanners" / "public-denylist.local.txt"
        if local.is_file():
            _add(_denylist_lines(local.read_text(encoding="utf-8")))
    env = os.environ.get("PCTX_PUBLIC_DENYLIST") or ""
    env_terms: list[str] = []
    for part in re.split(r"[\n,]+", env):
        part = part.strip()
        if part and not part.startswith("#"):
            env_terms.append(part)
    _add(env_terms)
    return terms


def load_extra_patterns(root: Path | None) -> list[re.Pattern[str]]:
    """Load privacy.deny_patterns_extra from an instance context.yaml once.

    Invalid regex or an unreadable ``context.yaml`` is a hard error (fail closed).
    YAML strings that contain backslashes should be single-quoted.
    """
    if root is None:
        return []
    path = Path(root) / "context.yaml"
    if not path.is_file():
        return []
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"cannot read {path}: {exc}") from exc
    try:
        import yaml

        cfg = yaml.safe_load(decode_bytes(raw))
    except Exception as exc:
        raise ValueError(f"cannot parse {path}: {exc}") from exc
    if cfg is None:
        cfg = {}
    if not isinstance(cfg, dict):
        raise ValueError(f"{path}: context.yaml must be a mapping")
    extra = (cfg.get("privacy") or {}).get("deny_patterns_extra")
    if extra is None:
        return []
    if not isinstance(extra, list):
        raise ValueError(f"{path}: privacy.deny_patterns_extra must be a list of regex strings")
    patterns: list[re.Pattern[str]] = []
    for i, pat in enumerate(extra):
        try:
            patterns.append(re.compile(str(pat)))
        except re.error as exc:
            raise ValueError(
                f"{path}: privacy.deny_patterns_extra[{i}] is not a valid regex "
                f"({pat!r}): {exc}. Single-quote YAML strings that contain backslashes "
                r"(for example: deny_patterns_extra: ['\bleak\b'])."
            ) from exc
    return patterns


def _should_skip_dir(name: str) -> bool:
    return name in SKIP_DIR_NAMES or name.endswith(".egg-info")


def iter_text_files(root: Path) -> list[Path]:
    files: list[Path] = []
    root = root.resolve()
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(_should_skip_dir(p) for p in rel_parts):
            continue
        if path.name in DENYLIST_SKIP_NAMES:
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES and path.name not in {
            "LICENSE",
            "VERSION",
            "public-denylist.txt",
        }:
            continue
        files.append(path)
    return sorted(files)


def _guess_wide_encoding(data: bytes) -> str | None:
    if data.startswith(b"\xff\xfe\x00\x00"):
        return "utf-32-le"
    if data.startswith(b"\x00\x00\xfe\xff"):
        return "utf-32-be"
    if data.startswith(b"\xff\xfe"):
        return "utf-16-le"
    if data.startswith(b"\xfe\xff"):
        return "utf-16-be"
    if data.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    sample = data[:64]
    nuls = sample.count(b"\x00")
    if nuls >= max(4, len(sample) // 4):
        odd_nuls = sum(1 for i in range(1, min(len(sample), 40), 2) if sample[i] == 0)
        even_nuls = sum(1 for i in range(0, min(len(sample), 40), 2) if sample[i] == 0)
        if even_nuls > odd_nuls + 2:
            return "utf-16-be"
        if nuls >= len(sample) // 2 and len(sample) >= 8:
            return "utf-16-le"
        return "utf-16-le"
    return None


def _try_decode(data: bytes, encoding: str) -> str | None:
    try:
        return data.decode(encoding, errors="replace")
    except (UnicodeDecodeError, ValueError, LookupError):
        pad = 0
        if encoding.startswith("utf-16"):
            pad = (2 - len(data) % 2) % 2
        elif encoding.startswith("utf-32"):
            pad = (4 - len(data) % 4) % 4
        try:
            return (data + b"\x00" * pad).decode(encoding, errors="replace")
        except (UnicodeDecodeError, ValueError, LookupError):
            return None


def decode_candidates(data: bytes) -> list[str]:
    """Decode for scanning. Wide encodings also yield a NUL-stripped copy.

    Never fall through to raw UTF-8 when UTF-16/32 was guessed: that path
    scans NUL-padded ASCII as clean. Never raise.
    """
    if not data:
        return [""]
    try:
        wide = _guess_wide_encoding(data)
        texts: list[str] = []
        if wide:
            decoded = _try_decode(data, wide)
            if decoded is None:
                decoded = data.decode("latin-1")
            texts.append(decoded)
            stripped = data.replace(b"\x00", b"")
            if stripped:
                try:
                    alt = stripped.decode("utf-8")
                except UnicodeDecodeError:
                    alt = stripped.decode("latin-1")
                if alt not in texts:
                    texts.append(alt)
            return texts
        try:
            return [data.decode("utf-8")]
        except UnicodeDecodeError:
            return [data.decode("latin-1")]
    except Exception:
        return [data.decode("latin-1", errors="replace")]


def decode_bytes(data: bytes) -> str:
    """Decode text bytes. Never drop a readable file; never raise."""
    return decode_candidates(data)[0]


def read_text_any(path: Path) -> str:
    return decode_bytes(path.read_bytes())


def _line_no(text: str, index: int) -> int:
    return text[:index].count("\n") + 1


def is_example_email(email: str) -> bool:
    lowered = email.lower()
    host = lowered.rsplit("@", 1)[-1]
    return host in EXAMPLE_EMAIL_DOMAINS or host.endswith(".example.com")


def _is_skipped_email(email: str, text: str, end: int) -> bool:
    lowered = email.lower()
    if is_example_email(email):
        return True
    if lowered.endswith((".json", ".md")):
        return True
    if ASSET_AT_RE.search(lowered):
        return True
    local, _, _host = lowered.partition("@")
    if local == "git":
        return True
    if end < len(text) and text[end] == ":":
        rest = text[end + 1 :]
        if rest and rest[0] not in " \t\r\n":
            i = 0
            while i < len(rest) and rest[i] not in " \t\r\n":
                i += 1
            path = rest[:i]
            if "/" in path or path.startswith("~"):
                return True
    return False


def _strip_markup(value: str) -> str:
    v = value.strip()
    for _ in range(6):
        if len(v) >= 4 and v[:2] == v[-2:] and v[:2] in {"**", "__"}:
            v = v[2:-2].strip()
            continue
        if len(v) >= 2 and v[0] == v[-1] and v[0] in {"*", "_", "`"}:
            v = v[1:-1].strip()
            continue
        break
    return v


def _is_placeholder_secret(value: str) -> bool:
    raw = value.strip().strip("'\"")
    inner = _strip_markup(raw)
    if not inner:
        # Markup-only (``**``, ``*``) is not a placeholder; empty is.
        return not (raw and raw != inner)
    if inner.startswith("<") and inner.endswith(">"):
        return True
    if inner.startswith("${") and inner.endswith("}"):
        return True
    if set(inner) <= {"*", "•", "x", "X"}:
        return True
    return False


def _is_skipped_password_value(value: str, *, fullkey: str, quoted: bool = False) -> bool:
    inner = _strip_markup(value.strip().strip("'\""))
    if _is_placeholder_secret(value):
        return True
    if inner.lower() in YAML_JSON_LITERALS or inner in {"[]", "{}", "~"}:
        return True
    if VAR_REF_RE.fullmatch(inner):
        return True
    if fullkey == "PWD":
        return True
    if not quoted and ENV_ACCESS_RE.fullmatch(inner):
        return True
    if TYPE_ANNOTATION_RE.fullmatch(inner):
        return True
    if inner.lower() in SCHEMA_WORDS:
        return True
    return False


def _uuid_hex_spans(text: str) -> list[tuple[int, int]]:
    spans = [(m.start(), m.end()) for m in UUID_RE.finditer(text)]
    for match in HEX_RUN_RE.finditer(text):
        if re.search(r"[A-Fa-f]", match.group(0)):
            spans.append((match.start(), match.end()))
    return spans


def _inside_spans(spans: list[tuple[int, int]], start: int, end: int) -> bool:
    for a, b in spans:
        if a <= start and end <= b:
            return True
    return False


def _collapse_spans(spans: list[tuple[int, int, str]]) -> list[tuple[int, int, str]]:
    if not spans:
        return []
    spans = sorted(spans, key=lambda s: (s[0], -(s[1] - s[0])))
    kept: list[tuple[int, int, str]] = []
    last_end = -1
    for start, end, rule in spans:
        if start < last_end:
            continue
        kept.append((start, end, rule))
        last_end = end
    return kept


def _trim_trailing_delims(value: str) -> str:
    """Drop a trailing quote/brace/bracket/comma that is not part of the value."""
    while value and value[-1] in "\"',":
        value = value[:-1]
    if value.endswith("}") and "{" not in value:
        value = value[:-1]
    if value.endswith("]") and "[" not in value:
        value = value[:-1]
    return value


def _password_token(match: re.Match[str]) -> tuple[str, bool, int]:
    """Return (token, quoted, match_end) with trailing delimiters excluded from the span."""
    end = match.end()
    if match.groupdict().get("qval") is not None:
        return match.group("qval") or "", True, end
    uval = match.groupdict().get("uval")
    if uval is not None:
        trimmed = _trim_trailing_delims(uval)
        end -= len(uval) - len(trimmed)
        return trimmed, False, end
    for name in ("yaml_val", "eq_val"):
        token = match.groupdict().get(name)
        if token is not None:
            return token, False, end
    return "", False, end


def _collect_spans(
    piece: str,
    *,
    extra: list[re.Pattern[str]],
    uuid_hex: list[tuple[int, int]],
    origin: int,
) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []

    def add(start: int, end: int, rule: str) -> None:
        spans.append((origin + start, origin + end, rule))

    for rule, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(piece):
            add(match.start(), match.end(), rule)
    for match in PAN_RE.finditer(piece):
        if match.group(0)[:4] in PAN_ALLOW:
            continue
        add(match.start(), match.end(), "pan")
    for pattern in (AADHAAR_LABELED_RE, AADHAAR_GROUPED_RE):
        for match in pattern.finditer(piece):
            if _inside_spans(uuid_hex, origin + match.start(), origin + match.end()):
                continue
            add(match.start(), match.end(), "aadhaar")
    for match in CARD_RE.finditer(piece):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            add(match.start(), match.end(), "card")
    for match in AWS_SECRET_ASSIGN_RE.finditer(piece):
        add(match.start(), match.end(), "aws_secret_access_key")
    for match in ASSIGNED_SECRET_RE.finditer(piece):
        token = match.group(1)
        if _is_placeholder_secret(token):
            continue
        if _shannon(token) >= 4.0 and len(token) >= 24:
            add(match.start(), match.end(), "high_entropy_secret")
    for pattern in (PASSWORD_ASSIGN_RE, PASSWORD_CONTINUE_RE):
        for match in pattern.finditer(piece):
            token, quoted, end = _password_token(match)
            fullkey = match.group("fullkey")
            if _is_skipped_password_value(token, fullkey=fullkey, quoted=quoted):
                continue
            add(match.start(), end, "password_assignment")
    for match in URL_USERINFO_RE.finditer(piece):
        add(match.start("pass"), match.end("pass"), "url_userinfo")
    for match in EMAIL_RE.finditer(piece):
        email = match.group(0)
        if _is_skipped_email(email, piece, match.end()):
            continue
        add(match.start(), match.end(), "email")
    for match in PHONE_RE.finditer(piece):
        if _inside_spans(uuid_hex, origin + match.start(), origin + match.end()):
            continue
        add(match.start(), match.end(), "phone")
    for pattern in extra:
        for match in pattern.finditer(piece):
            add(match.start(), match.end(), "extra_denylist")
    return spans


def _iter_line_windows(line: str) -> list[tuple[int, str]]:
    if len(line) <= LINE_SCAN_LIMIT:
        return [(0, line)]
    out: list[tuple[int, str]] = []
    step = LINE_WINDOW - LINE_OVERLAP
    i = 0
    while i < len(line):
        out.append((i, line[i : i + LINE_WINDOW]))
        if i + LINE_WINDOW >= len(line):
            break
        i += step
    return out


def sensitive_spans(
    text: str, extra: list[re.Pattern[str]] | None = None
) -> list[tuple[int, int, str]]:
    """One rule set for tree scan, redact(), and scan_proposal_text()."""
    extra = extra or []
    uuid_hex = _uuid_hex_spans(text)
    lines = text.splitlines(keepends=True)
    if not any(len(line) > LINE_SCAN_LIMIT for line in lines):
        return _collapse_spans(_collect_spans(text, extra=extra, uuid_hex=uuid_hex, origin=0))
    spans: list[tuple[int, int, str]] = []
    pos = 0
    for line in lines:
        for local, chunk in _iter_line_windows(line):
            spans.extend(
                _collect_spans(chunk, extra=extra, uuid_hex=uuid_hex, origin=pos + local)
            )
        pos += len(line)
    return _collapse_spans(spans)


def findings_from_text(
    path: Path, text: str, extra: list[re.Pattern[str]] | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    for start, end, rule in sensitive_spans(text, extra=extra):
        snippet = text[start:end][:12]
        findings.append(
            Finding(
                path=path,
                rule=rule,
                message=f"{rule} match: {snippet}…",
                line=_line_no(text, start),
            )
        )
    return findings


def scan_text_secrets(
    path: Path, text: str, extra: list[re.Pattern[str]] | None = None
) -> list[Finding]:
    return findings_from_text(path, text, extra=extra)


def scan_public_policy(
    path: Path, text: str, *, root: Path, denylist: list[str]
) -> list[Finding]:
    """Name/employer denylist and examples/ policy. Emails/phones are always-on."""
    findings: list[Finding] = []
    rel = path.relative_to(root)
    rel_parts = rel.parts

    skip_denylist_file = rel.name in DENYLIST_SKIP_NAMES or (
        len(rel_parts) >= 2
        and rel_parts[0] == "scanners"
        and rel.name.startswith("public-denylist")
    )
    if not skip_denylist_file:
        for term in denylist:
            if re.search(r"\b" + re.escape(term) + r"\b", text, re.I):
                findings.append(
                    Finding(
                        path=path,
                        rule="public_denylist",
                        message=f"blocked term for public sample data: {term!r}",
                        line=None,
                    )
                )

    if rel_parts[0] == "examples":
        concept = parse_concept(path) if path.suffix == ".md" else None
        if concept and concept.privacy == "instance_only":
            findings.append(
                Finding(
                    path=path,
                    rule="instance_only_in_examples",
                    message="examples/ must not contain privacy: instance_only",
                    line=None,
                )
            )
    return findings


def scan_tree(root: Path, *, public: bool = False) -> list[Finding]:
    root = Path(root).expanduser().resolve()
    findings: list[Finding] = []
    denylist = load_denylist() if public else []
    extra = load_extra_patterns(root)

    for path in iter_text_files(root):
        try:
            data = path.read_bytes()
        except OSError:
            continue
        seen: set[tuple[str, int | None]] = set()
        for text in decode_candidates(data):
            for finding in findings_from_text(path, text, extra=extra):
                key = (finding.rule, finding.line)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(finding)
            if public:
                for finding in scan_public_policy(path, text, root=root, denylist=denylist):
                    key = (finding.rule, finding.line)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(finding)
    return findings


def redact(
    text: str,
    *,
    extra: list[re.Pattern[str]] | None = None,
    instance_root: Path | None = None,
) -> str:
    """Replace secrets/PII with ``[REDACTED:<rule>]``. Deterministic; no LLM."""
    if not text:
        return text
    if extra is None:
        extra = load_extra_patterns(instance_root)
    out = text
    for start, end, rule in reversed(sensitive_spans(text, extra=extra)):
        out = out[:start] + f"[REDACTED:{rule}]" + out[end:]
    return out


def redact_data(
    obj: Any,
    *,
    extra: list[re.Pattern[str]] | None = None,
    instance_root: Path | None = None,
) -> Any:
    """Redact strings inside JSON/YAML structures before serialising."""
    if extra is None:
        extra = load_extra_patterns(instance_root)
    if isinstance(obj, str):
        return redact(obj, extra=extra)
    if isinstance(obj, list):
        return [redact_data(x, extra=extra) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_data(v, extra=extra) for k, v in obj.items()}
    return obj


def scan_proposal_text(
    text: str,
    *,
    origin: Path | None = None,
    extra: list[re.Pattern[str]] | None = None,
    instance_root: Path | None = None,
) -> list[Finding]:
    path = origin or Path("<proposal>")
    if extra is None:
        extra = load_extra_patterns(instance_root)
    return findings_from_text(path, text, extra=extra)


def default_public_root() -> Path:
    try:
        return framework_root()
    except FileNotFoundError:
        return Path.cwd()
