"""Regex + entropy + denylist privacy scanner. No LLM calls."""

from __future__ import annotations

import math
import os
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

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
            r"(?i)\b(?:(?:your|my)\s+)?(?:one[ -]?time (?:password|passcode|code)|"
            r"onetime (?:password|passcode|code)|otp|"
            r"verification code|verify(?:ification)? code)"
            r"(?:[:\s]+(?:is|was|the|a|an|code|for|login|to|your|my)){0,3}[:\s]+\d{4,8}\b"
        ),
    ),
]

PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
# Labeled Aadhaar with short fillers; unlabeled grouped 4-4-4 is fail-closed.
AADHAAR_LABELED_RE = re.compile(
    r"(?i)(?:aadhaar|uidai)(?:[\s.:-]*(?:number|no\.?|is|num|id|#)){0,3}[\s.:-]*"
    r"(?<!\d)(\d{4}[\s-]?\d{4}[\s-]?\d{4}|\d{12})(?!\d)"
)
AADHAAR_GROUPED_RE = re.compile(r"(?<!\d)\d{4}[\s-]\d{4}[\s-]\d{4}(?!\d)")
CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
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
_ASSIGN_KEY = (
    r"password|passwd|pwd|secret_key|api[_-]?key|auth[_-]?token|secret"
)
_ASSIGN_QUOT = r'(?:\\"|\\\'|"|\')'
ASSIGNED_SECRET_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    + _ASSIGN_QUOT
    + r"?"
    + r"(?:[A-Za-z0-9_]{0,80}(?:api[_-]?key|auth[_-]?token|secret_key|secret|password|passwd))"
    + _ASSIGN_QUOT
    + r"?"
    r"\s*[:=]\s*"
    + _ASSIGN_QUOT
    + r"?([A-Za-z0-9/+=_\-.]{24,})"
    + _ASSIGN_QUOT
    + r"?"
)
AWS_SECRET_ASSIGN_RE = re.compile(
    r"(?i)(?:aws_secret_access_key|secret_access_key)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})"
)
# Any number of name segments (MYSQL_ROOT_PASSWORD, PGPASSWORD, client_secret).
# Optional JSON/escaped quotes around the key and around the value.
PASSWORD_ASSIGN_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(?P<lq>" + _ASSIGN_QUOT + r")?"
    r"(?P<fullkey>[A-Za-z0-9_]{0,80}(?:" + _ASSIGN_KEY + r"))"
    r"(?P<rq>" + _ASSIGN_QUOT + r")?"
    r"(?:"
    r"[ \t]*[:=][ \t]*(?:\n[ \t]*)?(?P<vq>" + _ASSIGN_QUOT + r")(?P<qval>(?:\\.|[^\n])*?)(?P=vq)"
    r"|[ \t]*[:=][ \t]*(?P<uval>[^\s,;]+)"
    r")"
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
ENV_ACCESS_RE = re.compile(
    r"(?ix)^(?:"
    r"os\.environ(?:\[|\.get\()|"
    r"os\.getenv\(|"
    r"process\.env\.|"
    r"req\.body\.|"
    r"config\.[A-Za-z_]"
    r")"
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
    """Load privacy.deny_patterns_extra from an instance context.yaml once."""
    if root is None:
        return []
    path = Path(root) / "context.yaml"
    if not path.is_file():
        return []
    try:
        import yaml

        cfg = yaml.safe_load(decode_bytes(path.read_bytes())) or {}
        patterns: list[re.Pattern[str]] = []
        for pat in (cfg.get("privacy") or {}).get("deny_patterns_extra") or []:
            try:
                patterns.append(re.compile(str(pat)))
            except re.error:
                continue
        return patterns
    except Exception:
        return []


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
    if end < len(text) and text[end] == ":" and end + 1 < len(text) and not text[end + 1].isdigit():
        return True
    return False


def _is_placeholder_secret(value: str) -> bool:
    v = value.strip().strip("'\"")
    if not v:
        return True
    if v.startswith("<") and v.endswith(">"):
        return True
    if v.startswith("${") and v.endswith("}"):
        return True
    if set(v) <= {"*", "•", "x", "X"}:
        return True
    return False


def _is_skipped_password_value(value: str, *, fullkey: str) -> bool:
    v = value.strip().strip("'\"")
    if _is_placeholder_secret(v):
        return True
    if v.lower() in YAML_JSON_LITERALS or v in {"[]", "{}", "~"}:
        return True
    if VAR_REF_RE.fullmatch(v):
        return True
    if fullkey == "PWD":
        return True
    if ENV_ACCESS_RE.match(v):
        return True
    if TYPE_ANNOTATION_RE.fullmatch(v):
        return True
    if v.lower() in SCHEMA_WORDS:
        return True
    return False


def _inside_uuid_or_hex_run(text: str, start: int, end: int) -> bool:
    for match in UUID_RE.finditer(text):
        if match.start() <= start and end <= match.end():
            return True
    for match in HEX_RUN_RE.finditer(text):
        if match.start() <= start and end <= match.end() and re.search(r"[A-Fa-f]", match.group(0)):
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


def sensitive_spans(
    text: str, extra: list[re.Pattern[str]] | None = None
) -> list[tuple[int, int, str]]:
    """One rule set for tree scan, redact(), and scan_proposal_text()."""
    spans: list[tuple[int, int, str]] = []
    for rule, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            spans.append((match.start(), match.end(), rule))
    for match in PAN_RE.finditer(text):
        if match.group(0)[:4] in PAN_ALLOW:
            continue
        spans.append((match.start(), match.end(), "pan"))
    for pattern in (AADHAAR_LABELED_RE, AADHAAR_GROUPED_RE):
        for match in pattern.finditer(text):
            if _inside_uuid_or_hex_run(text, match.start(), match.end()):
                continue
            spans.append((match.start(), match.end(), "aadhaar"))
    for match in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and luhn_ok(digits):
            spans.append((match.start(), match.end(), "card"))
    for match in AWS_SECRET_ASSIGN_RE.finditer(text):
        spans.append((match.start(), match.end(), "aws_secret_access_key"))
    for match in ASSIGNED_SECRET_RE.finditer(text):
        token = match.group(1)
        if _is_placeholder_secret(token):
            continue
        if _shannon(token) >= 4.0 and len(token) >= 24:
            spans.append((match.start(), match.end(), "high_entropy_secret"))
    for match in PASSWORD_ASSIGN_RE.finditer(text):
        token = match.group("qval")
        if token is None:
            token = match.group("uval") or ""
        fullkey = match.group("fullkey")
        if _is_skipped_password_value(token, fullkey=fullkey):
            continue
        spans.append((match.start(), match.end(), "password_assignment"))
    for match in URL_USERINFO_RE.finditer(text):
        spans.append((match.start("pass"), match.end("pass"), "url_userinfo"))
    for match in EMAIL_RE.finditer(text):
        email = match.group(0)
        if _is_skipped_email(email, text, match.end()):
            continue
        spans.append((match.start(), match.end(), "email"))
    for match in PHONE_RE.finditer(text):
        if _inside_uuid_or_hex_run(text, match.start(), match.end()):
            continue
        spans.append((match.start(), match.end(), "phone"))
    for pattern in extra or []:
        for match in pattern.finditer(text):
            spans.append((match.start(), match.end(), "extra_denylist"))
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
