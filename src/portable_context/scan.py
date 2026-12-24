"""Regex + entropy + denylist privacy scanner. No LLM calls."""

from __future__ import annotations

import bisect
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
# JSON-escaped \n / \r / \t is two chars (`\` + letter); `\b` does not fire after `n`.
_B = r"(?:(?<=\\[nrt])|\b)"
_BA = r"(?:(?<=\\[nrt])|(?<![A-Za-z0-9]))"
_ASSIGN_QUOT = r'(?:\\"|\\\'|"|\')'
_NAME_SEGS = r"(?:[A-Za-z0-9]+[_-]){0,6}[A-Za-z0-9]{0,16}"
# Longer forms first so `is:` wins over `is` / `:`.
_ASSIGN_SEP_CORE = (
    r"is:|: is|=>|:=|==|[:=]|[ \t]-[ \t]|(?<![A-Za-z])is(?![A-Za-z])"
)
# Unicode spaces except CR/LF (same idea as str.isspace on one physical line).
_HSPACE = r"[^\S\r\n]"
# At most two newlines (real or JSON-escaped) around a separator.
_SEP_GAP = (
    r"(?:" + _HSPACE + r"{0,8}(?:\r\n|\n|\r|\\n)" + _HSPACE + r"{0,8}){0,2}"
    + _HSPACE
    + r"{0,10}"
)
_ASSIGN_KEY = (
    r"password|passwd|pwd|"
    r"(?<=[_-])pass(?![A-Za-z])|"
    r"secret[ _-]?key|api[ _-]?key|access[ _-]?key|"
    r"auth[ _-]?token|access[ _-]?token|refresh[ _-]?token|api[ _-]?token|"
    r"(?<=[_-])token(?![sA-Za-z])|"
    r"secret"
)
_BANK_KEY = (
    r"bank[ _-]?account(?:[ _-]?(?:number|no\.?|#))?"
    r"|savings[ _-]?account"
    r"|acct(?:ount)?(?:[ _-]?(?:number|no\.?|#))?"
    r"|acc(?![a-z])(?:[ _-]?(?:number|no\.?|#))?"
    r"|a\s*/\s*c(?:[ _-]?(?:number|no\.?|#))?"
    r"|account[ _-]?(?:number|no\.?|#)"
    r"|accountNumber"
)
_OTP_KEY = (
    r"(?:(?:your|my)\s+){0,1}(?:one[ -]?time (?:password|passcode|code)|"
    r"onetime (?:password|passcode|code)|otp(?:[ _-]?code)?|login_otp|"
    r"verification[ _-]?code|verificationCode|"
    r"verify(?:ification)?[ _-]?code)"
)
_AADHAAR_KEY = r"aadha?ar(?:[ _-]?number)?|aadhaarNumber|uidai"
_PAN_KEY = r"pan(?:[ _-]?(?:number|no|card))?"
_AUTH_KEY = r"authorization"
_REDACTED_PLACEHOLDER_RE = re.compile(
    r"^\[REDACTED:[a-z0-9_]+(?::[a-z0-9_]+)*\]$"
)
_REDACTED_ANYWHERE_RE = re.compile(
    r"\[REDACTED:[a-z0-9_]+(?::[a-z0-9_]+)*\]"
)
_REDACT_FIXPOINT_CAP = 4
_YAML_NODE_PROP_RE = re.compile(
    r"[&*][A-Za-z0-9_-]+|!!?[A-Za-z0-9_-]+|!<[^>\s]+>"
)
_ENV_LINE_LEAD = re.compile(r"^[ \t]*(?:export[ \t]+)?$")
# Stop header tokens at JSON \" \n \r \t; consume \/ and \uXXXX.
_AUTH_TOK = r"(?:\\/|\\u[0-9A-Fa-f]{4}|[^\"'\s\\]){8,}"


def _labeled_prefix(key_alt: str, extra_sep: str = "") -> str:
    """Shared labeled-value key/separator used by every label rule.

    Optional (escaped) quotes around the key, ``*``/``_``/backtick emphasis,
    optional ``]`` after a subscript key (``headers["Authorization"] =``),
    pipe table cells (line-start ``| key | value |`` only),
    ``_``/``-``/space/camelCase joins via *key_alt*, separators ``:`` ``=``
    ``:=`` ``==`` ``=>`` `` - `` ``is``, then optional markup before the value.
    """
    seps = _ASSIGN_SEP_CORE + extra_sep
    return "".join(
        [
            r"(?:(?P<table>(?:^|(?<=\n))[ \t]*\|[ \t]*)|",
            _BA,
            r")",
            r"(?:",
            _ASSIGN_QUOT,
            r")?",
            _MK,
            r"(?P<fullkey>",
            _NAME_SEGS,
            r"(?:",
            key_alt,
            r"))",
            _MK,
            r"(?:",
            _ASSIGN_QUOT,
            r")?",
            r"\]?",
            r"(?(table)[ \t]*\|[ \t]*|",
            _SEP_GAP,
            r"(?P<sep>",
            seps,
            r")",
            _MK,
            _SEP_GAP,
            r")",
            _MK,
            _HSPACE,
            r"{0,10}",
        ]
    )


# Secret-shaped patterns. Prefixes in prose without a long token must not trip CI.
SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("openai_api_key", re.compile(_B + r"sk-(?!ant-)(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b")),
    ("anthropic_api_key", re.compile(_B + r"sk-ant-[A-Za-z0-9\-_]{20,}\b")),
    ("github_pat", re.compile(_B + r"ghp_[A-Za-z0-9]{36}\b")),
    ("github_token", re.compile(_B + r"gh[ours]_[A-Za-z0-9]{36}\b")),
    ("github_fine_grained_pat", re.compile(_B + r"github_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(_B + r"A(?:KIA|SIA)[0-9A-Z]{16}\b")),
    ("stripe_api_key", re.compile(_B + r"(?:sk|rk)_live_[A-Za-z0-9]{20,}\b")),
    ("gitlab_pat", re.compile(_B + r"glpat-[A-Za-z0-9_-]{20,}\b")),
    ("npm_token", re.compile(_B + r"npm_[A-Za-z0-9]{20,}\b")),
    ("google_oauth_token", re.compile(_B + r"ya29\.[A-Za-z0-9_-]{20,}\b")),
    ("slack_token", re.compile(_B + r"xox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(_B + r"AIza[0-9A-Za-z_-]{35}\b")),
    ("groq_api_key", re.compile(_B + r"gsk_[A-Za-z0-9]{20,}\b")),
    ("huggingface_token", re.compile(_B + r"hf_[A-Za-z0-9]{20,}\b")),
    ("xai_api_key", re.compile(_B + r"xai-[A-Za-z0-9]{20,}\b")),
    ("jwt", re.compile(_B + r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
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
            r"(?i)"
            + _labeled_prefix(_OTP_KEY, extra_sep=r"|[ \t]+|[*_`]{1,6}")
            + r"(?:(?:[A-Za-z][A-Za-z'-]{0,24})[\s:=]{1,10}){0,5}"
            + _MK
            + r"(?:"
            + _ASSIGN_QUOT
            + r")?"
            + r"\d{4,8}(?!\d)"
            + _MK
        ),
    ),
    (
        "otp_phrase",
        re.compile(
            "".join(
                [
                    r"(?i)",
                    _BA,
                    r"(?<!\d)\d{4,8}(?!\d)",
                    r"(?:\s+\S+){0,4}?",
                    r"\s+",
                    r"(?:(?:is|as)\s+(?:your|the)\s+)?",
                    r"(?:one[ -]?time (?:password|passcode|code)|",
                    r"onetime (?:password|passcode|code)|otp|",
                    r"verification code|verify(?:ification)? code)",
                    r"\b",
                ]
            )
        ),
    ),
]

PAN_RE = re.compile(_B + r"[A-Za-z]{5}[0-9]{4}[A-Za-z]\b")
PAN_LABELED_RE = re.compile(
    r"(?i)"
    + _labeled_prefix(_PAN_KEY, extra_sep=r"|[ \t]+|-")
    + r"(?:"
    + _ASSIGN_QUOT
    + r")?"
    + r"([A-Za-z]{5}[0-9]{4}[A-Za-z])\b"
)
# Labeled Aadhaar with short fillers; unlabeled grouped 4-4-4 is fail-closed.
AADHAAR_LABELED_RE = re.compile(
    r"(?i)"
    + _labeled_prefix(_AADHAAR_KEY, extra_sep=r"|[ \t]+|-")
    + r"(?:(?:number|no\.?|is|num|id|#|card)[\s.:-]{0,10}){0,3}"
    + r"(?:"
    + _ASSIGN_QUOT
    + r")?"
    + r"(?<!\d)(\d{4}[\s-]?\d{4}[\s-]?\d{4}|\d{12})(?!\d)"
)
AADHAAR_GROUPED_RE = re.compile(r"(?<!\d)\d{4}[\s-]\d{4}[\s-]\d{4}(?!\d)")
EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.)+[A-Za-z]{2,63}\b"
)
ASSET_AT_RE = re.compile(r"(?i)@\d+x\.(?:png|jpe?g|webp|svg|gif)$")
# Digit lookarounds only; UUID / hex-run skip is applied after match.
# Area-code parens may omit the separator: (415)555-NNNN; dots: 415.555.NNNN.
PHONE_RE = re.compile(
    r"(?:"
    r"(?:(?<!\d)\+?[1-9]\d{0,2}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?\d{3}[-.\s]\d{4})(?!\d)"
    r"|(?<!\d)(?:\+?1[-.\s]?)?[2-9]\d{2}[2-9]\d{6}(?!\d)"
    r"|(?<!\d)\(?\+91\)?[\s.-]*\(?[6-9]\d{4}\)?[\s.-]*\d{5}(?!\d)"
    r"|(?<!\d)\+91[\s-]?[6-9]\d{9}(?!\d)"
    r"|(?<!\d)91[\s-]?[6-9]\d{4}[\s-]?\d{5}(?!\d)"
    r"|(?<!\d)(?:\+91[\s.-]*)?[6-9]\d{2}[\s.-]\d{3}[\s.-]\d{4}(?!\d)"
    r"|(?<!\d)\+[1-9]\d{0,2}[-.\s]*\(?0?\)?[-.\s]*\d{1,4}(?:[-.\s]+\d{2,4}){2,4}(?!\d)"
    r"|(?<!\d)\+[1-9]\d{0,2}(?:[-.\s]+\d{2,12}){2,4}(?!\d)"
    r"|(?<!\d)\+[1-9]\d{6,14}(?!\d)"
    r"|(?<!\d)0?[6-9]\d{4}[\s-]\d{5}(?!\d)"
    r"|(?<!\d)0?[6-9]\d{9}(?!\d)"
    r")"
)
# Commas allowed only inside a single (...) so getenv/get second args stay in the value.
_UVAL = r"(?:[^\s,;()]+(?:\([^)]*\))?)+"
ASSIGNED_SECRET_RE = re.compile(
    r"(?i)"
    + _labeled_prefix(_ASSIGN_KEY)
    + r"(?:"
    + _ASSIGN_QUOT
    + r")?(?P<secret>[A-Za-z0-9/+=_\-.]{24,})"
    + r"(?:"
    + _ASSIGN_QUOT
    + r")?"
)
AWS_SECRET_ASSIGN_RE = re.compile(
    r"(?i)"
    + _labeled_prefix(r"aws_secret_access_key|secret_access_key")
    + r"(?:"
    + _ASSIGN_QUOT
    + r")?([A-Za-z0-9/+=]{40})"
)
PASSWORD_ASSIGN_RE = re.compile(
    r"(?i)"
    + _labeled_prefix(_ASSIGN_KEY)
    + r"(?:"
    + r"(?:\n[ \t]{0,10})?(?P<vq>"
    + _ASSIGN_QUOT
    + r")(?P<qval>(?:\\.|[^\n\\])*?)(?P=vq)"
    + r"|"
    + _MK
    + _HSPACE
    + r"{0,10}(?P<uval>"
    + r"(?:"
    + _UVAL
    + r"|[,;()]+)"
    + r")"
    + _MK
    + r")"
)
# Empty key line for next-line / block-scalar / sequence values. Line-start only.
PASSWORD_KEY_LINE_RE = re.compile(
    "".join(
        [
            r"(?im)(?:^|(?<=[\s{,;]))(?P<indent>[ \t]{0,16})(?:-[ \t]{0,16})?",
            r"(?:",
            _ASSIGN_QUOT,
            r")?",
            _MK,
            r"(?P<fullkey>",
            _NAME_SEGS,
            r"(?:",
            _ASSIGN_KEY,
            r"))",
            _MK,
            r"(?:",
            _ASSIGN_QUOT,
            r")?",
            r"(?:",
            r"[ \t]{0,10}(?::=|:)[ \t]{0,10}"
            r"(?:(?:[&*][A-Za-z0-9_-]+|!!?[A-Za-z0-9_-]+|!<[^>\s]+>)[ \t]+)*"
            r"(?P<block>[|>](?:[1-9][0-9]?[-+]?|[-+][1-9]?[0-9]?|[-+])?)?",
            r"|[ \t]{0,10}(?P<eq>==|=)[ \t]{0,10}",
            r")",
            r"[ \t]{0,10}(?P<tail>\S.*?)?",
            r"(?:\\[ \t]*)?\r?$",
        ]
    )
)
# No ^: match(text, pos, endpos) already anchors at pos. Slicing the rest of a
# 200 KB line here would be quadratic.
_ASSIGN_TAIL_RE = re.compile(
    r"(?:\"[A-Za-z0-9_.-]+\"|'[A-Za-z0-9_.-]+'|[A-Za-z_][A-Za-z0-9_]*)\s*[:=]"
)
_MAPPING_CHILD_RE = re.compile(r"[A-Za-z_][\w-]*[ \t]*:")
_BLOCK_INDICATOR_RE = re.compile(
    r"^[|>](?:[1-9][0-9]?[-+]?|[-+][1-9]?[0-9]?|[-+])?$"
)
URL_USERINFO_RE = re.compile(
    r"(?i)\b[a-z][a-z0-9+.-]*://[^:@/\s'\"]*:(?P<pass>[^@/\s'\"]+)@"
)
AUTH_HEADER_RE = re.compile(
    r"(?i)"
    + _labeled_prefix(_AUTH_KEY)
    + r"(?:"
    + _ASSIGN_QUOT
    + r")?"
    + r"(?:bearer|basic)[ \t]+"
    + r"(?P<tok>"
    + _AUTH_TOK
    + r")"
    + r"(?:"
    + _ASSIGN_QUOT
    + r")?"
)
# Isolated Bearer/Basic values (JSON field after key split): "Bearer <t>".
AUTH_BEARER_VALUE_RE = re.compile(
    r"(?i)(?:^|(?<=[\s,;:\"']))(?:bearer|basic)[ \t]+"
    r"(?P<tok>(?="
    + _AUTH_TOK
    + r")(?:\\/|\\u[0-9A-Fa-f]{4}|[A-Za-z0-9._+\-/=])*"
    r"(?:[0-9_/=-]|\\/|\\u[0-9A-Fa-f]{4})"
    r"(?:\\/|\\u[0-9A-Fa-f]{4}|[A-Za-z0-9._+\-/=])*)"
)
PASSWORD_FLAG_RE = re.compile(
    r"(?i)--(?:password|passwd|pwd)(?:"
    + _HSPACE
    + r"+|=)(?P<uval>"
    + _UVAL
    + r")"
)
BANK_ACCOUNT_RE = re.compile(
    r"(?i)"
    + _labeled_prefix(_BANK_KEY, extra_sep=r"|#|no\.|[ \t]+|")
    + r"(?:"
    + _ASSIGN_QUOT
    + r")?"
    + r"#?(?<!\d)(?P<acct>\d{8,18})(?!\d)"
)
_CARD_GAP_RE = re.compile(r"[ -]+")
# ISO-shaped dates so card Luhn runs skip YYYY-MM-DD / DD/MM/YYYY groups.
_DATE_SHAPED_RE = re.compile(
    r"(?<!\d)(?:"
    r"(?:19|20)\d{2}[-/](?:0[1-9]|1[0-2])[-/](?:0[1-9]|[12]\d|3[01])"
    r"|(?:0[1-9]|[12]\d|3[01])[-/](?:0[1-9]|1[0-2])[-/](?:19|20)\d{2}"
    r")(?!\d)"
)
_PY_CTRL_LINE = re.compile(r"(?im)^[ \t]*(?:if|elif|else|while|for|return|assert)\b")
_SECOND_STRING_ARG = re.compile(r"""[(\[][^)\],]*,\s*["'][^"']+["']""")
_PWD_PATH_VAR = re.compile(r"^[/~$.]")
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
_BARE_PLACEHOLDER_ISH = frozenset({"n/a", "tbd", "unknown", "?"})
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

DENYLIST_SKIP_DIRS = {"scanners", ".git"}
DENYLIST_SKIP_NAMES = {
    "public-denylist.txt",
    "public-denylist.local.txt",
}

EXAMPLE_EMAIL_DOMAINS = frozenset({"example.com", "example.net", "example.org"})

BLOCKED_BINARY_SUFFIXES = {
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".tgz",
    ".rar",
    ".7z",
    ".bz2",
    ".xz",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".bmp",
    ".tif",
    ".tiff",
    ".heic",
    ".heif",
    ".sqlite",
    ".db",
    ".pages",
    ".numbers",
    ".key",
    ".docm",
    ".xlsm",
    ".pptm",
    ".doc",
    ".docx",
    ".xls",
    ".xlsx",
    ".ppt",
    ".pptx",
    ".odt",
    ".ods",
    ".odp",
}
BINARY_ALLOW_NAMES = {"binary-allow.txt", "binary-allow.local.txt"}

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
        extra = []
    if not isinstance(extra, list):
        raise ValueError(f"{path}: privacy.deny_patterns_extra must be a list of regex strings")
    from portable_context.config import ConfigError, validate_raw_config

    try:
        validate_raw_config(cfg, origin=str(path))
    except ConfigError as exc:
        raise ValueError(str(exc)) from exc
    scan_extra = (cfg.get("scan") or {}).get("extra_patterns") if isinstance(cfg.get("scan"), dict) else None
    if scan_extra is None:
        scan_extra = []
    if not isinstance(scan_extra, list):
        raise ValueError(f"{path}: scan.extra_patterns must be a list of regex strings")
    combined = list(extra) + list(scan_extra)
    patterns: list[re.Pattern[str]] = []
    for i, pat in enumerate(combined):
        try:
            patterns.append(re.compile(str(pat)))
        except re.error as exc:
            raise ValueError(
                f"{path}: extra scan pattern [{i}] is not a valid regex "
                f"({pat!r}): {exc}. Single-quote YAML strings that contain backslashes "
                r"(for example: deny_patterns_extra: ['\bleak\b'])."
            ) from exc
    return patterns


def _should_skip_dir(name: str) -> bool:
    return name in SKIP_DIR_NAMES or name.endswith(".egg-info")


def try_decode_text(data: bytes) -> str | None:
    """Decode as UTF-8 / UTF-16 / UTF-32. None if the bytes are not text.

    Used by the instance scanner and import so ``.env`` / ``.bak`` cannot hide
    behind an unknown suffix, and undecodable blobs are refused unless
    allowlisted. Never falls back to latin-1.
    """
    if not data:
        return ""
    wide = _guess_wide_encoding(data)
    if wide:
        try:
            return data.decode(wide)
        except UnicodeDecodeError:
            return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def iter_text_files(root: Path) -> list[Path]:
    """Every non-binary, UTF-8/16-decodable file. Never skips ``.pctxignore``."""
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
        if _is_blocked_binary(path):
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
        i = end + 1
        if i < len(text) and text[i] not in " \t\r\n":
            j = i
            while j < len(text) and text[j] not in " \t\r\n":
                j += 1
            path = text[i:j]
            if path.startswith("~") or path.startswith("/") or "/" in path:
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
    # A glued ``:`` / ``=`` in front of a placeholder or [REDACTED:…] must
    # not look like a leftover (``:[REDACTED:password_assignment]``).
    inner = inner.lstrip(":=")
    # Entire value only — never a substring test. A lone trailing `|` or `.`
    # after a full placeholder is still the placeholder; `(rotated)` is not.
    candidate = inner
    if candidate.endswith("|") or candidate.endswith("."):
        candidate = candidate.rstrip("|.").strip()
    if _REDACTED_PLACEHOLDER_RE.fullmatch(candidate) is not None:
        return True
    if inner.startswith("<") and inner.endswith(">"):
        return True
    # ``${IDENT}`` / ``$IDENT`` / ``$(cmd)`` only — not ``${PW}]secret}``.
    if VAR_REF_RE.fullmatch(inner) is not None:
        return True
    if set(inner) <= {"*", "•", "x", "X"}:
        return True
    return False


def _is_pure_env_lookup(inner: str) -> bool:
    if not ENV_ACCESS_RE.fullmatch(inner):
        return False
    if _SECOND_STRING_ARG.search(inner):
        return False
    return True


def _password_skip_kind(
    value: str, *, fullkey: str, quoted: bool = False, sep: str = ":"
) -> str | None:
    inner = _strip_markup(value.strip().strip("'\""))
    core = inner.rstrip(" \t|;.")
    if _is_placeholder_secret(value):
        return "placeholder"
    if inner[:1] in ",;()":
        return "placeholder"
    if _is_bare_placeholder_ish(value) or inner.lower() in _BARE_PLACEHOLDER_ISH:
        return "placeholder"
    if (
        inner.lower() in YAML_JSON_LITERALS
        or core.lower() in YAML_JSON_LITERALS
        or inner in {"[]", "{}", "~"}
    ):
        return "literal"
    if VAR_REF_RE.fullmatch(inner):
        return "var"
    if fullkey == ("PWD"):
        if sep == "=" and bool(_PWD_PATH_VAR.match(inner)):
            return "pwd_path"
    if not quoted and _is_pure_env_lookup(inner):
        return "env"
    if TYPE_ANNOTATION_RE.fullmatch(inner) or TYPE_ANNOTATION_RE.fullmatch(core):
        return "type"
    if inner.lower() in SCHEMA_WORDS or core.lower() in SCHEMA_WORDS:
        return "schema"
    if _BLOCK_INDICATOR_RE.fullmatch(inner):
        return "block"
    return None


def _is_skipped_password_value(
    value: str, *, fullkey: str, quoted: bool = False, sep: str = ":"
) -> bool:
    return _password_skip_kind(value, fullkey=fullkey, quoted=quoted, sep=sep) is not None


_TOKEN_STOP = ",;()'\"|#}"
_BETWEEN_TOKENS = ",;()'\"|#)}]."


def _skip_ws(text: str, idx: int, end: int) -> int:
    """Skip Unicode whitespace (``str.isspace``), not only ASCII space/tab."""
    while idx < end and text[idx].isspace():
        idx += 1
    return idx


def _phys_line_end(text: str, pos: int) -> int:
    nl = text.find("\n", pos)
    end = len(text) if nl == -1 else nl
    if end > 0 and text[end - 1] == "\r":
        end -= 1
    return end


def _is_token_stop(ch: str) -> bool:
    """Quotes and ``}`` are boundaries. ``]`` is not: it would split REDACTED."""
    return ch.isspace() or ch in _TOKEN_STOP


def _strip_leftover_token(raw: str) -> str:
    """Strip quotes, closers, punctuation, and ``$`` / ``{}`` wrappers."""
    s = raw.strip().strip("'\"").strip(")}].").strip("'\"")
    if s.startswith("${") and s.endswith("}"):
        s = s[2:-1]
    elif s.startswith("${"):
        s = s[2:]
    elif s.startswith("$(") and s.endswith(")"):
        s = s[2:-1]
    elif s.startswith("$("):
        s = s[2:]
    elif s.startswith("$"):
        s = s[1:]
    return s.strip("{}")


def _alnum_core(token: str) -> str:
    """Strip leading and trailing non-alphanumeric characters."""
    i = 0
    j = len(token)
    while i < j and not token[i].isalnum():
        i += 1
    while j > i and not token[j - 1].isalnum():
        j -= 1
    return token[i:j]


def _lstrip_json_ws_escapes(s: str) -> str:
    """Strip leading literal ``\\n`` / ``\\r`` / ``\\t`` (backslash + letter)."""
    i = 0
    n = len(s)
    while i + 1 < n and s[i] == "\\" and s[i + 1] in "nrt":
        i += 2
    return s[i:]


def _is_yaml_node_props_only(tail: str) -> bool:
    """True when tail is only YAML anchors, aliases, and/or tags."""
    parts = tail.split()
    return bool(parts) and all(_YAML_NODE_PROP_RE.fullmatch(p) for p in parts)


def _strip_leading_yaml_props(tail: str) -> str:
    parts = tail.split()
    i = 0
    while i < len(parts) and _YAML_NODE_PROP_RE.fullmatch(parts[i]):
        i += 1
    return " ".join(parts[i:])


def _tail_opens_body(tail: str, *, fullkey: str, quoted: bool) -> bool:
    """Open a multiline body for empty, placeholder, skip, or prop-prefixed tails."""
    if not tail:
        return True
    if _is_yaml_node_props_only(tail) or _is_body_placeholder_or_fence(tail):
        return True
    if _is_body_placeholder_or_fence(_body_line_core(tail)):
        return True
    if _password_skip_kind(tail, fullkey=fullkey, quoted=quoted) is not None:
        return True
    rest = _strip_leading_yaml_props(tail)
    if rest != tail:
        return _tail_opens_body(rest, fullkey=fullkey, quoted=quoted)
    first = re.split(r"[ \t]+|\\[nrt]", tail, maxsplit=1)[0]
    if first and first != tail:
        return _tail_opens_body(first, fullkey=fullkey, quoted=quoted)
    return False


def _digit_run_is_cred(token: str) -> bool:
    """True for a 6–8 digit run bounded by non-alphanumerics.

    4-digit years (``19xx`` / ``20xx``) and 4-digit ports stay clean.
    """
    n = len(token)
    i = 0
    while i < n:
        if not token[i].isdigit():
            i += 1
            continue
        k = i + 1
        while k < n and token[k].isdigit():
            k += 1
        run = k - i
        if 6 <= run <= 8:
            left_ok = i == 0 or not token[i - 1].isalnum()
            right_ok = k == n or not token[k].isalnum()
            if left_ok and right_ok:
                return True
        i = k
    return False


def _shape_might_be_cred(inner: str) -> bool:
    """Digit / mixed-case / letter+digit shape. Empty is not credential-like."""
    if not inner:
        return False
    n = len(inner)
    if inner.isdigit():
        return 6 <= n <= 8
    has_digit = False
    has_letter = False
    has_upper = False
    has_lower = False
    for ch in inner:
        if ch.isdigit():
            has_digit = True
        elif ch.isalpha():
            has_letter = True
            if ch.isupper():
                has_upper = True
            else:
                has_lower = True
        if has_digit and has_letter and n >= 7:
            return True
        if n >= 10 and has_upper and has_lower:
            return True
    return False


def _token_might_be_credential_like(token: str) -> bool:
    """Cheap shape check: no placeholder/schema lookups."""
    inner = token.strip().strip("'\"")
    if inner and inner[0] in "*_`":
        inner = inner.strip("*_`")
    if not inner:
        return False
    if _shape_might_be_cred(inner) or _digit_run_is_cred(inner):
        return True
    core = _alnum_core(inner)
    if core != inner and (_shape_might_be_cred(core) or _digit_run_is_cred(core)):
        return True
    return False


_OPTION_VAL_SPLIT_RE = re.compile(r"[/:\-.]+")


def _dash_option_parts(token: str) -> tuple[str, str] | None:
    """Return ``(name, value)`` for ``--name`` / ``-name=value`` / ``@name=value``.

    ``-9876543`` is a glued leftover, not a CLI option. ``@file.json`` without
    ``=`` is a curl file ref (empty name, path value).
    """
    s = token.strip().strip("'\"")
    if s.startswith("-"):
        body = s.lstrip("-")
        if not body or body[0].isdigit():
            return None
        if "=" in body:
            name, _, val = body.partition("=")
            return name, val
        return body, ""
    if s.startswith("@"):
        rest = s[1:]
        if not rest:
            return None
        if "=" in rest:
            name, _, val = rest.partition("=")
            if name and name[0].isalpha():
                return name, val
            return None
        if rest[0].isalpha():
            return "", rest
    return None


def _option_value_segments(val: str) -> list[str]:
    stripped = _strip_leftover_token(val)
    if stripped.startswith("@"):
        stripped = stripped[1:]
    if not stripped:
        return []
    if _OPTION_VAL_SPLIT_RE.search(stripped):
        return [part for part in _OPTION_VAL_SPLIT_RE.split(stripped) if part]
    return [stripped]


def _option_value_is_leftover_cred(val: str) -> bool:
    """CLI option values: paths, tags, timestamps, and ``out1.txt`` stay clean.

    Split on ``/ : - .`` and flag if any segment is credential-like, so
    ``Zq7mKp2xQ9`` in ``/tmp/Zq7mKp2xQ9.txt`` still flags.
    """
    return any(_word_is_credential_like(part) for part in _option_value_segments(val))


def _at_file_is_leftover_cred(path: str) -> bool:
    """Curl ``@file``: leftover if a path segment is mixed-case or 6–8 digits.

    Lowercase stems like ``payload1.json`` stay clean; ``@Zq7mKp2x.json`` flags.
    """
    for part in _option_value_segments(path):
        if part.isdigit() and 6 <= len(part) <= 8:
            return True
        if _word_is_credential_like(part) and re.search(r"[A-Z]", part) and re.search(
            r"[a-z]", part
        ):
            return True
    return False


def _cli_option_is_leftover_cred(name: str, val: str) -> bool:
    """Leftover if the option name or the value is credential-like."""
    if name and (
        _word_is_credential_like(name) or _option_value_is_leftover_cred(name)
    ):
        return True
    if val:
        if not name:
            return _at_file_is_leftover_cred(val)
        return _option_value_is_leftover_cred(val)
    return False


def _word_is_credential_like(token: str) -> bool:
    """Len >= 8 with a letter and a digit, len >= 10 mixed case, or 6–8 digits.

    Also true when that shape appears after stripping leading/trailing
    non-alphanumerics, or as a 6–8 digit run bounded by non-alphanumerics.
    ``[REDACTED:…]`` placeholders stay excluded, including with a glued ``:``.
    """
    if not _token_might_be_credential_like(token):
        return False
    inner = _strip_markup(token.strip().strip("'\"")).lstrip(":=")
    if not inner:
        return False
    redacted_inner = _lstrip_json_ws_escapes(inner)
    if (
        _is_placeholder_secret(token)
        or _is_placeholder_secret(inner)
        or inner.lower() in YAML_JSON_LITERALS
        or inner.lower() in SCHEMA_WORDS
        or inner in {"[]", "{}"}
        or _REDACTED_PLACEHOLDER_RE.fullmatch(inner.strip().rstrip(".,;")) is not None
        or _REDACTED_PLACEHOLDER_RE.fullmatch(redacted_inner.strip().rstrip(".,;"))
        is not None
        or _alnum_core(inner).upper().startswith("REDACTED:")
        or _alnum_core(redacted_inner).upper().startswith("REDACTED:")
    ):
        return False
    core = _alnum_core(inner)
    for cand in (inner, core):
        if not cand:
            continue
        if cand.isdigit() and 6 <= len(cand) <= 8:
            return True
        if len(cand) >= 7 and re.search(r"[A-Za-z]", cand) and re.search(r"\d", cand):
            return True
        if len(cand) >= 10 and re.search(r"[A-Z]", cand) and re.search(r"[a-z]", cand):
            return True
        if _digit_run_is_cred(cand):
            return True
    return False


def _is_bare_placeholder_ish(token: str) -> bool:
    """True for n/a, TBD, unknown, ? after markup/quotes and a trailing : or =."""
    inner = token.strip().strip("'\"")
    for _ in range(6):
        nxt = _strip_markup(inner).strip("*_`").rstrip(":=").strip()
        if nxt == inner:
            break
        inner = nxt
    return inner.lower() in _BARE_PLACEHOLDER_ISH


def _looks_like_continued_value(stripped: str) -> bool:
    """Backslash continuation: quoted line, one token, or a credential-like word."""
    if stripped[:1] in {"'", '"'}:
        return True
    parts = re.findall(r"[^\s,;()]+", stripped)
    if not parts:
        return False
    if len(parts) == 1:
        return True
    return any(_word_is_credential_like(part) for part in parts)


def _glued_run_is_leftover_cred(raw: str) -> bool:
    """5adff07 glued-run leftover: no marker stripping, including a leading ``\\t``.

    A leftover secret glued to ``[REDACTED:…]`` stays mixed-case so it is not
    dropped. A run that *starts* with a marker is *not* leftover here because
    the marker prefix fails the credential-like check; the peeled judgment
    still sees the suffix.
    """
    stripped_tok = raw.strip().strip("'\"").lstrip(":=").strip().rstrip(".,;")
    redacted_tok = _lstrip_json_ws_escapes(stripped_tok)
    if (
        not stripped_tok
        or _is_placeholder_secret(raw)
        or _is_placeholder_secret(stripped_tok)
        or _REDACTED_PLACEHOLDER_RE.fullmatch(raw.strip().rstrip(".,;"))
        or _REDACTED_PLACEHOLDER_RE.fullmatch(stripped_tok)
        or _REDACTED_PLACEHOLDER_RE.fullmatch(redacted_tok)
        or _alnum_core(redacted_tok).upper().startswith("REDACTED:")
    ):
        return False
    opt_parts = _dash_option_parts(raw)
    if opt_parts is not None:
        name, val = opt_parts
        return _cli_option_is_leftover_cred(name, val)
    stripped = _strip_leftover_token(raw)
    return bool(stripped and _word_is_credential_like(stripped))


def _run_has_leftover_cred(raw: str) -> bool:
    """True when a leftover token (glued or split) is credential-like.

    Union of two glued judgments (both can only add detections):
    5adff07 no-peel, and 48ce175 after stripping ``[REDACTED:…]`` markers.
    Pieces split on ``\\[nrt]`` are still unioned by ``_line_cred_starts``.
    """
    if _glued_run_is_leftover_cred(raw):
        return True
    peeled = _REDACTED_ANYWHERE_RE.sub("", raw)
    return peeled != raw and _glued_run_is_leftover_cred(peeled)


def _json_ws_pieces(raw: str, origin: int) -> list[tuple[int, str]]:
    """Split a glued leftover run on literal ``\\n`` / ``\\r`` / ``\\t``."""
    pieces: list[tuple[int, str]] = []
    k = 0
    i = 0
    n = len(raw)
    while i < n:
        if raw[i] == "\\" and i + 1 < n and raw[i + 1] in "nrt":
            if i > k:
                pieces.append((origin + k, raw[k:i]))
            i += 2
            k = i
            continue
        i += 1
    if k < n:
        pieces.append((origin + k, raw[k:]))
    return pieces


def _line_cred_starts(text: str, line_start: int, line_end: int) -> list[int]:
    """Starts of credential-like tokens on one physical line. One pass.

    Callers must cache by line-start offset in this piece, never ``id(line)``
    or ``len(line)``: those collide across files and miss secrets.

    Splitting on JSON ``\\n`` / ``\\r`` / ``\\t`` may only add detections: the
    glued run is judged without peeling *and* after peeling ``[REDACTED:…]``,
    then each piece, and the union is kept.
    """
    if line_end > line_start and text[line_end - 1] == "\r":
        line_end -= 1
    starts: list[int] = []
    pos = line_start
    while pos < line_end:
        pos = _skip_ws(text, pos, line_end)
        if pos >= line_end:
            break
        tail = _ASSIGN_TAIL_RE.match(text, pos, line_end)
        if tail is not None:
            key_part = tail.group(0).rstrip(" \t:=").strip().strip("'\"")
            if not _token_might_be_credential_like(key_part):
                pos = tail.end()
                continue
        ch = text[pos]
        if ch in _BETWEEN_TOKENS:
            pos += 1
            continue
        j = pos
        while j < line_end and not _is_token_stop(text[j]):
            j += 1
        if j == pos:
            pos += 1
            continue
        raw_tok = text[pos:j]
        if _run_has_leftover_cred(raw_tok):
            starts.append(pos)
        else:
            for pstart, piece in _json_ws_pieces(raw_tok, pos):
                if piece and _run_has_leftover_cred(piece):
                    starts.append(pstart)
        pos = j
    return starts


def _first_cred_after(starts: list[int], pos: int) -> int | None:
    i = bisect.bisect_left(starts, pos)
    if i < len(starts):
        return starts[i]
    return None


def _has_cred_after(starts: list[int], pos: int) -> bool:
    return _first_cred_after(starts, pos) is not None


_EXCERPT_CAP = 240


def _first_line_excerpt(
    text: str,
    start: int,
    end: int,
    rule: str,
    spans: list[tuple[int, int, str]] | None = None,
) -> str:
    """Excerpt from the first physical line; mask every span on that line."""
    line_start = text.rfind("\n", 0, start) + 1
    nl = text.find("\n", line_start)
    line_end = len(text) if nl == -1 else nl
    if line_end > line_start and text[line_end - 1] == "\r":
        line_end -= 1
    if start - line_start > _EXCERPT_CAP // 2:
        line_start = max(line_start, start - _EXCERPT_CAP // 2)
    clip_end = min(line_end, line_start + _EXCERPT_CAP)
    line = text[line_start:clip_end]
    masks: list[tuple[int, int, str]] = []
    for s, e, r in _spans_overlapping(spans or [], line_start, clip_end):
        rel_s = max(0, s - line_start)
        rel_e = min(len(line), e - line_start)
        if rel_s < rel_e:
            masks.append((rel_s, rel_e, r))
    rel_s = max(0, min(len(line), start - line_start))
    rel_e = max(rel_s, min(len(line), end - line_start))
    if rel_s < rel_e:
        masks.append((rel_s, rel_e, rule))
    if not masks:
        return line
    return _redact_join(line, _collapse_spans(masks))


def _spans_overlapping(
    spans: list[tuple[int, int, str]], lo: int, hi: int
) -> list[tuple[int, int, str]]:
    """Spans that overlap ``[lo, hi)``. *spans* must be sorted by start."""
    if not spans or lo >= hi:
        return []
    i = bisect.bisect_left(spans, (lo, -1, ""))
    while i > 0 and spans[i - 1][1] > lo:
        i -= 1
    out: list[tuple[int, int, str]] = []
    n = len(spans)
    while i < n and spans[i][0] < hi:
        start, end, rule = spans[i]
        if end > lo:
            out.append((start, end, rule))
        i += 1
    return out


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
    spans = sorted(spans, key=lambda s: (s[0], -s[1], s[2]))
    kept: list[tuple[int, int, str]] = []
    for start, end, rule in spans:
        if kept and start < kept[-1][1]:
            prev_s, prev_e, prev_r = kept[-1]
            if end > prev_e:
                kept[-1] = (prev_s, end, prev_r)
            continue
        kept.append((start, end, rule))
    return kept


def _trim_trailing_delims(value: str) -> str:
    """Drop trailing quotes/braces/brackets/commas that are not part of the value."""
    while value:
        if value[-1] in "\"',":
            value = value[:-1]
            continue
        if value.endswith("}") and "{" not in value:
            value = value[:-1]
            continue
        if value.endswith("]") and "[" not in value:
            value = value[:-1]
            continue
        if value.endswith(")") and "(" not in value:
            value = value[:-1]
            continue
        break
    return value


def _card_spans(piece: str) -> list[tuple[int, int]]:
    """Luhn-test 13–19 digit prefixes from every digit-group start.

    Date prefixes (`2026-12-23 4111…`) and expiry-before-PAN (`12/27 4111…`)
    still redact: `/` is not a card grouping, so the PAN is a new start.
    ISO-date-shaped groups (YYYY-MM-DD, DD/MM/YYYY) are not card digits.
    """
    found: list[tuple[int, int]] = []
    dates = [(m.start(), m.end()) for m in _DATE_SHAPED_RE.finditer(piece)]
    date_i = 0
    ndates = len(dates)

    def in_date(g: re.Match[str], from_i: int) -> bool:
        gs, ge = g.start(), g.end()
        j = from_i
        while j < ndates and dates[j][0] < ge:
            a, b = dates[j]
            if a <= gs and ge <= b:
                return True
            j += 1
        return False

    groups = list(re.finditer(r"\d+", piece))
    for i, start_g in enumerate(groups):
        while date_i < ndates and dates[date_i][1] <= start_g.start():
            date_i += 1
        if in_date(start_g, date_i):
            continue
        acc = 0
        parts: list[str] = []
        chosen_end: int | None = None
        prev_end = start_g.start()
        for j in range(i, len(groups)):
            group = groups[j]
            if j != i:
                if in_date(group, date_i):
                    break
                gap = piece[prev_end : group.start()]
                if not gap or _CARD_GAP_RE.fullmatch(gap) is None:
                    break
            parts.append(group.group(0))
            acc += len(group.group(0))
            prev_end = group.end()
            if acc > 19:
                break
            if 13 <= acc <= 19 and luhn_ok("".join(parts)):
                chosen_end = group.end()
        if chosen_end is not None:
            found.append((start_g.start(), chosen_end))
    return found


def _password_token(match: re.Match[str], text: str | None = None) -> tuple[str, bool, int]:
    """Return (token, quoted, match_end) with trailing delimiters excluded from the span."""
    end = match.end()
    if match.groupdict().get("qval") is not None:
        return match.group("qval") or "", True, end
    uval = match.groupdict().get("uval")
    if uval is not None:
        # .env-style KEY=value: take the value to whitespace so `abc;def` is kept.
        sep = match.groupdict().get("sep") or ""
        trimmed = _trim_trailing_delims(uval)
        fullkey = match.groupdict().get("fullkey") or ""
        if (
            text is not None
            and sep == "="
            and not _is_skipped_password_value(
                trimmed, fullkey=fullkey, quoted=False, sep=sep
            )
        ):
            line_start = text.rfind("\n", 0, match.start()) + 1
            lead = text[line_start : match.start()]
            if _ENV_LINE_LEAD.fullmatch(lead) is not None:
                start = match.start("uval")
                i = match.end("uval")
                n = len(text)
                while i < n and text[i] not in " \t\r\n":
                    i += 1
                uval = text[start:i]
                end = i
                trimmed = _trim_trailing_delims(uval)
        end -= len(uval) - len(trimmed) if uval is not None else 0
        return trimmed, False, end
    return "", False, end


def _key_column(line: str) -> int:
    """Column of the key, after an optional YAML ``- `` sequence marker."""
    i = 0
    n = len(line)
    while i < n and line[i] in " \t":
        i += 1
    if i < n and line[i] == "-" and (i + 1 == n or line[i + 1] in " \t"):
        i += 1
        while i < n and line[i] in " \t":
            i += 1
    return i


def _iter_phys_lines(text: str, start: int):
    pos = start
    n = len(text)
    while pos < n:
        nl = text.find("\n", pos)
        if nl == -1:
            yield pos, text[pos:], n
            return
        line = text[pos:nl]
        if line.endswith("\r"):
            line = line[:-1]
        yield pos, line, nl + 1
        pos = nl + 1


def _is_fence_mark(value: str) -> bool:
    """Fence opener/closer: the marker, optionally plus one plain info word."""
    s = value.strip().strip("'\"")
    parts = s.split()
    if not parts:
        return False
    mark = parts[0]
    if len(mark) < 3 or not set(mark) <= {"`", "~"}:
        return False
    if len(parts) == 1:
        return True
    if len(parts) != 2:
        return False
    word = parts[1]
    return bool(word.isascii() and word.isalpha() and not _word_is_credential_like(word))


def _is_seq_item_line(stripped: str) -> bool:
    return stripped == "-" or stripped.startswith("- ") or stripped.startswith("-\t")


def _body_line_core(stripped: str) -> str:
    """Seq dash is structure; placeholder checks use the item value."""
    if stripped == "-":
        return ""
    if stripped.startswith("- ") or stripped.startswith("-\t"):
        return stripped[1:].strip()
    return stripped


def _is_body_placeholder_or_fence(value: str) -> bool:
    """Bare/quoted placeholders and fence markers; not schema or leftover-shape."""
    if not value or _is_fence_mark(value):
        return True
    if _is_placeholder_secret(value) or _is_bare_placeholder_ish(value):
        return True
    inner = _strip_markup(value.strip().strip("'\""))
    if not inner:
        return True
    if inner.lower() in _BARE_PLACEHOLDER_ISH:
        return True
    core = inner.rstrip(" \t|;.")
    if (
        inner.lower() in YAML_JSON_LITERALS
        or core.lower() in YAML_JSON_LITERALS
        or inner in {"[]", "{}", "~"}
    ):
        return True
    return False


class _OpenBody:
    __slots__ = ("key_indent", "started", "first_live", "last_end", "continued")

    def __init__(self, key_indent: int, *, continued: bool = False) -> None:
        self.key_indent = key_indent
        self.started = False
        self.first_live: int | None = None
        self.last_end: int | None = None
        self.continued = continued


def _add_body_line(item: _OpenBody, ls: int, le: int, stripped: str) -> None:
    item.started = True
    item.last_end = le
    core = _body_line_core(stripped)
    if not _is_body_placeholder_or_fence(core):
        if item.first_live is None:
            item.first_live = ls


def _close_body(
    item: _OpenBody,
    stack: list[_OpenBody],
    spans: list[tuple[int, int, str]],
) -> None:
    if stack:
        parent = stack[-1]
        if item.last_end is not None:
            parent.last_end = (
                item.last_end
                if parent.last_end is None
                else max(parent.last_end, item.last_end)
            )
        if parent.first_live is None:
            parent.first_live = item.first_live
        if item.started:
            parent.started = True
    if (
        item.first_live is not None
        and item.last_end is not None
        and item.first_live < item.last_end
    ):
        spans.append((item.first_live, item.last_end, "password_assignment"))


def _password_multiline_spans(text: str) -> list[tuple[int, int, str]]:
    """One indent walk: body is more-indented lines (seq items at key indent too)."""
    recs: list[tuple[int, int, int, int, str]] = []
    for ls, line, nxt in _iter_phys_lines(text, 0):
        stripped = line.strip()
        indent = len(line) - len(line.lstrip(" \t")) if line else 0
        le = ls + len(line.rstrip("\r"))
        recs.append((ls, le, nxt, indent, stripped))

    stack: list[_OpenBody] = []
    spans: list[tuple[int, int, str]] = []
    for ls, le, nxt, indent, stripped in recs:
        while stack:
            top = stack[-1]
            if not stripped:
                if top.started:
                    top.last_end = nxt
                break
            is_hash = stripped.startswith("#")
            if indent > top.key_indent:
                _add_body_line(top, ls, le, stripped)
                break
            if is_hash or (
                not top.started and _is_fence_mark(_body_line_core(stripped))
            ):
                if top.started:
                    _add_body_line(top, ls, le, stripped)
                break
            if indent == top.key_indent and (
                _is_seq_item_line(stripped)
                or (
                    top.continued
                    and _looks_like_continued_value(stripped)
                )
            ):
                _add_body_line(top, ls, le, stripped)
                break
            _close_body(stack.pop(), stack, spans)
        m = PASSWORD_KEY_LINE_RE.search(stripped) if stripped else None
        if m is not None and _PY_CTRL_LINE.match(text[ls:le]) is None:
            tail = (m.group("tail") or "").strip()
            if tail.endswith("\\"):
                tail = tail[:-1].rstrip()
            quoted = bool(tail) and tail[0] in {"'", '"'} and tail[-1:] == tail[0]
            if m.group("block") is not None or _tail_opens_body(
                tail, fullkey=m.group("fullkey") or "", quoted=quoted
            ):
                stack.append(
                    _OpenBody(
                        _key_column(text[ls:le]),
                        continued=text[ls:le].rstrip().endswith("\\"),
                    )
                )
    while stack:
        _close_body(stack.pop(), stack, spans)
    return spans


def _collect_spans(
    piece: str,
    *,
    extra: list[re.Pattern[str]],
    uuid_hex: list[tuple[int, int]],
    origin: int,
    mode: str = "all",
    phys_cred_starts: list[int] | None = None,
    phys_off: int = 0,
    phys_line_end: int | None = None,
) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    run_single = mode in {"all", "single"}
    run_multi = mode in {"all", "multi"}

    def add(start: int, end: int, rule: str) -> None:
        spans.append((origin + start, origin + end, rule))

    # Keyed on line-start offset in this piece, never id(line) or len(line).
    cred_cache: dict[int, list[int]] = {}

    def first_cred_and_line_end(piece_idx: int) -> tuple[int | None, int]:
        """First leftover cred after *piece_idx* and piece-relative line_end.

        Windowed calls bisect the precomputed physical-line starts in place
        (``bisect_left`` on ``phys_cred_starts`` at ``pos + phys_off``).
        """
        if phys_line_end is not None:
            line_end = phys_line_end - phys_off
            if phys_cred_starts is None:
                return None, line_end
            found = _first_cred_after(phys_cred_starts, piece_idx + phys_off)
            if found is None:
                return None, line_end
            return found - phys_off, line_end
        ls = piece.rfind("\n", 0, piece_idx) + 1
        le = _phys_line_end(piece, piece_idx)
        got = cred_cache.get(ls)
        if got is None:
            got = _line_cred_starts(piece, ls, le)
            cred_cache[ls] = got
        return _first_cred_after(got, piece_idx), le

    def window_cuts_match(match: re.Match[str]) -> bool:
        """True when this window ends before the value (or its closer) does."""
        if phys_line_end is None:
            return False
        # A match that ends at the piece edge is a cut only when this piece
        # does not already include the rest of the physical line.
        if phys_off + len(piece) >= phys_line_end:
            return False
        if match.end() >= len(piece):
            return True
        raw = match.group(0)
        # Quoted value whose closer is past this window: unquoted uval stops
        # at a space, so match.end() is not the window edge. Odd quote counts
        # cover a quoted key plus a value opener, and a single opener.
        return raw.count('"') % 2 == 1 or raw.count("'") % 2 == 1

    if run_single:
        for rule, pattern in SECRET_PATTERNS:
            if rule == "private_key":
                continue
            for match in pattern.finditer(piece):
                add(match.start(), match.end(), rule)
        for match in PAN_RE.finditer(piece):
            add(match.start(), match.end(), "pan")
        for match in PAN_LABELED_RE.finditer(piece):
            add(match.start(), match.end(), "pan")
        for pattern in (AADHAAR_LABELED_RE, AADHAAR_GROUPED_RE):
            for match in pattern.finditer(piece):
                if _inside_spans(uuid_hex, origin + match.start(), origin + match.end()):
                    continue
                add(match.start(), match.end(), "aadhaar")
        for start, end in _card_spans(piece):
            add(start, end, "card")
        for match in AWS_SECRET_ASSIGN_RE.finditer(piece):
            add(match.start(), match.end(), "aws_secret_access_key")
        for match in ASSIGNED_SECRET_RE.finditer(piece):
            token = match.group("secret")
            if _is_placeholder_secret(token):
                continue
            if _shannon(token) >= 4.0 and len(token) >= 24:
                add(match.start(), match.end(), "high_entropy_secret")
        for match in PASSWORD_ASSIGN_RE.finditer(piece):
            raw = match.group(0)
            if "\n" in raw or "\\n" in raw:
                line_start = piece.rfind("\n", 0, match.start()) + 1
                if _PY_CTRL_LINE.match(piece, line_start):
                    continue
            token, quoted, end = _password_token(match, piece)
            fullkey = match.group("fullkey")
            sep = match.groupdict().get("sep") or ":"
            kind = _password_skip_kind(
                token, fullkey=fullkey, quoted=quoted, sep=sep
            )
            first_rest, line_end = first_cred_and_line_end(end)
            cut = window_cuts_match(match)
            has_rest_cred = first_rest is not None or cut
            if token == "\\" and not has_rest_cred:
                continue
            tok_view = _lstrip_json_ws_escapes(token.strip().strip("'\""))
            if tok_view.startswith("[REDACTED:") and (
                "\\n" in token or "\\r" in token or "\\t" in token
            ):
                continue
            # Value after a JSON-escaped newline: the unescaped walker owns it.
            # Keep matches whose token itself contains an escaped newline or CR.
            if ("\\n" in raw or "\\r" in raw) and "\\n" not in token and "\\r" not in token:
                continue
            if "\n" in raw or "\\n" in raw:
                if token == "-" or _MAPPING_CHILD_RE.match(token):
                    continue
            if kind is not None:
                if has_rest_cred:
                    start = end if first_rest is None else first_rest
                    add(start, line_end, "password_assignment")
                continue
            rest = piece[end:line_end]
            if has_rest_cred or cut:
                end = line_end
            elif (
                rest.strip().strip(")}],\"'")
                and "\\n" not in rest
                and "\\r" not in rest
                and "\\n" not in token
                and "\\r" not in token
            ):
                end = line_end
            add(match.start(), end, "password_assignment")
        for match in PASSWORD_FLAG_RE.finditer(piece):
            token = match.group("uval")
            trimmed = _trim_trailing_delims(token)
            flag_end = match.end("uval") - (len(token) - len(trimmed))
            kind = _password_skip_kind(
                trimmed, fullkey="password", quoted=False
            )
            first_rest, line_end = first_cred_and_line_end(flag_end)
            cut = window_cuts_match(match)
            if kind is not None:
                if first_rest is not None or cut:
                    add(
                        flag_end if first_rest is None else first_rest,
                        line_end,
                        "password_assignment",
                    )
                continue
            if first_rest is not None or cut:
                flag_end = line_end
            add(match.start(), flag_end, "password_assignment")
        for match in AUTH_HEADER_RE.finditer(piece):
            token = match.group("tok")
            if _is_placeholder_secret(token):
                continue
            add(match.start("tok"), match.end("tok"), "auth_header")
        for match in AUTH_BEARER_VALUE_RE.finditer(piece):
            token = match.group("tok")
            if _is_placeholder_secret(token):
                continue
            add(match.start("tok"), match.end("tok"), "auth_header")
        for match in BANK_ACCOUNT_RE.finditer(piece):
            digits = match.group("acct")
            if _is_placeholder_secret(digits):
                continue
            add(match.start(), match.end(), "bank_account")
        for match in URL_USERINFO_RE.finditer(piece):
            token = match.group("pass")
            if _is_placeholder_secret(token):
                continue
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
    if run_multi:
        for rule, pattern in SECRET_PATTERNS:
            if rule != "private_key":
                continue
            for match in pattern.finditer(piece):
                add(match.start(), match.end(), rule)
        for start, end, rule in _password_multiline_spans(piece):
            add(start, end, rule)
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


def _lstrip_line_view(text: str) -> tuple[str, list[int]]:
    """Drop line-leading spaces/tabs so indent-heavy YAML stays linear.

    Nested indent-prefixed block-scalar keys are quadratic in characters; the
    secret-shaped content is one short line each. Map stripped indexes back.
    """
    parts: list[str] = []
    orig_map: list[int] = []
    i = 0
    n = len(text)
    at_bol = True
    while i < n:
        if at_bol:
            while i < n and text[i] in " \t":
                i += 1
            at_bol = False
            if i >= n:
                break
        orig_map.append(i)
        parts.append(text[i])
        at_bol = text[i] == "\n"
        i += 1
    orig_map.append(i)
    return "".join(parts), orig_map


def _map_stripped_spans(
    spans: list[tuple[int, int, str]], orig_map: list[int]
) -> list[tuple[int, int, str]]:
    last = len(orig_map) - 1
    out: list[tuple[int, int, str]] = []
    for start, end, rule in spans:
        if start < 0 or end > last:
            continue
        out.append((orig_map[start], orig_map[end], rule))
    return out


def _json_ws_view(text: str) -> tuple[str, list[int]] | None:
    """Unescape JSON ``\\n`` / ``\\r`` / ``\\t`` and map unescaped indexes to original."""
    if "\\n" not in text and "\\r" not in text and "\\t" not in text:
        return None
    parts: list[str] = []
    orig_map: list[int] = []
    mapping = {"n": "\n", "r": "\r", "t": "\t"}
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "\\" and i + 1 < n and text[i + 1] in mapping:
            orig_map.append(i)
            parts.append(mapping[text[i + 1]])
            i += 2
            continue
        orig_map.append(i)
        parts.append(text[i])
        i += 1
    orig_map.append(len(text))
    return "".join(parts), orig_map


def _only_redaction_markers(text: str) -> bool:
    """True when every non-whitespace character sits inside a ``[REDACTED:…]``."""
    i = 0
    n = len(text)
    saw = False
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if not text.startswith("[REDACTED:", i):
            return False
        close = text.find("]", i + 10)
        if close == -1:
            return False
        saw = True
        i = close + 1
    return saw


def _peeled_has_no_span_shape(peeled: str) -> bool:
    """True when leftover cannot match a secret (no letters, no 6+ digit run)."""
    consecutive = 0
    for ch in peeled:
        if ("A" <= ch <= "Z") or ("a" <= ch <= "z"):
            return False
        if ch.isdigit():
            consecutive += 1
            if consecutive >= 6:
                return False
        else:
            consecutive = 0
    return True


def _peel_redaction_markers(text: str) -> tuple[str, list[int]]:
    """Delete ``[REDACTED:…]`` markers; map peeled indexes to original."""
    if "[REDACTED:" not in text:
        return text, list(range(len(text) + 1))
    parts: list[str] = []
    orig_map: list[int] = []
    pos = 0
    for match in _REDACTED_ANYWHERE_RE.finditer(text):
        if match.start() > pos:
            parts.append(text[pos : match.start()])
            orig_map.extend(range(pos, match.start()))
        pos = match.end()
    if pos < len(text):
        parts.append(text[pos:])
        orig_map.extend(range(pos, len(text)))
    orig_map.append(len(text))
    return "".join(parts), orig_map


def _sensitive_one(
    text: str, extra: list[re.Pattern[str]]
) -> list[tuple[int, int, str]]:
    # Walker needs original indents. Single-line / labeled rules run on a
    # left-stripped view so nested block-scalar keys stay linear and labeled
    # rules can still see one or two newlines (OTP / next-line assign).
    spans = _collect_spans(text, extra=extra, uuid_hex=[], origin=0, mode="multi")
    stripped, orig_map = _lstrip_line_view(text)
    uuid_hex_s = _uuid_hex_spans(stripped)
    n = len(stripped)
    max_len = 0
    i = 0
    while i < n:
        end = _phys_line_end(stripped, i)
        max_len = max(max_len, end - i)
        i = end + 1 if end < n and stripped[end] == "\n" else n
    # One collect while every physical line is under the window limit, even
    # when the document is large and already contains ``[REDACTED:…]``.
    # Per-line walking drops next-line password / OTP / API-key values.
    if max_len <= LINE_SCAN_LIMIT:
        raw = _collect_spans(
            stripped, extra=extra, uuid_hex=uuid_hex_s, origin=0, mode="single"
        )
        spans.extend(_map_stripped_spans(raw, orig_map))
        return spans
    pos = 0
    while pos < n:
        end = _phys_line_end(stripped, pos)
        line_end = end + 1 if end < n and stripped[end] == "\n" else n
        line = stripped[pos:line_end]
        if _only_redaction_markers(line):
            pos = line_end
            continue
        phys_end = end - pos
        has_pw = (
            PASSWORD_ASSIGN_RE.search(line) is not None
            or PASSWORD_FLAG_RE.search(line) is not None
        )
        if "[REDACTED:" in line and not has_pw:
            peeled, pmap = _peel_redaction_markers(line)
            last = len(pmap) - 1
            raw = [
                (pmap[s] + pos, pmap[e] + pos, rule)
                for s, e, rule in _collect_spans(
                    peeled,
                    extra=extra,
                    uuid_hex=[],
                    origin=0,
                    mode="single",
                )
                if 0 <= s <= last and 0 <= e <= last
            ]
            spans.extend(_map_stripped_spans(raw, orig_map))
            pos = line_end
            continue
        windowed = len(line) > LINE_SCAN_LIMIT
        phys_creds = (
            _line_cred_starts(line, 0, phys_end) if has_pw else None
        )
        for local, chunk in _iter_line_windows(line):
            raw = _collect_spans(
                chunk,
                extra=extra,
                uuid_hex=uuid_hex_s,
                origin=pos + local,
                mode="single",
                phys_cred_starts=phys_creds,
                phys_off=local,
                phys_line_end=phys_end if windowed else None,
            )
            spans.extend(_map_stripped_spans(raw, orig_map))
        pos = line_end
    return spans


def sensitive_spans(
    text: str, extra: list[re.Pattern[str]] | None = None
) -> list[tuple[int, int, str]]:
    """One rule set for tree scan, redact(), and scan_proposal_text()."""
    extra = extra or []
    spans = _sensitive_one(text, extra)
    view = _json_ws_view(text)
    if view is not None:
        unesc, orig_map = view
        last = len(orig_map) - 1
        for start, end, rule in _sensitive_one(unesc, extra):
            if start < 0 or end > last:
                continue
            ostart = orig_map[start]
            oend = orig_map[end]
            if ostart < oend:
                spans.append((ostart, oend, rule))
    return _collapse_spans(spans)


def _redact_join(text: str, spans: list[tuple[int, int, str]]) -> str:
    """Apply every merged span. No slice-length or span-count cutoff."""
    if not spans:
        return text
    parts: list[str] = []
    last = 0
    for start, end, rule in spans:
        if start < last:
            continue
        parts.append(text[last:start])
        parts.append(f"[REDACTED:{rule}]")
        last = max(last, end)
    parts.append(text[last:])
    return "".join(parts)


def _join_mapped(
    text: str,
    spans: list[tuple[int, int, str]],
    to_orig: list[int | None],
) -> tuple[str, list[int | None]]:
    parts: list[str] = []
    nxt_map: list[int | None] = []
    last = 0
    for start, end, rule in spans:
        if start < last:
            continue
        parts.append(text[last:start])
        nxt_map.extend(to_orig[last:start])
        marker = f"[REDACTED:{rule}]"
        parts.append(marker)
        nxt_map.extend([None] * len(marker))
        last = max(last, end)
    parts.append(text[last:])
    nxt_map.extend(to_orig[last:])
    return "".join(parts), nxt_map


def _redact_until_stable(
    text: str, extra: list[re.Pattern[str]]
) -> tuple[str, list[tuple[int, int, str]], list[tuple[int, int, str]]]:
    """Apply single-pass redaction until the output stops changing.

    Each pass can only add ``[REDACTED:…]`` markers. Returns the final text,
    first-pass spans, and the union of original-coordinate spans so excerpts
    match the final decision.
    """
    first = sensitive_spans(text, extra=extra)
    if not first:
        return text, [], []
    union: list[tuple[int, int, str]] = list(first)
    cur, to_orig = _join_mapped(text, first, list(range(len(text))))
    for _ in range(_REDACT_FIXPOINT_CAP - 1):
        if cur == text:
            break
        # Extra passes only. First pass still scans leftover cards/OTP next
        # to existing markers. Digit-only leftover after peel cannot match.
        if not extra and "[REDACTED:" in cur:
            peeled = _REDACTED_ANYWHERE_RE.sub("", cur)
            if not peeled.strip() or _peeled_has_no_span_shape(peeled):
                break
        spans = sensitive_spans(cur, extra=extra)
        if not spans:
            break
        for start, end, rule in spans:
            mapped = [
                orig
                for i in range(start, min(end, len(to_orig)))
                if (orig := to_orig[i]) is not None
            ]
            if mapped:
                union.append((min(mapped), max(mapped) + 1, rule))
        nxt, nxt_map = _join_mapped(cur, spans, to_orig)
        if nxt == cur:
            break
        cur = nxt
        to_orig = nxt_map
    return cur, first, _collapse_spans(union)


def findings_from_text(
    path: Path, text: str, extra: list[re.Pattern[str]] | None = None
) -> list[Finding]:
    extra = extra or []
    _final, spans, mask = _redact_until_stable(text, extra)
    if not spans:
        return []
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    findings: list[Finding] = []
    for start, end, rule in spans:
        line = bisect.bisect_right(starts, start)
        excerpt = _first_line_excerpt(text, start, end, rule, mask or spans)
        findings.append(
            Finding(
                path=path,
                rule=rule,
                message=f"{rule} match: {excerpt}",
                line=line,
            )
        )
    return findings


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


def load_binary_allow(root: Path) -> set[str]:
    allowed: set[str] = set()
    for name in BINARY_ALLOW_NAMES:
        path = Path(root) / "scanners" / name
        if not path.is_file():
            continue
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            allowed.add(line.replace("\\", "/").lstrip("./"))
    return allowed


_NUL_PROBE = 8 * 1024


def _is_blocked_binary(path: Path) -> bool:
    suffix = path.suffix.lower()
    name = path.name.lower()
    if suffix in BLOCKED_BINARY_SUFFIXES:
        return True
    if name.endswith(".tar.gz") or name.endswith(".tar.bz2"):
        return True
    try:
        with path.open("rb") as fh:
            probe = fh.read(_NUL_PROBE)
    except OSError:
        return False
    if not probe or b"\x00" not in probe:
        return False
    # UTF-16/32 BOM: text, scanned via decode_candidates.
    if probe.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff", b"\xff\xfe", b"\xfe\xff")):
        return False
    return True


def scan_tree(root: Path, *, public: bool = False) -> list[Finding]:
    root = Path(root).expanduser()
    from portable_context.bundle import (
        invalid_project_folders,
        invalid_slug_warning,
        loose_project_file_warning,
        loose_project_files,
        refuse_symlinks,
    )

    refuse_symlinks(root)
    root = root.resolve()
    findings: list[Finding] = []

    for folder in invalid_project_folders(root):
        findings.append(
            Finding(
                path=folder,
                rule="invalid_slug",
                message=invalid_slug_warning(folder.name),
            )
        )
    for loose in loose_project_files(root):
        findings.append(
            Finding(
                path=loose,
                rule="loose_project",
                message=loose_project_file_warning(loose.name),
            )
        )
    denylist = load_denylist() if public else []
    extra = load_extra_patterns(root)
    allow_bin = load_binary_allow(root)
    blocked_paths: set[Path] = set()

    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(_should_skip_dir(p) for p in rel_parts):
            continue
        if not _is_blocked_binary(path):
            continue
        rel = path.relative_to(root).as_posix()
        blocked_paths.add(path)
        if rel in allow_bin or path.name in allow_bin:
            continue
        findings.append(
            Finding(
                path=path,
                rule="blocked_binary",
                message=f"binary {rel} is not listed in scanners/binary-allow.txt",
                line=None,
            )
        )

    for path in iter_text_files(root):
        if path in blocked_paths:
            continue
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


def scan_one_file(path: Path, instance_root: Path) -> list[Finding]:
    """Scan one file with the instance extra patterns and binary allowlist.

    Suffix does not matter: decode as UTF-8/16 or refuse unless allowlisted.
    """
    path = Path(path)
    root = Path(instance_root).expanduser().resolve()
    extra = load_extra_patterns(root)
    allow_bin = load_binary_allow(root)
    try:
        rel = path.resolve().relative_to(root).as_posix()
    except ValueError:
        rel = path.name
    allowed = rel in allow_bin or path.name in allow_bin
    if _is_blocked_binary(path):
        if allowed:
            return []
        return [
            Finding(
                path=path,
                rule="blocked_binary",
                message=f"binary {rel} is not listed in scanners/binary-allow.txt",
                line=None,
            )
        ]
    try:
        data = path.read_bytes()
    except OSError as exc:
        return [
            Finding(
                path=path,
                rule="blocked_binary",
                message=f"unreadable {rel}: {exc}",
                line=None,
            )
        ]
    if try_decode_text(data) is None:
        if allowed:
            return []
        return [
            Finding(
                path=path,
                rule="blocked_binary",
                message=f"undecodable {rel} is not listed in scanners/binary-allow.txt",
                line=None,
            )
        ]
    findings: list[Finding] = []
    seen: set[tuple[str, int | None]] = set()
    for text in decode_candidates(data):
        for finding in findings_from_text(path, text, extra=extra):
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
    out, _first, _union = _redact_until_stable(text, extra)
    return out


def redact_data(
    obj: Any,
    *,
    extra: list[re.Pattern[str]] | None = None,
    instance_root: Path | None = None,
    key: str | None = None,
) -> Any:
    """Redact scalars inside JSON/YAML using the parent key as a label."""
    if extra is None:
        extra = load_extra_patterns(instance_root)
    if isinstance(obj, dict):
        return {
            k: redact_data(v, extra=extra, key=str(k)) for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact_data(x, extra=extra, key=key) for x in obj]
    if key is not None and isinstance(obj, (str, int, float)) and not isinstance(obj, bool):
        labeled = f"{key}: {obj}"
        spans = sensitive_spans(labeled, extra=extra)
        val_at = len(f"{key}: ")
        hit = next((span for span in spans if span[1] > val_at), None)
        if hit is not None:
            return f"[REDACTED:{hit[2]}]"
        if isinstance(obj, str):
            return redact(obj, extra=extra)
        return obj
    if isinstance(obj, str):
        return redact(obj, extra=extra)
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
