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
# At most two newlines (real or JSON-escaped) around a separator.
_SEP_GAP = r"(?:[ \t]{0,8}(?:\r\n|\n|\r|\\n)[ \t]{0,8}){0,2}[ \t]{0,10}"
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
            r"[ \t]{0,10}",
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
    + r"[ \t]{0,10}(?P<uval>"
    + _UVAL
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
            r"[ \t]{0,10}(?::=|:)[ \t]{0,10}(?P<block>[|>][-+]?)?",
            r"|[ \t]{0,10}(?P<eq>==|=)[ \t]{0,10}",
            r")",
            r"[ \t]{0,10}(?:\\[ \t]*)?\r?$",
        ]
    )
)
_SEQ_ITEM_RE = re.compile(r"^([ \t]*)-[ \t]+(\S.*)$")
_DASH_ONLY_RE = re.compile(r"^([ \t]*)-[ \t]*$")
_FENCE_OPEN_RE = re.compile(r"^([ \t]*)([`~]{3,})")
_ASSIGN_TAIL_RE = re.compile(
    r"^(?:\"[A-Za-z0-9_.-]+\"|'[A-Za-z0-9_.-]+'|[A-Za-z_][A-Za-z0-9_]*)\s*[:=]"
)
_MAPPING_CHILD_RE = re.compile(r"[A-Za-z_][\w-]*[ \t]*:")
_BLOCK_INDICATOR_RE = re.compile(r"^[|>][-+]?$")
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
    r"(?i)--(?:password|passwd|pwd)(?:[ \t]+|=)(?P<uval>" + _UVAL + r")"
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
    # Entire value only — never a substring test. A lone trailing `|` or `.`
    # after a full placeholder is still the placeholder; `(rotated)` is not.
    candidate = inner
    if candidate.endswith("|") or candidate.endswith("."):
        candidate = candidate.rstrip("|.").strip()
    if _REDACTED_PLACEHOLDER_RE.fullmatch(candidate) is not None:
        return True
    if inner.startswith("<") and inner.endswith(">"):
        return True
    if inner.startswith("${") and inner.endswith("}"):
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


_LEFTOVER_WINDOW = 256
_LEFTOVER_PUNCT = frozenset(".,;|")
_SOFT_PASSWORD_SKIP = frozenset({"placeholder", "literal", "schema", "block"})
_LEAD_CLOSERS = ")]}'\""
_COMMA_CLOSE_CHARS = ")}]"
_EOL_TRAIL_CHARS = "'\"|,;)]}"
_TOKEN_DELIMS = ",;()'\"|#}"
_LEAD_TOKEN_PUNCT = ")}]."


def _skip_ws(text: str, idx: int, end: int) -> int:
    """Skip Unicode whitespace (``str.isspace``), not only ASCII space/tab."""
    while idx < end and text[idx].isspace():
        idx += 1
    return idx


def _is_token_delim(ch: str) -> bool:
    return ch.isspace() or ch in _TOKEN_DELIMS


def _is_token_stop(ch: str) -> bool:
    """Quotes and ``}`` are token boundaries so ``}Zq7mKp2x`` splits.

    ``]`` is not a boundary: it would split ``[REDACTED:…]``. Leading ``]``
    is stripped in ``_split_lead_punct`` instead.
    """
    return ch.isspace() or ch in ",;()'\"#|}"


def _glued_punct_index(text: str, value_end: int) -> int | None:
    glued = value_end
    while glued > 0 and text[glued - 1].isspace():
        glued -= 1
    if glued > 0 and text[glued - 1] in ".|;":
        return glued - 1
    return None


def _rest_is_line_end(text: str, idx: int, line_end: int) -> bool:
    """True when only closers, whitespace, or a ``#`` comment remain."""
    while idx < line_end and (text[idx].isspace() or text[idx] in _EOL_TRAIL_CHARS):
        idx += 1
    return idx >= line_end or text[idx] == "#"


def _chunk_is_single_leftover_token(chunk: str) -> bool:
    """True when leftover is one token plus trail closers or a ``#`` comment."""
    s = chunk.strip()
    if not s:
        return False
    hash_at = s.find("#")
    if hash_at != -1:
        s = s[:hash_at].rstrip()
    while s and (s[-1].isspace() or s[-1] in _EOL_TRAIL_CHARS):
        s = s[:-1].rstrip()
    return bool(s) and not any(c.isspace() for c in s)


def _token_might_be_credential_like(token: str) -> bool:
    """Cheap shape check: no placeholder/schema lookups."""
    inner = token.strip().strip("'\"")
    if inner and inner[0] in "*_`":
        inner = inner.strip("*_`")
    if not inner:
        return False
    n = len(inner)
    if inner.isdigit():
        # 6–8 digits in leftover; 4-digit years (and ports like 5432) stay clean.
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
        if has_digit and has_letter and n >= 8:
            return True
        if n >= 10 and has_upper and has_lower:
            return True
    return (n >= 8 and has_letter and has_digit) or (
        n >= 10 and has_upper and has_lower
    )


def _remainder_may_contain_cred(text: str) -> bool:
    for tok in re.findall(r"[^\s,;()'\"|#}]+", text):
        _, body = _split_lead_punct(tok)
        if _token_might_be_credential_like(body or tok):
            return True
    return False


def _split_lead_punct(raw: str) -> tuple[int, str]:
    """Strip leading ``)}].`` so the credential-like check sees the secret."""
    i = 0
    n = len(raw)
    while i < n and raw[i] in _LEAD_TOKEN_PUNCT:
        i += 1
    return i, raw[i:]


def _next_line_token(text: str, pos: int, end: int) -> tuple[int, str] | None:
    """Next leftover token. Quotes and Unicode whitespace are boundaries."""
    while pos < end and _is_token_delim(text[pos]):
        if text[pos] == "#":
            return None
        pos += 1
    if pos >= end:
        return None
    j = pos
    while j < end and not _is_token_stop(text[j]):
        j += 1
    if j == pos:
        return None
    return pos, text[pos:j]


def _consume_comma_assign_tails(
    text: str, pos: int, line_end: int, window_end: int
) -> tuple[int, bool] | None:
    """Skip commas, ``)} ]``, and non-credential ``key=`` tails.

    Returns ``(index, skipped_assign_tail)``, or None if the rest is closed.
    """
    i = _skip_ws(text, pos, line_end)
    while i < line_end and (text[i].isspace() or text[i] in _COMMA_CLOSE_CHARS):
        i += 1
    if i >= line_end or text[i] == "#":
        return None
    skipped_tail = False
    while i < line_end:
        if text[i] == "#":
            return None
        if text[i] == ",":
            i += 1
            i = _skip_ws(text, i, line_end)
            k = i
            while k < line_end and (
                text[k].isspace() or text[k] in _COMMA_CLOSE_CHARS
            ):
                k += 1
            if k >= line_end or text[k] == "#":
                return None
            if k != i:
                i = k
                continue
        win = min(line_end, max(window_end, i + _LEFTOVER_WINDOW))
        tail = _ASSIGN_TAIL_RE.match(text[i:win])
        if tail is None:
            break
        key_part = tail.group(0).rstrip(" \t:=").strip().strip("'\"")
        if _token_might_be_credential_like(key_part):
            break
        skipped_tail = True
        i += tail.end()
        i = _skip_ws(text, i, line_end)
        if i >= line_end or text[i] == "#":
            return None
    return i, skipped_tail


def _word_is_credential_like(token: str) -> bool:
    """Len >= 8 with a letter and a digit, len >= 10 mixed case, or 6–8 digits."""
    if not _token_might_be_credential_like(token):
        return False
    inner = _strip_markup(token.strip().strip("'\""))
    if not inner:
        return False
    if (
        _is_placeholder_secret(token)
        or _is_placeholder_secret(inner)
        or inner.lower() in YAML_JSON_LITERALS
        or inner.lower() in SCHEMA_WORDS
        or inner in {"[]", "{}"}
    ):
        return False
    if inner.isdigit() and 6 <= len(inner) <= 8:
        return True
    if len(inner) >= 8 and re.search(r"[A-Za-z]", inner) and re.search(r"\d", inner):
        return True
    if len(inner) >= 10 and re.search(r"[A-Z]", inner) and re.search(r"[a-z]", inner):
        return True
    return False


def _word_is_leftover_skip(token: str) -> bool:
    inner = _strip_markup(token.strip().strip("'\""))
    core = inner.rstrip(" \t|;.")
    return (
        not inner
        or _is_placeholder_secret(token)
        or _is_placeholder_secret(inner)
        or inner.lower() in YAML_JSON_LITERALS
        or core.lower() in YAML_JSON_LITERALS
        or inner.lower() in SCHEMA_WORDS
        or core.lower() in SCHEMA_WORDS
        or inner in {"[]", "{}"}
        or not re.search(r"[0-9A-Za-z]", inner)
    )


_REST_SCAN_KINDS = frozenset({"placeholder", "literal", "schema", "var"})
_DUMMY_PASSWORD_VALUES = frozenset({"changeme", "example"})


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


def _flag_leftover_tokens(
    text: str,
    pos: int,
    line_end: int,
    window_end: int,
    *,
    single_eol: bool,
) -> tuple[int, int] | None:
    chunk = text[pos:window_end]
    if not _remainder_may_contain_cred(chunk):
        if not single_eol or not _chunk_is_single_leftover_token(chunk):
            return None
    flagged: list[tuple[int, int]] = []
    tok_count = 0
    while pos < window_end:
        nxt = _next_line_token(text, pos, window_end)
        if nxt is None:
            break
        start, raw = nxt
        lead, body = _split_lead_punct(raw)
        trimmed = _trim_trailing_delims(body)
        tok_count += 1
        secret_at = start + lead
        if trimmed and not _word_is_leftover_skip(trimmed):
            if _word_is_credential_like(trimmed) or (
                single_eol
                and tok_count == 1
                and _rest_is_line_end(text, secret_at + len(trimmed), line_end)
            ):
                flagged.append((secret_at, secret_at + len(trimmed)))
        pos = start + len(raw)
    if not flagged:
        return None
    if tok_count == 1 and flagged:
        return flagged[0]
    cred = [span for span in flagged if _word_is_credential_like(text[span[0] : span[1]])]
    if cred:
        return cred[0][0], cred[-1][1]
    return None


def _unpunctuated_rest_start(text: str, value_end: int) -> int | None:
    """Index of space-separated rest, or None when leftover punct owns the line."""
    if _glued_punct_index(text, value_end) is not None:
        return None
    n = len(text)
    nl = text.find("\n", value_end)
    line_end = n if nl == -1 else nl
    if line_end > value_end and text[line_end - 1] == "\r":
        line_end -= 1
    i = _skip_ws(text, value_end, line_end)
    while i < line_end and text[i] in _LEAD_CLOSERS:
        i += 1
        i = _skip_ws(text, i, line_end)
    if i >= line_end or text[i] == "#" or text[i] in _LEFTOVER_PUNCT:
        return None
    return i


def _cred_spans_on_line(text: str, line_start: int, line_end: int) -> list[tuple[int, int]]:
    """Credential-like leftover tokens on one physical line. Computed once."""
    if line_end > line_start and text[line_end - 1] == "\r":
        line_end -= 1
    spans: list[tuple[int, int]] = []
    pos = line_start
    while pos < line_end:
        nxt = _next_line_token(text, pos, line_end)
        if nxt is None:
            break
        start, raw = nxt
        lead, body = _split_lead_punct(raw)
        trimmed = _trim_trailing_delims(body)
        if trimmed and not _word_is_leftover_skip(trimmed) and _word_is_credential_like(
            trimmed
        ):
            secret_at = start + lead
            spans.append((secret_at, secret_at + len(trimmed)))
        pos = start + len(raw)
    return spans


def _cred_range_after(
    spans: list[tuple[int, int]], pos: int, window_end: int
) -> tuple[int, int] | None:
    """First cred start through last cred end among spans in ``[pos, window_end)``."""
    i = bisect.bisect_left(spans, (pos, -1))
    n = len(spans)
    first: int | None = None
    last: int | None = None
    while i < n and spans[i][0] < window_end:
        start, stop = spans[i]
        if start >= pos:
            if first is None:
                first = start
            last = stop
        i += 1
    if first is None or last is None:
        return None
    return first, last


def _leftover_hit(
    text: str,
    pos: int,
    line_end: int,
    window_end: int,
    *,
    single_eol: bool,
    cred_spans: list[tuple[int, int]] | None,
) -> tuple[int, int] | None:
    started_at_closer = pos < line_end and text[pos] in _COMMA_CLOSE_CHARS
    consumed = _consume_comma_assign_tails(text, pos, line_end, window_end)
    if consumed is None:
        return None
    pos, skipped_tail = consumed
    window_end = min(line_end, max(window_end, pos + _LEFTOVER_WINDOW))
    effective_eol = single_eol and not skipped_tail
    if cred_spans is not None:
        hit = _cred_range_after(cred_spans, pos, window_end)
        if hit is not None:
            return hit
        if not effective_eol:
            return None
        if started_at_closer:
            nxt = _next_line_token(text, pos, window_end)
            if nxt is not None:
                _, raw = nxt
                _, body = _split_lead_punct(raw)
                trimmed = _trim_trailing_delims(body)
                if trimmed.isdigit() and not _word_is_credential_like(trimmed):
                    return None
    return _flag_leftover_tokens(
        text, pos, line_end, window_end, single_eol=effective_eol
    )


def _leftover_span(
    text: str,
    value_end: int,
    cred_spans: list[tuple[int, int]] | None = None,
    *,
    quoted: bool = False,
    skip_kind: str | None = None,
) -> tuple[int, int] | None:
    """Leftover after a value plus ``.``, ``,``, ``;`` or ``|``.

    A single leftover token that ends the line (whitespace, quote, table
    pipe, ``,``/``;``/``)``/``]``/``}``, or a ``#`` comment) is a secret
    unless it is a placeholder or YAML/JSON literal. Multi-word leftover
    flags credential-like tokens (len>=8 with a letter and a digit,
    len>=10 mixed case, or a 6–8 digit token that is not a 4-digit year).
    After a comma, ``)``/``}``/``]`` close only when the rest is more of
    those delimiters and whitespace. After a quoted benign value, ``"``
    ``'`` ``}`` ``]`` start leftover rather than closing the assignment.
    """
    n = len(text)
    nl = text.find("\n", value_end)
    line_end = n if nl == -1 else nl
    if line_end > value_end and text[line_end - 1] == "\r":
        line_end -= 1
    i = _skip_ws(text, value_end, line_end)
    while i < line_end and text[i] == ")":
        i += 1
        i = _skip_ws(text, i, line_end)
    if i < line_end and text[i] in "\"'}]":
        if quoted or skip_kind in _REST_SCAN_KINDS or skip_kind in _SOFT_PASSWORD_SKIP:
            window_end = min(line_end, i + _LEFTOVER_WINDOW)
            return _leftover_hit(
                text,
                i,
                line_end,
                window_end,
                single_eol=True,
                cred_spans=cred_spans,
            )
    if i < line_end and text[i] == "#":
        if quoted or skip_kind in _REST_SCAN_KINDS or skip_kind in _SOFT_PASSWORD_SKIP:
            window_end = min(line_end, i + 1 + _LEFTOVER_WINDOW)
            return _leftover_hit(
                text,
                i + 1,
                line_end,
                window_end,
                single_eol=True,
                cred_spans=cred_spans,
            )
        return None
    if i >= line_end or text[i] == "#" or text[i] not in _LEFTOVER_PUNCT:
        glued = _glued_punct_index(text, value_end)
        if glued is None:
            return None
        i = glued
    punct = text[i]
    i += 1
    i = _skip_ws(text, i, line_end)
    window_end = min(line_end, i + _LEFTOVER_WINDOW)
    assign_tail = False
    if punct == ",":
        k = i
        while k < line_end and (text[k].isspace() or text[k] in _COMMA_CLOSE_CHARS):
            k += 1
        if k >= line_end or text[k] == "#":
            return None
        if k != i:
            i = k
        else:
            tail = _ASSIGN_TAIL_RE.match(text[i:window_end])
            if tail is not None:
                key_part = tail.group(0).rstrip(" \t:=").strip().strip("'\"")
                if not _token_might_be_credential_like(key_part):
                    assign_tail = True
                    i += tail.end()
                    i = _skip_ws(text, i, line_end)
        window_end = min(line_end, i + _LEFTOVER_WINDOW)
    elif i >= line_end or text[i] == "#":
        return None
    if i < window_end and text[i] == "|":
        i += 1
        i = _skip_ws(text, i, window_end)
        if i >= window_end or text[i] == "#":
            return None
    return _leftover_hit(
        text,
        i,
        line_end,
        window_end,
        single_eol=not assign_tail,
        cred_spans=cred_spans,
    )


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

    def in_date(g: re.Match[str]) -> bool:
        return any(a <= g.start() and g.end() <= b for a, b in dates)

    groups = list(re.finditer(r"\d+", piece))
    for i, start_g in enumerate(groups):
        if in_date(start_g):
            continue
        acc = 0
        parts: list[str] = []
        chosen_end: int | None = None
        prev_end = start_g.start()
        for group in groups[i:]:
            if group is not start_g:
                if in_date(group):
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


def _more_indented_body(
    text: str, start: int, min_indent: int
) -> tuple[str | None, int | None]:
    """First value and end of lines indented past *min_indent*."""
    first_val: str | None = None
    last_end: int | None = None
    for ls, line, next_pos in _iter_phys_lines(text, start):
        stripped = line.strip()
        if not stripped:
            if last_end is not None:
                last_end = next_pos
            continue
        if stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" \t"))
        if indent <= min_indent:
            break
        if first_val is None:
            first_val = stripped
        last_end = ls + len(line.rstrip("\r"))
    return first_val, last_end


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


def _password_multiline_spans(text: str) -> list[tuple[int, int, str]]:
    """Next-line values, YAML block scalars, same-indent sequences, comment skips."""
    spans: list[tuple[int, int, str]] = []
    for match in PASSWORD_KEY_LINE_RE.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        if _PY_CTRL_LINE.match(text[line_start : match.end()]):
            continue
        fullkey = match.group("fullkey")
        key_indent = match.group("indent") or ""
        is_eq = match.groupdict().get("eq") is not None
        continued = text[line_start:match.end()].rstrip().endswith("\\")
        sep = "=" if is_eq else ":"
        block = match.groupdict().get("block")
        body_at = match.end()
        if body_at < len(text) and text[body_at] == "\r":
            body_at += 1
        if body_at < len(text) and text[body_at] == "\n":
            body_at += 1
        if block:
            first_val, last_end = _more_indented_body(text, body_at, len(key_indent))
            if last_end is None or first_val is None:
                continue
            if _is_skipped_password_value(
                first_val, fullkey=fullkey, quoted=False, sep=sep
            ):
                continue
            spans.append((match.start(), last_end, "password_assignment"))
            continue
        for ls, line, next_pos in _iter_phys_lines(text, body_at):
            stripped = line.strip()
            if continued:
                if (
                    not stripped
                    or stripped.startswith("#")
                    or not _looks_like_continued_value(stripped)
                ):
                    break
                if _is_skipped_password_value(
                    stripped, fullkey=fullkey, quoted=False, sep=sep
                ):
                    break
                spans.append(
                    (match.start(), ls + len(line.rstrip("\r")), "password_assignment")
                )
                break
            if not stripped or stripped.startswith("#"):
                continue
            fence = _FENCE_OPEN_RE.match(line)
            if fence:
                mark = fence.group(2)[0]
                mark_len = len(fence.group(2))
                first_val: str | None = None
                last_end = next_pos
                for _ls2, line2, next2 in _iter_phys_lines(text, next_pos):
                    st2 = line2.strip()
                    if len(st2) >= mark_len and set(st2) <= {mark}:
                        last_end = _ls2 + len(line2.rstrip("\r"))
                        break
                    if st2 and first_val is None:
                        first_val = st2
                    last_end = next2
                if first_val and not _is_skipped_password_value(
                    first_val, fullkey=fullkey, quoted=False, sep=sep
                ):
                    spans.append((match.start(), last_end, "password_assignment"))
                break
            seq = _SEQ_ITEM_RE.match(line)
            if seq:
                seq_indent, raw_val = seq.group(1), seq.group(2).strip()
                if len(seq_indent) < len(key_indent):
                    break
                if _BLOCK_INDICATOR_RE.fullmatch(raw_val):
                    first_val, last_end = _more_indented_body(
                        text, next_pos, len(seq_indent)
                    )
                    if first_val and last_end and not _is_skipped_password_value(
                        first_val, fullkey=fullkey, quoted=False, sep=sep
                    ):
                        spans.append((match.start(), last_end, "password_assignment"))
                    break
                if _is_skipped_password_value(
                    raw_val, fullkey=fullkey, quoted=False, sep=sep
                ):
                    break
                spans.append((match.start(), ls + len(line.rstrip("\r")), "password_assignment"))
                break
            dash = _DASH_ONLY_RE.match(line)
            if dash:
                dash_indent = dash.group(1)
                for ls2, line2, next2 in _iter_phys_lines(text, next_pos):
                    st2 = line2.strip()
                    if not st2 or st2.startswith("#"):
                        continue
                    ind2 = len(line2) - len(line2.lstrip(" \t"))
                    if ind2 <= len(dash_indent):
                        break
                    if _DASH_ONLY_RE.match(line2):
                        continue
                    nested = _SEQ_ITEM_RE.match(line2)
                    if nested and _BLOCK_INDICATOR_RE.fullmatch(nested.group(2).strip()):
                        first_val, last_end = _more_indented_body(
                            text, next2, ind2
                        )
                        if first_val and last_end and not _is_skipped_password_value(
                            first_val, fullkey=fullkey, quoted=False, sep=sep
                        ):
                            spans.append((match.start(), last_end, "password_assignment"))
                        break
                    if _BLOCK_INDICATOR_RE.fullmatch(st2):
                        first_val, last_end = _more_indented_body(
                            text, next2, ind2
                        )
                        if first_val and last_end and not _is_skipped_password_value(
                            first_val, fullkey=fullkey, quoted=False, sep=sep
                        ):
                            spans.append((match.start(), last_end, "password_assignment"))
                        break
                    if _is_skipped_password_value(
                        st2, fullkey=fullkey, quoted=False, sep=sep
                    ):
                        break
                    spans.append(
                        (match.start(), ls2 + len(line2.rstrip("\r")), "password_assignment")
                    )
                    break
                break
            lead = len(line) - len(line.lstrip(" \t"))
            rest = line.lstrip(" \t")
            if is_eq:
                if _is_skipped_password_value(
                    stripped, fullkey=fullkey, quoted=False, sep=sep
                ):
                    break
                spans.append((match.start(), ls + len(line.rstrip("\r")), "password_assignment"))
                break
            if lead <= len(key_indent):
                break
            if _MAPPING_CHILD_RE.match(rest):
                break
            if _is_skipped_password_value(
                stripped, fullkey=fullkey, quoted=False, sep=sep
            ):
                break
            spans.append((match.start(), ls + len(line.rstrip("\r")), "password_assignment"))
            break
    return spans


def _collect_spans(
    piece: str,
    *,
    extra: list[re.Pattern[str]],
    uuid_hex: list[tuple[int, int]],
    origin: int,
    mode: str = "all",
) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []
    run_single = mode in {"all", "single"}
    run_multi = mode in {"all", "multi"}

    def add(start: int, end: int, rule: str) -> None:
        spans.append((origin + start, origin + end, rule))

    cred_cache: dict[int, list[tuple[int, int]]] = {}

    def line_creds(idx: int) -> list[tuple[int, int]]:
        ls = piece.rfind("\n", 0, idx) + 1
        got = cred_cache.get(ls)
        if got is None:
            nl = piece.find("\n", ls)
            le = len(piece) if nl == -1 else nl
            got = _cred_spans_on_line(piece, ls, le)
            cred_cache[ls] = got
        return got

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
                if _PY_CTRL_LINE.match(piece[line_start:]):
                    continue
            token, quoted, end = _password_token(match, piece)
            fullkey = match.group("fullkey")
            sep = match.groupdict().get("sep") or ":"
            kind = _password_skip_kind(
                token, fullkey=fullkey, quoted=quoted, sep=sep
            )
            creds = line_creds(end)
            leftover = _leftover_span(
                piece, end, creds, quoted=quoted, skip_kind=kind
            )
            if token == "\\" and leftover is None:
                continue
            if "\n" in raw or "\\n" in raw:
                if token == "-" or _MAPPING_CHILD_RE.match(token):
                    continue
            rest = None
            if leftover is None:
                ish = _is_bare_placeholder_ish(token)
                rest_at = _unpunctuated_rest_start(piece, end)
                if rest_at is None and ish:
                    rest_at = end
                dummy = token.strip().strip("'\"").rstrip(".").lower()
                if rest_at is not None and (
                    kind in _REST_SCAN_KINDS
                    or ish
                    or dummy in _DUMMY_PASSWORD_VALUES
                ):
                    nl = piece.find("\n", rest_at)
                    line_end = len(piece) if nl == -1 else nl
                    if line_end > rest_at and piece[line_end - 1] == "\r":
                        line_end -= 1
                    window_end = min(line_end, rest_at + _LEFTOVER_WINDOW)
                    consumed = _consume_comma_assign_tails(
                        piece, rest_at, line_end, window_end
                    )
                    if consumed is None:
                        rest = None
                    else:
                        scan_at, _skipped = consumed
                        window_end = min(line_end, scan_at + _LEFTOVER_WINDOW)
                        rest = _cred_range_after(creds, scan_at, window_end)
            if kind is not None:
                if leftover is not None and kind in _SOFT_PASSWORD_SKIP:
                    add(leftover[0], leftover[1], "password_assignment")
                elif leftover is not None and kind in _REST_SCAN_KINDS:
                    opener = piece[end : leftover[0]]
                    if any(ch in opener for ch in "\"'}]"):
                        add(leftover[0], leftover[1], "password_assignment")
                elif rest is not None and kind in _REST_SCAN_KINDS:
                    add(rest[0], rest[1], "password_assignment")
                continue
            if leftover is not None:
                end = leftover[1]
            elif rest is not None:
                end = rest[1]
            add(match.start(), end, "password_assignment")
        for match in PASSWORD_FLAG_RE.finditer(piece):
            token = match.group("uval")
            if _is_skipped_password_value(token, fullkey="password", quoted=False):
                continue
            add(match.start(), match.end(), "password_assignment")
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


def _sensitive_one(
    text: str, extra: list[re.Pattern[str]]
) -> list[tuple[int, int, str]]:
    # UUID/hex skip spans once per view (not per match).
    uuid_hex = _uuid_hex_spans(text)
    lines = text.splitlines(keepends=True)
    if not any(len(line) > LINE_SCAN_LIMIT for line in lines):
        return _collect_spans(text, extra=extra, uuid_hex=uuid_hex, origin=0, mode="all")
    # Always run multi-line rules on the full text; window only oversized lines
    # for single-line rules.
    spans = _collect_spans(text, extra=extra, uuid_hex=uuid_hex, origin=0, mode="multi")
    pos = 0
    for line in lines:
        for local, chunk in _iter_line_windows(line):
            spans.extend(
                _collect_spans(
                    chunk, extra=extra, uuid_hex=uuid_hex, origin=pos + local, mode="single"
                )
            )
        pos += len(line)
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
            spans.append((orig_map[start], orig_map[end], rule))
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


def findings_from_text(
    path: Path, text: str, extra: list[re.Pattern[str]] | None = None
) -> list[Finding]:
    spans = sensitive_spans(text, extra=extra)
    if not spans:
        return []
    starts = [0]
    for i, ch in enumerate(text):
        if ch == "\n":
            starts.append(i + 1)
    findings: list[Finding] = []
    for start, end, rule in spans:
        line = bisect.bisect_right(starts, start)
        excerpt = _first_line_excerpt(text, start, end, rule, spans)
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
    root = Path(root).expanduser().resolve()
    findings: list[Finding] = []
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
                message=(
                    f"binary {rel} is not listed in scanners/binary-allow.txt"
                ),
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
    return _redact_join(text, sensitive_spans(text, extra=extra))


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
