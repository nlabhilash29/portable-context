"""Instance ``context.yaml`` knobs. Fail-closed. Cadence is daily by default.

Forkers change schedule and other preferences here, not in code. Unknown keys
and values are refused. Scan config may only add patterns or set ``strict: true``;
it can never disable built-in secret/PII detectors.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

WORKFLOW_REL = Path(".github") / "workflows" / "pctx-sync.yml"

DEFAULT_HOUR = 7
DEFAULT_MINUTE = 17
DEFAULT_SOURCES_MINUTE = 20
DEFAULT_WEEKDAY = "mon"
DEFAULT_MONTHDAY = 1
DEFAULT_TIMEZONE = "UTC"
DEFAULT_CADENCE = "daily"
DEFAULT_DEDUPE_MIN_CHARS = 40
DEFAULT_MAX_TOTAL = 2 * 1024 * 1024 * 1024
DEFAULT_MAX_MEMBER = 512 * 1024 * 1024
DEFAULT_HARNESSES = ("cursor",)
DEFAULT_CORE_MAX_BYTES = 24000
DEFAULT_CORE_MAX_LINES = 180
DEFAULT_CHATGPT_MAX_CHARS = 4900
DEFAULT_CHATGPT_PROJECT_MAX_CHARS = 8000
DEFAULT_CONTEXT_MAX_BYTES = 24000
DEFAULT_KNOWLEDGE_MAX_BYTES = 48000
DEFAULT_EXPORT_MAX_BYTES = 65536
DEFAULT_AGENTS_MAX_BYTES = 32768
MIN_COMPILE_BYTES = 256
MIN_COMPILE_LINES = 10
MIN_COMPILE_CHARS = 256

NAMED_CADENCES = ("daily", "weekly", "monthly")
WEEKDAY_TO_CRON = {
    "sun": 0,
    "sunday": 0,
    "0": 0,
    "7": 0,
    "mon": 1,
    "monday": 1,
    "1": 1,
    "tue": 2,
    "tues": 2,
    "tuesday": 2,
    "2": 2,
    "wed": 3,
    "wednesday": 3,
    "3": 3,
    "thu": 4,
    "thur": 4,
    "thurs": 4,
    "thursday": 4,
    "4": 4,
    "fri": 5,
    "friday": 5,
    "5": 5,
    "sat": 6,
    "saturday": 6,
    "6": 6,
}
CRON_TO_WEEKDAY = {0: "sun", 1: "mon", 2: "tue", 3: "wed", 4: "thu", 5: "fri", 6: "sat"}

KNOWN_TOP = frozenset(
    {
        "schema_version",
        "framework_version",
        "name",
        "remote",
        "default_harness",
        "privacy",
        "compile",
        "providers",
        "sync",
        "sources",
        "harnesses",
        "import",
        "inbox",
        "scan",
    }
)
KNOWN_PRIVACY = frozenset({"deny_patterns_extra", "deny_projects"})
KNOWN_COMPILE = frozenset(
    {
        "core_max_bytes",
        "core_max_lines",
        "chatgpt_max_chars",
        "chatgpt_project_max_chars",
        "context_max_bytes",
        "knowledge_max_bytes",
        "export_max_bytes",
        "agents_max_bytes",
    }
)
KNOWN_SYNC = frozenset(
    {
        "auto_approve",
        "cadence",
        "hour",
        "minute",
        "weekday",
        "monthday",
        "timezone",
        "dedupe_min_chars",
    }
)
KNOWN_SOURCES_CFG = frozenset(
    {"cadence", "hour", "minute", "weekday", "monthday", "timezone"}
)
KNOWN_IMPORT = frozenset({"max_total_bytes", "max_member_bytes"})
KNOWN_INBOX = frozenset({"retention_days"})
KNOWN_SCAN = frozenset({"extra_patterns", "strict"})
SCAN_DISABLE_KEYS = frozenset(
    {
        "enabled",
        "enable",
        "disable",
        "disabled",
        "skip",
        "off",
        "allow",
        "ignore",
        "loosen",
        "detectors",
        "skip_detectors",
        "skip_categories",
        "redact",
        "categories",
    }
)
KNOWN_HARNESS_NAMES = frozenset(
    {
        "claude-code",
        "cursor",
        "codex",
        "gemini",
        "chatgpt",
        "chatgpt-project",
        "claude-project",
        "grok",
        "grok-bot",
    }
)
KNOWN_HARNESS_SPEC = frozenset({"enabled", "scope"})
KNOWN_PROVIDERS = frozenset(
    {"default", "anthropic", "openai", "gemini", "groq", "openai_compatible"}
)
KNOWN_PROVIDER_SPEC = frozenset({"model", "base_url"})
# Exactly one quoted cron on the same line: `- cron: "17 7 * * *"` (single or double quotes).
CRON_LINE_RE = re.compile(
    r"^([ \t]*-[ \t]*cron:[ \t]*)(['\"])([^'\"\n]+)\2([ \t]*)$",
    re.MULTILINE,
)
CRON_KEY_LINE_RE = re.compile(r"^[ \t]*-?[ \t]*cron[ \t]*:", re.MULTILINE)
INBOX_STAMP_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{4})")


class ConfigError(ValueError):
    """Unknown key, bad value, or unexpected workflow structure."""


@dataclass
class ScheduleSpec:
    """One named or cron cadence, with clock fields and IANA timezone."""

    cadence: str = DEFAULT_CADENCE
    cron_expr: str | None = None
    hour: int = DEFAULT_HOUR
    minute: int = DEFAULT_MINUTE
    weekday: str = DEFAULT_WEEKDAY
    monthday: int = DEFAULT_MONTHDAY
    timezone: str = DEFAULT_TIMEZONE

    def local_cron(self) -> str:
        if self.cadence == "cron" and self.cron_expr:
            return self.cron_expr
        if self.cadence == "weekly":
            return f"{self.minute} {self.hour} * * {WEEKDAY_TO_CRON[self.weekday]}"
        if self.cadence == "monthly":
            return f"{self.minute} {self.hour} {self.monthday} * *"
        return f"{self.minute} {self.hour} * * *"

    def github_cron_utc(self, *, at: datetime | None = None) -> str:
        """GitHub Actions cron is UTC.

        ``cron:`` expressions are UTC and returned verbatim. Named cadences
        convert ``hour``/``minute``/``weekday``/``monthday`` from ``timezone``.
        """
        if self.cadence == "cron":
            if not self.cron_expr:
                raise ConfigError("cron cadence is missing the 5-field expression")
            parse_cron_expr(self.cron_expr)
            return self.cron_expr
        return convert_named_schedule(self, at=at)


@dataclass
class InstanceConfig:
    raw: dict[str, Any] = field(default_factory=dict)
    sync_schedule: ScheduleSpec = field(default_factory=ScheduleSpec)
    sources_schedule: ScheduleSpec = field(
        default_factory=lambda: ScheduleSpec(minute=DEFAULT_SOURCES_MINUTE)
    )
    auto_approve: bool = False
    dedupe_min_chars: int = DEFAULT_DEDUPE_MIN_CHARS
    harnesses: list[str] = field(default_factory=lambda: list(DEFAULT_HARNESSES))
    default_harness: str = "cursor"
    import_max_total: int = DEFAULT_MAX_TOTAL
    import_max_member: int = DEFAULT_MAX_MEMBER
    retention_days: int | None = None
    core_max_bytes: int = DEFAULT_CORE_MAX_BYTES
    core_max_lines: int = DEFAULT_CORE_MAX_LINES
    chatgpt_max_chars: int = DEFAULT_CHATGPT_MAX_CHARS
    chatgpt_project_max_chars: int = DEFAULT_CHATGPT_PROJECT_MAX_CHARS
    extra_scan_patterns: list[str] = field(default_factory=list)
    scan_strict: bool = True
    context_max_bytes: int = DEFAULT_CONTEXT_MAX_BYTES
    knowledge_max_bytes: int = DEFAULT_KNOWLEDGE_MAX_BYTES
    export_max_bytes: int = DEFAULT_EXPORT_MAX_BYTES
    agents_max_bytes: int = DEFAULT_AGENTS_MAX_BYTES


def _unknown(section: str, keys: set[str], allowed: frozenset[str]) -> None:
    extra = sorted(keys - allowed)
    if extra:
        listing = ", ".join(sorted(allowed))
        raise ConfigError(
            f"unknown {section} key(s) {extra}; allowed: {listing}"
        )


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{label} must be a mapping")
    return value


def _bool(value: Any, label: str) -> bool:
    if isinstance(value, bool):
        return value
    raise ConfigError(
        f"{label} must be a YAML boolean (true or false), not {value!r}"
    )


_SIZE_UNITS = {
    "b": 1,
    "kb": 1000,
    "kib": 1024,
    "mb": 1000**2,
    "mib": 1024**2,
    "gb": 1000**3,
    "gib": 1024**3,
}


def _byte_size(value: Any, label: str, *, lo: int = 1) -> int:
    """Integer bytes, or a string like ``2GiB`` / ``512MiB`` (avoids digit-run PII hits in YAML)."""
    if isinstance(value, bool):
        raise ConfigError(f"{label} must be a byte size, not a boolean")
    if isinstance(value, int):
        return _int(value, label, lo=lo)
    text = str(value).strip().replace("_", "").replace(" ", "")
    if not text:
        raise ConfigError(f"{label} is empty")
    match = re.fullmatch(r"(\d+)([a-z]+)?", text.casefold())
    if not match:
        raise ConfigError(f"{label} must be an integer byte count or a size like 2GiB")
    n = int(match.group(1))
    unit = match.group(2) or "b"
    if unit not in _SIZE_UNITS:
        raise ConfigError(f"{label} has unknown size unit {unit!r}; use B, KiB, MiB, GiB")
    return _int(n * _SIZE_UNITS[unit], label, lo=lo)


def _int(value: Any, label: str, *, lo: int | None = None, hi: int | None = None) -> int:
    if isinstance(value, bool):
        raise ConfigError(f"{label} must be an integer, not a boolean")
    if isinstance(value, float):
        raise ConfigError(f"{label} must be an integer, not a float")
    if not isinstance(value, int):
        raise ConfigError(f"{label} must be an integer")
    if lo is not None and value < lo:
        raise ConfigError(f"{label} must be >= {lo} (got {value})")
    if hi is not None and value > hi:
        raise ConfigError(f"{label} must be <= {hi} (got {value})")
    return value


def _timezone(name: str) -> str:
    text = str(name or "").strip() or DEFAULT_TIMEZONE
    try:
        ZoneInfo(text)
    except ZoneInfoNotFoundError as exc:
        raise ConfigError(f"unknown timezone {text!r}; use an IANA name such as UTC or America/New_York") from exc
    except Exception as exc:
        raise ConfigError(f"invalid timezone {text!r}: {exc}") from exc
    return text


def _weekday(value: Any) -> str:
    token = str(value or "").strip().casefold()
    if token not in WEEKDAY_TO_CRON:
        raise ConfigError(
            f"unknown weekday {value!r}; use mon..sun (default {DEFAULT_WEEKDAY})"
        )
    n = WEEKDAY_TO_CRON[token]
    return CRON_TO_WEEKDAY[n]


def _valid_cron_field(field: str, lo: int, hi: int) -> bool:
    if not field:
        return False
    for part in field.split(","):
        step: str | None = None
        if "/" in part:
            base, step = part.split("/", 1)
            if not step.isdigit() or int(step) < 1:
                return False
            part = base
        if part == "*":
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            if not (a.isdigit() and b.isdigit()):
                return False
            ia, ib = int(a), int(b)
            if ia < lo or ib > hi or ia > ib:
                return False
            continue
        if not part.isdigit():
            return False
        n = int(part)
        if n < lo or n > hi:
            return False
    return True


def parse_cron_expr(expr: str) -> tuple[str, str, str, str, str]:
    parts = expr.split()
    if len(parts) != 5:
        raise ConfigError(
            f"cron must have exactly 5 fields (minute hour day-of-month month day-of-week); got {expr!r}"
        )
    ranges = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
    names = ("minute", "hour", "day-of-month", "month", "day-of-week")
    for part, (lo, hi), name in zip(parts, ranges, names):
        if not _valid_cron_field(part, lo, hi):
            raise ConfigError(f"cron {name} field {part!r} is not valid")
    minute = parts[0]
    if not minute.isdigit():
        raise ConfigError(
            "refusing a schedule more frequent than hourly; cron minute must be a single 0-59"
        )
    n = int(minute)
    if n < 0 or n > 59:
        raise ConfigError("cron minute must be 0-59")
    return tuple(parts)  # type: ignore[return-value]


def parse_cadence(value: Any) -> tuple[str, str | None]:
    text = str(value or "").strip()
    if not text:
        raise ConfigError("cadence is empty")
    low = text.casefold()
    if low in NAMED_CADENCES:
        return low, None
    if low.startswith("cron:"):
        expr = text.split(":", 1)[1].strip()
        parse_cron_expr(expr)
        return "cron", expr
    raise ConfigError(
        f"unknown cadence {value!r}; use daily, weekly, monthly, or cron:<5-field expr>"
    )


def zone_offsets_this_and_next_year(
    tz_name: str, *, at: datetime | None = None
) -> list[timedelta]:
    """UTC offsets ``tz_name`` uses during the current and next calendar year."""
    tz = ZoneInfo(_timezone(tz_name))
    year = (at or datetime.now(timezone.utc)).year
    seen: list[timedelta] = []
    for y in (year, year + 1):
        for month in range(1, 13):
            for day in (1, 15):
                local = datetime(y, month, day, 12, 0, tzinfo=tz)
                off = local.utcoffset()
                if off is not None and off not in seen:
                    seen.append(off)
    return seen or [timedelta(0)]


def _shift_wall_by_offset(
    hour: int, minute: int, offset: timedelta
) -> tuple[int, int, int]:
    """Return ``(utc_minute, utc_hour, day_delta)`` for a local wall time minus ``offset``."""
    naive = datetime(2000, 6, 15, hour, minute)
    utc_naive = naive - offset
    delta = (utc_naive.date() - naive.date()).days
    return utc_naive.minute, utc_naive.hour, delta


def convert_named_schedule(spec: ScheduleSpec, *, at: datetime | None = None) -> str:
    """Convert daily/weekly/monthly wall time in ``spec.timezone`` to a GitHub UTC cron.

    Weekly shifts the single weekday if the conversion crosses midnight. Monthly
    that would land on a different UTC date is refused (no day 29–31, no 30th-of-
    previous-month).
    """
    if spec.cadence == "cron":
        raise ConfigError("internal: convert_named_schedule does not apply to cron: expressions")
    tz = ZoneInfo(_timezone(spec.timezone))
    now = at.astimezone(tz) if at is not None else datetime.now(tz)
    local = now.replace(hour=spec.hour, minute=spec.minute, second=0, microsecond=0)
    if spec.cadence == "weekly":
        want = WEEKDAY_TO_CRON[spec.weekday] % 7
        for _ in range(8):
            cron_wd = (local.weekday() + 1) % 7
            if cron_wd == want:
                break
            local = (local + timedelta(days=1)).replace(
                hour=spec.hour, minute=spec.minute, second=0, microsecond=0
            )
        converted = local.astimezone(ZoneInfo("UTC"))
        out_dow = (converted.weekday() + 1) % 7
        return f"{converted.minute} {converted.hour} * * {out_dow}"
    if spec.cadence == "monthly":
        try:
            local = local.replace(day=spec.monthday)
        except ValueError as exc:
            raise ConfigError(
                f"invalid monthday {spec.monthday} in {spec.timezone}"
            ) from exc
        converted = local.astimezone(ZoneInfo("UTC"))
        if converted.date() != local.date():
            raise ConfigError(
                f"monthly day {spec.monthday} at {spec.hour:02d}:{spec.minute:02d} "
                f"{spec.timezone} converts across midnight to UTC "
                f"{converted.strftime('%Y-%m-%d %H:%M')}. Refusing a day that would "
                "not exist in every month. Pick a different hour or pass --timezone UTC."
            )
        if converted.day < 1 or converted.day > 28:
            raise ConfigError(
                f"monthly UTC day {converted.day} is not valid in every month; "
                "pick a different hour or pass --timezone UTC"
            )
        return f"{converted.minute} {converted.hour} {converted.day} * *"
    converted = local.astimezone(ZoneInfo("UTC"))
    return f"{converted.minute} {converted.hour} * * *"


def named_schedule_utc_variants(spec: ScheduleSpec, *, at: datetime | None = None) -> set[str]:
    """Every GitHub UTC cron this named schedule can produce under this/next year's offsets."""
    if spec.cadence == "cron":
        return {spec.cron_expr or ""}
    crons: set[str] = set()
    for offset in zone_offsets_this_and_next_year(spec.timezone, at=at):
        minute, hour, day_delta = _shift_wall_by_offset(spec.hour, spec.minute, offset)
        if spec.cadence == "daily":
            crons.add(f"{minute} {hour} * * *")
        elif spec.cadence == "weekly":
            dow = (WEEKDAY_TO_CRON[spec.weekday] + day_delta) % 7
            crons.add(f"{minute} {hour} * * {dow}")
        elif spec.cadence == "monthly":
            if day_delta != 0:
                continue
            if spec.monthday < 1 or spec.monthday > 28:
                continue
            crons.add(f"{minute} {hour} {spec.monthday} * *")
    return crons


def cron_to_utc(expr: str, tz_name: str, *, at: datetime | None = None) -> str:
    """Convert a daily-style ``minute hour * * *`` wall-time cron in ``tz_name`` to UTC.

    Named weekly/monthly conversion lives on ``convert_named_schedule``. ``cron:``
    cadences are UTC and must not go through this helper.
    """
    minute_s, hour_s, dom, month, dow = parse_cron_expr(expr)
    if dom != "*" or month != "*" or dow != "*":
        raise ConfigError(
            "cron: expressions are UTC and written verbatim; "
            "do not convert day/weekday fields from a timezone"
        )
    spec = ScheduleSpec(
        cadence="daily",
        hour=int(hour_s) if hour_s.isdigit() else DEFAULT_HOUR,
        minute=int(minute_s),
        timezone=_timezone(tz_name),
    )
    if hour_s == "*":
        return f"{int(minute_s)} * * * *"
    if not hour_s.isdigit():
        raise ConfigError("cron hour must be a single 0-23 or * when converting from a timezone")
    return convert_named_schedule(spec, at=at)


def _parse_schedule(section: dict[str, Any], *, default_minute: int, label: str) -> ScheduleSpec:
    _unknown(label, set(section), KNOWN_SYNC if label == "sync" else KNOWN_SOURCES_CFG)
    cadence_raw = section.get("cadence", DEFAULT_CADENCE)
    kind, expr = parse_cadence(cadence_raw)
    hour = _int(section.get("hour", DEFAULT_HOUR), f"{label}.hour", lo=0, hi=23)
    minute = _int(section.get("minute", default_minute), f"{label}.minute", lo=0, hi=59)
    weekday = _weekday(section.get("weekday", DEFAULT_WEEKDAY))
    monthday = _int(section.get("monthday", DEFAULT_MONTHDAY), f"{label}.monthday", lo=1, hi=28)
    tz = _timezone(section.get("timezone", DEFAULT_TIMEZONE))
    spec = ScheduleSpec(
        cadence=kind,
        cron_expr=expr,
        hour=hour,
        minute=minute,
        weekday=weekday,
        monthday=monthday,
        timezone=tz,
    )
    # Touch github conversion so a bad combo fails at load time.
    spec.github_cron_utc()
    return spec


def _parse_harnesses(raw: Any) -> list[str]:
    if raw is None:
        return list(DEFAULT_HARNESSES)
    if isinstance(raw, list):
        names: list[str] = []
        for item in raw:
            name = str(item).strip()
            if not name:
                continue
            if name not in KNOWN_HARNESS_NAMES:
                raise ConfigError(
                    f"unknown harness {name!r}; allowed: {', '.join(sorted(KNOWN_HARNESS_NAMES))}"
                )
            names.append(name)
        return names
    mapping = _require_mapping(raw, "harnesses")
    names = []
    for name, spec in mapping.items():
        if name not in KNOWN_HARNESS_NAMES:
            raise ConfigError(
                f"unknown harness {name!r}; allowed: {', '.join(sorted(KNOWN_HARNESS_NAMES))}"
            )
        if spec is None:
            spec = {}
        if not isinstance(spec, dict):
            raise ConfigError(f"harnesses.{name} must be a mapping or omitted")
        _unknown(f"harnesses.{name}", set(spec), KNOWN_HARNESS_SPEC)
        if spec.get("enabled") is True:
            names.append(str(name))
        elif "enabled" in spec:
            _bool(spec.get("enabled"), f"harnesses.{name}.enabled")
        if "scope" in spec and str(spec["scope"]).strip() not in {"user", "project"}:
            raise ConfigError(f"harnesses.{name}.scope must be user or project")
    return names


def _refuse_scan_disable(scan: dict[str, Any]) -> None:
    keys = {str(k).strip().casefold() for k in scan}
    bad = sorted(keys & SCAN_DISABLE_KEYS)
    if bad:
        raise ConfigError(
            "scan config may only add patterns or set strict: true; "
            f"refusing keys that disable or loosen detectors: {bad}. "
            "Privacy enforcement is in code, not optional."
        )
    if "strict" in scan:
        if scan["strict"] is not True:
            raise ConfigError(
                "scan.strict may only be true (omit it for the default); "
                "false would loosen privacy enforcement and is refused"
            )
    extra = set(scan) - KNOWN_SCAN
    if extra:
        raise ConfigError(
            f"unknown scan key(s) {sorted(extra)}; allowed: extra_patterns, strict. "
            "Built-in secret/PII detectors cannot be disabled."
        )


def validate_raw_config(data: dict[str, Any], *, origin: str = "context.yaml") -> None:
    if not isinstance(data, dict):
        raise ConfigError(f"{origin} must be a mapping")
    _unknown(origin, set(data), KNOWN_TOP)
    if "scan" in data:
        if data["scan"] is False or data["scan"] is None:
            raise ConfigError(
                "scan cannot be disabled; omit the section or set extra_patterns / strict: true"
            )
        scan = _require_mapping(data.get("scan"), "scan")
        _refuse_scan_disable(scan)
        extra = scan.get("extra_patterns")
        if extra is not None:
            if not isinstance(extra, list):
                raise ConfigError("scan.extra_patterns must be a list of regex strings")
            for i, pat in enumerate(extra):
                try:
                    re.compile(str(pat))
                except re.error as exc:
                    raise ConfigError(f"scan.extra_patterns[{i}] is not a valid regex: {exc}") from exc
    privacy = _require_mapping(data.get("privacy"), "privacy")
    _unknown("privacy", set(privacy), KNOWN_PRIVACY)
    for key in ("disable_scan", "skip_scan", "scan"):
        if key in privacy:
            raise ConfigError(
                f"privacy.{key} is refused; built-in secret/PII detectors cannot be disabled"
            )
    compile_cfg = _require_mapping(data.get("compile"), "compile")
    _unknown("compile", set(compile_cfg), KNOWN_COMPILE)
    for key in (
        "core_max_bytes",
        "chatgpt_max_chars",
        "chatgpt_project_max_chars",
        "context_max_bytes",
        "knowledge_max_bytes",
        "export_max_bytes",
        "agents_max_bytes",
    ):
        if key in compile_cfg:
            floor = MIN_COMPILE_CHARS if "chars" in key else MIN_COMPILE_BYTES
            _int(compile_cfg[key], f"compile.{key}", lo=floor)
    if "core_max_lines" in compile_cfg:
        _int(compile_cfg["core_max_lines"], "compile.core_max_lines", lo=MIN_COMPILE_LINES)
    providers = data.get("providers")
    if providers is not None:
        mapping = _require_mapping(providers, "providers")
        _unknown("providers", set(mapping), KNOWN_PROVIDERS)
        for name, spec in mapping.items():
            if name == "default":
                continue
            if not isinstance(spec, dict):
                raise ConfigError(f"providers.{name} must be a mapping")
            _unknown(f"providers.{name}", set(spec), KNOWN_PROVIDER_SPEC)
            if "api_key" in spec or "key" in spec or "token" in spec:
                raise ConfigError("provider secrets belong in environment variables, not context.yaml")
    sync = _require_mapping(data.get("sync"), "sync")
    sources = _require_mapping(data.get("sources"), "sources")
    imports = _require_mapping(data.get("import"), "import")
    inbox = _require_mapping(data.get("inbox"), "inbox")
    _unknown("sync", set(sync), KNOWN_SYNC)
    if "auto_approve" in sync:
        _bool(sync["auto_approve"], "sync.auto_approve")
    _unknown("sources", set(sources), KNOWN_SOURCES_CFG)
    _unknown("import", set(imports), KNOWN_IMPORT)
    _unknown("inbox", set(inbox), KNOWN_INBOX)
    _parse_schedule(sync, default_minute=DEFAULT_MINUTE, label="sync")
    _parse_schedule(
        {k: sources[k] for k in sources if k in KNOWN_SOURCES_CFG},
        default_minute=DEFAULT_SOURCES_MINUTE,
        label="sources",
    )
    _parse_harnesses(data.get("harnesses"))
    if "default_harness" in data and str(data["default_harness"]).strip() not in KNOWN_HARNESS_NAMES:
        raise ConfigError(f"unknown default_harness {data['default_harness']!r}")


def load_instance_config(root: Path | None) -> InstanceConfig:
    """Load and validate ``context.yaml``. Empty defaults when the file is missing."""
    if root is None:
        return InstanceConfig()
    path = Path(root) / "context.yaml"
    if not path.is_file():
        return InstanceConfig()
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except Exception as exc:
        raise ConfigError(f"cannot parse {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path} must be a YAML mapping")
    validate_raw_config(raw, origin=str(path))
    sync = _require_mapping(raw.get("sync"), "sync")
    sources = _require_mapping(raw.get("sources"), "sources")
    imports = _require_mapping(raw.get("import"), "import")
    inbox = _require_mapping(raw.get("inbox"), "inbox")
    compile_cfg = _require_mapping(raw.get("compile"), "compile")
    scan = _require_mapping(raw.get("scan"), "scan")
    extra_patterns = list(scan.get("extra_patterns") or [])
    cfg = InstanceConfig(
        raw=raw,
        sync_schedule=_parse_schedule(sync, default_minute=DEFAULT_MINUTE, label="sync"),
        sources_schedule=_parse_schedule(
            {k: sources[k] for k in sources if k in KNOWN_SOURCES_CFG},
            default_minute=DEFAULT_SOURCES_MINUTE,
            label="sources",
        ),
        auto_approve=_bool(sync["auto_approve"], "sync.auto_approve")
        if "auto_approve" in sync
        else False,
        dedupe_min_chars=_int(
            sync.get("dedupe_min_chars", DEFAULT_DEDUPE_MIN_CHARS),
            "sync.dedupe_min_chars",
            lo=1,
            hi=10_000,
        )
        if "dedupe_min_chars" in sync
        else DEFAULT_DEDUPE_MIN_CHARS,
        harnesses=_parse_harnesses(raw.get("harnesses")),
        default_harness=str(raw.get("default_harness") or "cursor").strip() or "cursor",
        import_max_total=_byte_size(
            imports.get("max_total_bytes", DEFAULT_MAX_TOTAL),
            "import.max_total_bytes",
            lo=1,
        )
        if "max_total_bytes" in imports
        else DEFAULT_MAX_TOTAL,
        import_max_member=_byte_size(
            imports.get("max_member_bytes", DEFAULT_MAX_MEMBER),
            "import.max_member_bytes",
            lo=1,
        )
        if "max_member_bytes" in imports
        else DEFAULT_MAX_MEMBER,
        extra_scan_patterns=[str(p) for p in extra_patterns],
        scan_strict=True,
        core_max_bytes=_compile_budget(
            compile_cfg, "core_max_bytes", DEFAULT_CORE_MAX_BYTES, lo=MIN_COMPILE_BYTES
        ),
        core_max_lines=_compile_budget(
            compile_cfg, "core_max_lines", DEFAULT_CORE_MAX_LINES, lo=MIN_COMPILE_LINES
        ),
        chatgpt_max_chars=_compile_budget(
            compile_cfg, "chatgpt_max_chars", DEFAULT_CHATGPT_MAX_CHARS, lo=MIN_COMPILE_CHARS
        ),
        chatgpt_project_max_chars=_compile_budget(
            compile_cfg,
            "chatgpt_project_max_chars",
            DEFAULT_CHATGPT_PROJECT_MAX_CHARS,
            lo=MIN_COMPILE_CHARS,
        ),
        context_max_bytes=_compile_budget(
            compile_cfg, "context_max_bytes", DEFAULT_CONTEXT_MAX_BYTES, lo=MIN_COMPILE_BYTES
        ),
        knowledge_max_bytes=_compile_budget(
            compile_cfg, "knowledge_max_bytes", DEFAULT_KNOWLEDGE_MAX_BYTES, lo=MIN_COMPILE_BYTES
        ),
        export_max_bytes=_compile_budget(
            compile_cfg, "export_max_bytes", DEFAULT_EXPORT_MAX_BYTES, lo=MIN_COMPILE_BYTES
        ),
        agents_max_bytes=_compile_budget(
            compile_cfg, "agents_max_bytes", DEFAULT_AGENTS_MAX_BYTES, lo=MIN_COMPILE_BYTES
        ),
    )
    if "retention_days" in inbox:
        if inbox["retention_days"] is None:
            cfg.retention_days = None
        else:
            cfg.retention_days = _int(
                inbox["retention_days"], "inbox.retention_days", lo=0, hi=3650
            )
    if cfg.import_max_member > cfg.import_max_total:
        cfg.import_max_member = cfg.import_max_total
    return cfg


def _compile_budget(compile_cfg: dict[str, Any], key: str, default: int, *, lo: int) -> int:
    if key not in compile_cfg:
        return default
    return _int(compile_cfg[key], f"compile.{key}", lo=lo)


def update_schedule_in_yaml(
    data: dict[str, Any],
    section: str,
    spec: ScheduleSpec,
    *,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    block = dict(data.get(section) or {})
    if spec.cadence == "cron" and spec.cron_expr:
        block["cadence"] = f"cron:{spec.cron_expr}"
    else:
        block["cadence"] = spec.cadence
    block["hour"] = spec.hour
    block["minute"] = spec.minute
    block["weekday"] = spec.weekday
    block["monthday"] = spec.monthday
    block["timezone"] = spec.timezone
    if extra:
        block.update(extra)
    data[section] = block
    return data


def save_context_yaml(root: Path, data: dict[str, Any]) -> Path:
    path = Path(root) / "context.yaml"
    path.write_text(
        yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return path


def workflow_path(root: Path) -> Path:
    return Path(root) / WORKFLOW_REL


def extract_workflow_crons(text: str) -> list[str]:
    return [m.group(3).strip() for m in CRON_LINE_RE.finditer(text)]


def assert_workflow_structure(text: str, *, origin: str) -> str:
    if "schedule:" not in text:
        raise ConfigError(f"{origin}: unexpected workflow structure (missing schedule:)")
    loose = CRON_KEY_LINE_RE.findall(text)
    crons = extract_workflow_crons(text)
    if len(crons) != 1 or len(loose) != 1:
        raise ConfigError(
            f"{origin}: unexpected workflow structure; expected exactly one "
            "`- cron: '<expr>'` (or double quotes) on a single line. "
            "Block scalars, unquoted values, and a cron on the next line are refused."
        )
    if "workflow_dispatch:" not in text:
        raise ConfigError(f"{origin}: unexpected workflow structure (missing workflow_dispatch:)")
    if "contents: write" not in text:
        raise ConfigError(f"{origin}: unexpected workflow structure (missing contents: write)")
    return crons[0]


def _load_workflow_yaml(text: str) -> Any:
    """Parse a GitHub workflow. Quote ``on:`` so YAML 1.1 does not treat it as boolean True."""
    patched = re.sub(r"^on:", '"on":', text, count=1, flags=re.MULTILINE)
    try:
        data = yaml.safe_load(patched)
    except Exception as exc:
        raise ConfigError(f"workflow is not valid YAML: {exc}") from exc
    return data


def _workflow_cron_values(data: Any) -> list[str]:
    if not isinstance(data, dict):
        raise ConfigError("unexpected workflow structure (not a mapping)")
    on = data.get("on")
    if not isinstance(on, dict):
        raise ConfigError("unexpected workflow structure (on:)")
    schedule = on.get("schedule")
    if not isinstance(schedule, list) or not schedule:
        raise ConfigError("unexpected workflow structure (schedule:)")
    crons: list[str] = []
    for item in schedule:
        if not isinstance(item, dict) or "cron" not in item:
            raise ConfigError("unexpected workflow structure (schedule item)")
        crons.append(str(item["cron"]).strip())
    return crons


def rewrite_workflow_cron(path: Path, cron_expr: str) -> str:
    """Replace the single ``- cron:`` value. Touch no other lines."""
    text = path.read_text(encoding="utf-8")
    assert_workflow_structure(text, origin=str(path))
    match = CRON_LINE_RE.search(text)
    if match is None:
        raise ConfigError(f"{path}: no cron line to rewrite")
    quote = match.group(2)
    replacement = f"{match.group(1)}{quote}{cron_expr}{quote}{match.group(4)}"
    new_text = text[: match.start()] + replacement + text[match.end() :]
    old_lines = text.splitlines(keepends=True)
    new_lines = new_text.splitlines(keepends=True)
    if len(old_lines) != len(new_lines):
        raise ConfigError(f"{path}: refuse to change workflow line count")
    if new_text != text:
        changed = [i for i, (a, b) in enumerate(zip(old_lines, new_lines)) if a != b]
        if changed != [text[: match.start()].count("\n")]:
            raise ConfigError(f"{path}: refuse to rewrite anything but the cron line")
    loaded = _load_workflow_yaml(new_text)
    parsed = _workflow_cron_values(loaded)
    if parsed != [cron_expr]:
        raise ConfigError(
            f"{path}: rewritten cron {parsed!r} does not equal {cron_expr!r}; aborting write"
        )
    if new_text != text:
        path.write_text(new_text, encoding="utf-8")
    return cron_expr


def check_workflow_matches_config(root: Path, cfg: InstanceConfig | None = None) -> str:
    cfg = cfg or load_instance_config(root)
    path = workflow_path(root)
    if not path.is_file():
        raise ConfigError(f"missing {path}; cannot verify schedule")
    text = path.read_text(encoding="utf-8")
    found = assert_workflow_structure(text, origin=str(path))
    spec = cfg.sync_schedule
    if spec.cadence == "cron":
        expected = spec.github_cron_utc()
        if found != expected:
            raise ConfigError(
                f"workflow cron {found!r} does not match context.yaml "
                f"(cron: expressions are UTC and compared verbatim; expected {expected!r}). "
                "Run `pctx sync schedule` to regenerate."
            )
        return found
    accepted = named_schedule_utc_variants(spec)
    if found not in accepted:
        raise ConfigError(
            f"workflow cron {found!r} does not match context.yaml "
            f"(accepted UTC crons for {spec.timezone} this/next year: "
            f"{sorted(accepted) or 'none'}). Run `pctx sync schedule` to regenerate."
        )
    return found


def format_crontab(cron_expr: str, command: str, *, utc: bool = False) -> str:
    prefix = "CRON_TZ=UTC " if utc else ""
    return f"{prefix}{cron_expr} /usr/bin/env {command}"


def launchd_from_cron_expr(
    expr: str, *, label: str, args: list[str]
) -> str | None:
    """Return a StartCalendarInterval plist when every field is a singleton or ``*``.

    Minute must already be a singleton (enforced by parse_cron_expr). Lists, ranges,
    and steps are unmappable. DOM and DOW both set is also unmappable.
    """
    minute_s, hour_s, dom, month, dow = parse_cron_expr(expr)

    def atom(field: str, lo: int, hi: int) -> int | None | bool:
        if field == "*":
            return None
        if field.isdigit():
            n = int(field)
            if lo <= n <= hi:
                return n
        return False

    minute_v = atom(minute_s, 0, 59)
    hour_v = atom(hour_s, 0, 23)
    dom_v = atom(dom, 1, 31)
    month_v = atom(month, 1, 12)
    dow_v = atom(dow, 0, 7)
    if any(v is False for v in (minute_v, hour_v, dom_v, month_v, dow_v)):
        return None
    if minute_v is None:
        return None
    if dom_v is not None and dow_v is not None:
        return None
    weekday_name = None
    if dow_v is not None:
        weekday_name = CRON_TO_WEEKDAY[int(dow_v) % 7]
    return format_launchd_plist(
        label=label,
        args=args,
        hour=int(hour_v) if hour_v is not None else None,
        minute=int(minute_v),
        weekday=weekday_name,
        monthday=int(dom_v) if dom_v is not None else None,
        month=int(month_v) if month_v is not None else None,
    )


def format_launchd_plist(
    *,
    label: str,
    args: list[str],
    hour: int | None,
    minute: int,
    weekday: str | None = None,
    monthday: int | None = None,
    month: int | None = None,
) -> str:
    extra = ""
    if hour is not None:
        extra += f"    <key>Hour</key><integer>{hour}</integer>\n"
    extra += f"    <key>Minute</key><integer>{minute}</integer>\n"
    if weekday:
        extra += f"    <key>Weekday</key><integer>{WEEKDAY_TO_CRON[weekday]}</integer>\n"
    if monthday:
        extra += f"    <key>Day</key><integer>{monthday}</integer>\n"
    if month:
        extra += f"    <key>Month</key><integer>{month}</integer>\n"
    argv = "\n".join(f"    <string>{a}</string>" for a in args)
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        '<plist version="1.0">\n<dict>\n'
        f"  <key>Label</key><string>{label}</string>\n"
        "  <key>ProgramArguments</key>\n  <array>\n"
        f"{argv}\n"
        "  </array>\n"
        "  <key>StartCalendarInterval</key>\n  <dict>\n"
        f"{extra}"
        "  </dict>\n"
        "</dict>\n</plist>\n"
    )


def _format_yaml_scalar(value: Any) -> str:
    blob = yaml.safe_dump({"v": value}, default_flow_style=False, allow_unicode=True, sort_keys=False)
    line = blob.splitlines()[0]
    if ":" not in line:
        raise ConfigError("cannot format YAML scalar")
    return line.split(":", 1)[1].strip()


def patch_yaml_section_scalars(text: str, section: str, updates: dict[str, Any]) -> str:
    """Replace scalar keys under a top-level section. Preserve comments elsewhere.

    Refuses flow-style sections, duplicates, block scalars, and nested mappings.
    """
    lines = text.splitlines(keepends=True)
    start: int | None = None
    for i, line in enumerate(lines):
        stripped = line.lstrip()
        if stripped.startswith("#") or not stripped.strip():
            continue
        match = re.match(r"^([A-Za-z_][\w-]*)[ \t]*:", line)
        if match and match.group(1) == section:
            start = i
            break
    if start is None:
        raise ConfigError(
            f"cannot safely update {section}: (missing or unusual layout); "
            "edit context.yaml by hand"
        )
    after = lines[start].split(":", 1)[1].strip()
    if after.startswith("{") or after.startswith("&") or after.startswith("*"):
        raise ConfigError(
            f"cannot safely update {section}: unusual layout; edit context.yaml by hand"
        )
    if after and not after.startswith("#"):
        raise ConfigError(
            f"cannot safely update {section}: unusual layout; edit context.yaml by hand"
        )
    end = len(lines)
    for j in range(start + 1, len(lines)):
        raw = lines[j]
        if raw.strip() == "" or raw.lstrip().startswith("#"):
            continue
        if re.match(r"^[A-Za-z_]", raw):
            end = j
            break
    block = lines[start + 1 : end]
    indent = "  "
    for raw in block:
        match = re.match(r"^([ \t]+)[A-Za-z_]", raw)
        if match:
            indent = match.group(1)
            break
    key_re = re.compile(rf"^{re.escape(indent)}([A-Za-z_][\w-]*)[ \t]*:")
    positions: dict[str, list[int]] = {name: [] for name in updates}
    for idx, raw in enumerate(block):
        match = key_re.match(raw)
        if not match:
            if raw.startswith(indent + indent) and raw.strip() and not raw.lstrip().startswith("#"):
                raise ConfigError(
                    f"cannot safely update {section}: nested mapping; edit context.yaml by hand"
                )
            if re.search(r":[ \t]*[|>]", raw):
                raise ConfigError(
                    f"cannot safely update {section}: block scalar; edit context.yaml by hand"
                )
            continue
        name = match.group(1)
        if name in positions:
            positions[name].append(idx)
    for name, idxs in positions.items():
        if len(idxs) > 1:
            raise ConfigError(
                f"cannot safely update {section}.{name}: duplicate key; edit context.yaml by hand"
            )
    out_block = list(block)
    for name, value in updates.items():
        scalar = _format_yaml_scalar(value)
        if positions[name]:
            idx = positions[name][0]
            raw = out_block[idx]
            ended = "\n" if raw.endswith("\n") else ""
            rest = raw.split(":", 1)[1]
            comment = ""
            hash_at = rest.find(" #")
            if hash_at >= 0:
                comment = rest[hash_at:].rstrip("\n")
            out_block[idx] = f"{indent}{name}: {scalar}{comment}{ended}"
    missing = [name for name in updates if not positions[name]]
    if missing:
        insert_at = len(out_block)
        while insert_at > 0 and out_block[insert_at - 1].strip() == "":
            insert_at -= 1
        extra = [f"{indent}{name}: {_format_yaml_scalar(updates[name])}\n" for name in missing]
        out_block[insert_at:insert_at] = extra
    return "".join(lines[: start + 1] + out_block + lines[end:])


def schedule_yaml_updates(spec: ScheduleSpec) -> dict[str, Any]:
    updates: dict[str, Any] = {
        "cadence": f"cron:{spec.cron_expr}" if spec.cadence == "cron" and spec.cron_expr else spec.cadence,
        "hour": spec.hour,
        "minute": spec.minute,
        "weekday": spec.weekday,
        "monthday": spec.monthday,
        "timezone": spec.timezone,
    }
    return updates


def _refuse_cron_clock_flags(
    kind: str,
    *,
    hour: int | None,
    minute: int | None,
    weekday: str | None,
    monthday: int | None,
    timezone: str | None,
) -> None:
    if kind != "cron":
        return
    passed: list[str] = []
    if hour is not None:
        passed.append("--hour")
    if minute is not None:
        passed.append("--minute")
    if weekday is not None:
        passed.append("--weekday")
    if monthday is not None:
        passed.append("--monthday")
    if timezone is not None:
        passed.append("--timezone")
    if passed:
        raise ConfigError(
            "cron: expressions are always UTC and written verbatim; "
            f"do not pass {', '.join(passed)}. "
            "sync.hour/timezone apply only to daily, weekly, and monthly."
        )


def apply_schedule_updates(
    root: Path,
    *,
    cadence: str | None = None,
    hour: int | None = None,
    minute: int | None = None,
    weekday: str | None = None,
    monthday: int | None = None,
    timezone: str | None = None,
    dry_run: bool = False,
    write_workflow: bool = True,
) -> tuple[InstanceConfig, str, str]:
    """Update sync.* in context.yaml and rewrite the workflow cron line."""
    root = Path(root)
    path = root / "context.yaml"
    if not path.is_file():
        raise ConfigError("not a portable-context instance (no context.yaml)")
    original = path.read_text(encoding="utf-8")
    data = yaml.safe_load(original) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must be a YAML mapping")
    validate_raw_config(data, origin=str(path))
    cfg = load_instance_config(root)
    spec = cfg.sync_schedule
    if cadence is not None:
        kind, expr = parse_cadence(cadence)
        spec = replace(spec, cadence=kind, cron_expr=expr)
    _refuse_cron_clock_flags(
        spec.cadence,
        hour=hour,
        minute=minute,
        weekday=weekday,
        monthday=monthday,
        timezone=timezone,
    )
    if spec.cadence != "cron":
        if hour is not None:
            spec = replace(spec, hour=_int(hour, "hour", lo=0, hi=23))
        if minute is not None:
            spec = replace(spec, minute=_int(minute, "minute", lo=0, hi=59))
        if weekday is not None:
            spec = replace(spec, weekday=_weekday(weekday))
        if monthday is not None:
            spec = replace(spec, monthday=_int(monthday, "monthday", lo=1, hi=28))
        if timezone is not None:
            spec = replace(spec, timezone=_timezone(timezone))
    utc_cron = spec.github_cron_utc()
    local_cron = spec.local_cron()
    if dry_run:
        return replace(cfg, sync_schedule=spec), utc_cron, local_cron
    patched = patch_yaml_section_scalars(original, "sync", schedule_yaml_updates(spec))
    validate_raw_config(yaml.safe_load(patched) or {}, origin=str(path))
    path.write_text(patched, encoding="utf-8")
    if write_workflow:
        wf = workflow_path(root)
        if not wf.is_file():
            raise ConfigError(
                f"missing {wf}; copy templates/instance/.github/workflows/pctx-sync.yml "
                "or re-run pctx init"
            )
        rewrite_workflow_cron(wf, utc_cron)
    return load_instance_config(root), utc_cron, local_cron


def apply_sources_schedule_updates(
    root: Path,
    *,
    cadence: str | None = None,
    hour: int | None = None,
    minute: int | None = None,
    weekday: str | None = None,
    monthday: int | None = None,
    timezone: str | None = None,
    dry_run: bool = False,
) -> tuple[InstanceConfig, str]:
    root = Path(root)
    path = root / "context.yaml"
    if not path.is_file():
        raise ConfigError("not a portable-context instance (no context.yaml)")
    original = path.read_text(encoding="utf-8")
    data = yaml.safe_load(original) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path} must be a YAML mapping")
    validate_raw_config(data, origin=str(path))
    cfg = load_instance_config(root)
    spec = cfg.sources_schedule
    if cadence is not None:
        kind, expr = parse_cadence(cadence)
        spec = replace(spec, cadence=kind, cron_expr=expr)
    _refuse_cron_clock_flags(
        spec.cadence,
        hour=hour,
        minute=minute,
        weekday=weekday,
        monthday=monthday,
        timezone=timezone,
    )
    if spec.cadence != "cron":
        if hour is not None:
            spec = replace(spec, hour=_int(hour, "hour", lo=0, hi=23))
        if minute is not None:
            spec = replace(spec, minute=_int(minute, "minute", lo=0, hi=59))
        if weekday is not None:
            spec = replace(spec, weekday=_weekday(weekday))
        if monthday is not None:
            spec = replace(spec, monthday=_int(monthday, "monthday", lo=1, hi=28))
        if timezone is not None:
            spec = replace(spec, timezone=_timezone(timezone))
    spec.github_cron_utc()
    local_cron = spec.local_cron()
    if dry_run:
        return replace(cfg, sources_schedule=spec), local_cron
    patched = patch_yaml_section_scalars(original, "sources", schedule_yaml_updates(spec))
    validate_raw_config(yaml.safe_load(patched) or {}, origin=str(path))
    path.write_text(patched, encoding="utf-8")
    return load_instance_config(root), local_cron


def prune_inbox(root: Path, *, retention_days: int | None, now: datetime | None = None) -> list[Path]:
    """Delete applied/rejected proposals older than ``retention_days``. Never pending."""
    if retention_days is None:
        return []
    now = now or datetime.now(timezone.utc)
    removed: list[Path] = []
    applied = Path(root) / "inbox" / "applied"
    if applied.is_dir():
        for path in list(applied.glob("*.md")):
            if path.is_file() and not path.is_symlink() and _age_days(path, now) >= retention_days:
                path.unlink()
                removed.append(path)
    inbox = Path(root) / "inbox"
    if inbox.is_dir():
        for path in list(inbox.glob("*.md")):
            if not path.is_file() or path.is_symlink():
                continue
            try:
                from portable_context.concept import split_frontmatter

                meta, _body = split_frontmatter(path.read_text(encoding="utf-8"))
            except Exception:
                continue
            if str(meta.get("review") or "").strip() != "rejected":
                continue
            if _age_days(path, now) >= retention_days:
                path.unlink()
                removed.append(path)
    return removed


def _age_days(path: Path, now: datetime) -> float:
    match = INBOX_STAMP_RE.match(path.stem)
    if match:
        stamp = datetime.strptime(match.group(1), "%Y-%m-%dT%H%M").replace(tzinfo=timezone.utc)
        return (now - stamp).total_seconds() / 86400.0
    mtime = datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)
    return (now - mtime).total_seconds() / 86400.0


