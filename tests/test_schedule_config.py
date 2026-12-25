"""Scheduled sync config: cadence knobs, fail-closed validation, workflow cron rewrite."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest
import yaml
from click.testing import CliRunner

from portable_context.cli import main
from portable_context.config import (
    ConfigError,
    ScheduleSpec,
    apply_schedule_updates,
    apply_sources_schedule_updates,
    check_workflow_matches_config,
    convert_named_schedule,
    load_instance_config,
    named_schedule_utc_variants,
    parse_cadence,
    prune_inbox,
    rewrite_workflow_cron,
)
from portable_context.initcmd import init_instance
from portable_context.sync import run_sync


def _inst(tmp_path: Path) -> Path:
    return init_instance(dest=tmp_path / "inst")


def test_framework_schedule_check_is_noop() -> None:
    runner = CliRunner()
    result = runner.invoke(main, ["sync", "schedule", "--check", "--path", "."])
    assert result.exit_code == 0, result.output
    assert "skip" in result.output


def test_byte_size_gib_defaults(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    cfg = load_instance_config(root)
    assert cfg.import_max_total == 2 * 1024 * 1024 * 1024
    assert cfg.import_max_member == 512 * 1024 * 1024


def test_default_cadence_daily_matches_template_cron(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    cfg = load_instance_config(root)
    assert cfg.sync_schedule.cadence == "daily"
    assert cfg.sync_schedule.hour == 7
    assert cfg.sync_schedule.minute == 17
    assert cfg.sync_schedule.timezone == "UTC"
    assert cfg.sync_schedule.github_cron_utc() == "17 7 * * *"
    cron = check_workflow_matches_config(root)
    assert cron == "17 7 * * *"


def test_schedule_weekly_rewrites_only_cron_line(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    wf = root / ".github" / "workflows" / "pctx-sync.yml"
    before = wf.read_text(encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["sync", "schedule", "weekly", "--hour", "9", "--weekday", "fri", "--path", str(root)],
    )
    assert result.exit_code == 0, result.output
    after = wf.read_text(encoding="utf-8")
    before_lines = before.splitlines()
    after_lines = after.splitlines()
    assert len(before_lines) == len(after_lines)
    changed = [i for i, (a, b) in enumerate(zip(before_lines, after_lines)) if a != b]
    assert len(changed) == 1
    assert "cron:" in after_lines[changed[0]]
    assert "contents: write" in after
    assert "permissions:" in after
    data = yaml.safe_load((root / "context.yaml").read_text(encoding="utf-8"))
    assert data["sync"]["cadence"] == "weekly"
    assert data["sync"]["hour"] == 9
    assert data["sync"]["weekday"] == "fri"
    assert check_workflow_matches_config(root)


def test_timezone_converts_to_utc_at_generation_time() -> None:
    winter = datetime(2026, 1, 15, 12, 0, tzinfo=ZoneInfo("UTC"))
    summer = datetime(2026, 7, 15, 12, 0, tzinfo=ZoneInfo("UTC"))
    # 07:17 America/New_York → 12:17 UTC in January (EST), 11:17 UTC in July (EDT).
    spec = ScheduleSpec(cadence="daily", hour=7, minute=17, timezone="America/New_York")
    assert convert_named_schedule(spec, at=winter) == "17 12 * * *"
    assert convert_named_schedule(spec, at=summer) == "17 11 * * *"


def test_refuse_more_frequent_than_hourly() -> None:
    with pytest.raises(ConfigError, match="hourly"):
        parse_cadence("cron:* * * * *")
    with pytest.raises(ConfigError, match="hourly"):
        parse_cadence("cron:*/5 * * * *")
    with pytest.raises(ConfigError, match="hourly"):
        parse_cadence("cron:0,30 * * * *")
    kind, expr = parse_cadence("cron:0 * * * *")
    assert kind == "cron"
    assert expr == "0 * * * *"


def test_refuse_bad_cron_and_tz_and_range(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    runner = CliRunner()
    bad_cron = runner.invoke(main, ["sync", "schedule", "cron:1 2 3", "--path", str(root)])
    assert bad_cron.exit_code != 0
    assert "5 fields" in bad_cron.output
    bad_tz = runner.invoke(
        main, ["sync", "schedule", "daily", "--timezone", "Not/A/Zone", "--path", str(root)]
    )
    assert bad_tz.exit_code != 0
    assert "timezone" in bad_tz.output.lower()
    bad_hour = runner.invoke(main, ["sync", "schedule", "--hour", "25", "--path", str(root)])
    assert bad_hour.exit_code != 0


def test_unknown_config_keys_fail_closed(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    cfg_path = root / "context.yaml"
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    data["sync"]["not_a_real_knob"] = True
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown sync key"):
        load_instance_config(root)
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    del data["sync"]["not_a_real_knob"]
    data["sync"]["dedupe_min_chars"] = 40
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown sync key"):
        load_instance_config(root)


def test_scan_cannot_disable_detectors(jordan: Path, tmp_path: Path) -> None:
    cfg_path = jordan / "context.yaml"
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    data["scan"] = {"enabled": False}
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="disable or loosen"):
        load_instance_config(jordan)
    from portable_context.scan import load_extra_patterns

    with pytest.raises(ValueError, match="disable or loosen"):
        load_extra_patterns(jordan)
    data["scan"] = {"strict": False}
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="strict"):
        load_instance_config(jordan)
    data["scan"] = {"detectors": []}
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="disable or loosen"):
        load_instance_config(jordan)
    data["scan"] = {"extra_patterns": [r"\bcustom-leak\b"]}
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    patterns = load_extra_patterns(jordan)
    assert any(p.search("custom-leak") for p in patterns)


def test_unexpected_workflow_structure_refused(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    wf = root / ".github" / "workflows" / "pctx-sync.yml"
    cfg_path = root / "context.yaml"
    before_cfg = cfg_path.read_bytes()
    wf.write_text("name: nope\non:\n  push:\n", encoding="utf-8")
    before_wf = wf.read_bytes()
    with pytest.raises(ConfigError, match="unexpected workflow"):
        apply_schedule_updates(root, cadence="daily")
    assert cfg_path.read_bytes() == before_cfg
    assert wf.read_bytes() == before_wf
    wf.write_text(
        'name: pctx-sync\non:\n  schedule:\n    - cron: "17 7 * * *"\n    - cron: "0 0 * * *"\n'
        "  workflow_dispatch:\npermissions:\n  contents: write\n",
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="exactly one"):
        rewrite_workflow_cron(wf, "0 8 * * *")


def test_dry_run_schedule_writes_nothing(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    before_cfg = (root / "context.yaml").read_text(encoding="utf-8")
    before_wf = (root / ".github" / "workflows" / "pctx-sync.yml").read_text(encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(
        main, ["sync", "schedule", "monthly", "--dry-run", "--path", str(root)]
    )
    assert result.exit_code == 0, result.output
    assert "dry-run" in result.output
    assert (root / "context.yaml").read_text(encoding="utf-8") == before_cfg
    assert (root / ".github" / "workflows" / "pctx-sync.yml").read_text(encoding="utf-8") == before_wf


def test_check_detects_drift(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    wf = root / ".github" / "workflows" / "pctx-sync.yml"
    text = wf.read_text(encoding="utf-8").replace("17 7 * * *", "0 0 * * *")
    wf.write_text(text, encoding="utf-8")
    runner = CliRunner()
    result = runner.invoke(main, ["sync", "schedule", "--check", "--path", str(root)])
    assert result.exit_code != 0
    assert "does not match" in result.output


def test_sources_schedule_prints_examples(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    runner = CliRunner()
    result = runner.invoke(
        main, ["sources", "schedule", "weekly", "--weekday", "sun", "--path", str(root)]
    )
    assert result.exit_code == 0, result.output
    assert "crontab" in result.output.lower() or "pctx sources run" in result.output
    assert "launchd" in result.output.lower() or "StartCalendarInterval" in result.output
    data = yaml.safe_load((root / "context.yaml").read_text(encoding="utf-8"))
    assert data["sources"]["cadence"] == "weekly"
    assert data["sources"]["weekday"] == "sun"


def test_harnesses_list_or_mapping(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    cfg_path = root / "context.yaml"
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    data["harnesses"] = ["cursor"]
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert load_instance_config(root).harnesses == ["cursor"]
    data["harnesses"] = {"not-a-harness": {"enabled": True}}
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="unknown harness"):
        load_instance_config(root)


def test_import_caps_from_config(tmp_path: Path, jordan: Path) -> None:
    from portable_context.exportzip import import_export_zip, ExportError
    from tests.test_exportzip import chatgpt_export_json, _zip

    cfg_path = jordan / "context.yaml"
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    data.setdefault("import", {})["max_total_bytes"] = 32
    data["import"]["max_member_bytes"] = 32
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    zpath = _zip(tmp_path / "c.zip", {"conversations.json": chatgpt_export_json()})
    with pytest.raises(ExportError, match="exceeds"):
        import_export_zip(jordan, zpath)


def test_inbox_retention_prunes_applied_and_rejected_not_pending(jordan: Path) -> None:
    applied = jordan / "inbox" / "applied"
    applied.mkdir(parents=True, exist_ok=True)
    old = applied / "2020-01-01T0100-manual.md"
    old.write_text("---\ntype: lesson\nid: lesson.old\ntitle: Old\nreview: approved\n---\n.\n", encoding="utf-8")
    rejected = jordan / "inbox" / "2020-01-02T0100-manual.md"
    rejected.write_text(
        "---\ntype: lesson\nid: lesson.rej\ntitle: Rej\nreview: rejected\n---\n.\n",
        encoding="utf-8",
    )
    pending = jordan / "inbox" / "2020-01-03T0100-manual.md"
    pending.write_text(
        "---\ntype: lesson\nid: lesson.pend\ntitle: Pend\nreview: pending\n---\n.\n",
        encoding="utf-8",
    )
    removed = prune_inbox(jordan, retention_days=30)
    names = {p.name for p in removed}
    assert old.name in names
    assert rejected.name in names
    assert pending.name not in names
    assert pending.is_file()
    assert not old.exists()
    assert not rejected.exists()


def test_retention_runs_during_sync(jordan: Path) -> None:
    cfg_path = jordan / "context.yaml"
    data = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    data.setdefault("inbox", {})["retention_days"] = 1
    cfg_path.write_text(yaml.safe_dump(data), encoding="utf-8")
    applied = jordan / "inbox" / "applied"
    applied.mkdir(parents=True, exist_ok=True)
    old = applied / "2020-01-01T0100-manual.md"
    old.write_text("---\ntype: lesson\nid: lesson.gone\ntitle: Gone\nreview: approved\n---\n.\n", encoding="utf-8")
    result = run_sync(jordan, commit=False)
    assert not old.exists()
    assert "pruned" in (result.message or "")


def test_tests_yml_runs_schedule_check() -> None:
    text = Path(".github/workflows/tests.yml").read_text(encoding="utf-8")
    assert "pctx sync schedule --check" in text
    tmpl = Path("templates/instance/.github/workflows/pctx-sync.yml").read_text(encoding="utf-8")
    assert "pctx sync schedule --check" in tmpl


def test_readme_customize_and_fixed_list() -> None:
    readme = Path("README.md").read_text(encoding="utf-8")
    assert "## Customize" in readme
    assert "sync.cadence" in readme
    assert "Deliberately fixed" in readme
    assert "No ChatGPT connector" in readme
    assert "contents: write" in readme
    assert "scheduled sync" in readme.lower() or "Scheduled sync" in readme
    assert "written verbatim" in readme
    assert "cursor only" in readme.lower() or "cursor` enabled" in readme


def test_monthly_utc_date_boundary_refused() -> None:
    auckland = ScheduleSpec(
        cadence="monthly", hour=7, minute=17, monthday=1, timezone="Pacific/Auckland"
    )
    with pytest.raises(ConfigError, match="midnight|every month"):
        convert_named_schedule(auckland, at=datetime(2026, 1, 15, 12, tzinfo=ZoneInfo("UTC")))
    ny = ScheduleSpec(
        cadence="monthly", hour=23, minute=17, monthday=28, timezone="America/New_York"
    )
    with pytest.raises(ConfigError, match="midnight|every month"):
        convert_named_schedule(ny, at=datetime(2026, 1, 15, 12, tzinfo=ZoneInfo("UTC")))


def test_weekly_shifts_weekday_across_midnight() -> None:
    spec = ScheduleSpec(
        cadence="weekly", hour=0, minute=17, weekday="mon", timezone="Pacific/Auckland"
    )
    cron = convert_named_schedule(spec, at=datetime(2026, 1, 15, 12, tzinfo=ZoneInfo("UTC")))
    assert cron == "17 11 * * 0"


def test_cron_cadence_written_verbatim_never_converted(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    expr = "0 12 15 * 1"
    runner = CliRunner()
    result = runner.invoke(main, ["sync", "schedule", f"cron:{expr}", "--path", str(root)])
    assert result.exit_code == 0, result.output
    assert expr in (root / ".github" / "workflows" / "pctx-sync.yml").read_text(encoding="utf-8")
    data = yaml.safe_load((root / "context.yaml").read_text(encoding="utf-8"))
    assert data["sync"]["cadence"] == f"cron:{expr}"
    assert "CRON_TZ=UTC" in result.output
    assert "launchd: use the crontab line" in result.output
    with_tz = runner.invoke(
        main,
        ["sync", "schedule", f"cron:{expr}", "--timezone", "America/New_York", "--path", str(root)],
    )
    assert with_tz.exit_code != 0
    assert "verbatim" in with_tz.output.lower() or "UTC" in with_tz.output
    with_hour = runner.invoke(
        main, ["sync", "schedule", f"cron:{expr}", "--hour", "9", "--path", str(root)]
    )
    assert with_hour.exit_code != 0
    check = runner.invoke(main, ["sync", "schedule", "--check", "--path", str(root)])
    assert check.exit_code == 0, check.output
    mappable = runner.invoke(main, ["sync", "schedule", "cron:0 12 * * *", "--path", str(root)])
    assert mappable.exit_code == 0, mappable.output
    assert "launchd: use the crontab line" in mappable.output
    assert "launchd snippet (UTC" not in mappable.output


def test_check_accepts_dst_offsets_this_and_next_year(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    wf = root / ".github" / "workflows" / "pctx-sync.yml"
    apply_schedule_updates(root, hour=7, minute=17, timezone="America/New_York")
    for expr in ("17 12 * * *", "17 11 * * *"):
        rewrite_workflow_cron(wf, expr)
        assert check_workflow_matches_config(root) == expr
    apply_schedule_updates(root, hour=7, minute=17, timezone="Europe/London")
    for expr in ("17 7 * * *", "17 6 * * *"):
        rewrite_workflow_cron(wf, expr)
        assert check_workflow_matches_config(root) == expr
    apply_schedule_updates(root, hour=7, minute=17, timezone="Asia/Kolkata")
    rewrite_workflow_cron(wf, "47 1 * * *")
    assert check_workflow_matches_config(root) == "47 1 * * *"
    variants = named_schedule_utc_variants(
        ScheduleSpec(cadence="daily", hour=7, minute=17, timezone="Asia/Kolkata")
    )
    assert variants == {"47 1 * * *"}
    rewrite_workflow_cron(wf, "17 7 * * *")
    with pytest.raises(ConfigError, match="does not match"):
        check_workflow_matches_config(root)


def test_workflow_cron_must_be_quoted_on_one_line(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    wf = root / ".github" / "workflows" / "pctx-sync.yml"
    original = wf.read_text(encoding="utf-8")
    wf.write_text(original.replace('- cron: "17 7 * * *"', "- cron: |\n        17 7 * * *"), encoding="utf-8")
    with pytest.raises(ConfigError, match="exactly one"):
        apply_schedule_updates(root, cadence="daily")
    wf.write_text(original.replace('- cron: "17 7 * * *"', "- cron:\n        '17 7 * * *'"), encoding="utf-8")
    with pytest.raises(ConfigError, match="exactly one"):
        check_workflow_matches_config(root)
    wf.write_text(original.replace('- cron: "17 7 * * *"', "- cron: 17 7 * * *"), encoding="utf-8")
    with pytest.raises(ConfigError, match="exactly one"):
        rewrite_workflow_cron(wf, "0 8 * * *")


def test_schedule_preserves_yaml_comments(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    path = root / "context.yaml"
    text = path.read_text(encoding="utf-8")
    text = text.replace("privacy:", "# keep-me-please\nprivacy:")
    path.write_text(text, encoding="utf-8")
    apply_schedule_updates(root, cadence="weekly", hour=9)
    after = path.read_text(encoding="utf-8")
    assert "# keep-me-please" in after
    data = yaml.safe_load(after)
    assert data["sync"]["cadence"] == "weekly"
    assert data["sync"]["hour"] == 9
    prefix, rest = after.split("\nsync:\n", 1)
    _sync_block, rest_after = rest.split("\nsources:\n", 1)
    flow = (
        prefix
        + "\nsync: {cadence: daily, hour: 7, minute: 17, weekday: mon, "
        + "monthday: 1, timezone: UTC, auto_approve: false}\n"
        + "sources:\n"
        + rest_after
    )
    path.write_text(flow, encoding="utf-8")
    with pytest.raises(ConfigError, match="unusual layout"):
        apply_schedule_updates(root, cadence="weekly")


def test_compile_budgets_refuse_zero_float_bool(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    path = root / "context.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["compile"]["core_max_bytes"] = 0
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match=">= 256"):
        load_instance_config(root)
    data["compile"]["core_max_bytes"] = -5
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match=">= 256"):
        load_instance_config(root)
    data["compile"]["core_max_bytes"] = 1.5
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="float"):
        load_instance_config(root)
    data["compile"]["core_max_bytes"] = True
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="boolean"):
        load_instance_config(root)
    data["compile"]["core_max_bytes"] = 24000
    data["compile"]["core_max_lines"] = 0
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match=">= 10"):
        load_instance_config(root)


def test_auto_approve_must_be_yaml_boolean(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    path = root / "context.yaml"
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    data["sync"]["auto_approve"] = "true"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="YAML boolean"):
        load_instance_config(root)


def test_default_harnesses_cursor_only(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    assert load_instance_config(root).harnesses == ["cursor"]
    runner = CliRunner()
    home = tmp_path / "home"
    result = runner.invoke(
        main, ["install", "--path", str(root), "--dry-run", "--home", str(home)]
    )
    assert result.exit_code == 0, result.output
    assert "CLAUDE.md" not in result.output
    from portable_context.pull import enabled_harnesses

    assert enabled_harnesses(root, None) == ["cursor"]


def test_schedule_refusal_leaves_files_byte_identical(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    cfg_path = root / "context.yaml"
    wf_path = root / ".github" / "workflows" / "pctx-sync.yml"
    before_cfg = cfg_path.read_bytes()
    before_wf = wf_path.read_bytes()
    wf_path.unlink()
    with pytest.raises(ConfigError, match="missing"):
        apply_schedule_updates(root, cadence="weekly")
    assert cfg_path.read_bytes() == before_cfg
    assert not wf_path.exists()
    wf_path.parent.mkdir(parents=True, exist_ok=True)
    wf_path.write_bytes(before_wf)
    wf_path.write_text(
        wf_path.read_text(encoding="utf-8").replace('- cron: "17 7 * * *"', "- cron: |\n        17 7 * * *"),
        encoding="utf-8",
    )
    refused_wf = wf_path.read_bytes()
    with pytest.raises(ConfigError):
        apply_schedule_updates(root, cadence="weekly")
    assert cfg_path.read_bytes() == before_cfg
    assert wf_path.read_bytes() == refused_wf


def test_context_yaml_write_failure_restores_workflow(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _inst(tmp_path)
    cfg_path = root / "context.yaml"
    wf_path = root / ".github" / "workflows" / "pctx-sync.yml"
    before_cfg = cfg_path.read_bytes()
    before_wf = wf_path.read_bytes()
    orig = Path.write_text

    def boom(self: Path, data: str, *args: object, **kwargs: object) -> int:
        if self.name == "context.yaml":
            raise OSError("disk full")
        return orig(self, data, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "write_text", boom)
    with pytest.raises(OSError, match="disk full"):
        apply_schedule_updates(root, cadence="weekly")
    assert cfg_path.read_bytes() == before_cfg
    assert wf_path.read_bytes() == before_wf


def test_named_cadence_crontab_prefixes_non_utc_cron_tz(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    result = CliRunner().invoke(
        main,
        [
            "sync",
            "schedule",
            "daily",
            "--timezone",
            "America/New_York",
            "--path",
            str(root),
        ],
    )
    assert result.exit_code == 0, result.output
    assert "CRON_TZ=America/New_York" in result.output
    assert "Mac's own timezone" in result.output
    assert "StartCalendarInterval" in result.output


def test_schedule_appends_missing_section_byte_for_byte(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    path = root / "context.yaml"
    original = path.read_text(encoding="utf-8")
    stripped, n = re.subn(r"(?m)^sync:\n(?:[ \t].*\n)*", "", original)
    assert n == 1
    path.write_text(stripped, encoding="utf-8")
    before = path.read_bytes()
    apply_schedule_updates(root, cadence="weekly")
    after = path.read_bytes()
    prefix = before if before.endswith(b"\n") else before + b"\n"
    assert after.startswith(prefix)
    data = yaml.safe_load(after.decode("utf-8"))
    assert data["sync"]["cadence"] == "weekly"
    assert data["name"] == yaml.safe_load(original)["name"]

    src_stripped, src_n = re.subn(r"(?m)^sources:\n(?:[ \t].*\n)*", "", original)
    assert src_n == 1
    path.write_text(src_stripped, encoding="utf-8")
    src_before = path.read_bytes()
    apply_sources_schedule_updates(root, cadence="weekly")
    src_after = path.read_bytes()
    src_prefix = src_before if src_before.endswith(b"\n") else src_before + b"\n"
    assert src_after.startswith(src_prefix)
    src_data = yaml.safe_load(src_after.decode("utf-8"))
    assert src_data["sources"]["cadence"] == "weekly"

    flow = re.sub(r"(?m)^sync:\n(?:[ \t].*\n)*", "sync: { cadence: daily }\n", original)
    path.write_text(flow, encoding="utf-8")
    before_flow = path.read_bytes()
    with pytest.raises(ConfigError, match="unusual"):
        apply_schedule_updates(root, cadence="weekly")
    assert path.read_bytes() == before_flow


def test_schedule_refuses_unparseable_context_yaml(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    path = root / "context.yaml"
    wf = root / ".github" / "workflows" / "pctx-sync.yml"
    path.write_text("sync: [\n  broken\n", encoding="utf-8")
    before_cfg = path.read_bytes()
    before_wf = wf.read_bytes()
    with pytest.raises(ConfigError, match="cannot parse context.yaml"):
        apply_schedule_updates(root, cadence="weekly")
    assert path.read_bytes() == before_cfg
    assert wf.read_bytes() == before_wf
    with pytest.raises(ConfigError, match="cannot parse context.yaml"):
        apply_sources_schedule_updates(root, cadence="weekly")
    assert path.read_bytes() == before_cfg
    runner = CliRunner()
    result = runner.invoke(main, ["sync", "schedule", "weekly", "--path", str(root)])
    assert result.exit_code != 0
    assert "cannot parse context.yaml" in result.output
    assert "Traceback" not in result.output
    src = runner.invoke(main, ["sources", "schedule", "weekly", "--path", str(root)])
    assert src.exit_code != 0
    assert "cannot parse context.yaml" in src.output
    assert "Traceback" not in src.output
    assert path.read_bytes() == before_cfg
    assert wf.read_bytes() == before_wf


def test_schedule_refuses_yaml_document_end_marker(tmp_path: Path) -> None:
    root = _inst(tmp_path)
    path = root / "context.yaml"
    wf = root / ".github" / "workflows" / "pctx-sync.yml"
    original = path.read_text(encoding="utf-8")
    stripped, n = re.subn(r"(?m)^sync:\n(?:[ \t].*\n)*", "", original)
    assert n == 1
    path.write_text(stripped.rstrip() + "\n...\n", encoding="utf-8")
    before_cfg = path.read_bytes()
    before_wf = wf.read_bytes()
    with pytest.raises(ConfigError, match="cannot safely update"):
        apply_schedule_updates(root, cadence="weekly")
    assert path.read_bytes() == before_cfg
    assert wf.read_bytes() == before_wf
    runner = CliRunner()
    result = runner.invoke(main, ["sync", "schedule", "weekly", "--path", str(root)])
    assert result.exit_code != 0
    assert "cannot safely update" in result.output
    assert "Traceback" not in result.output
    assert path.read_bytes() == before_cfg
    assert wf.read_bytes() == before_wf
