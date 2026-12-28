"""CORE must keep every always-on entry whole (fictional data only)."""

from __future__ import annotations

from pathlib import Path

from portable_context.compile import compile_instance


def _concept(path: Path, kind: str, ident: str, body: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        f"---\ntype: {kind}\nid: {ident}\ntitle: {ident}\nstatus: active\n"
        f"confidence: high\ncreated_at: 2026-12-01\nupdated_at: 2026-12-01\n"
        f"privacy: instance_only\ngenerated: false\nverified: true\ncore: true\n"
        f"---\n\n# {ident}\n\n## Observations\n{body}\n\n## Relations\n- relates_to [[Other]]\n",
        encoding="utf-8",
    )


def test_every_rule_and_long_entry_survives(tmp_path: Path) -> None:
    rules = [f"- [rule] Fictional rule number {n}." for n in range(1, 13)]
    long_pref = "- [preference] " + "Jordan likes detail. " * 30 + "END-OF-PREF"
    _concept(tmp_path / "behavior/rules.md", "behavior_rule", "rule.all", "\n".join(rules))
    _concept(tmp_path / "preferences/depth.md", "preference", "pref.depth", long_pref)
    (tmp_path / "context.yaml").write_text(
        "schema_version: 1\nname: jordan\nframework: example/framework@v0.1.0\n",
        encoding="utf-8",
    )

    compile_instance(tmp_path)
    core = (tmp_path / "CORE.md").read_text(encoding="utf-8")

    for rule in rules:
        assert rule in core
    assert long_pref in core
    assert "…" not in core
    assert "relates_to" not in core
