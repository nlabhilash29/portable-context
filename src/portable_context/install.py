"""Install Core + skills into harnesses via rulesync. No hand-rolled adapters."""

from __future__ import annotations

from pathlib import Path

from portable_context.compile import compile_instance
from portable_context.rulesync_wrap import (
    RULESYNC_MISSING_HINT,
    SUPPORTED_HARNESSES,
    backup_existing,
    expected_install_paths,
    file_digest,
    find_rulesync,
    parse_rulesync_plan,
    prune_identical_backups,
    refuse_symlinked_merge_targets,
    restore_unmanaged,
    run_rulesync_generate,
)

# Re-export for cli / tests
__all__ = ["SUPPORTED_HARNESSES", "RULESYNC_MISSING_HINT", "install"]


def install(
    instance_root: Path,
    *,
    harnesses: list[str],
    dry_run: bool = False,
    home: Path | None = None,
    with_hooks: bool = True,
    project: str | None = None,
    dest: Path | None = None,
) -> list[Path]:
    home = (Path(home).expanduser() if home else Path.home()).resolve()
    instance_root = Path(instance_root).expanduser().resolve()
    if project:
        from portable_context.bundle import pull_projects

        target = (Path(dest).expanduser().resolve() if dest else Path.cwd())
        if dry_run:
            compile_instance(instance_root)
            names = [
                target / "AGENTS.md",
                target / "CLAUDE.md",
                target / ".cursor" / "rules" / "portable-context.md",
                target / "render" / f"chatgpt-{project}.txt",
                target / "render" / f"claude-project-{project}.md",
            ]
            if "claude-project" in harnesses:
                names.append(target / "claude-project" / project / "instructions.md")
            if "chatgpt-project" in harnesses:
                names.append(target / "chatgpt-project" / project / "instructions.txt")
            if "grok" in harnesses:
                names.append(target / "grok-project" / project / "instructions.md")
            if "grok-bot" in harnesses:
                names.append(target / "skills" / project / "SKILL.md")
            return names
        return pull_projects(instance_root, [project], target, harnesses=harnesses)
    compile_instance(instance_root)

    for h in harnesses:
        if h not in SUPPORTED_HARNESSES:
            raise SystemExit(
                f"Harness {h!r} is not in the MVP set. "
                f"Supported: {', '.join(SUPPORTED_HARNESSES)}. See docs/harnesses.md."
            )

    expected = expected_install_paths(home, harnesses, with_hooks=with_hooks)

    if not find_rulesync():
        if dry_run:
            return expected
        raise SystemExit(RULESYNC_MISSING_HINT)

    backups: list[Path] = []
    before: dict[Path, str | None] = {}
    if not dry_run:
        refuse_symlinked_merge_targets(expected)
        before = {p.resolve(): file_digest(p) for p in expected}
        backups = backup_existing(expected)

    stdout = ""
    try:
        try:
            code, stdout, stderr = run_rulesync_generate(
                instance_root,
                harnesses=harnesses,
                dry_run=dry_run,
                home=home,
                with_hooks=with_hooks,
            )
        except FileNotFoundError as exc:
            if dry_run:
                return expected
            raise SystemExit(RULESYNC_MISSING_HINT) from exc

        if code != 0 and not dry_run:
            raise SystemExit(
                "rulesync generate failed "
                f"(exit {code}).\n{stderr or stdout}"
            )

        planned = parse_rulesync_plan(
            stdout,
            base=home,
            claude_dir=home / ".claude",
        )
        seen = {p.resolve() for p in expected}
        out = list(expected)
        for p in planned:
            resolved = p.resolve()
            if resolved not in seen:
                seen.add(resolved)
                out.append(resolved)
        return out
    finally:
        if not dry_run and backups:
            restore_unmanaged(backups, before=before)
            prune_identical_backups(backups)
