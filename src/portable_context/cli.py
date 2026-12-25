"""pctx command-line interface."""

from __future__ import annotations

import sys
from pathlib import Path

import click
import yaml

from portable_context import __version__
from portable_context.bundle import (
    BundleError,
    apply_import_plans,
    format_import_plans,
    link_projects,
    parse_import_map,
    plan_imports,
    pull_projects,
)
from portable_context.compile import compile_instance
from portable_context.concept import ConceptParseError, split_frontmatter
from portable_context.distill import distill_path
from portable_context.hook import enqueue as hook_enqueue
from portable_context.initcmd import create_private_github_repo, init_instance
from portable_context.install import SUPPORTED_HARNESSES, install
from portable_context.inbox import (
    BlockedProjectError,
    _find_by_id,
    apply_proposal,
    import_conversation,
    list_inbox,
    propose,
    set_review,
)
from portable_context.sync import SyncError, is_instance_root, run_sync
from portable_context.paths import default_home
from portable_context.providers import MissingKeyError
from portable_context.pull import pull as pull_instance
from portable_context.install_spec import pip_git_spec
from portable_context.scan import default_public_root, scan_tree


def _echo_schedule_examples(
    *,
    spec,
    command: str,
    label: str,
    args: list[str],
) -> None:
    from portable_context.config import format_crontab, format_launchd_plist

    if spec.cadence == "cron":
        expr = spec.cron_expr or spec.local_cron()
        click.echo("crontab (UTC; CRON_TZ=UTC where supported):")
        click.echo(f"  {format_crontab(expr, command, utc=True)}")
        click.echo("launchd: use the crontab line")
        return
    zone = spec.timezone
    if zone and zone != "UTC":
        click.echo(f"local crontab (clock in {zone}; CRON_TZ={zone} where supported):")
        click.echo(f"  {format_crontab(spec.local_cron(), command, timezone=zone)}")
    else:
        click.echo("local crontab (clock in the configured timezone):")
        click.echo(f"  {format_crontab(spec.local_cron(), command)}")
    click.echo("launchd snippet (uses the Mac's own timezone, not written):")
    click.echo(
        format_launchd_plist(
            label=label,
            args=args,
            hour=spec.hour,
            minute=spec.minute,
            weekday=spec.weekday if spec.cadence == "weekly" else None,
            monthday=spec.monthday if spec.cadence == "monthly" else None,
        ),
        nl=False,
    )


def _refuse_unresolved(path: Path) -> Path:
    from portable_context.bundle import refuse_symlinks

    raw = Path(path).expanduser()
    try:
        refuse_symlinks(raw)
    except BundleError as exc:
        raise click.ClickException(str(exc)) from exc
    return raw


def _instance_path(path: Path | None) -> Path:
    if path:
        return _refuse_unresolved(path).resolve()
    import os

    env_path = os.environ.get("PCTX_PATH")
    if env_path:
        candidate = _refuse_unresolved(Path(env_path)).resolve()
        if (candidate / "context.yaml").is_file():
            return candidate
    home = Path(default_home()).expanduser()
    if (home / "context.yaml").is_file():
        return _refuse_unresolved(home).resolve()
    cwd = Path.cwd()
    if (cwd / "context.yaml").is_file():
        return _refuse_unresolved(cwd).resolve()
    raise click.ClickException("no instance found; pass --path or set PCTX_HOME / run from an instance directory")


@click.group()
@click.version_option(__version__, prog_name="pctx")
def main() -> None:
    """Portable Context CLI — own a harness-disposable context layer."""


@main.command()
@click.option("--repo", help="GitHub owner/name for the new instance (written into context.yaml).")
@click.option("--path", "dest", type=click.Path(), default=None, help="Directory for the instance (default ~/.portable-context).")
@click.option("--force", is_flag=True, help="Overwrite template files in a non-empty directory.")
@click.option("--github", is_flag=True, help="Create a private GitHub repo with gh (requires --repo).")
def init(repo: str | None, dest: str | None, force: bool, github: bool) -> None:
    """Create a new instance from templates/instance (no personal data)."""
    if github and not repo:
        raise click.ClickException("--github requires --repo owner/name")
    try:
        path = init_instance(
            dest=Path(dest) if dest else None,
            repo=repo,
            force=force,
        )
    except BundleError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"initialized instance at {path}")
    click.echo("next: edit profile/working-style.md, then `pctx compile && pctx install --harness cursor`")
    if github and repo:
        try:
            create_private_github_repo(path, repo)
        except SystemExit as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"created private GitHub repo {repo}")
    elif repo:
        click.echo(f"optional: gh repo create {repo} --private --source {path} --push")


@main.command()
@click.argument("slugs", nargs=-1)
@click.option("--repo", envvar="PCTX_REPO", help="owner/name or git URL. Reads PCTX_REPO.")
@click.option("--path", "instance_path", type=click.Path(), help="Local instance directory (skips clone).")
@click.option("--home", type=click.Path(), envvar="PCTX_HOME", help="Clone destination (default ~/.portable-context).")
@click.option("--dest", type=click.Path(), default=None, help="Workdir for named project pull (default: cwd).")
@click.option(
    "--harness",
    "harnesses",
    multiple=True,
    help="cursor | claude-code | claude-project | chatgpt-project | grok | grok-bot (repeatable).",
)
@click.option("--dry-run", is_flag=True, help="Compile, then list harness files without writing them.")
@click.option("--skip-install", is_flag=True, help="Fetch + compile only.")
@click.option(
    "--allow-private",
    is_flag=True,
    default=False,
    help="Owner-only: export named instance_only bundles to a local --dest outside git. Per invocation; not a config or env default.",
)
def pull(
    slugs: tuple[str, ...],
    repo: str | None,
    instance_path: str | None,
    home: str | None,
    dest: str | None,
    harnesses: tuple[str, ...],
    dry_run: bool,
    skip_install: bool,
    allow_private: bool,
) -> None:
    """With slugs: write those bundles into --dest. With no args: clone/fetch + global install."""
    if allow_private and not slugs:
        raise click.ClickException(
            "--allow-private requires named project slugs and --dest"
        )
    if slugs:
        if allow_private and not dest:
            raise click.ClickException(
                "--allow-private requires --dest (a local directory outside git)"
            )
        root = _instance_path(Path(instance_path) if instance_path else None)
        if allow_private and dest:
            from portable_context.bundle import refuse_nonlocal_dest_string

            try:
                refuse_nonlocal_dest_string(dest)
            except BundleError as exc:
                raise click.ClickException(str(exc)) from exc
        target = Path(dest).expanduser() if dest else Path.cwd()
        try:
            written = pull_projects(
                root,
                list(slugs),
                target,
                harnesses=list(harnesses) or None,
                dry_run=dry_run,
                allow_private=allow_private,
            )
        except (BundleError, ConceptParseError, ValueError, OSError) as exc:
            raise click.ClickException(str(exc)) from exc
        click.echo(f"instance: {root}")
        prefix = "DRY-RUN would write:" if dry_run else "wrote:"
        click.echo(prefix)
        for path in written:
            click.echo(f"  {path}")
        return
    try:
        gated_path = (
            _instance_path(Path(instance_path)) if instance_path else None
        )
        root, written = pull_instance(
            repo=repo,
            instance_path=gated_path,
            home=Path(home) if home else None,
            harnesses=list(harnesses) or None,
            dry_run=dry_run,
            skip_install=skip_install,
        )
    except (BundleError, SystemExit, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"instance: {root}")
    prefix = "DRY-RUN would write:" if dry_run else "wrote:"
    click.echo(prefix)
    for path in written:
        click.echo(f"  {path}")


@main.command()
@click.option("--path", "instance_path", type=click.Path(), default=None)
def compile(instance_path: str | None) -> None:
    """Generate CORE.md, ChatGPT paste slice, and .rulesync/ staging. No LLM."""
    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        written = compile_instance(root)
    except (BundleError, ConceptParseError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"compiled {root}")
    for name, path in written.items():
        data = path.read_bytes()
        lines = path.read_text(encoding="utf-8").count("\n")
        click.echo(f"  {name}: {lines} lines, {len(data)} bytes → {path}")


@main.command("install")
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--harness", "harnesses", multiple=True, required=False, help="claude-code | cursor (repeatable).")
@click.option("--dry-run", is_flag=True, help="List files that would be written.")
@click.option("--home", type=click.Path(), help="Override home directory (default: ~).")
@click.option("--no-hooks", is_flag=True, help="Skip optional hook fragments.")
def install_cmd(
    instance_path: str | None,
    harnesses: tuple[str, ...],
    dry_run: bool,
    home: str | None,
    no_hooks: bool,
) -> None:
    """Stage .rulesync/ from CORE.md and run rulesync generate (user-scope). No LLM."""
    root = _instance_path(Path(instance_path) if instance_path else None)
    from portable_context.config import load_instance_config

    names = list(harnesses) or [
        h
        for h in load_instance_config(root).harnesses
        if h in SUPPORTED_HARNESSES
    ] or ["cursor"]
    for h in names:
        if h not in SUPPORTED_HARNESSES:
            raise click.ClickException(
                f"unsupported harness {h!r}; MVP supports {', '.join(SUPPORTED_HARNESSES)}"
            )
    try:
        written = install(
            root,
            harnesses=names,
            dry_run=dry_run,
            home=(Path(home).expanduser() if home else Path.home()).resolve(),
            with_hooks=not no_hooks,
        )
    except (BundleError, ConceptParseError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    prefix = "DRY-RUN would write:" if dry_run else "wrote:"
    click.echo(prefix)
    for path in written:
        click.echo(f"  {path}")


@main.command()
@click.option("--path", "root", type=click.Path(), default=None, help="Tree to scan (default: cwd / framework root).")
@click.option("--public", is_flag=True, help="Public-repo policy (name/employer denylist, examples/).")
def scan(root: str | None, public: bool) -> None:
    """Privacy scanner (regex, entropy, denylist). No LLM."""
    target = Path(root).expanduser() if root else (default_public_root() if public else Path.cwd())
    try:
        findings = scan_tree(target, public=public)
    except (ValueError, BundleError) as exc:
        raise click.ClickException(str(exc)) from exc
    if not findings:
        click.echo(f"scan {'--public ' if public else ''}clean: {target}")
        return
    for finding in findings:
        click.echo(finding.format(), err=True)
    click.echo(f"{len(findings)} finding(s)", err=True)
    raise SystemExit(1)


@main.command("import")
@click.option("--from", "source", type=click.Path(exists=True), required=True, help="Folder or Claude/ChatGPT export.zip.")
@click.option("--slug", required=False, default=None, help="Bundle slug (single-folder import). Omit to auto-detect child folders.")
@click.option("--map", "maps", multiple=True, help="slug=path or a YAML mapping file (repeatable).")
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--force", is_flag=True, help="Overwrite an existing bundle directory.")
@click.option("--dry-run", is_flag=True, help="Print planned bundles and scanner findings; do not write.")
@click.option(
    "--max-size",
    type=int,
    default=None,
    help="Max total uncompressed bytes for an export zip (default 2GiB; 512MiB per member).",
)
def import_cmd(
    source: str,
    slug: str | None,
    maps: tuple[str, ...],
    instance_path: str | None,
    force: bool,
    dry_run: bool,
    max_size: int | None,
) -> None:
    """Turn a folder tree or a Claude/ChatGPT export zip into project bundles. Scans first."""
    from portable_context.scan import load_extra_patterns

    root = _instance_path(Path(instance_path) if instance_path else None)
    from portable_context.bundle import resolve_import_source

    src_path = Path(source)
    try:
        if src_path.is_file():
            from portable_context.exportzip import format_export_plan, import_export_zip

            plan = import_export_zip(
                root, src_path, dry_run=dry_run, force=force, max_size=max_size
            )
            click.echo(format_export_plan(plan), nl=False)
            if dry_run:
                click.echo("dry-run: no files written")
            else:
                for dest in plan.written:
                    click.echo(str(dest))
            if plan.skipped_findings:
                raise BundleError(
                    "privacy scan failed; skipped groups with findings (see listing)"
                )
            return
        src = resolve_import_source(src_path)
        mapping = parse_import_map(list(maps), src) if maps else None
        extra = load_extra_patterns(root)
        plans = plan_imports(
            src, slug=slug, mapping=mapping, extra=extra, instance_root=root
        )
        if not plans:
            raise BundleError(f"no project bundles detected in {src}; pass --slug or --map")
        click.echo(format_import_plans(plans, source=src), nl=False)
        if any(p.findings for p in plans):
            raise BundleError(
                "privacy scan failed; refuse to import (dry-run still reports findings)"
            )
        if dry_run:
            click.echo("dry-run: no files written")
            return
        for dest in apply_import_plans(root, plans, force=force):
            click.echo(str(dest))
    except (BundleError, ConceptParseError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.command("link")
@click.argument("source_slug")
@click.option("--into", "into_slug", required=True, help="Bundle that gains a read-only attach.")
@click.option("--path", "instance_path", type=click.Path(), default=None)
def link_cmd(source_slug: str, into_slug: str, instance_path: str | None) -> None:
    """Attach project A onto project B (read-only). No LLM."""
    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        manifest = link_projects(root, source_slug, into_slug)
    except (BundleError, ConceptParseError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"linked {source_slug} -> {into_slug}: attach={manifest.attach}")


@main.group()
def inbox() -> None:
    """Write-back proposals (never commit directly to main)."""


@inbox.command("propose")
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--type", "type_name", required=True)
@click.option("--id", "ident", required=True)
@click.option("--title", required=True)
@click.option("--body", default=None, help="Body text; if omitted, read stdin.")
@click.option("--harness", default="manual")
@click.option("--session-id", default=None)
@click.option("--action", default="add", type=click.Choice(["add", "update", "supersede"]))
@click.option("--supersedes", multiple=True, help="Id to mark superseded on apply (repeatable; --action supersede).")
@click.option("--from-file", "from_file", type=click.Path(), default=None)
@click.option("--core/--no-core", "core", default=None, help="Set core; omitted leaves the existing value on update.")
@click.option("--project", "project", default=None, help="Tag this proposal with a bundle slug.")
def inbox_propose(
    instance_path: str | None,
    type_name: str,
    ident: str,
    title: str,
    body: str | None,
    harness: str,
    session_id: str | None,
    action: str,
    supersedes: tuple[str, ...],
    from_file: str | None,
    core: bool | None,
    project: str | None,
) -> None:
    """Write an inbox proposal file."""
    root = _instance_path(Path(instance_path) if instance_path else None)
    if from_file:
        body = Path(from_file).read_text(encoding="utf-8")
    elif body is None:
        body = sys.stdin.read() if not sys.stdin.isatty() else ""
    meta: dict = {"type": type_name, "id": ident, "title": title}
    if core is not None:
        meta["core"] = core
    if project:
        meta["project"] = project
    if action == "supersede" and supersedes:
        meta["supersedes"] = list(supersedes)
    existing = _find_by_id(root, ident) if ident else None
    creating_new = existing is None and action != "update"
    if creating_new:
        propose_body = body or title
    else:
        propose_body = body or ""
    try:
        dest = propose(root, meta=meta, body=propose_body, harness=harness, session_id=session_id, action=action)
    except BundleError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(str(dest))


@inbox.command("apply")
@click.argument("proposal", type=click.Path(exists=True), required=False)
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--all", "apply_all", is_flag=True, help="Apply every review: approved inbox/*.md.")
@click.option("--approved", "approved_only", is_flag=True, help="Apply only proposals with review: approved.")
@click.option("--project", "project", default=None, help="Only apply proposals tagged with this bundle.")
def inbox_apply(
    proposal: str | None,
    instance_path: str | None,
    apply_all: bool,
    approved_only: bool,
    project: str | None,
) -> None:
    """Validate, scan, and merge an inbox proposal into the instance. No LLM."""
    root = _instance_path(Path(instance_path) if instance_path else None)
    paths: list[Path]
    skipped_unreviewed = 0
    if apply_all or approved_only:
        try:
            all_items = list_inbox(root, project=project)
        except BundleError as exc:
            raise click.ClickException(str(exc)) from exc
        paths = []
        for item in all_items:
            try:
                meta, _body = split_frontmatter(item.read_text(encoding="utf-8"))
            except (yaml.YAMLError, ValueError):
                paths.append(item)
                continue
            if str(meta.get("review") or "").strip() == "approved":
                paths.append(item)
            else:
                skipped_unreviewed += 1
        if skipped_unreviewed:
            click.echo(
                f"skipped {skipped_unreviewed} pending or unreviewed proposal(s)"
            )
    elif proposal:
        paths = [Path(proposal).expanduser().resolve()]
    else:
        raise click.ClickException("pass a proposal file, --all, or --approved")
    if not paths:
        click.echo("inbox empty" if not skipped_unreviewed else "inbox: nothing approved to apply")
        return
    failed = 0
    skipped_blocked = 0
    for path in paths:
        try:
            dest = apply_proposal(root, path, project=project)
        except BlockedProjectError as exc:
            if apply_all or approved_only:
                click.echo(f"skipped {path.name}: {exc}")
                skipped_blocked += 1
                continue
            raise click.ClickException(str(exc)) from exc
        except (ValueError, yaml.YAMLError, BundleError) as exc:
            if apply_all or approved_only:
                click.echo(f"failed {path.name}: {exc}", err=True)
                failed += 1
                continue
            raise click.ClickException(str(exc)) from exc
        click.echo(f"applied {path.name} → {dest}")
    if skipped_blocked:
        click.echo(f"skipped {skipped_blocked} denied or hidden proposal(s)")
    if failed:
        raise SystemExit(1)


@inbox.command("import")
@click.argument("file", type=click.Path(exists=True))
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--project", "project", required=True, help="Bundle slug to tag on the proposal.")
@click.option("--type", "type_name", default="lesson")
@click.option("--id", "ident", default=None)
@click.option("--title", default=None)
def inbox_import(
    file: str,
    instance_path: str | None,
    project: str,
    type_name: str,
    ident: str | None,
    title: str | None,
) -> None:
    """Redact a pasted/exported conversation summary into inbox/ only. No LLM."""
    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        dest = import_conversation(
            root, Path(file), project=project, type_name=type_name, ident=ident, title=title
        )
    except (ValueError, BundleError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(str(dest))


@inbox.command("list")
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--project", "project", default=None, help="Only list proposals for this bundle.")
@click.option("--review", "review", default=None, help="Filter by review: pending|approved|rejected.")
def inbox_list(instance_path: str | None, project: str | None, review: str | None) -> None:
    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        items = list_inbox(root, project=project, review=review)
    except BundleError as exc:
        raise click.ClickException(str(exc)) from exc
    if not items:
        click.echo("inbox empty")
        return
    for path in items:
        click.echo(str(path))


@inbox.command("review")
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option(
    "--approve",
    "approve_ids",
    multiple=True,
    help="Proposal id, filename, or path to approve. Refuses if more than one file matches.",
)
@click.option(
    "--reject",
    "reject_ids",
    multiple=True,
    help="Proposal id, filename, or path to reject. Refuses if more than one file matches.",
)
@click.option("--project", "project", default=None)
def inbox_review(
    instance_path: str | None,
    approve_ids: tuple[str, ...],
    reject_ids: tuple[str, ...],
    project: str | None,
) -> None:
    """List pending suggestions; approve or reject one file at a time. Interactive if no flags."""
    from portable_context.concept import split_frontmatter

    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        if approve_ids or reject_ids:
            for ident in approve_ids:
                for path in set_review(root, ident, "approved"):
                    click.echo(f"approved {path.name}")
            for ident in reject_ids:
                for path in set_review(root, ident, "rejected"):
                    click.echo(f"rejected {path.name}")
            return
        items = list_inbox(root, project=project, review="pending")
        if not items:
            items = [p for p in list_inbox(root, project=project) if True]
            pending = []
            for path in items:
                meta, _body = split_frontmatter(path.read_text(encoding="utf-8"))
                if str(meta.get("review") or "pending") == "pending":
                    pending.append(path)
            items = pending
        if not items:
            click.echo("no pending inbox proposals")
            return
        for path in items:
            meta, body = split_frontmatter(path.read_text(encoding="utf-8"))
            ident = str(meta.get("id") or path.stem)
            click.echo(f"{ident}  {meta.get('title') or path.name}  project={meta.get('project') or '-'}")
            preview = (body or "").strip().splitlines()
            if preview:
                click.echo("  " + preview[0][:120])
            if not sys.stdin.isatty():
                continue
            choice = click.prompt(
                "approve / reject / skip",
                default="skip",
                show_default=True,
            ).strip().lower()
            if choice in {"a", "approve", "y", "yes"}:
                set_review(root, path.name, "approved")
                click.echo(f"approved {path.name}")
            elif choice in {"r", "reject", "n", "no"}:
                set_review(root, path.name, "rejected")
                click.echo(f"rejected {path.name}")
    except (ValueError, BundleError) as exc:
        raise click.ClickException(str(exc)) from exc


@main.command()
@click.option("--path", "transcripts", type=click.Path(), required=True, help="Transcript file or directory.")
@click.option("--instance", "instance_path", type=click.Path(), default=None)
@click.option("--provider", default=None, help="openai | anthropic | gemini | groq | openai_compatible")
@click.option("--model", default=None)
@click.option("--base-url", default=None, help="OpenAI-compatible base URL (Ollama, vLLM, mock).")
def distill(
    transcripts: str,
    instance_path: str | None,
    provider: str | None,
    model: str | None,
    base_url: str | None,
) -> None:
    """Extract inbox proposals from transcripts (BYOK)."""
    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        written = distill_path(
            Path(transcripts),
            root,
            provider=provider,
            model=model,
            base_url=base_url,
        )
    except (MissingKeyError, BundleError) as exc:
        click.echo(str(exc), err=True)
        raise SystemExit(1) from exc
    click.echo(f"wrote {len(written)} inbox proposal(s)")
    for path in written:
        click.echo(f"  {path}")


@main.group()
def hook() -> None:
    """Harness lifecycle helpers. Enqueue only — no distill."""


@hook.command("enqueue")
@click.option("--harness", default="unknown")
@click.option("--path", "instance_path", type=click.Path(), default=None)
def hook_enqueue_cmd(harness: str, instance_path: str | None) -> None:
    try:
        dest = hook_enqueue(
            harness=harness,
            instance_path=_instance_path(Path(instance_path)) if instance_path else None,
        )
    except BundleError as exc:
        raise click.ClickException(str(exc)) from exc
    if dest is not None:
        click.echo(str(dest))


def _mcp_run(
    instance_path: str | None,
    *,
    http: bool,
    port: int | None,
    host: str,
) -> None:
    try:
        import mcp as _mcp  # noqa: F401
    except ImportError as exc:
        raise click.ClickException(
            "MCP extra is not installed. Run: "
            f'pip install "{pip_git_spec(extra="mcp")}"'
        ) from exc
    try:
        from portable_context.mcp_server import require_http_token, run_http, run_stdio
    except ImportError as exc:
        raise click.ClickException(
            f"MCP SDK import failed (need mcp>=1.2,<2): {exc}"
        ) from exc
    root = _instance_path(Path(instance_path) if instance_path else None)
    from portable_context.bundle import refuse_symlinks

    try:
        refuse_symlinks(root)
    except BundleError as exc:
        raise click.ClickException(str(exc)) from exc
    if not http:
        run_stdio(root)
        return
    try:
        require_http_token()
    except RuntimeError as exc:
        raise click.ClickException(str(exc)) from exc
    import os

    bind_port = int(port if port is not None else os.environ.get("PORT", "8000"))
    run_http(root, host=host, port=bind_port)


@main.command("mcp")
@click.option("--path", "instance_path", type=click.Path(), default=None, help="Instance directory (or PCTX_PATH).")
@click.option("--http", is_flag=True, help="Serve streamable HTTP instead of stdio.")
@click.option("--port", type=int, default=None, help="HTTP port (default: $PORT or 8000).")
@click.option("--host", default="0.0.0.0", show_default=True, help="HTTP bind address.")
def mcp_cmd(
    instance_path: str | None,
    http: bool,
    port: int | None,
    host: str,
) -> None:
    """MCP server for one instance (stdio, or ``--http``). Requires the mcp extra from git."""
    _mcp_run(instance_path, http=http, port=port, host=host)


def _sync_root(instance_path: str | None) -> Path:
    if instance_path:
        return Path(instance_path).expanduser()
    import os

    env_path = os.environ.get("PCTX_PATH")
    return Path(env_path).expanduser() if env_path else Path.cwd()


def _run_sync_cli(instance_path: str | None, no_commit: bool, project: str | None) -> None:
    root = _sync_root(instance_path)
    try:
        from portable_context.bundle import refuse_symlinks

        refuse_symlinks(root, contents=False)
        if root.exists():
            root = root.resolve()
        if not is_instance_root(root):
            click.echo("skip: not a portable-context instance (no context.yaml)")
            return
        result = run_sync(root, commit=not no_commit, project=project)
    except (SyncError, BundleError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    if result.skipped:
        click.echo(result.message or f"skip: {result.skipped}")
        return
    click.echo(result.message or "sync complete")
    for dest in result.applied:
        click.echo(f"  applied {dest}")
    for path in result.skipped_dupes:
        click.echo(f"  archived duplicate {path.name}")
    for path, reason in result.skipped_blocked:
        click.echo(f"  skipped {path.name}: {reason}")
    for path, reason in result.failed:
        click.echo(f"  failed {path.name}: {reason}")
    if result.committed:
        click.echo("  committed")
    if result.failed:
        raise click.ClickException(
            f"{len(result.failed)} approved proposal(s) failed"
        )


@main.group(invoke_without_command=True)
@click.pass_context
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--no-commit", is_flag=True, help="Apply approved proposals but do not git commit.")
@click.option("--project", "project", default=None, help="Only approved proposals for this bundle.")
def sync(ctx: click.Context, instance_path: str | None, no_commit: bool, project: str | None) -> None:
    """Apply approved inbox proposals (scheduled sync, daily by default). No-op without context.yaml."""
    if ctx.invoked_subcommand is None:
        _run_sync_cli(instance_path, no_commit, project)


@sync.command("schedule")
@click.argument("cadence", required=False, default=None)
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--hour", type=int, default=None, help="0-23 for daily/weekly/monthly (default 7). Refused with cron:.")
@click.option("--minute", type=int, default=None, help="0-59 for named cadences (default 17). Refused with cron:.")
@click.option("--weekday", default=None, help="For weekly cadence (default mon). Refused with cron:.")
@click.option("--monthday", type=int, default=None, help="For monthly cadence, 1-28 (default 1). Refused with cron:.")
@click.option("--timezone", "tz_name", default=None, help="IANA timezone for named cadences (default UTC). cron: is always UTC.")
@click.option("--dry-run", is_flag=True, help="Print the UTC cron and local examples; do not write.")
@click.option("--check", "check_only", is_flag=True, help="Fail if the workflow cron does not match context.yaml.")
def sync_schedule(
    cadence: str | None,
    instance_path: str | None,
    hour: int | None,
    minute: int | None,
    weekday: str | None,
    monthday: int | None,
    tz_name: str | None,
    dry_run: bool,
    check_only: bool,
) -> None:
    """Set sync cadence in context.yaml and regenerate the workflow cron line."""
    from portable_context.config import (
        ConfigError,
        apply_schedule_updates,
        check_workflow_matches_config,
    )

    root = _sync_root(instance_path)
    from portable_context.bundle import refuse_symlinks

    if root.exists():
        refuse_symlinks(root, contents=False)
        root = root.resolve()
    if not is_instance_root(root):
        click.echo("skip: not a portable-context instance (no context.yaml)")
        return
    try:
        refuse_symlinks(root)
        if check_only:
            cron = check_workflow_matches_config(root)
            click.echo(f"schedule ok: GitHub UTC cron {cron!r}")
            return
        cfg, utc_cron, _local_cron = apply_schedule_updates(
            root,
            cadence=cadence,
            hour=hour,
            minute=minute,
            weekday=weekday,
            monthday=monthday,
            timezone=tz_name,
            dry_run=dry_run,
        )
    except (ConfigError, BundleError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    spec = cfg.sync_schedule
    click.echo(f"cadence: {spec.cadence}" + (f" ({spec.cron_expr})" if spec.cron_expr else ""))
    if spec.cadence == "cron":
        click.echo("timezone: UTC (cron: expressions are always UTC and written verbatim)")
    else:
        click.echo(f"timezone: {spec.timezone}")
    click.echo(f"GitHub Actions UTC cron: {utc_cron}")
    click.echo(
        "GitHub cron is UTC. Named cadences convert hour/timezone at generation time; "
        "cron: expressions are copied verbatim. DST changes in "
        f"{spec.timezone} are not auto-updated until you re-run this command. "
        "GitHub scheduled workflows can be delayed."
    )
    if dry_run:
        click.echo("dry-run: context.yaml and workflow not written")
    home = "$HOME/.portable-context"
    _echo_schedule_examples(
        spec=spec,
        command=f"pctx sync --path {home}",
        label="com.pctx.sync",
        args=["/usr/bin/env", "pctx", "sync", "--path", str(root)],
    )
    src = cfg.sources_schedule
    click.echo("sources (not installed automatically):")
    _echo_schedule_examples(
        spec=src,
        command=f"pctx sources run --path {home}",
        label="com.pctx.sources",
        args=["/usr/bin/env", "pctx", "sources", "run", "--path", str(root)],
    )


@main.group()
def sources() -> None:
    """Opt-in local chat-log sources (Claude Code, Cursor, Codex)."""


@sources.command("add")
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--tool", type=click.Choice(["claude-code", "cursor", "codex"]), default=None)
@click.option("--root", "source_root", type=click.Path(), default=None)
@click.option("--project", "project", default=None)
@click.option("--id", "ident", default=None)
def sources_add(
    instance_path: str | None,
    tool: str | None,
    source_root: str | None,
    project: str | None,
    ident: str | None,
) -> None:
    """Interactive picker of detected session stores, or non-interactive --tool/--root/--project."""
    from portable_context.sources import SourcesError, add_source, interactive_add

    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        if tool and source_root and project:
            entry = add_source(
                root, tool=tool, root=Path(source_root), project=project, ident=ident
            )
            click.echo(f"added {entry.id} -> {entry.project} ({entry.root})")
            return
        if tool or source_root or project:
            raise click.ClickException("pass --tool, --root, and --project together, or none for the picker")
        interactive_add(root)
    except (SourcesError, BundleError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc


@sources.command("list")
@click.option("--path", "instance_path", type=click.Path(), default=None)
def sources_list(instance_path: str | None) -> None:
    from portable_context.sources import format_entry, load_entries

    root = _instance_path(Path(instance_path) if instance_path else None)
    entries = load_entries(root)
    if not entries:
        click.echo("no sources configured")
        return
    for entry in entries:
        click.echo(format_entry(entry))


@sources.command("remove")
@click.argument("source_id")
@click.option("--path", "instance_path", type=click.Path(), default=None)
def sources_remove(source_id: str, instance_path: str | None) -> None:
    from portable_context.sources import SourcesError, remove_source

    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        entry = remove_source(root, source_id)
    except SourcesError as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"removed {entry.id}")


@sources.command("run")
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--provider", default=None, help="BYOK provider; omit for extractive fallback (no LLM).")
def sources_run(instance_path: str | None, provider: str | None) -> None:
    """Summarize new sessions from ticked sources into pending inbox proposals."""
    from portable_context.sources import SourcesError, run_sources

    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        result = run_sources(root, provider=provider)
    except (SourcesError, BundleError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    click.echo(f"wrote {len(result.written)} inbox proposal(s)")
    for path in result.written:
        click.echo(f"  {path}")
    for label, reason in result.dropped:
        click.echo(f"  dropped {label}: {reason}")


@sources.command("schedule")
@click.argument("cadence", required=False, default=None)
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--hour", type=int, default=None)
@click.option("--minute", type=int, default=None)
@click.option("--weekday", default=None)
@click.option("--monthday", type=int, default=None)
@click.option("--timezone", "tz_name", default=None)
@click.option("--dry-run", is_flag=True)
def sources_schedule(
    cadence: str | None,
    instance_path: str | None,
    hour: int | None,
    minute: int | None,
    weekday: str | None,
    monthday: int | None,
    tz_name: str | None,
    dry_run: bool,
) -> None:
    """Set sources.cadence in context.yaml and print crontab / launchd examples. Never writes a crontab."""
    from portable_context.config import ConfigError, apply_sources_schedule_updates

    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        from portable_context.bundle import refuse_symlinks

        refuse_symlinks(root)
        cfg, _local_cron = apply_sources_schedule_updates(
            root,
            cadence=cadence,
            hour=hour,
            minute=minute,
            weekday=weekday,
            monthday=monthday,
            timezone=tz_name,
            dry_run=dry_run,
        )
    except (ConfigError, BundleError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc
    spec = cfg.sources_schedule
    if dry_run:
        click.echo("dry-run: context.yaml not written")
    tz_note = "UTC (verbatim)" if spec.cadence == "cron" else spec.timezone
    click.echo(f"sources cadence: {spec.cadence} timezone={tz_note}")
    _echo_schedule_examples(
        spec=spec,
        command=f"pctx sources run --path {root}",
        label="com.pctx.sources",
        args=["/usr/bin/env", "pctx", "sources", "run", "--path", str(root)],
    )
