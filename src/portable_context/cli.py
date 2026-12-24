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
from portable_context.concept import ConceptParseError
from portable_context.distill import distill_path
from portable_context.hook import enqueue as hook_enqueue
from portable_context.initcmd import create_private_github_repo, init_instance
from portable_context.install import SUPPORTED_HARNESSES, install
from portable_context.inbox import (
    _find_by_id,
    apply_proposal,
    import_conversation,
    list_inbox,
    propose,
)
from portable_context.paths import default_home
from portable_context.providers import MissingKeyError
from portable_context.pull import pull as pull_instance
from portable_context.install_spec import pip_git_spec
from portable_context.scan import default_public_root, scan_tree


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
    names = list(harnesses) or ["cursor"]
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
@click.option("--from", "source", type=click.Path(exists=True), required=True, help="Folder to import. Any layout.")
@click.option("--slug", required=False, default=None, help="Bundle slug (single-folder import). Omit to auto-detect child folders.")
@click.option("--map", "maps", multiple=True, help="slug=path or a YAML mapping file (repeatable).")
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--force", is_flag=True, help="Overwrite an existing bundle directory.")
@click.option("--dry-run", is_flag=True, help="Print planned bundles and scanner findings; do not write.")
def import_cmd(
    source: str,
    slug: str | None,
    maps: tuple[str, ...],
    instance_path: str | None,
    force: bool,
    dry_run: bool,
) -> None:
    """Turn a folder tree into project bundles. Scans before writing. No LLM."""
    from portable_context.scan import load_extra_patterns

    root = _instance_path(Path(instance_path) if instance_path else None)
    from portable_context.bundle import resolve_import_source

    try:
        src = resolve_import_source(Path(source))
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
@click.option("--all", "apply_all", is_flag=True, help="Apply every pending inbox/*.md.")
@click.option("--project", "project", default=None, help="Only apply proposals tagged with this bundle.")
def inbox_apply(
    proposal: str | None, instance_path: str | None, apply_all: bool, project: str | None
) -> None:
    """Validate, scan, and merge an inbox proposal into the instance. No LLM."""
    root = _instance_path(Path(instance_path) if instance_path else None)
    paths: list[Path]
    if apply_all:
        try:
            paths = list_inbox(root, project=project)
        except BundleError as exc:
            raise click.ClickException(str(exc)) from exc
    elif proposal:
        paths = [Path(proposal).expanduser().resolve()]
    else:
        raise click.ClickException("pass a proposal file or --all")
    if not paths:
        click.echo("inbox empty")
        return
    failed = 0
    for path in paths:
        try:
            dest = apply_proposal(root, path, project=project)
        except (ValueError, yaml.YAMLError, BundleError) as exc:
            if apply_all:
                click.echo(f"failed {path.name}: {exc}", err=True)
                failed += 1
                continue
            raise click.ClickException(str(exc)) from exc
        click.echo(f"applied {path.name} → {dest}")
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
def inbox_list(instance_path: str | None, project: str | None) -> None:
    root = _instance_path(Path(instance_path) if instance_path else None)
    try:
        items = list_inbox(root, project=project)
    except BundleError as exc:
        raise click.ClickException(str(exc)) from exc
    if not items:
        click.echo("inbox empty")
        return
    for path in items:
        click.echo(str(path))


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
