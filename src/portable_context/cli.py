"""pctx command-line interface."""

from __future__ import annotations

import sys
from pathlib import Path

import click
import yaml

from portable_context import __version__
from portable_context.compile import compile_instance
from portable_context.concept import ConceptParseError
from portable_context.distill import distill_path
from portable_context.hook import enqueue as hook_enqueue
from portable_context.initcmd import init_instance
from portable_context.install import SUPPORTED_HARNESSES, install
from portable_context.inbox import _find_by_id, apply_proposal, list_inbox, propose
from portable_context.paths import default_home
from portable_context.providers import MissingKeyError
from portable_context.pull import pull as pull_instance
from portable_context.install_spec import pip_git_spec
from portable_context.scan import default_public_root, scan_tree


def _instance_path(path: Path | None) -> Path:
    if path:
        return Path(path).expanduser().resolve()
    import os

    env_path = os.environ.get("PCTX_PATH")
    if env_path:
        candidate = Path(env_path).expanduser().resolve()
        if (candidate / "context.yaml").is_file():
            return candidate
    home = default_home()
    if (home / "context.yaml").is_file():
        return home
    cwd = Path.cwd()
    if (cwd / "context.yaml").is_file():
        return cwd
    raise click.ClickException("no instance found; pass --path or set PCTX_HOME / run from an instance directory")


@click.group()
@click.version_option(__version__, prog_name="pctx")
def main() -> None:
    """Portable Context CLI — own a harness-disposable context layer."""


@main.command()
@click.option("--repo", help="GitHub owner/name for the new instance (written into context.yaml).")
@click.option("--path", "dest", type=click.Path(), default=None, help="Directory for the instance (default ~/.portable-context).")
@click.option("--force", is_flag=True, help="Overwrite template files in a non-empty directory.")
def init(repo: str | None, dest: str | None, force: bool) -> None:
    """Create a new instance from templates/instance (no personal data)."""
    path = init_instance(
        dest=Path(dest) if dest else None,
        repo=repo,
        force=force,
    )
    click.echo(f"initialized instance at {path}")
    click.echo("next: edit profile/working-style.md, then `pctx compile && pctx install --harness cursor`")
    if repo:
        click.echo(f"optional: gh repo create {repo} --private --source {path} --push")


@main.command()
@click.option("--repo", envvar="PCTX_REPO", help="owner/name or git URL. Reads PCTX_REPO.")
@click.option("--path", "instance_path", type=click.Path(), help="Local instance directory (skips clone).")
@click.option("--home", type=click.Path(), envvar="PCTX_HOME", help="Clone destination (default ~/.portable-context).")
@click.option("--harness", "harnesses", multiple=True, help="claude-code | cursor (repeatable).")
@click.option("--dry-run", is_flag=True, help="Compile, then list harness files without writing them.")
@click.option("--skip-install", is_flag=True, help="Fetch + compile only.")
def pull(
    repo: str | None,
    instance_path: str | None,
    home: str | None,
    harnesses: tuple[str, ...],
    dry_run: bool,
    skip_install: bool,
) -> None:
    """Clone/fetch an instance, compile Core, install enabled harnesses. No LLM."""
    root, written = pull_instance(
        repo=repo,
        instance_path=Path(instance_path) if instance_path else None,
        home=Path(home) if home else None,
        harnesses=list(harnesses) or None,
        dry_run=dry_run,
        skip_install=skip_install,
    )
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
    except (ConceptParseError, ValueError) as exc:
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
            raise click.ClickException(f"unsupported harness {h!r}; MVP supports {', '.join(SUPPORTED_HARNESSES)}")
    written = install(
        root,
        harnesses=names,
        dry_run=dry_run,
        home=(Path(home).expanduser() if home else Path.home()).resolve(),
        with_hooks=not no_hooks,
    )
    prefix = "DRY-RUN would write:" if dry_run else "wrote:"
    click.echo(prefix)
    for path in written:
        click.echo(f"  {path}")


@main.command()
@click.option("--path", "root", type=click.Path(), default=None, help="Tree to scan (default: cwd / framework root).")
@click.option("--public", is_flag=True, help="Public-repo policy (name/employer denylist, examples/).")
def scan(root: str | None, public: bool) -> None:
    """Privacy scanner (regex, entropy, denylist). No LLM."""
    target = Path(root).expanduser().resolve() if root else (default_public_root() if public else Path.cwd())
    try:
        findings = scan_tree(target, public=public)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc
    if not findings:
        click.echo(f"scan {'--public ' if public else ''}clean: {target}")
        return
    for finding in findings:
        click.echo(finding.format(), err=True)
    click.echo(f"{len(findings)} finding(s)", err=True)
    raise SystemExit(1)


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
    if action == "supersede" and supersedes:
        meta["supersedes"] = list(supersedes)
    existing = _find_by_id(root, ident) if ident else None
    creating_new = existing is None and action != "update"
    if creating_new:
        propose_body = body or title
    else:
        propose_body = body or ""
    dest = propose(root, meta=meta, body=propose_body, harness=harness, session_id=session_id, action=action)
    click.echo(str(dest))


@inbox.command("apply")
@click.argument("proposal", type=click.Path(exists=True), required=False)
@click.option("--path", "instance_path", type=click.Path(), default=None)
@click.option("--all", "apply_all", is_flag=True, help="Apply every pending inbox/*.md.")
def inbox_apply(proposal: str | None, instance_path: str | None, apply_all: bool) -> None:
    """Validate, scan, and merge an inbox proposal into the instance. No LLM."""
    root = _instance_path(Path(instance_path) if instance_path else None)
    paths: list[Path]
    if apply_all:
        paths = list_inbox(root)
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
            dest = apply_proposal(root, path)
        except (ValueError, yaml.YAMLError) as exc:
            if apply_all:
                click.echo(f"failed {path.name}: {exc}", err=True)
                failed += 1
                continue
            raise click.ClickException(str(exc)) from exc
        click.echo(f"applied {path.name} → {dest}")
    if failed:
        raise SystemExit(1)


@inbox.command("list")
@click.option("--path", "instance_path", type=click.Path(), default=None)
def inbox_list(instance_path: str | None) -> None:
    root = _instance_path(Path(instance_path) if instance_path else None)
    items = list_inbox(root)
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
    except MissingKeyError as exc:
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
    dest = hook_enqueue(
        harness=harness,
        instance_path=Path(instance_path) if instance_path else None,
    )
    if dest is not None:
        click.echo(str(dest))


@main.command("mcp")
@click.option("--path", "instance_path", type=click.Path(), default=None, help="Instance directory (or PCTX_PATH).")
def mcp_cmd(instance_path: str | None) -> None:
    """stdio MCP server for one instance. Requires the mcp extra from git."""
    try:
        import mcp as _mcp  # noqa: F401
    except ImportError as exc:
        raise click.ClickException(
            "MCP extra is not installed. Run: "
            f'pip install "{pip_git_spec(extra="mcp")}"'
        ) from exc
    try:
        from portable_context.mcp_server import run_stdio
    except ImportError as exc:
        raise click.ClickException(
            f"MCP SDK import failed (need mcp>=1.2,<2): {exc}"
        ) from exc
    root = _instance_path(Path(instance_path) if instance_path else None)
    run_stdio(root)
