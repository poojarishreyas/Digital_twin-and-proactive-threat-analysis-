"""Command line: twin scan | up | verify | sync | watch | run | list | down"""
from __future__ import annotations

import time
from pathlib import Path
from typing import Annotated, Optional

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from . import builder, fidelity
from .adapters import compose
from .blueprint import diff
from .docker import DockerError
from .graph import attack_paths, critical_assets, select
from .sanitize import Sanitizer

app = typer.Typer(no_args_is_help=True, add_completion=False, pretty_exceptions_enable=False,
                  help="Build a closed digital twin of a containerised application.")
out = Console()
Source = Annotated[str, typer.Argument(help="Compose file, or the folder holding it")]
Name = Annotated[str, typer.Argument(help="Name of the twin")]
Trust = Annotated[bool, typer.Option(help="Slice also keeps services sharing a secret with the focus")]


@app.command()
def scan(source: Source,
         focus: Annotated[Optional[str], typer.Option(help="Preview a slice around this service")] = None,
         slack: Annotated[int, typer.Option(min=0, help="Extra hops the slice may include")] = 0,
         trust: Trust = True):
    """Read a deployment and show its structure. Starts nothing."""
    blueprint = Sanitizer("scan").blueprint(compose.load(source, fetch=False))
    table = Table("Service", "Image", "Networks", "Ports", "Public ports", title=blueprint.name)
    for s in blueprint.services.values():
        public = ", ".join(str(p.host_port) for p in s.published if p.public)
        ports = ", ".join(map(str, s.ports)) or ("-" if s.image_id else "known once built")
        table.add_row(s.name, s.image, ", ".join(s.networks), ports, public or "-")
    out.print(table)
    out.print("Critical assets:", ", ".join(critical_assets(blueprint)) or "none")
    out.print("Outside services:", ", ".join(e.host for e in blueprint.externals) or "none")
    out.print("Weak secrets:", ", ".join(blueprint.weak_secrets) or "none")
    out.print("\nShortest route to each critical asset from every public service:")
    for path in attack_paths(blueprint) or [["none"]]:
        out.print("  " + " -> ".join(path))
    if focus:
        chosen = select(blueprint, focus, slack, trust)
        out.print(f"\nSlice around {focus}:")
        _explain(chosen.reasons, chosen.stubs)


@app.command()
def up(source: Source, name: Annotated[Optional[str], typer.Option(help="Defaults to the app name")] = None,
       focus: Annotated[Optional[str], typer.Option(help="Clone only what matters for this service")] = None,
       slack: Annotated[int, typer.Option(min=0, help="Extra hops the slice may include")] = 0,
       trust: Trust = True):
    """Build and start a twin, replacing any twin with the same name."""
    name = name or compose.load(source, fetch=False).name
    with out.status("Building the twin..."):
        manifest = builder.up(source, name, focus, slack, trust)
    _summary(manifest)


def _explain(reasons: dict[str, str], stubs: list[str]) -> None:
    for name, reason in reasons.items():
        out.print(f"  run  {name}: {reason}")
    for name in stubs:
        out.print(f"  fake {name}: only a neighbour")


def _summary(m: builder.Manifest) -> None:
    status = "[green]is running[/]" if m.ready else "[red]started with problems[/]"
    out.print(f"Twin '{m.name}' {status} ({m.build_seconds}s, {builder.memory_mb(m.name)} MB)")
    if m.reasons:
        _explain(m.reasons, m.stubs)
    else:
        out.print("Real services:", ", ".join(m.services))
    for note in m.not_copied:
        out.print(f"[yellow]Not copied exactly:[/] {escape(note)}")
    for problem in m.problems:
        out.print(f"[red]Problem:[/] {escape(problem)}")


@app.command()
def verify(name: Name,
           live: Annotated[bool, typer.Option(help="Compare with the running original")] = False,
           details: Annotated[bool, typer.Option(help="Show every check")] = False):
    """Measure fidelity and confirm the twin is closed. Exits 1 if it is not closed."""
    with out.status("Checking..."):
        report = fidelity.verify(name, live)
    table = Table("Subject", "Check", "Expected", "Actual", "")
    for c in report.checks + report.containment:
        if details or not c.ok:
            table.add_row(c.subject, c.what, c.expected, c.actual, "ok" if c.ok else "[red]differs[/]")
    if table.row_count:
        out.print(table)
    passed = sum(c.ok for c in report.checks)
    out.print(f"Fidelity: {report.score:.1f}% ({passed} of {len(report.checks)} checks)")
    out.print("  " + ", ".join(f"{g} {a}/{b}" for g, (a, b) in report.groups.items()))
    out.print(f"Coverage: {report.coverage:.0f}% of the original's services run for real")
    out.print("Closed: " + ("[green]yes[/]" if report.closed else "[red]NO[/]"))
    if not report.closed:
        raise typer.Exit(1)


def _sync(name: str) -> bool:
    old = builder.load_manifest(name)
    new = Sanitizer(name).blueprint(compose.load(old.blueprint.source))
    changes = diff(old.blueprint, new)
    for change in changes:
        out.print(f"  {change}")
    if not changes and not old.ready:
        out.print("  the last start had problems, trying again")
        changes = ["retry"]
    if changes:
        with out.status("Rebuilding the twin..."):
            _summary(builder.up(old.blueprint.source, name, old.focus, old.slack,
                                old.trust))
    return bool(changes)


@app.command()
def sync(name: Name):
    """Rebuild the twin if its original's Compose file, mounted files or images have changed."""
    if not _sync(name):
        out.print("Already up to date")


@app.command()
def watch(name: Name, every: Annotated[int, typer.Option(min=2, help="Seconds between checks")] = 5):
    """Keep the twin in sync until you press Ctrl+C."""
    out.print(f"Watching '{name}'. Press Ctrl+C to stop.")
    try:
        while True:
            try:
                _sync(name)
            except (DockerError, OSError) as error:  # e.g. read halfway through an edit
                out.print(f"[red]Could not sync, will retry:[/] {escape(str(error))}")
            time.sleep(every)
    except KeyboardInterrupt:
        pass


@app.command(context_settings={"ignore_unknown_options": True})
def run(name: Name, command: Annotated[list[str], typer.Argument(help="Command, after --")],
        origin: Annotated[str, typer.Option("--from", help="'internet' or a service")] = "internet"):
    """Run a command from inside the twin, e.g. twin run shop -- python -c "..." """
    print(builder.execute(name, command, origin), end="")


@app.command("list")
def list_twins():
    """List twins."""
    for path in sorted(Path(builder.STATE).glob("*/manifest.json")):
        m = builder.load_manifest(path.parent.name)
        out.print(f"{m.name}: {len(m.services)} real, {len(m.stubs)} faked, from {m.blueprint.source}")


@app.command()
def down(name: Name):
    """Destroy a twin and its data. The original is not touched."""
    builder.down(name)
    out.print(f"Twin '{name}' removed")


def main():
    try:
        app()
    except (DockerError, ValueError, FileNotFoundError) as error:
        out.print(f"[red]Error:[/] {escape(str(error))}")
        raise SystemExit(1) from None


if __name__ == "__main__":
    main()
