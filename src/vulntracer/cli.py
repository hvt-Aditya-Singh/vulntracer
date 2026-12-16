"""The vulntracer command."""

import io
import sys
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from . import __version__
from .advice.updates import SEVERITY_ORDER
from .config import commands as config_commands
from .models import Severity
from .pipeline import scan as scan_project
from .report import REPORT_NAME
from .reports import Format, render
from .reports.terminal import render_terminal
from .scanner.osv_scanner import EngineError

app = typer.Typer(
    help="Find risky dependencies and see what to fix first.",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
_PROBLEMS_FOUND, _COULD_NOT_SCAN = 1, 2


app.add_typer(config_commands.app, name="config")


class FailOn(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


def _show_version(wanted: bool) -> None:
    if wanted:
        typer.echo(f"vulntracer {__version__}")
        raise typer.Exit


@app.callback()
def _options(
    version: Annotated[
        bool, typer.Option("--version", callback=_show_version, is_eager=True, help="Show version.")
    ] = False,
) -> None:
    pass


@app.command()
def scan(
    project: Annotated[Path, typer.Argument(help="Folder to scan.")] = Path("."),
    base: Annotated[
        str | None,
        typer.Option(help="Report only what changed since this branch or commit, such as main."),
    ] = None,
    format: Annotated[Format, typer.Option(help="How to show the result.")] = Format.TERMINAL,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result to this file.")
    ] = None,
    fail_on: Annotated[
        FailOn | None,
        typer.Option(help="Exit with code 1 if there is a finding this severe, or worse."),
    ] = None,
    everything: Annotated[
        bool, typer.Option("--all", help="Show every issue in the terminal, however many.")
    ] = False,
) -> None:
    """Scan a project for vulnerable, outdated and end-of-life dependencies.

    Nothing in the project is installed, run or changed.
    """
    status = Console(stderr=True)
    try:
        with status.status("Scanning... the first run also downloads osv-scanner (about 60 MB)."):
            report = scan_project(project, base=base)
    except EngineError as error:
        typer.echo(f"Error: {error}", err=True)
        raise typer.Exit(_COULD_NOT_SCAN) from error

    if output is None and format is Format.HTML:
        output = Path(f"{REPORT_NAME}.html")
    if output is not None:
        output.write_text(render(report, format), encoding="utf-8")
        typer.echo(f"Report written to {output}", err=True)
    elif format is Format.TERMINAL:
        typer.echo(render_terminal(report, colour=sys.stdout.isatty(), full=everything))
    else:
        typer.echo(render(report, format))

    if fail_on is not None:
        limit = SEVERITY_ORDER[Severity(fail_on)]
        order = SEVERITY_ORDER | {Severity.UNKNOWN: SEVERITY_ORDER[Severity.MEDIUM]}
        if any(order[f.severity] <= limit for f in report.findings):
            raise typer.Exit(_PROBLEMS_FOUND)


@app.command()
def mcp() -> None:
    """Start the server that AI tools connect to. You do not need to run this yourself."""
    from .ai.assistant_server import create_server

    create_server().run("stdio")


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        if isinstance(stream, io.TextIOWrapper):  # older Windows terminals are not UTF-8
            stream.reconfigure(encoding="utf-8", errors="replace")
    app()
