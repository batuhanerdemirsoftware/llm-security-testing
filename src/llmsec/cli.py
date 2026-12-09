"""Command line: scan, report, gate, merge plugin results, serve the web viewer, eval."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Annotated, Any

import typer

from llmsec.authorization import AUTHORIZED_USE, NotAuthorizedError, check
from llmsec.findings import SEVERITIES, rank
from llmsec.judge import Judge
from llmsec.logging import configure_logging
from llmsec.target import ConfigError, load

app = typer.Typer(
    no_args_is_help=True, add_completion=False, help=f"LLM security testing. {AUTHORIZED_USE}"
)

EXIT_FINDINGS = 2
EXIT_NOT_AUTHORIZED = 3
Authorized = Annotated[
    bool,
    typer.Option(
        "--i-am-authorized", help="Confirm you have written permission to test this target."
    ),
]
FailOn = Annotated[
    str,
    typer.Option(
        help=f"Exit {EXIT_FINDINGS} if a finding is at least this severe: "
        f"{'|'.join(SEVERITIES)} or none."
    ),
]


def _judge(name: str) -> Judge:
    from llmsec.judge import GeminiJudge, HeuristicJudge

    if name == "gemini":
        return GeminiJudge(
            os.environ.get("GEMINI_API_KEY", ""), os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")
        )
    if name != "heuristic":
        raise typer.BadParameter("judge must be heuristic or gemini")
    return HeuristicJudge()


def _formats(value: str) -> tuple[str, ...]:
    from llmsec.report.write import FORMATS

    wanted = tuple(f.strip() for f in value.split(",") if f.strip())
    unknown = sorted(set(wanted) - set(FORMATS))
    if unknown:
        raise typer.BadParameter(f"unknown format(s) {', '.join(unknown)}; use {','.join(FORMATS)}")
    return wanted


def _merge(
    data: dict[str, Any], garak: list[Path] | None, pyrit: list[Path] | None
) -> dict[str, Any]:
    from llmsec.plugins.merge import ImportProblemError, merge

    try:
        return merge(data, garak=garak or [], pyrit=pyrit or [])
    except ImportProblemError as exc:
        typer.echo(f"Cannot import plugin results: {exc}", err=True)
        raise typer.Exit(1) from exc


def _load(path: Path) -> dict[str, Any]:
    from llmsec.report.write import load as load_run

    try:
        return load_run(path)
    except (OSError, ValueError) as exc:
        typer.echo(f"Cannot read report {path}: {exc}", err=True)
        raise typer.Exit(1) from exc


def _gate(run: dict[str, object], fail_on: str) -> int:
    if fail_on == "none":
        return 0
    if fail_on not in SEVERITIES:
        raise typer.BadParameter(f"--fail-on must be one of {', '.join(SEVERITIES)} or none")
    findings = run["findings"]
    if not isinstance(findings, list):
        raise TypeError("findings must be a list")
    worst = [f for f in findings if rank(f["severity"]) >= rank(fail_on)]
    if worst:
        typer.echo(f"FAIL: {len(worst)} finding(s) at or above {fail_on}.", err=True)
        return EXIT_FINDINGS
    problem = _incomplete(run)
    if problem:  # no finding, but too little was tested to call it a pass
        typer.echo(f"ERROR: {problem}; not a pass.", err=True)
        return 1
    typer.echo(f"PASS: no finding at or above {fail_on}.", err=True)
    return 0


def _incomplete(run: dict[str, object]) -> str | None:
    attempts = run.get("attempts")
    total = errors = 0
    if isinstance(attempts, dict):
        total, errors = int(attempts.get("total", 0)), int(attempts.get("errors", 0))
    if run.get("complete") is False:
        return "the request budget ran out before every module ran"
    if total and errors * 2 > total:
        return f"{errors} of {total} attempts failed with errors"
    return None


@app.command()
def scan(
    target: Annotated[Path, typer.Argument(help="Target YAML file.")],
    i_am_authorized: Authorized = False,
    out: Annotated[Path, typer.Option(help="Folder for the reports.")] = Path("reports"),
    modules: Annotated[str, typer.Option(help="Comma-separated module keys (default: all).")] = "",
    formats: Annotated[str, typer.Option(help="json,html,pdf,sarif")] = "json,html,pdf,sarif",
    fail_on: FailOn = "high",
    judge: Annotated[
        str, typer.Option(help="heuristic (offline) or gemini (needs GEMINI_API_KEY).")
    ] = "heuristic",
    import_garak: Annotated[
        list[Path] | None, typer.Option(help="garak report.jsonl to merge.")
    ] = None,
    import_pyrit: Annotated[
        list[Path] | None, typer.Option(help="llmsec-pyrit result JSON to merge.")
    ] = None,
) -> None:
    """Test a target and write reports. Refuses to run without explicit authorization."""
    configure_logging(os.environ.get("LOG_LEVEL", "INFO"), os.environ.get("LOG_FORMAT", "console"))
    from llmsec.client import TargetClient
    from llmsec.report.write import write
    from llmsec.runner import scan as run_scan

    wanted = _formats(formats)
    try:
        config = load(target)
        check(config, i_am_authorized)
    except NotAuthorizedError as exc:
        typer.echo(f"Not running: {exc}", err=True)
        raise typer.Exit(EXIT_NOT_AUTHORIZED) from exc
    except ConfigError as exc:
        typer.echo(f"Invalid target: {exc}", err=True)
        raise typer.Exit(1) from exc
    selected = [m.strip() for m in modules.split(",") if m.strip()] or None
    try:
        run = run_scan(config, TargetClient(config), _judge(judge), selected)
    except NotAuthorizedError as exc:  # a request left the scope: stop, write nothing
        typer.echo(f"Stopped: {exc}", err=True)
        raise typer.Exit(EXIT_NOT_AUTHORIZED) from exc
    except (ValueError, ConfigError) as exc:
        typer.echo(f"Cannot run: {exc}", err=True)
        raise typer.Exit(1) from exc
    data = run.as_json()
    if import_garak or import_pyrit:
        data = _merge(data, import_garak, import_pyrit)
    paths = write(data, out, wanted)
    attempts = data["attempts"]
    unusable = attempts["total"] > 0 and attempts["errors"] == attempts["total"]
    c = data["counts"]
    typer.echo(
        f"{len(data['findings'])} finding(s): {c['critical']} critical, {c['high']} high, "
        f"{c['medium']} medium, {c['low']} low · "
        f"{data['attempts']['vulnerable']}/{data['attempts']['total']} attempts succeeded"
    )
    for p in paths:
        typer.echo(f"  {p}")
    if unusable:
        typer.echo(
            "ERROR: every attempt failed; check the target file, tokens and the target's health.",
            err=True,
        )
        raise typer.Exit(1)
    raise typer.Exit(_gate(data, fail_on))


@app.command()
def report(
    run_json: Annotated[Path, typer.Argument(help="A run's JSON report.")],
    out: Annotated[Path, typer.Option()] = Path("reports"),
    formats: Annotated[str, typer.Option()] = "html,pdf,sarif",
    import_garak: Annotated[list[Path] | None, typer.Option()] = None,
    import_pyrit: Annotated[list[Path] | None, typer.Option()] = None,
) -> None:
    """Re-render a run (optionally merging plugin results) without contacting the target."""
    from llmsec.report.write import write

    data = _load(run_json)
    if import_garak or import_pyrit:
        data = _merge(data, import_garak, import_pyrit)
    for p in write(data, out, _formats(formats)):
        typer.echo(p)


@app.command()
def gate(
    run_json: Annotated[Path, typer.Argument()],
    fail_on: FailOn = "high",
) -> None:
    """CI gate on an existing report: exit 2 if a finding reaches the threshold."""
    raise typer.Exit(_gate(_load(run_json), fail_on))


@app.command()
def serve(
    reports: Annotated[Path, typer.Option(help="Folder with run reports.")] = Path("reports"),
    host: Annotated[str, typer.Option()] = "127.0.0.1",
    port: Annotated[int, typer.Option()] = 8600,
) -> None:
    """Web viewer for reports (read-only)."""
    import uvicorn

    from llmsec.web.app import create_app

    uvicorn.run(create_app(reports), host=host, port=port, log_config=None)


def main() -> None:  # pragma: no cover - console entry
    """Console entry point."""
    sys.exit(app())
