"""ruletr CLI."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from rule_translator.pipeline import convert_path
from rule_translator.registry import list_emitters, list_parsers
from rule_translator.verify import verify_sigma

app = typer.Typer(
    name="ruletr",
    add_completion=False,
    no_args_is_help=True,
    help="Translate detection rules between SIEM/EDR formats via a canonical IR.",
)

_console = Console()


@app.command("convert")
def convert_cmd(
    input_path: Annotated[Path, typer.Argument(exists=True, readable=True, help="Input file or directory")],
    source: Annotated[str, typer.Option("--from", help="Source format (e.g. wazuh)")] = "wazuh",
    target: Annotated[str, typer.Option("--to", help="Target format (e.g. splunk, sigma, splunk-native)")] = "splunk",
    output_dir: Annotated[Path, typer.Option("-o", "--out", help="Output directory")] = Path("out"),
    mapping: Annotated[Path | None, typer.Option("--map", help="Optional field-mapping YAML")] = None,
    report_path: Annotated[Path | None, typer.Option("--report", help="Write report JSON to this path")] = None,
    namespace: Annotated[
        str | None,
        typer.Option(
            "--namespace",
            help="Namespace (e.g. 'customer-a') stirred into rule ids, stanza names and file names "
            "to avoid collisions with other imported rulesets. Must match ^[a-z0-9_-]{1,32}$.",
        ),
    ] = None,
    exclusive: Annotated[
        bool,
        typer.Option(
            "--exclusive",
            help="Wazuh only: reproduce Wazuh's one-rule-per-event attribution. Each "
            "query also excludes events that a child rule or an earlier sibling under "
            "the same parent would take. Use for migrations (no duplicate alerts) and "
            "rule-by-rule comparison with Wazuh.",
        ),
    ] = False,
) -> None:
    """Convert one or more rule files."""
    try:
        report = convert_path(
            input_path=input_path,
            output_dir=output_dir,
            source=source,
            target=target,
            mapping_path=mapping,
            namespace=namespace,
            exclusive=exclusive,
        )
    except ValueError as exc:
        _console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from exc

    _print_report(report)

    if report_path is not None:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        _console.print(f"[dim]report → {report_path}[/dim]")


@app.command("list")
def list_cmd(
    what: Annotated[str, typer.Argument(help="What to list: 'formats'")],
) -> None:
    """List supported formats."""
    if what != "formats":
        raise typer.BadParameter(f"unknown list target: {what!r} (try 'formats')")

    table = Table(title="Supported formats")
    table.add_column("kind")
    table.add_column("name")
    for name in list_parsers():
        table.add_row("parser", name)
    for name in list_emitters():
        table.add_row("emitter", name)
    _console.print(table)


@app.command("verify")
def verify_cmd(
    sigma: Annotated[Path, typer.Argument(exists=True, readable=True, help="Sigma YAML to verify")],
    events: Annotated[Path, typer.Argument(exists=True, readable=True, help="events.jsonl")],
    expected: Annotated[Path, typer.Argument(exists=True, readable=True, help="expected.json")],
) -> None:
    """Run a Sigma rule against an events.jsonl and compare to expected.json."""
    outcome = verify_sigma(sigma, events, expected)
    status = "[green]PASS[/green]" if outcome.passed else "[red]FAIL[/red]"
    _console.print(f"{status}  expected={outcome.expected}  actual={outcome.actual}")
    if not outcome.passed:
        _console.print(f"[yellow]missing:[/yellow] {outcome.missing}")
        _console.print(f"[yellow]extra:[/yellow] {outcome.extra}")
        raise typer.Exit(code=1)


def _print_report(report) -> None:  # type: ignore[no-untyped-def]
    summary = report.summary()
    table = Table(title=f"{report.source_format} -> {report.target_format}")
    table.add_column("rule_id")
    table.add_column("fidelity")
    table.add_column("output")
    table.add_column("notes / error")
    for r in report.rules:
        notes = r.error or ("; ".join(r.notes[:2]) + ("…" if len(r.notes) > 2 else ""))
        table.add_row(r.rule_id[:12], r.fidelity.value, r.output_path or "-", notes)
    _console.print(table)
    _console.print(json.dumps(summary, indent=2))
    if report.namespace:
        _console.print(f"[cyan]namespace:[/cyan] {report.namespace}")
    if report.collisions:
        _console.print(
            f"[yellow]collisions auto-resolved:[/yellow] {len(report.collisions)} "
            "(see report.json for details)"
        )
    for w in report.global_warnings[:25]:
        _console.print(f"[yellow]warn:[/yellow] {w}")


if __name__ == "__main__":  # pragma: no cover
    app()
