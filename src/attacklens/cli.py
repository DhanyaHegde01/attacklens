"""AttackLens command-line interface."""

from __future__ import annotations

from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from attacklens import __version__
from attacklens.core import scan_domain
from attacklens.report.exporter import to_json, to_markdown
from attacklens.report.models import Severity


app = typer.Typer(
    name="attacklens",
    help="AI-powered external attack-surface analyzer.",
    add_completion=False,
)

console = Console()

_SEV_STYLE = {
    Severity.CRITICAL: "bold red",
    Severity.HIGH: "red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def _print_banner() -> None:
    console.print(
        Panel(
            f"[bold cyan]AttackLens[/bold cyan] v{__version__}\n"
            "[dim]Passive external attack-surface analysis with AI-driven prioritization.[/dim]\n"
            "[yellow]Ethical use only: only scan domains you own or have explicit permission to test.[/yellow]",
            border_style="cyan",
        )
    )


@app.command()
def scan(
    domain: str = typer.Argument(..., help="Target domain, e.g. example.com"),
    output: Optional[Path] = typer.Option(None, "--output", "-o", help="Write Markdown report to this file."),
    json_output: Optional[Path] = typer.Option(None, "--json", help="Write JSON report to this file."),
    no_ai: bool = typer.Option(False, "--no-ai", help="Skip AI analysis; use rule-based summary only."),
    cve: bool = typer.Option(False, "--cve", help="Query NVD for CVEs against fingerprinted software. Adds 30-60s to the scan."),
) -> None:
    """Scan a domain end-to-end and print a summary."""
    _print_banner()

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        transient=True,
    ) as progress:
        task_id = progress.add_task("Starting…", total=None)

        def on_progress(msg: str) -> None:
            progress.update(task_id, description=msg)

        report = scan_domain(domain, use_ai=not no_ai, use_cve=cve, on_progress=on_progress)

    counts = report.counts()
    table = Table(title=f"Scan summary — {report.meta.domain}", show_lines=False)
    table.add_column("Severity", justify="left")
    table.add_column("Count", justify="right")
    for sev in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]:
        table.add_row(f"[{_SEV_STYLE[sev]}]{sev.value}[/{_SEV_STYLE[sev]}]", str(counts[sev.value]))
    console.print(table)

    score_color = "green" if report.risk_score < 20 else "yellow" if report.risk_score < 50 else "red"
    console.print(f"\n[bold]Overall risk score:[/bold] [{score_color}]{report.risk_score}/100[/{score_color}]")
    console.print(f"[dim]Subdomains discovered: {len(report.subdomains)}[/dim]")
    console.print(f"[dim]Scan duration: {report.meta.duration_seconds}s[/dim]")
    console.print(f"[dim]AI provider: {report.meta.llm_provider or 'none'}[/dim]")

    if report.ai_assessment:
        console.print(
            Panel(
                report.ai_assessment.executive_summary,
                title="[bold]Executive summary[/bold]",
                border_style="cyan",
            )
        )
        console.print("[bold]Prioritized actions:[/bold]")
        for i, action in enumerate(report.ai_assessment.prioritized_actions, 1):
            console.print(f"  {i}. {action}")

    critical = report.by_severity(Severity.CRITICAL)
    high = report.by_severity(Severity.HIGH)
    for f in critical + high:
        console.print(
            f"\n[{_SEV_STYLE[f.severity]}]{f.severity.value}[/{_SEV_STYLE[f.severity]}] "
            f"[bold]{f.title}[/bold]"
        )
        console.print(f"  target: {f.target}")
        console.print(f"  {f.description}")
        if f.remediation:
            console.print(f"  → {f.remediation}")

    if output:
        output.write_text(to_markdown(report))
        console.print(f"\n[green]Markdown report written to[/green] {output}")
    if json_output:
        json_output.write_text(to_json(report))
        console.print(f"[green]JSON report written to[/green] {json_output}")


@app.command()
def ui(
    port: int = typer.Option(8501, help="Streamlit port"),
    host: str = typer.Option("localhost", help="Streamlit host"),
) -> None:
    """Launch the Streamlit UI."""
    import subprocess
    import sys

    app_path = Path(__file__).parent / "app.py"
    subprocess.run(
        [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            str(app_path),
            "--server.address",
            host,
            "--server.port",
            str(port),
        ],
        check=False,
    )


@app.command()
def version() -> None:
    """Print the AttackLens version."""
    console.print(f"AttackLens v{__version__}")


if __name__ == "__main__":
    app()
