"""sentinel watch — continuous monitoring agent"""

import click
import time
from datetime import datetime
from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.panel import Panel
from rich.text import Text

from sentinel.detectors.checks import run_all
from sentinel.db.store import init_db, log_incident, get_incidents
from sentinel.ai.engine import explain_incident

console = Console()

# Track already-logged incidents to avoid duplicates within a session
_seen = set()


def make_status_table(incidents_found: int, scan_count: int, last_scan: str) -> Table:
    table = Table(box=None, show_header=False, padding=(0, 2))
    table.add_column(width=20)
    table.add_column()
    table.add_row("[bold cyan]Status[/bold cyan]", "[green]Monitoring active[/green]")
    table.add_row("[bold cyan]Scans completed[/bold cyan]", str(scan_count))
    table.add_row("[bold cyan]Last scan[/bold cyan]", last_scan)
    table.add_row("[bold cyan]Incidents found[/bold cyan]",
                  f"[red]{incidents_found}[/red]" if incidents_found else "[green]0[/green]")
    return table


@click.command()
@click.option("--interval", "-i", default=30, help="Scan interval in seconds (default: 30)")
@click.option("--explain/--no-explain", default=True, help="Use AI to explain incidents")
def watch(interval, explain):
    """Start the SentinelAI monitoring agent.

    \b
    Continuously scans your system for:
      - CPU spikes
      - High memory / memory leaks
      - Disk filling up
      - Failed services
      - Suspicious SSH login attempts
    """
    init_db()
    total_incidents = 0
    scan_count = 0

    console.print(Panel.fit(
        "[bold cyan]SentinelAI[/bold cyan] — Autonomous Linux Incident Response\n"
        f"[dim]Scanning every {interval}s  |  Press Ctrl+C to stop[/dim]",
        border_style="cyan"
    ))
    console.print()

    try:
        while True:
            scan_count += 1
            last_scan = datetime.now().strftime("%H:%M:%S")
            incidents = run_all()

            for inc in incidents:
                key = f"{inc.type_}:{inc.summary}"
                if key in _seen:
                    continue
                _seen.add(key)
                total_incidents += 1

                # Severity color
                color = "red" if inc.severity == "critical" else "yellow"

                console.print(
                    f"\n[{color}][{inc.severity.upper()}][/{color}] "
                    f"[bold]{inc.type_}[/bold] — {inc.summary}"
                )

                # Show details
                for k, v in inc.details.items():
                    console.print(f"  [dim]{k}:[/dim] {v}")

                # AI explanation
                if explain:
                    console.print("  [dim]Analyzing...[/dim]", end="\r")
                    explanation = explain_incident(
                        inc.type_, inc.severity, inc.summary, inc.details
                    )
                    console.print(f"  [cyan]AI:[/cyan] {explanation}")
                else:
                    explanation = None

                # Log to database
                incident_id = log_incident(
                    inc.type_, inc.severity, inc.summary,
                    inc.details, explanation
                )
                console.print(f"  [dim]Logged as incident #{incident_id}[/dim]")

            if not incidents:
                console.print(
                    f"[dim]{last_scan} — Scan #{scan_count} complete. System healthy.[/dim]"
                )

            time.sleep(interval)

    except KeyboardInterrupt:
        console.print(f"\n[yellow]Monitoring stopped. {total_incidents} incident(s) logged.[/yellow]")
        console.print("[dim]Run 'sentinel incidents' to review.[/dim]\n")
