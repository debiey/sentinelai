"""sentinel incidents, status, explain, report commands"""

import click
import json
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from sentinel.db.store import init_db, get_incidents, get_incident, resolve_incident
from sentinel.ai.engine import explain_incident, generate_report
from sentinel.detectors.checks import run_all

console = Console()

SEVERITY_COLOR = {
    "critical": "red",
    "warning": "yellow",
    "info": "cyan",
}


@click.command()
def status():
    """Run a single scan and show current system status."""
    init_db()
    console.print("\n[bold cyan]SentinelAI — System Scan[/bold cyan]\n")

    with console.status("[yellow]Scanning system...[/yellow]"):
        incidents = run_all()

    if not incidents:
        console.print("[bold green]System is healthy. No incidents detected.[/bold green]\n")
        return

    console.print(f"[bold red]Found {len(incidents)} incident(s):[/bold red]\n")

    for inc in incidents:
        color = SEVERITY_COLOR.get(inc.severity, "white")
        console.print(
            f"[{color}][{inc.severity.upper()}][/{color}] "
            f"[bold]{inc.type_}[/bold] — {inc.summary}"
        )
        for k, v in inc.details.items():
            console.print(f"  [dim]{k}:[/dim] {v}")
        console.print()


@click.command()
@click.option("--limit", "-n", default=20, help="Number of incidents to show")
@click.option("--unresolved", "-u", is_flag=True, help="Show only unresolved incidents")
def incidents(limit, unresolved):
    """Show incident history."""
    init_db()
    rows = get_incidents(limit=limit, unresolved_only=unresolved)

    if not rows:
        console.print("[dim]No incidents found.[/dim]\n")
        return

    table = Table(
        show_header=True,
        header_style="bold cyan",
        box=box.SIMPLE,
        padding=(0, 1),
    )
    table.add_column("ID", width=5)
    table.add_column("Time", width=19)
    table.add_column("Severity", width=10)
    table.add_column("Type", width=18)
    table.add_column("Summary")
    table.add_column("Status", width=10)

    for row in rows:
        color = SEVERITY_COLOR.get(row["severity"], "white")
        status_str = "[dim]resolved[/dim]" if row["resolved"] else "[yellow]open[/yellow]"
        table.add_row(
            str(row["id"]),
            row["timestamp"][:19].replace("T", " "),
            f"[{color}]{row['severity']}[/{color}]",
            row["type"],
            row["summary"][:60] + ("..." if len(row["summary"]) > 60 else ""),
            status_str,
        )

    console.print(f"\n[bold]Incident History[/bold] ({len(rows)} records)\n")
    console.print(table)
    console.print(
        "[dim]Use 'sentinel explain <id>' for AI analysis  |  "
        "'sentinel resolve <id>' to mark resolved[/dim]\n"
    )


@click.command()
@click.argument("incident_id", type=int)
def explain(incident_id):
    """Get an AI explanation for a specific incident."""
    init_db()
    inc = get_incident(incident_id)

    if not inc:
        console.print(f"[red]Incident #{incident_id} not found.[/red]\n")
        return

    color = SEVERITY_COLOR.get(inc["severity"], "white")
    console.print(f"\n[bold]Incident #{inc['id']}[/bold]")
    console.print(
        f"[{color}][{inc['severity'].upper()}][/{color}] "
        f"{inc['type']} — {inc['summary']}"
    )
    console.print(f"[dim]{inc['timestamp'][:19].replace('T', ' ')}[/dim]\n")

    # Show stored explanation or generate new one
    if inc.get("explanation") and not inc["explanation"].startswith("AI"):
        console.print(Panel(
            inc["explanation"],
            title="[bold cyan]AI Analysis[/bold cyan]",
            border_style="cyan"
        ))
    else:
        details = json.loads(inc["details"])
        with console.status("[yellow]Generating AI analysis...[/yellow]"):
            explanation = explain_incident(
                inc["type"], inc["severity"], inc["summary"], details
            )
        console.print(Panel(
            explanation,
            title="[bold cyan]AI Analysis[/bold cyan]",
            border_style="cyan"
        ))

    console.print()


@click.command()
def report():
    """Generate an AI-powered incident summary report."""
    init_db()
    rows = get_incidents(limit=20)

    if not rows:
        console.print("[dim]No incidents to report.[/dim]\n")
        return

    console.print("\n[bold cyan]SentinelAI — Incident Report[/bold cyan]\n")

    with console.status("[yellow]Generating report...[/yellow]"):
        summary = generate_report(rows)

    console.print(Panel(
        summary,
        title="[bold]Executive Summary[/bold]",
        border_style="cyan"
    ))

    # Stats
    total = len(rows)
    critical = sum(1 for r in rows if r["severity"] == "critical")
    warning = sum(1 for r in rows if r["severity"] == "warning")
    unresolved = sum(1 for r in rows if not r["resolved"])
    types = {}
    for r in rows:
        types[r["type"]] = types.get(r["type"], 0) + 1

    table = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
    table.add_column(style="dim", width=22)
    table.add_column()
    table.add_row("Total incidents", str(total))
    table.add_row("Critical", f"[red]{critical}[/red]")
    table.add_row("Warning", f"[yellow]{warning}[/yellow]")
    table.add_row("Unresolved", f"[yellow]{unresolved}[/yellow]")
    table.add_row("Most common type", max(types, key=types.get) if types else "N/A")

    console.print(Panel(table, title="[bold]Statistics[/bold]", border_style="dim"))
    console.print()


@click.command()
@click.argument("incident_id", type=int)
def resolve(incident_id):
    """Mark an incident as resolved."""
    init_db()
    inc = get_incident(incident_id)
    if not inc:
        console.print(f"[red]Incident #{incident_id} not found.[/red]\n")
        return
    resolve_incident(incident_id)
    console.print(f"[green]Incident #{incident_id} marked as resolved.[/green]\n")
