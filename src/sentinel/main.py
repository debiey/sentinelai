"""SentinelAI — Main CLI entry point"""

import click
from sentinel.commands.watch import watch
from sentinel.commands.ops import status, incidents, explain, report, resolve


@click.group()
@click.version_option(version="0.1.0", prog_name="SentinelAI")
def cli():
    """SentinelAI — Autonomous Linux Incident Response System.

    \b
    Commands:
      watch      Start continuous monitoring agent
      status     Run a single scan right now
      incidents  View incident history
      explain    Get AI explanation for an incident
      report     Generate AI-powered summary report
      resolve    Mark an incident as resolved
    """
    pass


cli.add_command(watch)
cli.add_command(status)
cli.add_command(incidents)
cli.add_command(explain)
cli.add_command(report)
cli.add_command(resolve)


if __name__ == "__main__":
    cli()
