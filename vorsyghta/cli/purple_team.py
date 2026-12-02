"""Purple Team CLI commands for Vorsyghta.

Purple Team correlates Red Team attack events with Blue Team detection
events to produce after-action reports (AARs) and detection-coverage gap
analysis.

Usage::

    vorsyghta purple-team aar --exercise <exercise_id>
    vorsyghta purple-team gaps --exercise <exercise_id>
"""

from __future__ import annotations

import asyncio
import sys
from typing import Any, Dict, List
from uuid import UUID

import click
from rich.console import Console
from rich.table import Table

from vorsyghta.core.contracts import build_event_store
from vorsyghta.core.aar_generator import AARGenerator
from vorsyghta.core.event_types import (
    EventType,
    BusEvent,
)

console = Console()


def _payload(item: Dict[str, Any]) -> Dict[str, Any]:
    """Return the domain payload from a stored event dict."""
    if isinstance(item, dict):
        return item.get("payload", item)
    return item if isinstance(item, dict) else {}


async def _get_store():
    """Build a durable event store for read access."""
    return await build_event_store()


async def _fetch_exercise_events(exercise_id: str) -> List[Dict[str, Any]]:
    """Fetch all stored events for an exercise aggregate."""
    store = await _get_store()
    try:
        agg_id = UUID(exercise_id)
    except (ValueError, AttributeError):
        console.print(f"[red]Invalid exercise id: {exercise_id}[/red]")
        sys.exit(1)

    events = await store.get_events(agg_id)
    result: List[Dict[str, Any]] = []
    for event in events:
        data = event.to_dict() if hasattr(event, "to_dict") else {}
        result.append(data)
    return result


def _extract_red_stages(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extract red team attack stage payloads from stored events."""
    stages: List[Dict[str, Any]] = []
    for event in events:
        if event.get("event_type") == EventType.RED_TEAM_ATTACK_STAGE.value:
            stages.append(_payload(event.get("event_data", event)))
    return stages


def _extract_blue_alerts(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Extract blue team alert payloads from stored events."""
    alerts: List[Dict[str, Any]] = []
    for event in events:
        if event.get("event_type") == EventType.BLUE_TEAM_ALERT.value:
            alerts.append(_payload(event.get("event_data", event)))
    return alerts


@click.group(name="purple-team")
def purple_team():
    """Purple Team correlation and AAR commands."""
    pass


@purple_team.command(name="aar")
@click.option(
    "--exercise",
    "-e",
    "exercise_id",
    required=True,
    help="Exercise id to generate the AAR for (aggregate id in the event store).",
)
@click.option(
    "--tenant",
    "-t",
    "tenant_id",
    default="default",
    help="Tenant id for the AAR event (default: default).",
)
def generate_aar(exercise_id: str, tenant_id: str) -> None:
    """Generate a Purple Team after-action report from stored red/blue events."""

    async def _run():
        events = await _fetch_exercise_events(exercise_id)
        if not events:
            console.print(f"[yellow]No events found for exercise {exercise_id}[/yellow]")
            return

        red_stages = _extract_red_stages(events)
        blue_alerts = _extract_blue_alerts(events)

        if not red_stages:
            console.print(
                "[yellow]No red team attack stages found for exercise "
                f"{exercise_id}; cannot build AAR.[/yellow]"
            )
            return

        generator = AARGenerator()
        aar = await generator.generate_aar(
            exercise_id=exercise_id,
            red_team_stages=red_stages,
            blue_team_alerts=blue_alerts,
            tenant_id=tenant_id,
        )

        console.print(
            f"[bold]Purple Team After-Action Report — Exercise {exercise_id}[/bold]"
        )
        console.print(f"AAR ID: {aar['aar_id']}")
        console.print(f"Generated at: {aar['generated_at']}")
        console.print()
        console.print("[bold]Summary[/bold]")
        console.print(aar["summary"])
        console.print()

        dm = aar["detection_metrics"]
        console.print("[bold]Detection Metrics[/bold]")
        for name, value in dm.items():
            console.print(f"  {name}: {value}")
        console.print()

        gaps = aar["coverage_gaps"]
        console.print(
            f"[bold]Coverage Gaps ({len(gaps)})[/bold]"
        )
        if gaps:
            table = Table(show_lines=True)
            table.add_column("Technique", style="magenta")
            table.add_column("Stage", style="cyan")
            table.add_column("Gap", style="red")
            for gap in gaps:
                table.add_row(
                    str(gap.get("technique_id", "-")),
                    str(gap.get("stage_id", "-")),
                    str(gap.get("gap", "-")),
                )
            console.print(table)
        console.print()

        recs = aar["remediation_recommendations"]
        console.print(f"[bold]Remediation Recommendations ({len(recs)})[/bold]")
        for rec in recs:
            console.print(f"  • {rec}")

        # Persist AAR as PURPLE_TEAM_AAR event on the durable store
        store = await build_event_store()
        existing = await store.get_events(UUID(exercise_id))
        next_version = len(existing) + 1
        aar_event = BusEvent(
            event_type=EventType.PURPLE_TEAM_AAR,
            tenant_id=tenant_id,
            exercise_id=exercise_id,
            payload={
                "aar_id": aar["aar_id"],
                "exercise_id": exercise_id,
                "aar": aar,
                "red_team_stages_count": len(red_stages),
                "blue_team_alerts_count": len(blue_alerts),
            },
        )
        from vorsyghta.core.event_sourcing import AggregateType, Event
        from datetime import datetime, timezone
        from uuid import uuid4

        store_event = Event(
            event_id=uuid4(),
            aggregate_id=UUID(exercise_id),
            aggregate_type=AggregateType.SIMULATION,
            event_type=EventType.PURPLE_TEAM_AAR.value,
            event_data={
                "aar_id": aar["aar_id"],
                "exercise_id": exercise_id,
                "aar": aar,
                "red_team_stages_count": len(red_stages),
                "blue_team_alerts_count": len(blue_alerts),
            },
            metadata={"tenant_id": tenant_id},
            sequence_number=0,
            timestamp=datetime.now(timezone.utc),
            version=next_version,
        )
        await store.append(store_event)
        await store.close()

        console.print()
        console.print(
            f"[green]AAR persisted as PURPLE_TEAM_AAR event "
            f"(version={next_version}, event_id={aar_event.event_id})[/green]"
        )

    asyncio.run(_run())


@purple_team.command(name="gaps")
@click.option(
    "--exercise",
    "-e",
    "exercise_id",
    required=True,
    help="Exercise id to show coverage gaps for.",
)
def show_gaps(exercise_id: str) -> None:
    """Show detection-coverage gaps for an exercise."""

    async def _run():
        events = await _fetch_exercise_events(exercise_id)
        if not events:
            console.print(f"[yellow]No events found for exercise {exercise_id}[/yellow]")
            return

        red_stages = _extract_red_stages(events)
        blue_alerts = _extract_blue_alerts(events)

        generator = AARGenerator()
        gaps = generator._identify_coverage_gaps(red_stages, blue_alerts)

        console.print(
            f"[bold]Detection-Coverage Gaps — Exercise {exercise_id}[/bold]"
        )
        console.print(f"Red stages: {len(red_stages)}  Blue alerts: {len(blue_alerts)}  "
                      f"Gaps: {len(gaps)}")
        console.print()
        if not gaps:
            console.print("[green]No coverage gaps — all techniques detected.[/green]")
            return

        table = Table(show_lines=True)
        table.add_column("Technique", style="magenta")
        table.add_column("Stage ID", style="cyan")
        table.add_column("Gap description", style="red")
        for gap in gaps:
            table.add_row(
                str(gap.get("technique_id", "-")),
                str(gap.get("stage_id", "-")),
                str(gap.get("gap", "-")),
            )
        console.print(table)

    asyncio.run(_run())


if __name__ == "__main__":
    purple_team()
