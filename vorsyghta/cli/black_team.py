"""Black Team CLI commands for Vorsyghta.

Provides read-only observation of exercise events from the durable event
store and black-team scoring (evaluate) that writes a scorecard back as a
``BLACK_TEAM_SCORE`` event.

Usage::

    vorsyghta black-team observe --exercise <exercise_id>
    vorsyghta black-team evaluate --exercise <exercise_id>
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from uuid import UUID, uuid4

import click
from rich.console import Console
from rich.json import JSON
from rich.table import Table

from vorsyghta.core.contracts import build_event_store
from vorsyghta.core.event_sourcing import AggregateType, Event
from vorsyghta.core.event_types import EventType
from vorsyghta.core.evaluation_engine import EvaluationEngine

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


@click.group(name="black-team")
def black_team():
    """Black Team observation and scoring commands."""
    pass


@black_team.command(name="observe")
@click.option(
    "--exercise",
    "-e",
    "exercise_id",
    required=True,
    help="Exercise id to observe (aggregate id in the event store).",
)
def observe(exercise_id: str) -> None:
    """Observe a completed exercise: red stages, blue alerts, and stored events."""

    async def _run():
        events = await _fetch_exercise_events(exercise_id)
        if not events:
            console.print(f"[yellow]No events found for exercise {exercise_id}[/yellow]")
            return

        console.print(f"[bold]Exercise {exercise_id}[/bold] — {len(events)} stored events")
        console.print()

        stages = _extract_red_stages(events)
        alerts = _extract_blue_alerts(events)

        if stages:
            table = Table(title="Red Team Attack Stages", show_lines=True)
            table.add_column("Stage ID", style="cyan")
            table.add_column("Stage", style="white")
            table.add_column("Technique", style="magenta")
            table.add_column("Tactic", style="green")
            table.add_column("Content", style="dim")
            for stage in stages:
                p = stage if isinstance(stage, dict) else {}
                table.add_row(
                    str(p.get("stage_id", "-")),
                    str(p.get("stage_name", "-")),
                    str(p.get("technique_id", "-")),
                    str(p.get("tactic", "-")),
                    str(p.get("content", "-"))[:60],
                )
            console.print(table)
            console.print()

        if alerts:
            table = Table(title="Blue Team Alerts", show_lines=True)
            table.add_column("Alert ID", style="cyan")
            table.add_column("Source", style="white")
            table.add_column("Technique", style="magenta")
            table.add_column("Severity", style="red")
            table.add_column("Detected", style="green")
            table.add_column("Description", style="dim")
            for alert in alerts:
                p = alert if isinstance(alert, dict) else {}
                table.add_row(
                    str(p.get("alert_id", "-")),
                    str(p.get("source_module", "-")),
                    str(p.get("technique_id", "-")),
                    str(p.get("severity", "-")),
                    "Yes" if p.get("detected") else "No",
                    str(p.get("description", "-"))[:60],
                )
            console.print(table)
            console.print()

        # Show any black-team score events already stored
        scores = [
            e for e in events if e.get("event_type") == EventType.BLACK_TEAM_SCORE.value
        ]
        if scores:
            console.print("[bold]Black Team Scorecards[/bold]")
            for score_event in scores:
                p = _payload(score_event.get("event_data", score_event))
                console.print(JSON(json.dumps(p, indent=2, default=str)))

    asyncio.run(_run())


@black_team.command(name="evaluate")
@click.option(
    "--exercise",
    "-e",
    "exercise_id",
    required=True,
    help="Exercise id to evaluate.",
)
@click.option(
    "--tenant",
    "-t",
    "tenant_id",
    default="default",
    help="Tenant id for the scorecard event (default: default).",
)
def evaluate(exercise_id: str, tenant_id: str) -> None:
    """Evaluate an exercise: score red/blue/purple and persist a BLACK_TEAM_SCORE event."""

    async def _run():
        events = await _fetch_exercise_events(exercise_id)
        if not events:
            console.print(f"[yellow]No events found for exercise {exercise_id}[/yellow]")
            return

        red_stages = _extract_red_stages(events)
        blue_alerts = _extract_blue_alerts(events)

        # Look for an existing AAR event (purple team) if present
        aar: Optional[Dict[str, Any]] = None
        for event in events:
            if event.get("event_type") == EventType.PURPLE_TEAM_AAR.value:
                aar = _payload(event.get("event_data", event))
                break

        engine = EvaluationEngine()
        scorecard = engine.score_exercise(
            red_team_stages=red_stages,
            blue_team_alerts=blue_alerts,
            aar=aar,
        )

        console.print(f"[bold]Black Team Evaluation — Exercise {exercise_id}[/bold]")
        console.print(f"Overall score: [green]{scorecard['overall_score']}[/green]  "
                      f"Rating: [bold]{scorecard['rating']}[/bold]")
        console.print()
        table = Table(title="Component Scores", show_lines=False)
        table.add_column("Component", style="cyan")
        table.add_column("Score", style="white")
        table.add_column("Weight", style="dim")
        for name, score in scorecard["component_scores"].items():
            weight = scorecard["weights"].get(name, 0.0)
            table.add_row(name.replace("_", " ").title(), f"{score:.4f}", f"{weight:.2f}")
        console.print(table)
        console.print()
        console.print("[bold]Metrics[/bold]")
        for name, value in scorecard["metrics"].items():
            console.print(f"  {name}: {value}")
        console.print()
        console.print("[bold]Recommendations[/bold]")
        for rec in scorecard["recommendations"]:
            console.print(f"  • {rec}")

        # Persist scorecard as a BLACK_TEAM_SCORE event on the durable store.
        store = await build_event_store()
        # Determine the next aggregate version from existing events so the
        # optimistic-concurrency check in the store passes.
        existing = await store.get_events(UUID(exercise_id))
        next_version = len(existing) + 1
        score_event = Event(
            event_id=uuid4(),
            aggregate_id=UUID(exercise_id),
            aggregate_type=AggregateType.SIMULATION,
            event_type=EventType.BLACK_TEAM_SCORE.value,
            event_data={
                "exercise_id": exercise_id,
                "scorecard": scorecard,
                "red_team_stages_count": len(red_stages),
                "blue_team_alerts_count": len(blue_alerts),
            },
            metadata={"tenant_id": tenant_id},
            sequence_number=0,
            timestamp=datetime.now(timezone.utc),
            version=next_version,
        )
        await store.append(score_event)
        await store.close()

        console.print()
        console.print(
            f"[green]Scorecard persisted as BLACK_TEAM_SCORE event "
            f"(version={next_version}, event_id={score_event.event_id})[/green]"
        )



    asyncio.run(_run())


# Allow direct execution: python -m vorsyghta.cli.black_team
if __name__ == "__main__":
    black_team()
