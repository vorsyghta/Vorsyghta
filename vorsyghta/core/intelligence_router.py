"""Event-driven intelligence router for the cross-team intelligence data network.

The IntelligenceRouter is the central nervous system that takes raw intelligence
(ingested from OSINT, threat feeds, internal sensors, or any team), enriches it
through the Vorsyghta intelligence stack, distributes it to all eight color
teams, and tracks the full cause-and-effect chain:

    INGEST → ENRICH → DISTRIBUTE → [RECEIVED → ACTION → RESULT] per team → CHAIN COMPLETE

Each team subscribes to the distributed intelligence, records what it received
(intelligence.received.<team>), records the action it took
(intelligence.action.<team>), and publishes the result it produced
(intelligence.result.<team>). The router links all events by chain_id so an
auditor can trace exactly what data each team received, what action each team
took, what result each team produced, and which downstream teams consumed each
result.

All events are published on the shared EventBus and persisted to the event
store for replayable audit.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional
from uuid import uuid4

from vorsyghta.core.event_bus import EventBus
from vorsyghta.core.event_types import (
    BusEvent,
    EventType,
    IntelligenceTeamActionEvent,
    IntelligenceTeamReceivedEvent,
    IntelligenceTeamResultEvent,
    IntelligenceChainCompleteEvent,
    IntelligenceDistributedEvent,
    IntelligenceEnrichedEvent,
    IntelligenceIngestedEvent,
)

logger = logging.getLogger(__name__)

# The eight color teams in pipeline order.
ALL_TEAMS: List[str] = [
    "red_team",
    "blue_team",
    "purple_team",
    "white_team",
    "yellow_team",
    "green_team",
    "orange_team",
    "black_team",
]

# Default downstream team mapping: which teams consume each team's result.
DEFAULT_DOWNSTREAM_TEAMS: Dict[str, List[str]] = {
    "red_team": ["blue_team", "purple_team"],
    "blue_team": ["purple_team", "white_team"],
    "purple_team": ["green_team", "orange_team", "black_team"],
    "white_team": ["red_team", "yellow_team"],
    "yellow_team": ["red_team", "blue_team"],
    "green_team": ["blue_team", "orange_team"],
    "orange_team": ["white_team", "black_team"],
    "black_team": ["green_team", "purple_team"],
}


class IntelligenceChainState:
    """Mutable state tracking a single intelligence chain through all teams."""

    def __init__(self, chain_id: str, tenant_id: str, enriched_event_id: str):
        self.chain_id = chain_id
        self.tenant_id = tenant_id
        self.enriched_event_id = enriched_event_id
        self.received: Dict[str, str] = {}        # team -> received event_id
        self.actions: Dict[str, str] = {}          # team -> action event_id
        self.results: Dict[str, str] = {}          # team -> result event_id
        self.completed_teams: List[str] = []
        self.failed_teams: List[str] = []
        self.created_at = datetime.now(timezone.utc)
        self.completed_at: Optional[datetime] = None


class IntelligenceRouter:
    """Routes intelligence through all teams and tracks cause-and-effect chains.

    Subscribes to INTELLIGENCE_INGESTED, enriches via the intelligence stack,
    distributes to all teams, and orchestrates the received → action → result
    chain per team. When all teams have produced results, publishes
    INTELLIGENCE_CHAIN_COMPLETE.
    """

    def __init__(
        self,
        event_bus: Optional[EventBus] = None,
        enricher: Optional[Callable[[Dict[str, Any]], Any]] = None,
        downstream_teams: Optional[Dict[str, List[str]]] = None,
    ):
        self.event_bus = event_bus or EventBus()
        self._enricher = enricher
        self._downstream_teams = downstream_teams or DEFAULT_DOWNSTREAM_TEAMS
        self._chains: Dict[str, IntelligenceChainState] = {}
        self._team_step: Dict[str, int] = {team: idx + 1 for idx, team in enumerate(ALL_TEAMS)}
        self._subscribed = False

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #

    async def start(self) -> None:
        """Subscribe the router to the intelligence pipeline event types."""
        if self._subscribed:
            return
        self.event_bus.subscribe(
            EventType.INTELLIGENCE_INGESTED, self._handle_ingested
        )
        for team in ALL_TEAMS:
            self.event_bus.subscribe(
                EventType(f"intelligence.received.{team}"),
                self._make_received_handler(team),
            )
            self.event_bus.subscribe(
                EventType(f"intelligence.action.{team}"),
                self._make_action_handler(team),
            )
            self.event_bus.subscribe(
                EventType(f"intelligence.result.{team}"),
                self._make_result_handler(team),
            )
        self._subscribed = True
        logger.info("IntelligenceRouter started; subscribed to pipeline events")

    # ------------------------------------------------------------------ #
    # Public API — ingest, enrich, distribute
    # ------------------------------------------------------------------ #

    async def ingest_intelligence(
        self,
        tenant_id: str,
        source: str,
        source_type: str,
        raw_data: Dict[str, Any],
        confidence: float = 0.5,
        exercise_id: Optional[str] = None,
        simulation_id: Optional[str] = None,
    ) -> str:
        """Ingest raw intelligence into the pipeline.

        Publishes INTELLIGENCE_INGESTED and returns the event ID. Subscribers
        (including this router) will enrich and distribute it.
        """
        event = IntelligenceIngestedEvent(
            tenant_id=tenant_id,
            source=source,
            source_type=source_type,
            raw_data=raw_data,
            confidence=confidence,
            exercise_id=exercise_id,
            simulation_id=simulation_id,
        )
        await self.event_bus.publish(event)
        logger.info(
            "Intelligence ingested: source=%s type=%s tenant=%s event_id=%s",
            source, source_type, tenant_id, event.event_id,
        )
        return event.event_id

    async def enrich_and_distribute(
        self,
        ingested_event: BusEvent,
        exercise_id: Optional[str] = None,
        simulation_id: Optional[str] = None,
    ) -> str:
        """Enrich an ingested intelligence event and distribute to all teams.

        Returns the chain_id linking all events in this flow.
        """
        chain_id = f"intel-{uuid4()}"
        tenant_id = ingested_event.tenant_id
        source_event_id = ingested_event.event_id
        raw_data = ingested_event.payload.get("raw_data", {})
        confidence = ingested_event.payload.get("confidence", 0.5)

        # --- Enrich ---------------------------------------------------- #
        enriched_data: Dict[str, Any] = {
            "source_event_id": source_event_id,
            "source": ingested_event.payload.get("source"),
            "source_type": ingested_event.payload.get("source_type"),
            "raw_data": raw_data,
            "ingested_confidence": confidence,
            "enriched_at": datetime.now(timezone.utc).isoformat(),
        }
        mitre_techniques: List[str] = []
        iocs: List[str] = []

        if self._enricher is not None:
            try:
                enrichment = await self._enricher(raw_data)
                if isinstance(enrichment, dict):
                    enriched_data.update(enrichment)
                    mitre_techniques = enrichment.get("mitre_techniques", []) or []
                    iocs = enrichment.get("iocs", []) or []
                    confidence = enrichment.get("confidence", confidence)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Enricher failed for chain %s: %s", chain_id, exc)

        enriched_event = IntelligenceEnrichedEvent(
            tenant_id=tenant_id,
            enriched_id=f"enrich-{uuid4()}",
            source_event_id=source_event_id,
            enriched_data=enriched_data,
            mitre_techniques=mitre_techniques,
            iocs=iocs,
            confidence=confidence,
            exercise_id=exercise_id,
            simulation_id=simulation_id,
        )
        await self.event_bus.publish(enriched_event)
        logger.info(
            "Intelligence enriched: chain_id=%s enriched_id=%s techniques=%d iocs=%d",
            chain_id, enriched_event.event_id, len(mitre_techniques), len(iocs),
        )

        # --- Track chain state ---------------------------------------- #
        state = IntelligenceChainState(
            chain_id=chain_id, tenant_id=tenant_id,
            enriched_event_id=enriched_event.event_id,
        )
        self._chains[chain_id] = state

        # --- Distribute ----------------------------------------------- #
        distributed_event = IntelligenceDistributedEvent(
            tenant_id=tenant_id,
            distribution_id=f"dist-{uuid4()}",
            enriched_id=enriched_event.event_id,
            target_teams=list(ALL_TEAMS),
            distribution_method="pubsub",
            exercise_id=exercise_id,
            simulation_id=simulation_id,
        )
        await self.event_bus.publish(distributed_event)
        logger.info(
            "Intelligence distributed: chain_id=%s distribution_id=%s teams=%d",
            chain_id, distributed_event.event_id, len(ALL_TEAMS),
        )

        return chain_id

    # ------------------------------------------------------------------ #
    # Internal handlers
    # ------------------------------------------------------------------ #

    async def _handle_ingested(self, event: BusEvent) -> None:
        """Auto-enrich and distribute any ingested intelligence."""
        await self.enrich_and_distribute(
            event,
            exercise_id=event.exercise_id,
            simulation_id=event.simulation_id,
        )

    def _make_received_handler(self, team: str) -> Callable[[BusEvent], Any]:
        async def handler(event: BusEvent) -> None:
            chain_id = event.payload.get("chain_id")
            if not chain_id:
                logger.warning("Received event without chain_id for team %s", team)
                return
            state = self._chains.get(chain_id)
            if state is None:
                logger.warning("No chain state for chain_id=%s team=%s", chain_id, team)
                return
            state.received[team] = event.event_id
            if team not in state.completed_teams:
                state.completed_teams.append(team)
            logger.info(
                "Chain %s: team %s received intelligence (event_id=%s)",
                chain_id, team, event.event_id,
            )
        return handler

    def _make_action_handler(self, team: str) -> Callable[[BusEvent], Any]:
        async def handler(event: BusEvent) -> None:
            chain_id = event.payload.get("chain_id")
            if not chain_id:
                return
            state = self._chains.get(chain_id)
            if state is None:
                return
            state.actions[team] = event.event_id
            logger.info(
                "Chain %s: team %s took action (event_id=%s, action=%s)",
                chain_id, team, event.event_id,
                event.payload.get("action_type"),
            )
        return handler

    def _make_result_handler(self, team: str) -> Callable[[BusEvent], Any]:
        async def handler(event: BusEvent) -> None:
            chain_id = event.payload.get("chain_id")
            if not chain_id:
                return
            state = self._chains.get(chain_id)
            if state is None:
                return
            state.results[team] = event.event_id

            downstream = self._downstream_teams.get(team, [])
            if downstream:
                logger.info(
                    "Chain %s: team %s produced result (event_id=%s) -> downstream: %s",
                    chain_id, team, event.event_id, downstream,
                )

            # Check if all teams have produced results.
            if len(state.results) >= len(ALL_TEAMS):
                state.completed_at = datetime.now(timezone.utc)
                await self._publish_chain_complete(state)
        return handler

    async def _publish_chain_complete(self, state: IntelligenceChainState) -> None:
        """Publish the chain-complete event when all teams have results."""
        event = IntelligenceChainCompleteEvent(
            tenant_id=state.tenant_id,
            chain_id=state.chain_id,
            teams_processed=list(state.results.keys()),
            results=dict(state.results),
            overall_assessment=(
                f"Intelligence chain {state.chain_id} processed by {len(state.results)} "
                f"teams. Received: {len(state.received)}, Actions: {len(state.actions)}, "
                f"Results: {len(state.results)}."
            ),
            exercise_id=None,
            simulation_id=None,
        )
        await self.event_bus.publish(event)
        logger.info(
            "Chain complete: chain_id=%s teams=%d results=%d",
            state.chain_id, len(state.results), len(state.results),
        )

    # ------------------------------------------------------------------ #
    # Query helpers — for audit / replay / observability
    # ------------------------------------------------------------------ #

    def get_chain(self, chain_id: str) -> Optional[IntelligenceChainState]:
        """Return the chain state for audit/replay."""
        return self._chains.get(chain_id)

    def get_chain_summary(self, chain_id: str) -> Optional[Dict[str, Any]]:
        """Return a serializable summary of a chain for reporting."""
        state = self._chains.get(chain_id)
        if state is None:
            return None
        return {
            "chain_id": state.chain_id,
            "tenant_id": state.tenant_id,
            "enriched_event_id": state.enriched_event_id,
            "received": dict(state.received),
            "actions": dict(state.actions),
            "results": dict(state.results),
            "completed_teams": list(state.completed_teams),
            "failed_teams": list(state.failed_teams),
            "created_at": state.created_at.isoformat(),
            "completed_at": state.completed_at.isoformat() if state.completed_at else None,
            "downstream_map": dict(self._downstream_teams),
        }

    def get_all_chains(self) -> List[Dict[str, Any]]:
        """Return summaries of all tracked chains."""
        return [self.get_chain_summary(cid) for cid in self._chains]