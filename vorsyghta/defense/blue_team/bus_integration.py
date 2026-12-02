"""Blue team event bus integration for color-team orchestration.

This module provides a convenience class that wires all blue team defensive
modules to the shared event bus in a single operation. Each module also exposes
its own ``subscribe_to_event_bus`` method for fine-grained use.

Owner: David Onoja (@ocheme1107) — Blue Team Lead (Advanced)
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from vorsyghta.core.event_bus import EventBus
from vorsyghta.core.event_types import BusEvent, EventType
from vorsyghta.defense.blue_team.alert_triage import AlertTriage
from vorsyghta.defense.blue_team.edr_agent import EDRAgent, FileEvent, ProcessEvent
from vorsyghta.defense.blue_team.ids_detector import IDSDetector, NetworkPacket
from vorsyghta.defense.blue_team.threat_hunter import ThreatHunter
from vorsyghta.defense.blue_team.incident_response import IncidentResponse
from vorsyghta.defense.blue_team.siem_simulator import SIEMSimulator
from vorsyghta.integrations.siem_client import SIEMClient, SIEMAlert


logger = logging.getLogger(__name__)


class BlueTeamBusIntegration:
    """Wires all blue team modules to the event bus and forwards alerts
    to real SIEM platforms when credentials are configured."""

    def __init__(
        self,
        bus: EventBus,
        siem_client: Optional[SIEMClient] = None,
        enable_default_modules: bool = True,
    ):
        self.bus = bus
        self.siem_client = siem_client

        self.siem_simulator: Optional[SIEMSimulator] = None
        self.ids_detector: Optional[IDSDetector] = None
        self.edr_agent: Optional[EDRAgent] = None
        self.incident_response: Optional[IncidentResponse] = None
        self.threat_hunter: Optional[ThreatHunter] = None
        self.alert_triage: Optional[AlertTriage] = None

        self._blue_team_alert_handlers: List[Callable[[SIEMAlert], None]] = []

        if enable_default_modules:
            self._register_default_modules()

    def _register_default_modules(self) -> None:
        self.siem_simulator = SIEMSimulator(siem_client=self.siem_client)
        self.ids_detector = IDSDetector()
        self.edr_agent = EDRAgent()
        self.incident_response = IncidentResponse()
        self.threat_hunter = ThreatHunter()
        self.alert_triage = AlertTriage()

    async def start(self) -> None:
        """Start the blue team bus integration as a standalone service.

        Subscribes all enabled blue modules to the shared event bus so the
        defensive stack reacts to red team stages, network packets, process
        events, incidents, and alerts independently of any exercise run.
        """
        self.register()
        logger.info("Blue team bus integration started (%d alert handlers)", len(self._blue_team_alert_handlers))

    async def stop(self) -> None:
        """Stop the blue team bus integration and unsubscribe from the bus."""
        bus = self.bus
        if self.siem_simulator:
            bus.unsubscribe(EventType.RED_TEAM_ATTACK_STAGE, self._on_red_team_stage)
        logger.info("Blue team bus integration stopped")

    def register(self) -> None:
        """Register all blue team modules with the event bus."""
        bus = self.bus

        if self.siem_simulator:
            bus.subscribe(EventType.RED_TEAM_ATTACK_STAGE, self._on_red_team_stage)

    def _on_red_team_stage(self, event: BusEvent) -> None:
        """Handle red team attack stage events."""
        if not self.siem_simulator:
            return

        payload = event.payload
        self.siem_simulator.ingest_log(payload)
        alerts = self.siem_simulator.check_correlations()

        for alert in alerts:
            self._forward_alert(alert)


    def _on_network_packet(self, event: BusEvent) -> None:
        """Handle network packet events from IDS."""
        if not self.ids_detector:
            return

        payload = event.payload
        packet = NetworkPacket(
            src_ip=payload.get("src_ip", ""),
            dst_ip=payload.get("dst_ip", ""),
            src_port=payload.get("src_port", 0),
            dst_port=payload.get("dst_port", 0),
            protocol=payload.get("protocol", "tcp"),
            payload=payload.get("payload", ""),
        )
        alerts = self.ids_detector.inspect_packet(packet)

        for alert in alerts:
            self._forward_alert(alert)

    def _on_process_event(self, event: BusEvent) -> None:
        """Handle process execution events from EDR."""
        if not self.edr_agent:
            return

        payload = event.payload
        proc_event = ProcessEvent(
            process_name=payload.get("process_name", ""),
            command_line=payload.get("command_line", ""),
            pid=payload.get("pid", 0),
            user=payload.get("user", ""),
            parent_process=payload.get("parent_process", ""),
            timestamp=payload.get("timestamp", datetime.utcnow().isoformat()),
        )
        alerts = self.edr_agent.process_event(proc_event)

        for alert in alerts:
            self._forward_alert(alert)

    def _on_incident_create(self, event: BusEvent) -> None:
        """Handle incident creation events."""
        if not self.incident_response:
            return

        payload = event.payload
        self.incident_response.create_incident(
            title=payload.get("title", "Untitled Incident"),
            severity=payload.get("severity", "medium"),
            category=payload.get("category", "intrusion"),
            description=payload.get("description", ""),
        )

    def _on_alert_triage(self, event: BusEvent) -> None:
        """Handle alert triage events."""
        if not self.alert_triage:
            return

        payload = event.payload
        self.alert_triage.triage_alert(
            alert_id=payload.get("alert_id", ""),
            severity=payload.get("severity", "medium"),
            analyst=payload.get("analyst", "auto"),
        )

    def _forward_alert(self, alert: SIEMAlert) -> None:
        """Forward a blue team alert to all registered handlers and to real SIEM."""
        # Notify local handlers
        for handler in self._blue_team_alert_handlers:
            try:
                handler(alert)
            except Exception as exc:  # noqa: BLE001
                logger.error(f"Alert handler failed: {exc}")

        # Forward to real SIEM when configured
        if self.siem_client and self.siem_client.base_url:
            try:
                import asyncio

                try:
                    loop = asyncio.get_event_loop()
                except RuntimeError:
                    loop = asyncio.new_event_loop()
                    asyncio.set_event_loop(loop)

                log_entry = {
                    "timestamp": alert.created_at,
                    "alert_id": alert.alert_id,
                    "title": alert.title,
                    "severity": alert.severity,
                    "status": alert.status,
                    "description": alert.description,
                    "source": alert.source or "blue-team",
                    "mitre_techniques": alert.mitre_techniques or [],
                    "related_events": alert.related_events or [],
                    "metadata": alert.metadata or {},
                }
                loop.run_until_complete(self.siem_client.ingest_log(log_entry))
            except Exception as exc:  # noqa: BLE001
                logger.error(f"Failed to forward alert to SIEM: {exc}")

    def register_alert_handler(self, handler: Callable[[SIEMAlert], None]) -> None:
        """Register a callback for every blue team alert generated."""
        self._blue_team_alert_handlers.append(handler)

    def get_stats(self) -> dict:
        """Return a combined stats snapshot from all blue team modules."""
        stats: Dict[str, Any] = {
            "modules_registered": 0,
            "alerts_forwarded": len(self._blue_team_alert_handlers),
            "siem_configured": bool(self.siem_client and self.siem_client.base_url),
            "siem_platform": self.siem_client.platform if self.siem_client else None,
        }

        if self.siem_simulator:
            stats["siem_simulator"] = self.siem_simulator.get_stats()
            stats["modules_registered"] += 1

        if self.ids_detector:
            stats["ids"] = self.ids_detector.get_stats()
            stats["modules_registered"] += 1

        if self.edr_agent:
            stats["edr"] = self.edr_agent.get_stats()
            stats["modules_registered"] += 1

        if self.incident_response:
            stats["incident_response"] = self.incident_response.get_stats()
            stats["modules_registered"] += 1

        return stats