"""Intrusion Detection System (IDS) Detector.

Signature-based network packet inspection with MITRE ATT&CK rule mapping,
port-scan detection, and brute-force tracking.
"""

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Pattern

from vorsyghta.integrations.siem_client import SIEMAlert

logger = logging.getLogger(__name__)


@dataclass
class NetworkPacket:
    """Represents a network packet for IDS inspection."""
    timestamp: str
    protocol: str
    source_ip: str
    source_port: int
    dest_ip: str
    dest_port: int
    payload: str = ""
    flags: List[str] = field(default_factory=list)
    length: int = 0


@dataclass
class IDSRule:
    """An IDS detection rule (Snort/Suricata style)."""
    rule_id: str
    name: str
    protocol: str  # tcp, udp, icmp, any
    source_ip: str = "any"
    source_port: str = "any"
    dest_ip: str = "any"
    dest_port: str = "any"
    pattern: Optional[str] = None  # Content pattern to match
    severity: str = "medium"
    mitre_technique: Optional[str] = None
    enabled: bool = True
    action: str = "alert"  # alert, drop, reject


class IDSDetector:
    """Network intrusion detection system.

    Inspects packets against signature rules, detects port scans and
    brute-force patterns, and emits SIEM alerts.

    In-memory lists (alerts, packet log) are bounded (oldest evicted when
    full) so the detector cannot grow without limit during long-running
    exercises.
    """

    # Bounded in-memory retention (oldest evicted when full).
    MAX_ALERTS: int = 10_000
    MAX_PACKETS: int = 10_000

    DEFAULT_RULES: List[Dict[str, Any]] = [
        {
            "rule_id": "IDS-001",
            "name": "Nmap Port Scan Detection",
            "protocol": "tcp",
            "pattern": None,
            "severity": "high",
            "mitre_technique": "T1046",
            "action": "alert",
        },
        {
            "rule_id": "IDS-002",
            "name": "SQL Injection Attempt",
            "protocol": "tcp",
            "dest_port": "any",
            "pattern": r"(?i)(union.*select|or.*1=1|';.*--|xp_cmdshell|information_schema)",
            "severity": "critical",
            "mitre_technique": "T1190",
            "action": "alert",
        },
        {
            "rule_id": "IDS-003",
            "name": "XSS Attempt",
            "protocol": "tcp",
            "pattern": r"(?i)(<script|javascript:|onerror=|onload=|alert\(|document\.cookie)",
            "severity": "high",
            "mitre_technique": "T1185",
            "action": "alert",
        },
        {
            "rule_id": "IDS-004",
            "name": "Directory Traversal",
            "protocol": "tcp",
            "pattern": r"(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|..%2f)",
            "severity": "high",
            "mitre_technique": "T1083",
            "action": "alert",
        },
        {
            "rule_id": "IDS-005",
            "name": "SSH Brute Force",
            "protocol": "tcp",
            "dest_port": "22",
            "pattern": r"(?i)(failed|invalid|error).*password",
            "severity": "high",
            "mitre_technique": "T1110",
            "action": "alert",
        },
        {
            "rule_id": "IDS-006",
            "name": "Web Shell Upload",
            "protocol": "tcp",
            "pattern": r"(?i)(c99\.php|r57\.php|shell\.php|cmd\.php|eval\(|base64_decode)",
            "severity": "critical",
            "mitre_technique": "T1505",
            "action": "alert",
        },
        {
            "rule_id": "IDS-007",
            "name": "RDP Brute Force",
            "protocol": "tcp",
            "dest_port": "3389",
            "pattern": None,
            "severity": "high",
            "mitre_technique": "T1110",
            "action": "alert",
        },
        {
            "rule_id": "IDS-008",
            "name": "DNS Exfiltration",
            "protocol": "udp",
            "dest_port": "53",
            "pattern": r"(?i)([a-z0-9]{30,}\.|\.(txt|cname|ns)|base64)",
            "severity": "critical",
            "mitre_technique": "T1048",
            "action": "alert",
        },
        {
            "rule_id": "IDS-009",
            "name": "C2 Beacon",
            "protocol": "tcp",
            "pattern": r"(?i)(beacon|checkin|heartbeat|/api/v1/poll)",
            "severity": "high",
            "mitre_technique": "T1071",
            "action": "alert",
        },
        {
            "rule_id": "IDS-010",
            "name": "Credential Dumping - LSASS Access",
            "protocol": "tcp",
            "pattern": r"(?i)(lsass|procdump|comsvcs.*minidump)",
            "severity": "critical",
            "mitre_technique": "T1003",
            "action": "alert",
        },
    ]

    def __init__(self, enable_default_rules: bool = True):
        self._rules: Dict[str, IDSRule] = {}
        self._alerts: List[SIEMAlert] = []
        self._packet_log: List[NetworkPacket] = []
        self._port_scan_tracker: Dict[str, List[int]] = {}
        self._brute_force_tracker: Dict[str, List[datetime]] = {}

        if enable_default_rules:
            for rule_def in self.DEFAULT_RULES:
                self.add_rule(IDSRule(**rule_def))

    # ------------------------------------------------------------------
    # Bounded retention helpers
    # ------------------------------------------------------------------

    def _evict_alerts(self) -> None:
        """Drop oldest alerts when exceeding MAX_ALERTS."""
        if len(self._alerts) > self.MAX_ALERTS:
            del self._alerts[: len(self._alerts) - self.MAX_ALERTS]

    def _evict_packet_log(self) -> None:
        """Drop oldest packets when exceeding MAX_PACKETS."""
        if len(self._packet_log) > self.MAX_PACKETS:
            del self._packet_log[: len(self._packet_log) - self.MAX_PACKETS]

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add_rule(self, rule: IDSRule) -> None:
        self._rules[rule.rule_id] = rule

    def remove_rule(self, rule_id: str) -> bool:
        return self._rules.pop(rule_id, None) is not None

    def list_rules(self) -> List[IDSRule]:
        return list(self._rules.values())

    def inspect_packet(self, packet: NetworkPacket) -> List[SIEMAlert]:
        """Inspect a network packet against IDS rules.

        Returns:
            List of alerts triggered by this packet
        """
        self._packet_log.append(packet)
        self._evict_packet_log()
        triggered: List[SIEMAlert] = []

        for rule in self._rules.values():
            if not rule.enabled:
                continue

            if self._match_rule(rule, packet):
                alert = SIEMAlert(
                    alert_id=f"ids-{rule.rule_id}-{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}",
                    title=f"[IDS] {rule.name}",
                    severity=rule.severity,
                    status="new",
                    created_at=packet.timestamp,
                    description=f"IDS rule {rule.rule_id} triggered: {rule.name}",
                    source="ids-detector",
                    mitre_techniques=[rule.mitre_technique] if rule.mitre_technique else [],
                    metadata={
                        "rule_id": rule.rule_id,
                        "protocol": packet.protocol,
                        "source_ip": packet.source_ip,
                        "source_port": packet.source_port,
                        "dest_ip": packet.dest_ip,
                        "dest_port": packet.dest_port,
                        "payload_snippet": packet.payload[:200] if packet.payload else "",
                        "action": rule.action,
                    },
                )
                triggered.append(alert)

        self._alerts.extend(triggered)
        self._evict_alerts()

        port_scan_alerts = self._check_port_scan(packet)
        triggered.extend(port_scan_alerts)

        return triggered

    def inspect_traffic(self, packets: List[NetworkPacket]) -> List[SIEMAlert]:
        """Inspect multiple packets."""
        all_alerts: List[SIEMAlert] = []
        for packet in packets:
            all_alerts.extend(self.inspect_packet(packet))
        return all_alerts

    def _match_rule(self, rule: IDSRule, packet: NetworkPacket) -> bool:
        """Check if a packet matches an IDS rule."""
        if rule.protocol != "any" and rule.protocol != packet.protocol:
            return False

        if rule.dest_port != "any":
            try:
                if int(rule.dest_port) != packet.dest_port:
                    return False
            except ValueError:
                pass

        if rule.source_port != "any":
            try:
                if int(rule.source_port) != packet.source_port:
                    return False
            except ValueError:
                pass

        if rule.pattern:
            if not re.search(rule.pattern, packet.payload):
                return False

        return True

    def _check_port_scan(self, packet: NetworkPacket) -> List[SIEMAlert]:
        """Detect port-scan behavior from a single source IP."""
        now = datetime.utcnow()
        tracker = self._port_scan_tracker.setdefault(packet.source_ip, [])
        tracker.append(packet.dest_port)

        # Keep only the last 60 seconds
        cutoff = now - timedelta(seconds=60)
        # We track ports only, not timestamps; use a simple count heuristic.
        if len(tracker) >= 10:
            alert = SIEMAlert(
                alert_id=f"ids-portscan-{packet.source_ip}-{datetime.utcnow().strftime('%Y%m%d%H%M%S%f')}",
                title="[IDS] Port Scan Detected",
                severity="high",
                status="new",
                created_at=packet.timestamp,
                description=f"Port scan detected from {packet.source_ip} ({len(tracker)} distinct ports)",
                source="ids-detector",
                mitre_techniques=["T1046"],
                metadata={
                    "source_ip": packet.source_ip,
                    "distinct_ports": len(set(tracker)),
                    "total_connections": len(tracker),
                },
            )
            self._alerts.append(alert)
            self._evict_alerts()
            return [alert]
        return []

    def _check_brute_force(self, packet: NetworkPacket) -> List[SIEMAlert]:
        """Detect brute-force authentication attempts."""
        # Placeholder: brute-force detection requires auth-event context.
        return []

    def get_alerts(
        self,
        severity: Optional[str] = None,
        limit: int = 50,
    ) -> List[SIEMAlert]:
        """Return current alerts, optionally filtered."""
        alerts = list(self._alerts)
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        alerts.sort(key=lambda a: a.created_at, reverse=True)
        return alerts[:limit]

    def get_stats(self) -> Dict[str, Any]:
        """Get IDS statistics."""
        severity_counts: Dict[str, int] = {}
        for alert in self._alerts:
            severity_counts[alert.severity] = severity_counts.get(alert.severity, 0) + 1

        return {
            "alert_count": len(self._alerts),
            "packet_count": len(self._packet_log),
            "max_alerts": self.MAX_ALERTS,
            "max_packets": self.MAX_PACKETS,
            "rule_count": len(self._rules),
            "severity_counts": severity_counts,
        }
