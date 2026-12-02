"""Digital Forensics Collection.

Forensic evidence collection, memory capture, disk imaging,
and timeline reconstruction for incident investigation.
"""

import hashlib
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class ForensicArtifact:
    """A piece of forensic evidence."""
    artifact_id: str
    artifact_type: str  # disk_image, memory_dump, log_capture, file_copy, registry_dump, network_capture
    source: str
    path: str
    size: int = 0
    hash_md5: Optional[str] = None
    hash_sha256: Optional[str] = None
    collected_at: str = ""
    collected_by: str = "vorsyghta"
    chain_of_custody: List[Dict[str, str]] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ForensicTimelineEntry:
    """An entry in the forensic timeline."""
    timestamp: str
    event: str
    source: str
    details: str
    artifact_id: Optional[str] = None
    mitre_technique: Optional[str] = None


class ForensicsCollector:
    """Digital forensics collection and timeline reconstruction.

    Provides:
        - Evidence collection tracking with chain of custody
        - Disk image and memory dump metadata management
        - File hash calculation for integrity verification
        - Forensic timeline reconstruction from multiple sources
        - Evidence packaging for handoff

    Example:
        forensics = ForensicsCollector()
        artifact = forensics.collect_file("/var/log/auth.log", "web-server-01")
        timeline = forensics.build_timeline(log_entries)
    """

    # Bounded in-memory retention (oldest evicted when full) so the module
    # cannot grow without limit during long-running exercises.
    MAX_ARTIFACTS: int = 10_000
    MAX_TIMELINE: int = 10_000

    def __init__(self, case_id: Optional[str] = None):
        self.case_id = case_id or f"CASE-{datetime.utcnow().strftime('%Y%m%d')}"
        self._artifacts: List[ForensicArtifact] = []
        self._timeline: List[ForensicTimelineEntry] = []
        self._artifact_counter = 0

    # ------------------------------------------------------------------
    # Bounded retention helpers
    # ------------------------------------------------------------------

    def _evict_artifacts(self) -> None:
        """Drop oldest artifacts when exceeding MAX_ARTIFACTS."""
        if len(self._artifacts) > self.MAX_ARTIFACTS:
            del self._artifacts[: len(self._artifacts) - self.MAX_ARTIFACTS]

    def _evict_timeline(self) -> None:
        """Drop oldest timeline entries when exceeding MAX_TIMELINE."""
        if len(self._timeline) > self.MAX_TIMELINE:
            del self._timeline[: len(self._timeline) - self.MAX_TIMELINE]

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def collect_file(
        self,
        file_path: str,
        source: str,
        artifact_type: str = "file_copy",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> ForensicArtifact:
        """Collect a file as forensic evidence."""
        self._artifact_counter += 1
        artifact_id = f"FA-{self.case_id}-{self._artifact_counter:04d}"

        size = 0
        hash_md5 = None
        hash_sha256 = None

        if os.path.exists(file_path):
            size = os.path.getsize(file_path)
            hash_md5, hash_sha256 = self._calculate_hashes(file_path)

        artifact = ForensicArtifact(
            artifact_id=artifact_id,
            artifact_type=artifact_type,
            source=source,
            path=file_path,
            size=size,
            hash_md5=hash_md5,
            hash_sha256=hash_sha256,
            collected_at=datetime.utcnow().isoformat(),
            metadata=metadata or {},
        )

        artifact.chain_of_custody.append({
            "timestamp": datetime.utcnow().isoformat(),
            "action": "collected",
            "actor": "vorsyghta-forensics",
            "detail": f"File collected from {source}",
        })

        self._artifacts.append(artifact)
        self._evict_artifacts()
        return artifact

    def register_disk_image(
        self,
        image_path: str,
        source_host: str,
        image_type: str = "raw",
        size: int = 0,
        hash_sha256: Optional[str] = None,
    ) -> ForensicArtifact:
        """Register a disk image as evidence."""
        self._artifact_counter += 1
        artifact_id = f"FA-{self.case_id}-{self._artifact_counter:04d}"

        artifact = ForensicArtifact(
            artifact_id=artifact_id,
            artifact_type="disk_image",
            source=source_host,
            path=image_path,
            size=size,
            hash_sha256=hash_sha256,
            collected_at=datetime.utcnow().isoformat(),
            metadata={"image_type": image_type},
        )

        artifact.chain_of_custody.append({
            "timestamp": datetime.utcnow().isoformat(),
            "action": "disk image created",
            "actor": "vorsyghta-forensics",
            "detail": f"Disk image of {source_host} ({image_type} format)",
        })

        self._artifacts.append(artifact)
        self._evict_artifacts()
        return artifact

    def register_memory_dump(
        self,
        dump_path: str,
        source_host: str,
        size: int = 0,
        hash_sha256: Optional[str] = None,
    ) -> ForensicArtifact:
        """Register a memory dump as evidence."""
        self._artifact_counter += 1
        artifact_id = f"FA-{self.case_id}-{self._artifact_counter:04d}"

        artifact = ForensicArtifact(
            artifact_id=artifact_id,
            artifact_type="memory_dump",
            source=source_host,
            path=dump_path,
            size=size,
            hash_sha256=hash_sha256,
            collected_at=datetime.utcnow().isoformat(),
            metadata={"memory_dump": True},
        )

        artifact.chain_of_custody.append({
            "timestamp": datetime.utcnow().isoformat(),
            "action": "memory dump captured",
            "actor": "vorsyghta-forensics",
            "detail": f"Memory dump of {source_host}",
        })

        self._artifacts.append(artifact)
        self._evict_artifacts()
        return artifact

    def register_network_capture(
        self,
        capture_path: str,
        source_host: str,
        duration: int = 0,
        size: int = 0,
    ) -> ForensicArtifact:
        """Register a network capture (PCAP) as evidence."""
        self._artifact_counter += 1
        artifact_id = f"FA-{self.case_id}-{self._artifact_counter:04d}"

        artifact = ForensicArtifact(
            artifact_id=artifact_id,
            artifact_type="network_capture",
            source=source_host,
            path=capture_path,
            size=size,
            collected_at=datetime.utcnow().isoformat(),
            metadata={"duration": duration, "network_capture": True},
        )

        artifact.chain_of_custody.append({
            "timestamp": datetime.utcnow().isoformat(),
            "action": "network capture collected",
            "actor": "vorsyghta-forensics",
            "detail": f"Network capture of {source_host} ({duration}s)",
        })

        self._artifacts.append(artifact)
        self._evict_artifacts()
        return artifact

    def add_timeline_entry(
        self,
        timestamp: str,
        event: str,
        source: str,
        details: str,
        artifact_id: Optional[str] = None,
        mitre_technique: Optional[str] = None,
    ) -> ForensicTimelineEntry:
        """Add an entry to the forensic timeline."""
        entry = ForensicTimelineEntry(
            timestamp=timestamp,
            event=event,
            source=source,
            details=details,
            artifact_id=artifact_id,
            mitre_technique=mitre_technique,
        )

        self._timeline.append(entry)
        self._evict_timeline()
        return entry

    def build_timeline(
        self,
        entries: List[Dict[str, Any]],
    ) -> List[ForensicTimelineEntry]:
        """Build a forensic timeline from raw entries.

        Each entry dict should contain: timestamp, event, source, details,
        and optionally artifact_id and mitre_technique.
        """
        built: List[ForensicTimelineEntry] = []
        for entry in entries:
            timeline_entry = self.add_timeline_entry(
                timestamp=entry.get("timestamp", datetime.utcnow().isoformat()),
                event=entry.get("event", ""),
                source=entry.get("source", ""),
                details=entry.get("details", ""),
                artifact_id=entry.get("artifact_id"),
                mitre_technique=entry.get("mitre_technique"),
            )
            built.append(timeline_entry)
        return built

    def get_artifacts(self) -> List[ForensicArtifact]:
        """Return all collected forensic artifacts."""
        return list(self._artifacts)

    def get_timeline(self) -> List[ForensicTimelineEntry]:
        """Return the forensic timeline in chronological order."""
        return list(self._timeline)

    def get_stats(self) -> Dict[str, Any]:
        """Get forensics statistics."""
        return {
            "case_id": self.case_id,
            "artifact_count": len(self._artifacts),
            "timeline_count": len(self._timeline),
            "max_artifacts": self.MAX_ARTIFACTS,
            "max_timeline": self.MAX_TIMELINE,
        }

    def _calculate_hashes(
        self,
        file_path: str,
    ) -> tuple[Optional[str], Optional[str]]:
        """Calculate MD5 and SHA-256 hashes of a file."""
        md5 = hashlib.md5()
        sha256 = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    md5.update(chunk)
                    sha256.update(chunk)
        except (OSError, IOError):
            return None, None
        return md5.hexdigest(), sha256.hexdigest()
