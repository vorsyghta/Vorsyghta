"""
Reverse Engineering Data Models

Structured dataclasses for the reverse-engineering module. Every stage of
``vorsyghta.research.reverse_engineering.ReverseEngineeringModule`` emits one
of these objects, so results are machine-readable end to end:

    BinaryProfile      -- what a binary *is* (metadata, mitigations)
    FunctionRecord     -- one function as reported by radare2/Ghidra
    StringRecord       -- one string with its address
    REFinding          -- a vulnerability pattern hit (maps into
                          vorsyghta.research.vuln_report.VulnerabilityFinding)
    ReversedFunction   -- decompiled C for a notable function
    REAnalysisResult   -- the full session result (to_dict / to_json / save)

These complement (never replace) the raw-output MCP tools
``discovery_ghidra_headless`` / ``discovery_radare2`` /
``discovery_binary_diff``: the module composes those command shapes and
parses their output into this structured layer.

Owner: Vorsyghta Core Team
"""

import json
import logging
import os
from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)


class Architecture(str, Enum):
    """Binary architecture family, as reported by ``rabin2 -I``."""
    X86 = "x86"
    X64 = "x86-64"
    ARM = "arm"
    ARM64 = "aarch64"
    MIPS = "mips"
    RISCV = "riscv"
    PPC = "ppc"
    UNKNOWN = "unknown"


class BinaryFormat(str, Enum):
    """Executable format, as reported by ``rabin2 -I``."""
    ELF = "elf"
    PE = "pe"
    MACH_O = "mach0"
    WASM = "wasm"
    UNKNOWN = "unknown"


class MitigationStatus(str, Enum):
    """Whether a binary hardening mitigation is enabled."""
    ENABLED = "enabled"
    DISABLED = "disabled"
    UNKNOWN = "unknown"


@dataclass
class Mitigations:
    """Binary exploit-mitigation state (from ``r2 iI`` / checksec logic)."""
    nx: MitigationStatus = MitigationStatus.UNKNOWN
    pie: MitigationStatus = MitigationStatus.UNKNOWN
    canary: MitigationStatus = MitigationStatus.UNKNOWN
    relro: str = "unknown"           # none | partial | full | unknown
    fortify: bool = False
    rpath: str = ""
    runpath: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    def disabled(self) -> List[str]:
        """Names of mitigations that are off (weaknesses, CWE-693)."""
        disabled = []
        if self.nx == MitigationStatus.DISABLED:
            disabled.append("nx")
        if self.pie == MitigationStatus.DISABLED:
            disabled.append("pie")
        if self.canary == MitigationStatus.DISABLED:
            disabled.append("canary")
        if self.relro in ("none", "partial"):
            disabled.append(f"{self.relro} relro")
        return disabled


@dataclass
class BinaryProfile:
    """What a binary is: format, architecture, linkage, mitigations."""
    path: str = ""
    sha256: str = ""
    size_bytes: int = 0
    format: BinaryFormat = BinaryFormat.UNKNOWN
    arch: Architecture = Architecture.UNKNOWN
    bits: int = 0
    endian: str = ""
    os_name: str = ""
    compiler: str = ""
    stripped: bool = False
    static: bool = False
    language: str = ""               # c, c++, go, rust, nim, ... (best effort)
    pic: bool = False
    mitigations: Mitigations = field(default_factory=Mitigations)
    section_count: int = 0
    imported_symbols: int = 0
    analyzed_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> dict:
        d = asdict(self)
        d["format"] = self.format.value
        d["arch"] = self.arch.value
        d["mitigations"] = self.mitigations.to_dict()
        return d

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


@dataclass
class FunctionRecord:
    """One function discovered in the binary."""
    name: str = ""
    address: str = ""                # hex string as reported (e.g. "0x401234")
    size: int = 0
    # Cross-reference / call counts when available; -1 = not collected.
    xref_count: int = -1
    call_count: int = -1
    from_ghidra: bool = False

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class StringRecord:
    """One string extracted from the binary, with its address."""
    value: str = ""
    address: str = ""
    section: str = ""
    length: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class REFinding:
    """A vulnerability-pattern finding from binary analysis.

    Maps 1:1 into ``vorsyghta.research.vuln_report.VulnerabilityFinding`` via
    ``ReportGenerator.generate_from_re_findings``.
    """
    pattern_id: str = ""             # registry pattern id, e.g. "strcpy_unbounded"
    title: str = ""
    description: str = ""
    cwe_id: str = ""                 # e.g. "CWE-120"
    cvss_score: float = 0.0
    severity: str = "medium"         # critical | high | medium | low | info
    address: str = ""                # hex address or symbol of the hit
    function_name: str = ""
    evidence: str = ""               # the decompiled/disassembled snippet
    tool: str = ""                   # which tool produced the evidence
    discovered_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    def to_dict(self) -> dict:
        return asdict(self)

    def to_markdown(self) -> str:
        return (
            f"### {self.title}\n\n"
            f"| Field | Value |\n|---|---|\n"
            f"| CWE | {self.cwe_id} |\n"
            f"| CVSS | {self.cvss_score} ({self.severity}) |\n"
            f"| Location | `{self.address or self.function_name}` |\n"
            f"| Tool | {self.tool} |\n\n"
            f"{self.description}\n\n"
            f"**Evidence:**\n\n```\n{self.evidence}\n```\n"
        )


@dataclass
class ReversedFunction:
    """A decompiled (Ghidra/r2ghidra) function with its metadata."""
    name: str = ""
    address: str = ""
    signature: str = ""
    decompiled_c: str = ""
    decompiler: str = "ghidra"       # ghidra | r2ghidra | retdec | pdc
    notable: bool = False            # flagged because it hits a danger pattern
    matched_patterns: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class REAnalysisResult:
    """Full result of one reverse-engineering session on one binary."""
    profile: Optional[BinaryProfile] = None
    functions: List[FunctionRecord] = field(default_factory=list)
    strings: List[StringRecord] = field(default_factory=list)
    findings: List[REFinding] = field(default_factory=list)
    reversed_functions: List[ReversedFunction] = field(default_factory=list)
    tools_used: List[str] = field(default_factory=list)
    target_binary: str = ""
    attacker_vm_ip: str = ""
    duration_seconds: float = 0.0
    errors: List[str] = field(default_factory=list)
    started_at: str = field(default_factory=lambda: datetime.utcnow().isoformat())

    @property
    def notable_findings(self) -> List[REFinding]:
        """Findings ordered by CVSS descending."""
        return sorted(self.findings, key=lambda f: f.cvss_score, reverse=True)

    def summary(self) -> Dict[str, Any]:
        return {
            "target_binary": self.target_binary,
            "functions": len(self.functions),
            "strings": len(self.strings),
            "findings": len(self.findings),
            "reversed_functions": len(self.reversed_functions),
            "errors": len(self.errors),
            "tools_used": self.tools_used,
            "top_findings": [
                {
                    "pattern_id": f.pattern_id,
                    "title": f.title,
                    "cwe_id": f.cwe_id,
                    "cvss_score": f.cvss_score,
                    "severity": f.severity,
                    "address": f.address,
                }
                for f in self.notable_findings[:10]
            ],
        }

    def to_dict(self) -> dict:
        return {
            "profile": self.profile.to_dict() if self.profile else None,
            "functions": [f.to_dict() for f in self.functions],
            "strings": [s.to_dict() for s in self.strings],
            "findings": [f.to_dict() for f in self.findings],
            "reversed_functions": [rf.to_dict() for rf in self.reversed_functions],
            "tools_used": self.tools_used,
            "target_binary": self.target_binary,
            "attacker_vm_ip": self.attacker_vm_ip,
            "duration_seconds": self.duration_seconds,
            "errors": self.errors,
            "started_at": self.started_at,
            "summary": self.summary(),
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def save(self, path: str):
        """Persist the full result as JSON. Creates parent directories."""
        parent = os.path.dirname(os.path.abspath(path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(path, "w") as f:
            f.write(self.to_json())
        logger.info(
            "RE analysis result saved to %s (%d findings, %d functions)",
            path, len(self.findings), len(self.functions),
        )


class RESessionError(RuntimeError):
    """Raised when a reverse-engineering session cannot proceed.

    Typical causes: tool missing on the attacker VM (ghidra / radare2 not
    installed), binary absent, or the safety controller blocking a command.
    Carries ``tool`` (which RE tool failed) and ``vm_ip`` for audit trails.
    """

    def __init__(self, message: str, tool: str = "", vm_ip: str = ""):
        self.tool = tool
        self.vm_ip = vm_ip
        super().__init__(message)
