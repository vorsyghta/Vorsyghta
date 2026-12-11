"""
Web3 Smart Contract Security Research Module

Extends Vorsyghta's zero-day research toolchain to EVM smart contracts and
DeFi protocols. Everything in this package executes against LOCAL nodes only
(a local Anvil fork of a chain snapshot or a fresh in-memory chain), never a
live network.

Modules:
    - models:      Chain/network types, immutable proof-of-concept records,
                   and impact accounting ("funds at risk")
    - abi:         ABI encoding via Foundry `cast` (selectors and calldata),
                   with a static verified-selector fallback
    - safety:      Chain-scoped safety gate. Re-blocks every live-network
                   destination. The only allowed target is loopback.
    - fork:        Local chain lifecycle (build contracts, start Anvil, fork
                   upstream state, impersonate accounts, snapshot/revert)
    - poc:         Proof-of-concept definitions and the PoC runner that
                   executes them against the local fork and records verified
                   evidence
    - evidence:    Deterministic evidence bundles (tx hashes, state diffs,
                   balance deltas) mapped onto the existing
                   vorsyghta.research.vuln_report asset for reporting

Shared contract with the rest of the platform:
    Every PoC run must be inside an *active, authorized* engagement from
    `vorsyghta.research.engagement.EngagementManager`, exactly like the VM
    and discovery toolchains. No engagement → no run.
"""

from .models import (
    ChainFamily,
    ChainId,
    NetworkProfile,
    ImpactMetrics,
    PoCStatus,
    PoCResult,
    PoCStepResult,
)
from .safety import Web3SafetyController, Web3SafetyConfig, Web3SafetyViolation
from .fork import ForkManager, ForkConfig
from .abi import (
    CastAbiEncoder, StaticAbiEncoder, build_encoder, SELECTORS, KNOWN_SELECTORS,
)
from .poc import PoCRunner, PoCDefinition, PoCStep, PoCSuite, StepAction
from .evidence import EvidenceBundle, EvidenceReporter

__all__ = [
    "CastAbiEncoder",
    "StaticAbiEncoder",
    "build_encoder",
    "SELECTORS",
    "KNOWN_SELECTORS",
    "PoCSuite",
    "StepAction",
    "ChainFamily",
    "ChainId",
    "NetworkProfile",
    "ImpactMetrics",
    "PoCStatus",
    "PoCResult",
    "PoCStepResult",
    "Web3SafetyController",
    "Web3SafetyConfig",
    "Web3SafetyViolation",
    "ForkManager",
    "ForkConfig",
    "PoCRunner",
    "PoCDefinition",
    "PoCStep",
    "PoCSuite",
    "EvidenceBundle",
    "EvidenceBuilder",
]