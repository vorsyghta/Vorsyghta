"""
Core data models for EVM smart contract security research.

Kept dependency-free (stdlib only) so the module stays importable without a
full web3 stack: a running local node is the only runtime requirement.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional


class ChainFamily(str, Enum):
    """Supported EVM chain families for local research."""
    ETHEREUM = "ethereum"
    POLYGON = "polygon"
    ARBITRUM = "arbitrum"
    OPTIMISM = "optimism"
    BASE = "base"
    BSC = "bsc"
    AVALANCHE = "avalanche"
    FANTOM = "fantom"
    LOCAL = "local"


@dataclass(frozen=True)
class ChainId:
    """A chain identifier with its well-known label."""
    family: ChainFamily
    chain_id: int

    #: Well-known public chain ids (NOT endpoints we will ever dial).
    MAINNET_IDS: Dict[str, int] = field(default_factory=lambda: {
        ChainFamily.ETHEREUM: 1,
        ChainFamily.POLYGON: 137,
        ChainFamily.ARBITRUM: 42161,
        ChainFamily.OPTIMISM: 10,
        ChainFamily.BASE: 8453,
        ChainFamily.BSC: 56,
        ChainFamily.AVALANCHE: 43114,
        ChainFamily.FANTOM: 250,
        ChainFamily.LOCAL: 31337,
    }, init=False, repr=False, compare=False)

    def label(self) -> str:
        return f"{self.family.value}/{self.chain_id}"


@dataclass
class NetworkProfile:
    """
    Description of a *local* research network.

    `rpc_url` must be a loopback address; the safety controller enforces this
    before any request leaves this module.
    """
    name: str
    rpc_url: str
    chain_id: int
    family: ChainFamily = ChainFamily.LOCAL
    #: Fork upstream RPC. Empty = fresh in-memory chain, no upstream at all.
    fork_url: str = ""
    fork_block: Optional[int] = None
    anvil_pid: Optional[int] = None
    started_at: Optional[str] = None

    def to_dict(self) -> dict:
        d = asdict(self)
        d["family"] = self.family.value
        return d


@dataclass
class ImpactMetrics:
    """
    Verified impact accounting for one PoC run.

    All values are measured from the local chain — never estimated. Every field
    is filled from the PoC runner's before/after state diff, which is why `None`
    means "not measured", not zero.
    """
    #: Human losses (ETH native) attributable to the PoC.
    native_loss: Optional[int] = None
    #: Per-address token balance deltas attributable to the PoC.
    token_losses: Dict[str, int] = field(default_factory=dict)
    #: Ticker → impact magnitude, e.g. "ETH", "USDC", for report readability.
    token_symbols: Dict[str, str] = field(default_factory=dict)
    #: Addresses that gained value from the PoC (attacker contracts).
    attacker_gain: Dict[str, int] = field(default_factory=dict)
    #: Breached contract storage — pre-post writes with slot metadata.
    state_writes: List[Dict[str, Any]] = field(default_factory=list)
    notes: str = ""

    def add_token_loss(self, token: str, symbol: str, amount: int) -> None:
        self.token_losses[token] = self.token_losses.get(token, 0) + amount
        self.token_symbols[token] = symbol

    def total_token_loss(self) -> int:
        return sum(self.token_losses.values())

    def to_dict(self) -> dict:
        return asdict(self)


class PoCStatus(str, Enum):
    """Lifecycle of a proof of concept run."""
    DEFINED = "defined"
    RUNNING = "running"
    VERIFIED = "verified"          # impact measured, evidence captured
    NEGATIVE = "negative"          # ran clean; no impact measurable
    FAILED = "failed"
    ABORTED = "aborted"            # blocked by safety/scope, did not run


@dataclass
class PoCStepResult:
    """One executed step of a PoC."""
    step: str
    ok: bool
    tx_hash: Optional[str] = None
    output: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class PoCResult:
    """Immutable record of one PoC execution against a local fork."""
    poc_id: str
    title: str
    target_address: str
    network: NetworkProfile
    status: PoCStatus
    engagement_id: Optional[str] = None
    started_at: Optional[str] = None
    finished_at: Optional[str] = None
    steps: List[PoCStepResult] = field(default_factory=list)
    impact: ImpactMetrics = field(default_factory=ImpactMetrics)
    evidence_dir: Optional[str] = None
    evidence_bundle: Optional[Dict[str, Any]] = None
    notes: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["network"] = self.network.to_dict()
        d["status"] = self.status.value
        return d

    def to_json(self) -> str:
        return json_dumps(self.to_dict())


def json_dumps(obj: Any) -> str:
    """Serialize a dataclass tree, tolerating non-JSON scalars."""
    import json

    def _default(o: Any):
        if isinstance(o, Enum):
            return o.value
        if isinstance(o, datetime):
            return o.isoformat()
        return str(o)

    return json.dumps(obj, indent=2, default=_default)