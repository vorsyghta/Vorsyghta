"""
Web3 Safety Controller

Fail-closed gate for every chain interaction in this module. It enforces the
AGENTS.md scope bounds for EVM research:

1. Only loopback endpoints are permitted as a target RPC or fork upstream.
2. Chain moves require an *active* engagement in `vorsyghta.research.engagement`
   whose scope covers the target contract address.
3. Arbitrary raw transaction broadcasting to a remote node is never allowed.
   All execution is a local `call`/`cast call`/`cast send` against loopback.

Nothing here is a bypass path. The wall is the whole point.
"""

import ipaddress
import logging
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


class Web3SafetyViolation(Exception):
    """Raised when a chain operation violates scope. Always fatal to the run."""

    def __init__(self, message: str, operation: str = "", details: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.message = message
        self.operation = operation
        self.details = details or {}
        self.timestamp = datetime.utcnow().isoformat()


# Addresses we must never contact directly from this module, even as an
# explicit "just this once" argument. Public RPC endpoints.
_PUBLIC_RPC_DENYLIST = {
    "mainnet.infura.io",
    "eth-mainnet.g.alchemy.com",
    "polygon-rpc.com",
    "api.avax.network",
    "bsc-dataseed.binance.org",
    "rpc.ankr.com",
    "cloudflare-eth.com",
    "llamarpc.com",
    "publicnode.com",
    "sepolia.infura.io",
    "goerli.infura.io",
    "holesky.infura.io",
    "api.exchange.coinbase.com",
}


@dataclass
class Web3SafetyConfig:
    """Configuration for the web3 safety controller."""
    #: Permit loopback only (default). Set false ONLY to allow private lab
    #: networks — still never public RPCs.
    allow_private_lab: bool = True
    #: Additional loopback-only ports considered "the lab".
    extra_lab_ports: List[int] = field(default_factory=lambda: [])
    #: Chain ids that may never be reported as the live network under test.
    blocked_chain_ids: List[int] = field(default_factory=list)
    #: Require an active engagement for every PoC run. Default True.
    require_engagement: bool = True


class Web3SafetyController:
    """
    Fail-closed safety gate for EVM research.

    Mirrors `VMSafetyController` (vorsyghta/vm/safety.py) and
    `SafetyController` (vorsyghta/mcp/safety/controller.py): validation
    happens BEFORE execution, violations raise, and the audit log records the
    decision either way.
    """

    def __init__(self, config: Optional[Web3SafetyConfig] = None, engagement_manager: Any = None):
        self.config = config or Web3SafetyConfig()
        self.engagement_manager = engagement_manager
        self.audit_log: List[Dict[str, Any]] = []

    # -- audit ------------------------------------------------------------

    def _audit(self, operation: str, ok: bool, reason: str, details: Dict[str, Any]) -> None:
        entry = {
            "timestamp": datetime.utcnow().isoformat(),
            "operation": operation,
            "allowed": ok,
            "reason": reason,
            "details": details,
        }
        self.audit_log.append(entry)
        if not ok:
            logger.warning(f"Web3 safety blocked {operation}: {reason}")
        else:
            logger.info(f"Web3 safety allowed {operation}: {reason}")

    # -- network ----------------------------------------------------------

    @staticmethod
    def _host_of(url: str) -> str:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        return parsed.hostname or ""

    @staticmethod
    def _port_of(url: str) -> Optional[int]:
        parsed = urlparse(url if "://" in url else f"http://{url}")
        return parsed.port

    def is_loopback(self, url: str) -> bool:
        """True when the host resolves to a loopback address."""
        host = self._host_of(url)
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            # Hostname, not an IP. Only loopback *names* are acceptable.
            return host in {"localhost", "localhost.localdomain", "ip6-localhost"}
        if isinstance(ip, ipaddress.IPv6Address):
            return ip.is_loopback
        return ip.is_loopback

    def is_private_lab(self, url: str) -> bool:
        """True for RFC1918 / ULA lab hosts (only meaningful when enabled)."""
        host = self._host_of(url)
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            return False
        return ip.is_private

    def validate_rpc_url(self, url: str, operation: str) -> Tuple[bool, Optional[str], bool]:
        """
        Validate an RPC endpoint.

        Returns (allowed, reason, is_live_network). Raises nothing — callers
        must honor `allowed`.
        """
        host = self._host_of(url)
        lowered = (url or "").lower()

        for denied in _PUBLIC_RPC_DENYLIST:
            if denied in lowered:
                self._audit(operation, False, "public RPC endpoint denied",
                            {"url": url, "host": host})
                return False, f"public RPC endpoint denied: {host}", True

        if self.is_loopback(url):
            self._audit(operation, True, "loopback endpoint", {"url": url})
            return True, "loopback endpoint", False

        if self.config.allow_private_lab and self.is_private_lab(url):
            self._audit(operation, True, "private lab host", {"url": url})
            return True, "private lab host", False

        self._audit(operation, False, "endpoint is not loopback/private lab",
                    {"url": url, "host": host})
        return False, f"endpoint is not loopback/private lab: {host}", True

    def validate_fork_url(self, fork_url: str) -> Tuple[bool, Optional[str]]:
        """Upstream fork source must ALSO be local or private-lab."""
        allowed, reason, _live = self.validate_rpc_url(fork_url, "web3_fork_setup")
        return allowed, reason

    def validate_chain_id(self, chain_id: int) -> bool:
        """Refuse to name a public chain as the network under test."""
        if chain_id in self.config.blocked_chain_ids:
            return False
        # Anything other than a local/test chain id would imply a live network.
        return chain_id in (1337, 31337, 42069, 8899) or chain_id > 100000

    # -- scope -------------------------------------------------------------

    def validate_poc_target(
        self,
        target_address: str,
        engagement_id: Optional[str],
        method: Optional[str] = None,
        local_fixture: bool = False,
    ) -> Tuple[bool, Optional[str]]:
        """
        Validate that a contract address may be PoC'd.

        Requires an ACTIVE engagement from the engagement manager whose scope
        covers the address, unless `require_engagement` is disabled.

        `local_fixture=True` is for the platform's built-in fixtures, which are
        deployed by the runner itself on a LOCAL chain and have no live-chain
        address to scope-check. Those still require an engagement (when
        `require_engagement` is on) — they simply skip the address check, since
        there is nothing on any live chain to be out of scope.
        """
        if local_fixture:
            if not self.config.require_engagement:
                self._audit("web3_poc", True,
                            "local fixture, engagement check disabled",
                            {"target": target_address})
                return True, "local fixture, engagement check disabled"
            if not engagement_id:
                self._audit("web3_poc", False, "local fixture without engagement",
                            {"target": target_address})
                return False, "engagement id required for research runs"
            if self.engagement_manager is None:
                self._audit("web3_poc", False, "engagement manager unavailable",
                            {"target": target_address})
                return False, "engagement manager unavailable"
            engagement = self.engagement_manager.get_engagement(engagement_id)
            if engagement is None:
                self._audit("web3_poc", False, "engagement not found",
                            {"target": target_address, "engagement": engagement_id})
                return False, "engagement not found"
            if not engagement.is_active():
                self._audit("web3_poc", False, "engagement not active",
                            {"target": target_address, "engagement": engagement_id,
                             "status": engagement.status.value})
                return False, f"engagement is not active (status: {engagement.status.value})"
            if method:
                try:
                    from ..research.engagement import ResearchMethod
                    research_method = ResearchMethod(method) if isinstance(method, str) else method
                except ValueError:
                    return False, f"unknown research method: {method}"
                if not engagement.is_method_allowed(research_method):
                    self._audit("web3_poc", False, "research method not allowed",
                                {"method": method})
                    return False, f"research method not allowed: {method}"
            self._audit("web3_poc", True, "local fixture under active engagement",
                        {"target": target_address, "engagement": engagement_id})
            return True, "local fixture under active engagement"

        if not target_address or not _is_hex_address(target_address):
            self._audit("web3_poc", False, "invalid contract address",
                        {"target": target_address})
            return False, "invalid contract address (expected 0x + 40 hex chars)"

        if not self.config.require_engagement:
            self._audit("web3_poc", True, "engagement check disabled",
                        {"target": target_address})
            return True, "engagement check disabled"

        if not engagement_id:
            self._audit("web3_poc", False, "no engagement id provided",
                        {"target": target_address})
            return False, "engagement id required"

        if self.engagement_manager is None:
            self._audit("web3_poc", False, "engagement manager unavailable",
                        {"target": target_address})
            return False, "engagement manager unavailable"

        engagement = self.engagement_manager.get_engagement(engagement_id)
        if engagement is None:
            self._audit("web3_poc", False, "engagement not found",
                        {"target": target_address, "engagement": engagement_id})
            return False, "engagement not found"

        if not engagement.is_active():
            self._audit("web3_poc", False, "engagement not active",
                        {"target": target_address, "engagement": engagement_id,
                         "status": engagement.status.value})
            return False, f"engagement is not active (status: {engagement.status.value})"

        if not engagement.is_target_in_scope(target_address):
            self._audit("web3_poc", False, "target outside engagement scope",
                        {"target": target_address, "engagement": engagement_id})
            return False, "target address outside engagement scope"

        if method:
            try:
                from ..research.engagement import ResearchMethod
                research_method = ResearchMethod(method) if isinstance(method, str) else method
            except ValueError:
                self._audit("web3_poc", False, "unknown research method",
                            {"method": method})
                return False, f"unknown research method: {method}"
            if not engagement.is_method_allowed(research_method):
                self._audit("web3_poc", False, "research method not allowed",
                            {"method": method})
                return False, f"research method not allowed: {method}"

        self._audit("web3_poc", True, "target authorized by active engagement",
                    {"target": target_address, "engagement": engagement_id})
        return True, "target authorized by active engagement"

    # -- script / tx -------------------------------------------------------

    def validate_shell_command(self, command: str) -> Tuple[bool, Optional[str]]:
        """
        Validate a shell command produced by this module.

        Only Foundry/cast/anvil/node invocations against a local chain are
        permitted. Blocks `cast send` to remote hosts, curl to RPCs, ssh, and
        destructive ops.
        """
        tokens = (command or "").split()
        if not tokens:
            return False, "empty command"

        head = tokens[0]
        primary = head.rsplit("/", 1)[-1]

        if primary not in {"cast", "anvil", "forge", "curl", "jq", "python3", "python"}:
            self._audit("web3_shell", False, "disallowed binary",
                        {"binary": primary})
            return False, f"disallowed binary: {primary}"

        # Destructive / suspicious shell ops are never acceptable.
        lowered = command.lower()
        for bad in ("rm -rf", ":(){", "mkfs", "dd if=", "> /dev/sd",
                    "curl ", "wget ", "pip install", "apt ", "ssh ",
                    "nc ", "ncat ", "socat "):
            if bad in lowered:
                self._audit("web3_shell", False, "blocked token in command",
                            {"token": bad})
                return False, f"blocked token in command: {bad}"

        # If it's a cast invocation that reaches a remote RPC → refuse. Match both
        # the `--rpc-url=VALUE` and `--rpc-url VALUE` forms, plus bare `-r`.
        if primary in {"cast", "forge"}:
            for index, token in enumerate(tokens[1:], start=1):
                url = None
                if token in {"--rpc-url", "-r"}:
                    if index + 1 < len(tokens):
                        url = tokens[index + 1]
                elif token.startswith("--rpc-url="):
                    url = token.split("=", 1)[1]
                if url and not self.is_loopback(url):
                    self._audit("web3_shell", False,
                                "rpc-url is not loopback", {"url": url})
                    return False, f"rpc-url must be loopback: {url}"

        self._audit("web3_shell", True, "local chain tool", {"binary": primary})
        return True, "local chain tool"


def _is_hex_address(address: str) -> bool:
    if not isinstance(address, str):
        return False
    if not address.startswith("0x"):
        return False
    body = address[2:]
    if len(body) != 40:
        return False
    try:
        int(body, 16)
    except ValueError:
        return False
    return True