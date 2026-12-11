"""
Web3 MCP Tools — smart contract security research toolchain.

MCP tools for EVM proof-of-concept research. Every execution is against a
LOCAL research chain (Anvil) on 127.0.0.1 — never a live network. The tools
mirror the VM toolchain pattern: validate through the safety controller first,
then execute, then report.

Tools:
    - web3_chain_start      Start a local research chain
    - web3_chain_status     Report chain state
    - web3_poc_run          Run one PoC definition
    - web3_poc_list         List registered PoC definitions
    - web3_report           Render a vulnerability report from evidence bundles
    - web3_engagement_check Verify a target address is inside an active engagement

Because the platform's MCP layer targets SSH'd attacker VMs, the web3 tools
run locally and require no VM: `attacker_vm_id` is accepted for interface
parity but unused.
"""

import json
import logging
import os
import subprocess
import sys
from typing import Any, Dict, List

try:
    from mcp.types import Tool, TextContent
except ImportError:            # the mcp package is optional
    Tool = object              # type: ignore[assignment,misc]
    TextContent = object       # type: ignore[assignment,misc]

from ..safety.controller import SafetyController

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Tool definitions
# ---------------------------------------------------------------------------

WEB3_TOOLS: List[Tool] = [
    Tool(
        name="web3_chain_start",
        description="""Start a LOCAL research chain for smart contract PoC work.

Launches Anvil on 127.0.0.1 (never a public network) so the platform's
web3 PoC runner has a chain to deploy and exploit against. Modes:
- fresh:  new in-memory chain, no upstream state at all.
- fork:   replay a LOCAL/private-lab archive/snapshot URL you supply.
- archive: same, for geth-style dumps Anvil can load.

Respects the repo scope bounds: the fork upstream must be loopback or a
private lab host, otherwise the run is refused.""",
        inputSchema={
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["fresh", "fork", "archive"],
                    "default": "fresh",
                    "description": "fresh = empty chain; fork/archive = replay local archive"
                },
                "port": {
                    "type": "integer",
                    "default": 8545,
                    "description": "Loopback port Anvil binds to"
                },
                "fork_url": {
                    "type": "string",
                    "description": "Required for fork/archive. Must be loopback or private lab."
                },
                "fork_block": {
                    "type": "integer",
                    "description": "Pin the archived block number (fork mode)."
                },
                "foundry_dir": {
                    "type": "string",
                    "description": "Directory containing anvil/cast/forge if not on PATH."
                }
            },
            "required": ["mode"]
        }
    ),
    Tool(
        name="web3_chain_status",
        description="""Report the state of a local research chain.

SAFETY: non-loopback endpoints are refused before any request is made.""",
        inputSchema={
            "type": "object",
            "properties": {
                "rpc_url": {
                    "type": "string",
                    "default": "http://127.0.0.1:8545",
                    "description": "Chain JSON-RPC endpoint (loopback/private lab only)"
                }
            },
            "required": ["rpc_url"]
        }
    ),
    Tool(
        name="web3_poc_list",
        description="""List the built-in web3 proof-of-concept definitions.

Returns each PoC's vulnerability class, severity, step count, and the tokens
whose balance deltas are measured as impact.""",
        inputSchema={
            "type": "object",
            "properties": {
                "engagement_id": {
                    "type": "string",
                    "description": "Optional active engagement ID the PoCs are scoped to"
                }
            }
        }
    ),
    Tool(
        name="web3_target_bind",
        description="""Bind a real contract into a PoC run and report what was installed.

Builds the operator-supplied source (from LOCAL disk — never fetched) and
installs that bytecode at the in-scope address on the local chain. Returns the
code fingerprints on both sides so the caller can confirm the PoC will run
against their code, not a look-alike fixture.

Modes:
- source_files: explicit local .sol paths
- project_dir:  a local foundry project containing src/

The target address must be inside an ACTIVE engagement; that check happens
before anything is built.""",
        inputSchema={
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Logical name PoC steps will reference"
                },
                "address": {
                    "type": "string",
                    "description": "In-scope deployed address (0x + 40 hex)"
                },
                "contract_name": {
                    "type": "string",
                    "description": "Artifact name in the build output (defaults to name)"
                },
                "source_files": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Local .sol file paths"
                },
                "project_dir": {
                    "type": "string",
                    "description": "Local foundry project directory (alternative to source_files)"
                },
                "seed_slots": {
                    "type": "object",
                    "description": "Storage slot -> 0x value, pre-seeded before the run"
                },
                "engagement_id": {
                    "type": "string",
                    "description": "Active engagement authorising this research"
                },
                "port": {
                    "type": "integer",
                    "default": 8545,
                    "description": "Loopback port of the local chain"
                },
                "foundry_dir": {
                    "type": "string",
                    "description": "Directory holding forge/anvil/cast if not on PATH"
                }
            },
            "required": ["name", "address", "engagement_id"]
        }
    ),
    Tool(
        name="web3_explorer_fetch",
        description="""Fetch a contract's verified source and metadata from Etherscan
or Blockscout.

Read-only metadata retrieval: this returns published source, the ABI, compiler
settings, proxy status, and the code hash of what was fetched. It cannot sign,
broadcast, or read chain state beyond what the explorer publishes.

Hosts: api.etherscan.io (v2 multichain, needs ETHERSCAN_API_KEY) or Blockscout
instances (no key). Private Blockscout deployments must have their host
allowlisted via `vorsyghta.web3.explorers.extra_allowed_hosts`.

The explorer's "verified" badge is not proof of what is deployed: proxies,
delegatecall, and upgradeable patterns break that assumption. `web3_target_bind`
+ the PoC evidence bundle remain the authoritative check, because they hash the
code actually installed on the local chain.""",
        inputSchema={
            "type": "object",
            "properties": {
                "address": {
                    "type": "string",
                    "description": "Deployed contract address (0x + 40 hex)"
                },
                "explorer": {
                    "type": "string",
                    "enum": ["etherscan", "blockscout"],
                    "default": "etherscan"
                },
                "chain": {
                    "type": "string",
                    "default": "ethereum",
                    "description": "Chain name (ethereum, polygon, base, arbitrum, ...)"
                },
                "base_url": {
                    "type": "string",
                    "description": "Blockscout instance base URL (private deployments)"
                },
                "write_project": {
                    "type": "boolean",
                    "default": False,
                    "description": "Also write the source into a local foundry project"
                },
                "project_name": {
                    "type": "string",
                    "description": "Name for the local project (default: ContractName)"
                }
            },
            "required": ["address"]
        }
    ),
    Tool(
        name="web3_poc_run",
        description="""Run a proof of concept against the LOCAL research chain.

Deploys the target fixture contracts, executes the exploit steps, and measures
impact from before/after state. Returns a status of:
- verified: impact was measured and evidence captured
- negative: ran clean, no impact measurable
- aborted: safety/engagement scope refused the run
- failed:    a step errored; see the per-step output

No transaction is ever broadcast to a live network; the runner refuses
non-loopback endpoints before doing anything else.""",
        inputSchema={
            "type": "object",
            "properties": {
                "poc_id": {
                    "type": "string",
                    "description": "Built-in PoC id from web3_poc_list"
                },
                "engagement_id": {
                    "type": "string",
                    "description": "Active engagement ID authorising this research"
                },
                "target_address": {
                    "type": "string",
                    "description": "Optional deployed contract address in engagement scope"
                },
                "mode": {
                    "type": "string",
                    "enum": ["fresh", "fork", "archive"],
                    "default": "fresh"
                },
                "port": {"type": "integer", "default": 8545},
                "fork_url": {"type": "string"},
                "foundry_dir": {"type": "string"},
                "evidence_dir": {"type": "string",
                                 "default": "/tmp/vorsyghta-web3-evidence"},
                "target_name": {
                    "type": "string",
                    "description": "Name to bind the real target under (default BoundTarget)"
                },
                "target_source": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Local .sol paths to build and install at target_address"
                },
                "target_project_dir": {
                    "type": "string",
                    "description": "Local foundry project (alternative to target_source)"
                },
                "target_contract": {
                    "type": "string",
                    "description": "Artifact name in the build output"
                },
                "target_seed_slots": {
                    "type": "object",
                    "description": "Storage slots to pre-seed (slot -> 0x value)"
                }
            },
            "required": ["poc_id", "engagement_id"]
        }
    ),
    Tool(
        name="web3_report",
        description="""Render a vulnerability report from captured web3 evidence bundles.

Builds the platform's standard VulnerabilityReport from `web3_poc_run`
output, mapping each verified PoC onto CWE/CVSS/CVSS-vector metadata.""",
        inputSchema={
            "type": "object",
            "properties": {
                "evidence_dir": {
                    "type": "string",
                    "default": "/tmp/vorsyghta-web3-evidence"
                },
                "engagement_id": {"type": "string"},
                "client": {"type": "string", "default": ""},
                "title": {"type": "string", "default": "Web3 Security Assessment"},
                "format": {
                    "type": "string",
                    "enum": ["markdown", "json"],
                    "default": "markdown"
                }
            },
            "required": ["evidence_dir"]
        }
    ),
    Tool(
        name="web3_engagement_check",
        description="""Check that a contract address is inside an ACTIVE engagement.

The web3 toolchain refuses to run a PoC against an address that is not covered
by an active, authorized engagement — same gatekeeper rule as the VM and
discovery tools.""",
        inputSchema={
            "type": "object",
            "properties": {
                "target_address": {
                    "type": "string",
                    "description": "0x + 40 hex contract address"
                },
                "engagement_id": {
                    "type": "string",
                    "description": "Engagement to check against"
                },
                "method": {
                    "type": "string",
                    "default": "exploit_development",
                    "description": "Research method to check"
                }
            },
            "required": ["target_address", "engagement_id"]
        }
    ),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _text(payload: dict) -> List[TextContent]:
    return [TextContent(type="text", text=json.dumps(payload, indent=2, default=str))]


def _safety(engagement_manager, require_engagement: bool = True):
    from vorsyghta.web3.safety import Web3SafetyConfig, Web3SafetyController
    return Web3SafetyController(
        config=Web3SafetyConfig(require_engagement=require_engagement),
        engagement_manager=engagement_manager,
    )


def _engagement_manager():
    try:
        from vorsyghta.research.engagement import EngagementManager
        return EngagementManager()
    except Exception as exc:  # noqa: BLE001 - surfaced to caller
        logger.warning("engagement manager unavailable: %s", exc)
        return None


def _builtin_suite():
    from vorsyghta.cli.web3 import _build_suite
    return _build_suite("vorsyghta-web3", "")


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------

async def _handle_chain_start(arguments, proxmox, safety) -> list:
    from vorsyghta.web3.fork import ForkConfig, ForkManager

    mode = arguments.get("mode", "fresh")
    port = int(arguments.get("port", 8545))
    fork_url = arguments.get("fork_url", "") or ""
    fork_block = arguments.get("fork_block")
    foundry_dir = arguments.get("foundry_dir") or None

    config = ForkConfig(
        mode=mode, port=port, fork_url=fork_url, fork_block=fork_block,
        foundry_dir=foundry_dir,
    )
    web3_safety = _safety(_engagement_manager(), require_engagement=False)

    manager = ForkManager(config, web3_safety)
    try:
        profile = manager.start()
    except Exception as exc:  # noqa: BLE001 - operator-facing message
        return _text({"tool": "web3_chain_start", "status": "error",
                      "error": str(exc)})

    anvil_pid = profile.anvil_pid if manager.process is None else manager.process.pid
    payload = {
        "tool": "web3_chain_start",
        "status": "started",
        "name": profile.name,
        "rpc_url": profile.rpc_url,
        "chain_id": profile.chain_id,
        "anvil_pid": anvil_pid,
        "mode": mode,
        "marker": f"vorsyghta-web3-chain {anvil_pid}",
    }
    return _text(payload)


async def _handle_chain_status(arguments, proxmox, safety) -> list:
    from vorsyghta.web3.fork import ForkConfig, ForkManager

    rpc_url = arguments.get("rpc_url") or "http://127.0.0.1:8545"
    web3_safety = _safety(_engagement_manager(), require_engagement=False)
    allowed, reason, _live = web3_safety.validate_rpc_url(rpc_url, "web3_chain_status")
    if not allowed:
        return _text({"tool": "web3_chain_status", "status": "refused",
                      "reason": reason, "rpc_url": rpc_url})

    manager = ForkManager(ForkConfig(port=0), web3_safety)
    try:
        chain_id = manager._rpc("eth_chainId", [], rpc_url=rpc_url)
        block = manager._rpc("eth_blockNumber", [], rpc_url=rpc_url)
    except Exception as exc:  # noqa: BLE001
        return _text({"tool": "web3_chain_status", "status": "unreachable",
                      "rpc_url": rpc_url, "error": str(exc)})

    return _text({
        "tool": "web3_chain_status",
        "status": "reachable",
        "rpc_url": rpc_url,
        "chain_id": int(chain_id, 16),
        "block": int(block, 16),
    })


async def _handle_poc_list(arguments, proxmox, safety) -> list:
    suite = _builtin_suite()
    engagement_id = arguments.get("engagement_id", "") or ""
    if engagement_id:
        suite.engagement_id = engagement_id
        for definition in suite.pocs:
            definition.engagement_id = engagement_id
    return _text({
        "tool": "web3_poc_list",
        "suite": suite.name,
        "engagement_id": suite.engagement_id,
        "pocs": [
            {
                "poc_id": p.poc_id,
                "title": p.title,
                "target_address": p.target_address,
                "vulnerability_class": p.vulnerability_class,
                "severity": p.severity,
                "steps": len(p.steps),
                "tracked_tokens": p.tracked_tokens,
            }
            for p in suite.pocs
        ],
    })


async def _handle_target_bind(arguments, proxmox, safety) -> list:
    """Build supplied source, install it at the in-scope address, report code."""
    from vorsyghta.web3.fork import ForkConfig, ForkManager
    from vorsyghta.web3.targets import (
        TargetManifest, build_target, install_code, verify_code,
    )

    engagement_id = arguments["engagement_id"]
    manifest = TargetManifest(
        name=arguments["name"],
        address=arguments["address"],
        contract_name=arguments.get("contract_name", ""),
        project_dir=arguments.get("project_dir"),
        source_files=arguments.get("source_files") or [],
        seed_storage=arguments.get("seed_slots") or {},
    )
    try:
        manifest.validate()
    except ValueError as exc:
        return _text({"tool": "web3_target_bind", "status": "error", "error": str(exc)})

    web3_safety = _safety(_engagement_manager(), require_engagement=True)
    allowed, reason = web3_safety.validate_poc_target(
        manifest.address, engagement_id, method="exploit_development",
        local_fixture=False,
    )
    if not allowed:
        return _text({"tool": "web3_target_bind", "status": "refused",
                      "reason": reason, "address": manifest.address})

    config = ForkConfig(
        port=int(arguments.get("port", 8545)),
        foundry_dir=arguments.get("foundry_dir") or None,
    )
    fork = ForkManager(config, web3_safety)
    fork.start()
    try:
        artifact = build_target(manifest)
        install_code(fork, manifest, artifact)
        report = verify_code(fork, manifest, artifact)
    except Exception as exc:  # noqa: BLE001 - operator-facing message
        return _text({"tool": "web3_target_bind", "status": "error", "error": str(exc)})
    finally:
        fork.stop()

    return _text({
        "tool": "web3_target_bind",
        "status": "bound",
        "address": manifest.address,
        "contract": artifact.contract_name,
        "code_bytes": artifact.bytecode_length,
        "code_sha256": artifact.code_sha256,
        "matches": report["matches"],
        "functions": artifact.functions()[:40],
        "evidence_note": (
            "Run web3_poc_run with target_address set to this address; the PoC "
            "result's evidence bundle records both code hashes."
        ),
    })


async def _handle_explorer_fetch(arguments, proxmox, safety) -> list:
    """Fetch verified source + metadata from an allowlisted explorer."""
    from vorsyghta.web3.explorers import ExplorerError, get_explorer

    address = arguments["address"]
    explorer = arguments.get("explorer", "etherscan")
    chain = arguments.get("chain", "ethereum")

    try:
        client = get_explorer(explorer, chain, base_url=arguments.get("base_url"))
        contract = client.fetch(address)
    except ExplorerError as exc:
        return _text({"tool": "web3_explorer_fetch", "address": address,
                      "status": "error", "error": str(exc)})

    payload = {
        "tool": "web3_explorer_fetch",
        "address": address,
        "status": "fetched" if contract.verified else "not_verified",
        "contract": contract.to_dict(),
        "functions": _abi_functions(contract.abi)[:60],
    }
    if arguments.get("write_project") and contract.verified:
        from vorsyghta.web3.explorers import write_project
        root = os.path.join(os.path.expanduser("~/.vorsyghta/web3-targets"), "fetched")
        try:
            project = write_project(
                contract, root,
                arguments.get("project_name") or contract.contract_name)
        except ExplorerError as exc:
            payload["project_error"] = str(exc)
        else:
            payload["project_dir"] = project.project_dir
            payload["project_files"] = len(project.files_written)

    if contract.proxy:
        payload["proxy_warning"] = (
            "Explorer reports this address as a proxy; the verified source may "
            "not be the executing code. web3_target_bind hashes the code it "
            "actually installs — use it as the authoritative check.")

    return _text(payload)


def _abi_functions(abi: List[Dict[str, Any]]) -> List[str]:
    """ABI to signature strings: name(input types)."""
    signatures = []
    for entry in abi or []:
        if entry.get("type") != "function" or not entry.get("name"):
            continue
        inputs = ",".join(i.get("type", "") for i in entry.get("inputs", []))
        signatures.append(f"{entry['name']}({inputs})")
    return signatures


async def _handle_poc_run(arguments, proxmox, safety) -> list:
    from vorsyghta.web3.fork import ForkConfig, ForkManager
    from vorsyghta.web3.poc import PoCRunner

    poc_id = arguments["poc_id"]
    engagement_id = arguments["engagement_id"]
    suite = _builtin_suite()
    definition = next((p for p in suite.pocs if p.poc_id == poc_id), None)
    if definition is None:
        return _text({"tool": "web3_poc_run", "status": "error",
                      "error": f"unknown poc_id: {poc_id}",
                      "known": [p.poc_id for p in suite.pocs]})

    definition.engagement_id = engagement_id
    if arguments.get("target_address"):
        definition.target_address = arguments["target_address"]

    # Bind a real target when one is supplied: source is built, the code is
    # installed at `target_address`, and the PoC runs against it.
    if arguments.get("target_source") or arguments.get("target_project_dir"):
        from vorsyghta.web3.targets import TargetManifest
        definition.target_manifests = [TargetManifest(
            name=arguments.get("target_name", "BoundTarget"),
            address=definition.target_address,
            contract_name=arguments.get("target_contract", ""),
            project_dir=arguments.get("target_project_dir"),
            source_files=arguments.get("target_source") or [],
            seed_storage=arguments.get("target_seed_slots") or {},
        )]

    manager = _engagement_manager()
    web3_safety = _safety(manager, require_engagement=True)
    config = ForkConfig(
        mode=arguments.get("mode", "fresh"),
        port=int(arguments.get("port", 8545)),
        fork_url=arguments.get("fork_url", "") or "",
        foundry_dir=arguments.get("foundry_dir") or None,
    )
    runner = PoCRunner(
        fork_config=config,
        safety=web3_safety,
        evidence_dir=arguments.get("evidence_dir", "/tmp/vorsyghta-web3-evidence"),
        engagement_manager=manager,
    )
    result = runner.run(definition)
    return _text({
        "tool": "web3_poc_run",
        "result": result.to_dict(),
    })


async def _handle_report(arguments, proxmox, safety) -> list:
    from vorsyghta.web3.evidence import EvidenceBundle, EvidenceReporter
    from vorsyghta.web3.models import ImpactMetrics, NetworkProfile, PoCResult, PoCStatus

    evidence_dir = arguments["evidence_dir"]
    reporter = EvidenceReporter(evidence_dir)

    results = []
    if os.path.isdir(evidence_dir):
        for name in sorted(os.listdir(evidence_dir)):
            bundle_path = os.path.join(evidence_dir, name, "evidence.json")
            if not os.path.isfile(bundle_path):
                continue
            bundle = EvidenceBundle.from_file(bundle_path)
            impact = bundle.impact or {}
            results.append(PoCResult(
                poc_id=bundle.poc_id,
                title=bundle.title,
                target_address=bundle.target_address,
                network=NetworkProfile(
                    name=bundle.network.get("name", "vorsyghta-web3-local"),
                    rpc_url=bundle.network.get("rpc_url", "http://127.0.0.1:8545"),
                    chain_id=bundle.network.get("chain_id", 31337),
                ),
                status=PoCStatus.VERIFIED if (impact.get("native_loss")
                                              or impact.get("total_token_loss")
                                              or any((impact.get("token_losses") or {}).values()))
                else PoCStatus.NEGATIVE,
                engagement_id=arguments.get("engagement_id"),
                impact=ImpactMetrics(
                    native_loss=impact.get("native_loss"),
                    token_losses=impact.get("token_losses") or {},
                    attacker_gain=impact.get("attacker_gain") or {},
                ),
                evidence_dir=os.path.join(evidence_dir, name),
            ))

    if not results:
        return _text({"tool": "web3_report", "status": "empty",
                      "message": "no evidence bundles found"})

    report = reporter.to_report(
        results,
        title=arguments.get("title", "Web3 Security Assessment"),
        client=arguments.get("client", ""),
        engagement_id=arguments.get("engagement_id", ""),
    )
    if arguments.get("format", "markdown") == "json":
        return _text({"tool": "web3_report", "report": report.to_dict()})
    return _text({"tool": "web3_report", "report": report.to_markdown()})


async def _handle_engagement_check(arguments, proxmox, safety) -> list:
    target_address = arguments["target_address"]
    engagement_id = arguments["engagement_id"]
    method = arguments.get("method", "exploit_development")

    web3_safety = _safety(_engagement_manager(), require_engagement=True)
    allowed, reason = web3_safety.validate_poc_target(
        target_address, engagement_id, method=method)
    return _text({
        "tool": "web3_engagement_check",
        "target_address": target_address,
        "engagement_id": engagement_id,
        "allowed": allowed,
        "reason": reason,
    })


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------

WEB3_HANDLERS = {
    "web3_chain_start": _handle_chain_start,
    "web3_chain_status": _handle_chain_status,
    "web3_target_bind": _handle_target_bind,
    "web3_explorer_fetch": _handle_explorer_fetch,
    "web3_poc_list": _handle_poc_list,
    "web3_poc_run": _handle_poc_run,
    "web3_report": _handle_report,
    "web3_engagement_check": _handle_engagement_check,
}


async def handle_web3_tools(arguments, proxmox, safety) -> list:
    """Route a web3 tool call to its handler."""
    tool_name = arguments.get("name") or arguments.get("tool")
    handler = WEB3_HANDLERS.get(tool_name)
    if handler is None:
        return _text({"tool": tool_name, "status": "error",
                      "error": f"unknown web3 tool: {tool_name}"})
    return await handler(arguments, proxmox, safety)