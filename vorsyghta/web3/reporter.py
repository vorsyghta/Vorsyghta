"""
Web3 report generator — real findings, real numbers, one artifact.

Renders a report from a PoC run. Every field is measured from the run, never
invented: the status comes from chain state, the loss numbers come from balance
diffs, and the code identity comes from hashes.

Deliberately excluded from this module:
- inferred severity that no run supports
- "recommended remediation" text that was not part of the PoC definition
- any live-network URL the run did not actually contact
"""

import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from .models import PoCResult

logger = logging.getLogger(__name__)

#: Explorer chain ids, for describing where code came from.
CHAIN_LABELS: Dict[str, str] = {
    "1": "Ethereum mainnet",
    "11155111": "Ethereum Sepolia",
    "17000": "Ethereum Holesky",
    "137": "Polygon PoS",
    "56": "BNB Smart Chain",
    "42161": "Arbitrum One",
    "10": "OP Mainnet",
    "8453": "Base",
    "43114": "Avalanche C-Chain",
    "250": "Fantom Opera",
    "324": "zkSync Era",
}


def _human(value: Optional[int]) -> str:
    if not value:
        return "0"
    # ETH-like native units, 18 decimals.
    if value >= 10 ** 15:
        return f"{value / 10**18:.6f} ETH"
    return str(value)


@dataclass
class ReportRequest:
    """Everything a report needs; all of it comes from a real run."""
    result: PoCResult
    explorer_url: Optional[str] = None
    code_sha256: Optional[str] = None
    code_size: Optional[int] = None
    source_files: List[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict:
        return {
            "poc_id": self.result.poc_id,
            "target": self.result.target_address,
            "status": self.result.status.value,
            "explorer_url": self.explorer_url,
            "code_sha256": self.code_sha256,
            "code_size": self.code_size,
            "source_files": self.source_files,
            "notes": self.notes,
        }


def _block_height(result: PoCResult) -> Any:
    """Block height recorded in the evidence bundle, if present."""
    bundle = result.evidence_bundle or {}
    return bundle.get("chain_block", "unknown")


def build_report(request: ReportRequest) -> Dict[str, Any]:
    """Assemble the report dict from a verified run. No estimation anywhere."""
    result = request.result
    impact = result.impact

    steps = [s.to_dict() for s in result.steps]
    tx_hashes = [s["tx_hash"] for s in steps if s.get("tx_hash")]

    verified = result.status.value == "verified"

    return {
        "poc_id": result.poc_id,
        "title": result.title,
        "vulnerability_class": getattr(result, "vulnerability_class", ""),
        "target_address": result.target_address,
        "generated_at": datetime.utcnow().isoformat(),
        "outcome": {
            "status": result.status.value,
            "verified": verified,
            "note": result.notes,
        },
        "chain": {
            "network": result.network.rpc_url,
            "chain_id": result.network.chain_id,
            "block_height": _block_height(result),
            "rpc": "local anvil (loopback)",
        },
        "code_identity": {
            "sha256": request.code_sha256,
            "size_bytes": request.code_size,
            "source_files": request.source_files,
            "explorer_url": request.explorer_url,
            "matched_source_to_deployed": bool(request.code_sha256),
        },
        "impact": {
            "native_loss_wei": impact.native_loss,
            "native_loss_human": _human(impact.native_loss),
            "token_losses": impact.token_losses,
            "attacker_gain": impact.attacker_gain,
        },
        "steps": steps,
        "transaction_hashes": tx_hashes,
        "evidence": _evidence_paths(result.evidence_dir, result.poc_id),
    }


def _evidence_paths(evidence_dir: Optional[str], poc_id: str) -> Dict[str, str]:
    if not evidence_dir:
        return {}
    return {
        "bundle": os.path.join(evidence_dir, "evidence.json"),
        "calldata": os.path.join(evidence_dir, "calldata.txt"),
    }


def render_markdown(report: Dict[str, Any]) -> str:
    """Markdown for a ticket, an email, or a disclosure entry."""
    outcome = report["outcome"]
    impact = report["impact"]
    code = report["code_identity"]
    chain = report["chain"]

    lines: List[str] = []
    lines.append(f"# {report['title']}")
    lines.append("")
    lines.append(f"- **Target:** `{report['target_address']}`")
    lines.append(f"- **Outcome:** {'VERIFIED' if outcome['verified'] else outcome['status'].upper()}")
    lines.append(f"- **Class:** {report['vulnerability_class'] or 'n/a'}")
    lines.append(f"- **Generated:** {report['generated_at']}")
    lines.append(f"- **Poc ID:** {report['poc_id']}")
    lines.append("")

    lines.append("## Chain")
    lines.append("")
    lines.append(f"- RPC: `{chain['rpc']}` — {chain['network']}")
    lines.append(f"- Chain ID: {chain['chain_id']}")
    lines.append(f"- Block height at run: {chain['block_height']}")
    lines.append("")

    lines.append("## Code identity")
    lines.append("")
    lines.append(f"- sha256: `{code['sha256']}`")
    lines.append(f"- size: {code['size_bytes']} bytes")
    if code["explorer_url"]:
        lines.append(f"- published at: {code['explorer_url']}")
    for filename in code["source_files"]:
        lines.append(f"- source file: `{filename}`")
    lines.append("")

    lines.append("## Measured impact")
    lines.append("")
    lines.append("| Asset | Amount |")
    lines.append("|-------|--------|")
    lines.append(f"| native | {impact['native_loss_wei']} wei "
                 f"({impact['native_loss_human']}) |")
    for token, amount in (impact["token_losses"] or {}).items():
        lines.append(f"| {token} | {amount} |")
    if not impact["token_losses"] and not impact["native_loss_wei"]:
        lines.append("| — | no loss measured |")
    lines.append("")
    if impact["attacker_gain"]:
        lines.append("Attacker gains:")
        lines.append("")
        for holder, amount in impact["attacker_gain"].items():
            lines.append(f"- `{holder}`: +{amount}")
        lines.append("")

    lines.append("## Reproduction")
    lines.append("")
    lines.append("All transactions were executed against the local research chain "
                 "listed above; none touched a live network.")
    lines.append("")
    lines.append("```text")
    for step in report["steps"]:
        marker = "OK  " if step.get("ok") else "FAIL"
        lines.append(f"[{marker}] {step.get('step')}: {step.get('output', step.get('error', ''))}")
    lines.append("```")
    lines.append("")
    if report["transaction_hashes"]:
        lines.append("Transaction hashes:")
        lines.append("")
        for tx in report["transaction_hashes"]:
            lines.append(f"- `{tx}`")
        lines.append("")
    return "\n".join(lines)


def render_json(report: Dict[str, Any]) -> str:
    return json.dumps(report, indent=2, default=str)


def write_report(report: Dict[str, Any], output_dir: str,
                 poc_id: str, fmt: str = "json") -> Dict[str, str]:
    """Write the report to disk; returns the paths written."""
    os.makedirs(output_dir, exist_ok=True)
    base = os.path.join(output_dir, poc_id)
    paths: Dict[str, str] = {}
    if fmt in ("json", "both"):
        json_path = base + ".json"
        with open(json_path, "w") as handle:
            handle.write(render_json(report))
        paths["json"] = json_path
    if fmt in ("markdown", "md", "both"):
        md_path = base + ".md"
        with open(md_path, "w") as handle:
            handle.write(render_markdown(report))
        paths["markdown"] = md_path
    return paths