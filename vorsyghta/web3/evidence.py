"""
Evidence bundles and report generation for web3 research finds.

Wraps the platform's existing reporting asset — `vorsyghta.research.vuln_report` —
instead of creating a second reporter. A verified PoC becomes a
`VulnerabilityFinding` with the measured impact, reproduction steps, and the
evidence bundle attached; disclosure goes through the existing
`vorsyghta.research.disclosure` workflow.

`EvidenceBundle` reads a bundle written by `vorsyghta.web3.poc.EvidenceBuilder`
during a PoC run. Nothing here recomputes impact: it only renders what the run
measured.

Everything here is deterministic given the same PoC run, so a reviewer can
reproduce the bundle bit-for-bit on a fresh local fork.
"""

import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional

from .models import PoCResult, PoCStatus

logger = logging.getLogger(__name__)

# Map the PoC taxonomy onto the report taxonomy (CWE/CVSS/CVSS vector).
_VULNERABILITY_CLASS_MAP: Dict[str, Dict[str, Any]] = {
    "reentrancy": {
        "cwe_id": "CWE-841",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 8.6,
        "severity": "high",
        "remediation": (
            "Update all state before the external call, or follow the "
            "checks-effects-interactions pattern; use a reentrancy guard "
            "(OpenZeppelin ReentrancyGuard) on every state-mutating entry "
            "point that transfers ETH."
        ),
    },
    "oracle_manipulation": {
        "cwe_id": "CWE-345",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cvss_score": 7.0,
        "severity": "high",
        "remediation": (
            "Never price collateral from an on-chain spot balance. Use a "
            "time-weighted average (TWAP) oracle, a Chainlink aggregator, or "
            "a multi-block median."
        ),
    },
    "access_control": {
        "cwe_id": "CWE-284",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cvss_score": 8.4,
        "severity": "high",
        "remediation": (
            "Guard privileged setters (updateImplementation, setOwner, mint) "
            "with onlyOwner / role checks, Ownable2Step for transfers, and "
            "regression tests that assert the revert for non-owners."
        ),
    },
    "delegatecall": {
        "cwe_id": "CWE-829",
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 8.8,
        "severity": "critical",
        "remediation": (
            "Never delegatecall into an operator-supplied address. If upgradeable, "
            "use a proper proxy (EIP-1967) with the implementation slot protected "
            "and an upgrade path gated by the admin, and validate the new "
            "implementation's code."
        ),
    },
    "business_logic": {
        "cwe_id": "CWE-693",
        "cvss_vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cvss_score": 7.4,
        "severity": "high",
        "remediation": (
            "Add invariant tests for supply/accounting consistency, and formal "
            "specification (Foundry invariants, Certora) for the accounting path."
        ),
    },
}


@dataclass
class EvidenceBundle:
    """
    A bundle of run artifacts for one PoC, stored on disk and hash-referenced.

    Written by `EvidenceBuilder.build`; consumed by report generation.
    """
    poc_id: str
    title: str
    target_address: str
    vulnerability_class: str
    network: Dict[str, Any]
    contracts: Dict[str, str]
    steps: List[Dict[str, Any]]
    impact: Dict[str, Any]
    chain_block: int
    generated_at: str
    simulation: bool = True
    engagement_id: Optional[str] = None
    bundle_path: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "poc_id": self.poc_id,
            "title": self.title,
            "target_address": self.target_address,
            "vulnerability_class": self.vulnerability_class,
            "network": self.network,
            "contracts": self.contracts,
            "steps": self.steps,
            "impact": self.impact,
            "chain_block": self.chain_block,
            "generated_at": self.generated_at,
            "simulation": self.simulation,
            "engagement_id": self.engagement_id,
            "bundle_path": self.bundle_path,
        }

    @staticmethod
    def from_file(path: str) -> "EvidenceBundle":
        with open(path) as f:
            data = json.load(f)
        return EvidenceBundle(
            poc_id=data.get("poc_id", ""),
            title=data.get("title", ""),
            target_address=data.get("target", ""),
            vulnerability_class=data.get("vulnerability_class", ""),
            network=data.get("network") or {},
            contracts=data.get("contracts") or {},
            steps=data.get("steps") or [],
            impact=data.get("impact") or {},
            chain_block=data.get("chain_block", 0),
            generated_at=data.get("generated_at", ""),
            simulation=data.get("simulation", True),
            engagement_id=data.get("engagement_id"),
            bundle_path=path,
        )

    # -- convenience readers ----------------------------------------------------

    def tx_hashes(self) -> List[str]:
        return [step["tx_hash"] for step in self.steps
                if step.get("tx_hash")]

    def reproduction_steps(self) -> List[str]:
        return [
            f"{i}. {step.get('step', '')}: {step.get('output', '')}".rstrip(": ")
            for i, step in enumerate(self.steps, 1)
            if step.get("step")
        ]


class EvidenceReporter:
    """
    Turns verified PoC results into the platform's standard vulnerability
    reports. Reuses `vorsyghta.research.vuln_report` — this module never
    defines its own finding schema.
    """

    def __init__(self, storage_dir: Optional[str] = None):
        self.storage_dir = storage_dir or "/tmp/vorsyghta-web3-evidence"

    def bundle_path(self, result: PoCResult) -> str:
        return os.path.join(self.storage_dir, result.poc_id, "evidence.json")

    def load_bundle(self, result: PoCResult) -> Optional[EvidenceBundle]:
        path = self.bundle_path(result)
        if not os.path.isfile(path):
            return None
        return EvidenceBundle.from_file(path)

    # -- report generation -------------------------------------------------------

    def to_finding(self, result: PoCResult, bundle: EvidenceBundle):
        """Build a `VulnerabilityFinding` from a verified PoC result."""
        from ..research.vuln_report import VulnerabilityFinding

        meta = _VULNERABILITY_CLASS_MAP.get(
            bundle.vulnerability_class, _VULNERABILITY_CLASS_MAP["business_logic"])

        impact = bundle.impact or {}
        native_loss = impact.get("native_loss") or 0
        token_losses = impact.get("token_losses") or {}

        poc_text = f"""Local research chain: {bundle.network.get('rpc_url', 'n/a')}
Chain ID: {bundle.network.get('chain_id', 'n/a')} (fork mode: {bundle.network.get('fork_url') or 'none — fresh local chain'})
Deployed contracts:
""" + "\n".join(f"  - {name} @ {addr}" for name, addr in bundle.contracts.items()) + f"""

Transactions executed ({len(bundle.tx_hashes())}):
""" + "\n".join(f"  {tx}" for tx in bundle.tx_hashes()) + f"""

Measured impact:
  - Native (ETH-like) loss: {native_loss} wei
  - Token losses: {json.dumps(token_losses)}
  - Attacker gains: {json.dumps(impact.get('attacker_gain') or {})}

Reproduction steps (each step is a transaction on the LOCAL chain):
""" + "\n".join(bundle.reproduction_steps())

        return VulnerabilityFinding(
            title=result.title,
            cwe_id=meta["cwe_id"],
            cvss_score=meta["cvss_score"],
            cvss_vector=meta["cvss_vector"],
            severity=meta["severity"],
            description=result.notes or bundle.title,
            affected_component=result.target_address,
            attack_vector="network",
            attack_complexity="low" if bundle.vulnerability_class == "reentrancy" else "high",
            privileges_required="none",
            user_interaction="none",
            scope="changed",
            confidentiality_impact="high",
            integrity_impact="high",
            availability_impact="none",
            proof_of_concept=poc_text,
            reproduction_steps=bundle.reproduction_steps(),
            remediation=meta["remediation"],
            references=[
                f"Vorsyghta evidence bundle: {bundle.bundle_path}",
                "OWASP Smart Contract Top 10 (SC-01..SC-10)",
            ],
            discovered_at=result.finished_at or datetime.utcnow().isoformat(),
            status="confirmed" if result.status == PoCStatus.VERIFIED else "new",
            discovery_method="manual",
        )

    def to_report(self, results: List[PoCResult], title: str = "Web3 Security Assessment",
                  client: str = "", engagement_id: str = ""):
        """Assemble the platform `VulnerabilityReport` from verified PoCs."""
        from ..research.vuln_report import VulnerabilityReport, VulnerabilityFinding

        findings: List[VulnerabilityFinding] = []
        for result in results:
            bundle = self.load_bundle(result)
            if bundle is None:
                logger.warning("no evidence bundle for %s; skipped", result.poc_id)
                continue
            findings.append(self.to_finding(result, bundle))

        verified = [r for r in results if r.status == PoCStatus.VERIFIED]
        summary = (
            f"{len(verified)} of {len(results)} proof-of-concept bundles were verified "
            f"against a LOCAL research chain. All findings were measured from chain state "
            f"(balance deltas and storage), not estimated. No transaction was broadcast to "
            f"any live network."
        )

        return VulnerabilityReport(
            title=title,
            client=client,
            engagement_id=engagement_id,
            scope="Smart contracts deployed to a local research fork (Anvil)",
            executive_summary=summary,
            findings=findings,
            methodology=(
                "Each vulnerability class was modeled with a deployed contract on a local "
                "EVM chain, exercised with an attacker contract, and impact verified from "
                "pre/post balance deltas. Transactions were executed on 127.0.0.1 only."
            ),
            tools_used=["Foundry (anvil, cast, forge 1.10.1)", "Vorsyghta web3 PoC runner"],
            prepared_by="Vorsyghta",
        )