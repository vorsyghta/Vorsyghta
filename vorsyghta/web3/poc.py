"""
Proof-of-Concept definitions and the PoC runner.

A PoC is a declarative description of an exploit *path* — never a live-network
transaction. The runner:

1. starts (or reuses) a LOCAL chain via `ForkManager`,
2. deploys the target contracts from fixtures,
3. executes the steps defined by the PoC,
4. measures impact from before/after state (balances, storage slots),
5. writes the whole run into a deterministic evidence bundle.

Step actions are a small typed action language, so a PoC is reviewable without
reading imperative exploit code:

    deploy      Deploy a fixture contract, bind a name.
    fund        Set a local account's ETH balance.
    approve     ERC20 approve(target, spender, amount).
    call        eth_sendTransaction to an explicit function signature.
    borrow      Convenience wrapper for lending.protocol borrow().
    drain       Convenience wrapper for attacker.drain().
    mint        SimpleToken mint(recipient, amount).
    manipulate  OraclePool swap(token, amount) — move the spot price.
    verify      Assert a state predicate; untrue assertion FAILS the run.

No step can reach a non-loopback node: `ForkManager` rejects a non-local RPC
upstream before any request leaves this module, and `Web3SafetyController`
blocks a remote `cast --rpc-url` the same way.
"""

import json
import logging
import os
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

from .abi import CastAbiEncoder, SELECTORS, StaticAbiEncoder
from .fork import ForkConfig, ForkManager
from .models import ChainFamily, ImpactMetrics, NetworkProfile, PoCResult, PoCStatus, PoCStepResult
from .safety import Web3SafetyController, Web3SafetyViolation

logger = logging.getLogger(__name__)

# ERC20 function selectors, cross-checked by vorsyghta.web3.abi.keccak256.
SELECTOR_TRANSFER = SELECTORS["transfer(address,uint256)"]
SELECTOR_TRANSFER_FROM = SELECTORS["transferFrom(address,address,uint256)"]
SELECTOR_APPROVE = SELECTORS["approve(address,uint256)"]
SELECTOR_BALANCE_OF = SELECTORS["balanceOf(address)"]
SELECTOR_TOTAL_SUPPLY = SELECTORS["totalSupply()"]
SELECTOR_OWNER = SELECTORS["owner()"]


class StepAction(str, Enum):
    """The typed action language available to a PoC."""
    DEPLOY = "deploy"
    FUND = "fund"
    APPROVE = "approve"
    CALL = "call"
    BORROW = "borrow"
    DRAIN = "drain"
    MINT = "mint"
    MANIPULATE = "manipulate"
    VERIFY = "verify"


@dataclass
class PoCStep:
    """One step in a PoC. Params are validated by the runner, never trusted."""
    action: StepAction
    params: Dict[str, Any] = field(default_factory=dict)
    description: str = ""


@dataclass
class PoCDefinition:
    """
    A declarative proof-of-concept bundle.

    `vulnerability_class` maps onto the report taxonomy: reentrancy,
    oracle_manipulation, access_control, delegatecall, business_logic.
    """
    poc_id: str
    title: str
    target_address: str = ""
    engagement_id: Optional[str] = None
    vulnerability_class: str = ""
    severity: str = "high"
    description: str = ""
    remediation: str = ""
    steps: List[PoCStep] = field(default_factory=list)
    #: Token contract names (bound by deploy) whose balance deltas count as impact.
    tracked_tokens: List[str] = field(default_factory=list)
    #: Local accounts (e.g. `anvil-1`) whose native balance rise counts as gain.
    tracked_accounts: List[str] = field(default_factory=list)
    #: Real contracts to bind (build source, install code at the in-scope address).
    target_manifests: List[Any] = field(default_factory=list)
    #: Accounts whose balance must not decrease (sanity constraints).
    invariants: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "poc_id": self.poc_id,
            "title": self.title,
            "target_address": self.target_address,
            "engagement_id": self.engagement_id,
            "vulnerability_class": self.vulnerability_class,
            "severity": self.severity,
            "description": self.description,
            "remediation": self.remediation,
            "steps": [{"action": s.action.value, "params": s.params,
                       "description": s.description} for s in self.steps],
            "tracked_tokens": self.tracked_tokens,
            "tracked_accounts": self.tracked_accounts,
            "invariants": self.invariants,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, default=str)

    @property
    def is_local_fixture(self) -> bool:
        """
        True when the target is a built-in fixture deployed by the runner
        itself (no live-chain address is known before the run), False when the
        caller supplied a real 0x address that must be scope-checked.
        """
        if self.target_manifests:
            # A bound target is a real address: it must be engagement-scoped.
            return False
        return not self.target_address.startswith("0x") or len(self.target_address) != 42


@dataclass
class PoCSuite:
    """A named collection of PoCs sharing one engagement and network."""
    name: str
    engagement_id: Optional[str] = None
    pocs: List[PoCDefinition] = field(default_factory=list)
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "engagement_id": self.engagement_id,
            "description": self.description,
            "pocs": [p.to_dict() for p in self.pocs],
        }


class PoCRunner:
    """
    Executes PoC definitions against a LOCAL chain and records verified impact.

    Safe to reuse across PoCs in one process; each run gets its own fork when
    `run()` is called without one.
    """

    def __init__(
        self,
        fork_config: Optional[ForkConfig] = None,
        safety: Optional[Web3SafetyController] = None,
        evidence_dir: Optional[str] = None,
        engagement_manager: Any = None,
        encoder: Optional[Any] = None,
    ):
        self.fork_config = fork_config or ForkConfig()
        self.safety = safety or Web3SafetyController()
        self.engagement_manager = engagement_manager
        self.evidence_dir = evidence_dir or "/tmp/vorsyghta-web3-evidence"
        self.encoder = encoder or self._default_encoder()
        self._forks: Dict[str, ForkManager] = {}

    # -- public -------------------------------------------------------------------------

    def run(self, poc: PoCDefinition, fork: Optional[ForkManager] = None) -> PoCResult:
        """
        Execute one PoC and return its verified record.

        Safety scope is checked BEFORE the chain starts: a PoC outside scope
        returns ABORTED and never touches a chain.
        """
        ok, reason = self.safety.validate_poc_target(
            poc.target_address,
            poc.engagement_id if self.safety.config.require_engagement else None,
            method="exploit_development",
            local_fixture=poc.is_local_fixture,
        )
        if not ok:
            return self._result(poc, PoCStatus.ABORTED,
                                notes=f"safety gate blocked run: {reason}")

        own_fork = fork is None
        fork = fork or self._acquire_fork(poc.poc_id)
        try:
            if fork.network is None:
                fork.start()
            return self._execute(poc, fork)
        except Web3SafetyViolation as exc:
            return self._result(poc, PoCStatus.ABORTED, notes=f"safety: {exc.message}")
        except Exception as exc:  # noqa: BLE001 - surfaced in result, not raised
            logger.exception("PoC %s failed", poc.poc_id)
            return self._result(poc, PoCStatus.FAILED, notes=str(exc))
        finally:
            if own_fork:
                self._release_fork(poc.poc_id)

    def run_suite(self, suite: PoCSuite, fork: Optional[ForkManager] = None) -> List[PoCResult]:
        """
        Run every PoC in a suite.

        Each PoC gets its own local chain by default: a fresh fork makes runs
        deterministic and prevents one PoC's deploys from landing in another's
        constructor-argument resolution. Pass `fork` to share one chain.
        """
        if fork is not None:
            return [self.run(poc, fork=fork) for poc in suite.pocs]

        results = []
        for poc in suite.pocs:
            # `run()` starts and stops its own chain when none is supplied.
            results.append(self.run(poc))
        return results

    # -- internals ---------------------------------------------------------------------------

    def _default_encoder(self):
        try:
            return CastAbiEncoder(foundry_dir=self.fork_config.foundry_dir)
        except Exception:  # noqa: BLE001 - fall back to the static encoder
            logger.warning("cast unavailable; using static ABI encoder")
            return StaticAbiEncoder()

    def _acquire_fork(self, poc_id: str) -> ForkManager:
        if poc_id not in self._forks:
            manager = ForkManager(self.fork_config, self.safety)
            self._forks[poc_id] = manager
        return self._forks[poc_id]

    def _release_fork(self, poc_id: str) -> None:
        fork = self._forks.pop(poc_id, None)
        if fork:
            fork.stop()

    def _execute(self, poc: PoCDefinition, fork: ForkManager) -> PoCResult:
        started = _now_iso()
        ctx = PoCContext(poc, fork, self.encoder)

        # Bind the local test accounts first, so PoC steps and constructor args
        # can reference them as `anvil-<n>` before any deploy happens.
        ctx.bind_accounts()

        # Bind real targets: build the operator's source and install that code
        # at the in-scope address, so the exploit runs against their contract.
        ctx.bind_targets()

        # Execute steps in their DECLARED order. Deploys register the contract
        # so later steps and constructor args can reference it by name; nothing
        # is reordered. This is what lets a PoC list a pool, mint liquidity,
        # then deploy the attacker in the sequence the exploit needs.
        for step in poc.steps:
            step_result = ctx.execute_step(step)
            ctx.record_step(step_result)
            if not step_result.ok:
                return self._finish(poc, PoCStatus.FAILED, ctx, started,
                                    f"step '{step.action.value}' failed: "
                                    f"{step_result.error}")

        ctx.measure_impact()

        status = PoCStatus.VERIFIED if ctx.has_impact() else PoCStatus.NEGATIVE
        return self._finish(poc, status, ctx, started,
                            "" if status == PoCStatus.VERIFIED
                            else "no measurable impact recorded")

    def _finish(
        self,
        poc: PoCDefinition,
        status: PoCStatus,
        ctx: "PoCContext",
        started: str,
        notes: str,
    ) -> PoCResult:
        """Write the evidence bundle and assemble the final result."""
        EvidenceBuilder.build(ctx, self.evidence_dir)
        result = self._result(
            poc, status, results=ctx.steps, started=started,
            impact=ctx.impact, evidence_dir=ctx.evidence_path, notes=notes,
        )
        result.evidence_bundle = EvidenceBuilder.read(ctx.poc.poc_id, self.evidence_dir)
        return result

    def _result(
        self,
        poc: PoCDefinition,
        status: PoCStatus,
        results: Optional[List[PoCStepResult]] = None,
        started: Optional[str] = None,
        impact: Optional[ImpactMetrics] = None,
        notes: str = "",
        evidence_dir: Optional[str] = None,
    ) -> PoCResult:
        network = self.fork_config.network_profile()
        return PoCResult(
            poc_id=poc.poc_id,
            title=poc.title,
            target_address=poc.target_address,
            network=network,
            status=status,
            engagement_id=poc.engagement_id,
            started_at=started,
            finished_at=_now_iso(),
            steps=results or [],
            impact=impact or ImpactMetrics(),
            evidence_dir=evidence_dir,
            notes=notes,
        )


@dataclass
class PoCContext:
    """
    Per-run execution context: the deployed contract map, tracked balances
    before/after, and the evidence directory.
    """
    poc: PoCDefinition
    fork: ForkManager
    encoder: Any
    contracts: Dict[str, str] = field(default_factory=dict)
    token_baselines: Dict[tuple, int] = field(default_factory=dict)
    native_baseline: Dict[str, int] = field(default_factory=dict)
    impact: ImpactMetrics = field(default_factory=ImpactMetrics)
    evidence_path: Optional[str] = None
    steps: List[PoCStepResult] = field(default_factory=list)
    #: name -> code-verification report for each bound target
    target_reports: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    #: address -> step-parameter alias, for readable impact reports
    _account_labels: Dict[str, str] = field(default_factory=dict)
    _last_tx: Optional[str] = None

    # -- step execution ---------------------------------------------------------------------

    def record_step(self, result: PoCStepResult) -> None:
        self.steps.append(result)

    def bind_accounts(self) -> None:
        """
        Bind anvil's deterministic accounts under `anvil-<n>` aliases so PoC
        steps can say `{"address": "anvil-1"}` without hardcoding keys.

        `anvil-0` is the deployer; the remaining accounts are used for
        impersonation during impact measurement.
        """
        for index, address in enumerate(self.fork.accounts()):
            # Mirror the fork's registry under short aliases; step params may
            # reference either `anvil-N` or the original address.
            self.contracts[f"anvil-{index}"] = address

    def bind_targets(self) -> None:
        """
        Build and install every bound target manifest.

        The target's name is registered so PoC steps can reference it the same
        way they reference fixtures. Failure is soft: a manifest that will not
        build is recorded as a failed step so the operator sees it rather than
        getting a misleading NEGATIVE.
        """
        if not self.poc.target_manifests:
            return

        from .targets import build_target, install_code, verify_code

        for manifest in self.poc.target_manifests:
            try:
                manifest.validate()
                artifact = build_target(manifest)
                install_code(self.fork, manifest, artifact)
                report = verify_code(self.fork, manifest, artifact)
                if not report["matches"]:
                    raise RuntimeError(
                        f"installed code for {manifest.name} does not match the "
                        f"built artifact (sha256 mismatch)")
                self.contracts[manifest.name] = manifest.address
                # Also register in the fork's registry so constructor args and
                # step params in OTHER deployed contracts can reference it.
                self.fork.contracts[manifest.name] = manifest.address
                self.target_reports[manifest.name] = report
                self.record_step(PoCStepResult(
                    step="bind_target", ok=True,
                    output=(f"bound {manifest.name} at {manifest.address} "
                            f"({report['code_bytes']} bytes, sha256 "
                            f"{report['built_code_sha256'][:12]}…)")))
            except Exception as exc:  # noqa: BLE001 - recorded, not raised
                self.record_step(PoCStepResult(
                    step="bind_target", ok=False, error=str(exc)))
                raise

    def _contract_or_literal(self, value: Optional[str]) -> str:
        if value is None:
            raise ValueError("missing required address parameter")
        if value in self.contracts:
            return self.contracts[value]
        if value in self.fork.contracts:
            return self.fork.contracts[value]
        return value

    def execute_step(self, step: PoCStep) -> PoCStepResult:
        handler = self._handlers().get(step.action)
        if handler is None:
            return PoCStepResult(step=step.action.value, ok=False,
                                 error=f"unhandled action {step.action.value}")
        try:
            output = handler(step.params)
            return PoCStepResult(step=step.action.value, ok=True, output=output,
                                 tx_hash=self._last_tx)
        except Exception as exc:  # noqa: BLE001 - recorded per-step, not raised
            return PoCStepResult(step=step.action.value, ok=False, error=str(exc))

    def _handlers(self) -> Dict[StepAction, Callable[[Dict[str, Any]], str]]:
        return {
            StepAction.DEPLOY: self._deploy,
            StepAction.FUND: self._fund,
            StepAction.APPROVE: self._approve,
            StepAction.CALL: self._call,
            StepAction.BORROW: self._borrow,
            StepAction.DRAIN: self._drain,
            StepAction.MINT: self._mint,
            StepAction.MANIPULATE: self._manipulate,
            StepAction.VERIFY: self._verify,
        }

    # -- resolution helpers ----------------------------------------------------------------------

    def _contract(self, name: str) -> str:
        if name not in self.contracts:
            raise KeyError(f"contract '{name}' not deployed in this run")
        return self.contracts[name]

    @staticmethod
    def _addr(value: str) -> str:
        """Resolve a step parameter to an address: literal or contract name."""
        return value

    def _sender(self, params: Dict[str, Any]) -> str:
        sender = params.get("from") or "anvil-0"
        return self._contract_or_literal(sender)

    # -- step implementations ----------------------------------------------------------------------

    def _deploy(self, params: Dict[str, Any]) -> str:
        name = params.get("name")
        if not name:
            raise ValueError("deploy step requires a contract name")
        args = params.get("args") or []
        address, _receipt = self.fork.deploy(name, *args)
        # `fork.deploy` registers the contract for arg resolution; the context
        # mirrors it for step-param lookup.
        self.contracts[name] = address
        return f"deployed {name}@{address}"

    def _fund(self, params: Dict[str, Any]) -> str:
        address = self._contract_or_literal(params["address"])
        amount = int(params["amount"])
        # Add, don't replace: a later step in the same PoC may send part of this
        # balance as tx value, and it needs headroom for gas on top.
        current = self.fork.get_balance(address)
        if amount > current:
            self.fork.set_balance(address, amount)
            return f"funded {address} to {amount} wei"
        return f"{address} already holds {current} wei (>= {amount})"

    def _approve(self, params: Dict[str, Any]) -> str:
        token = self._contract_or_literal(params["token"])
        spender = self._contract_or_literal(params["spender"])
        amount = int(params["amount"])
        owner = self._contract_or_literal(params.get("owner")) \
            if params.get("owner") else self.fork.accounts()[0]
        data = self._encode("approve(address,uint256)", [spender, amount])
        return self._send(owner, token, data, f"approved {spender} for {amount} of {token}")

    def _call(self, params: Dict[str, Any]) -> str:
        target = params["target"]
        address = self._contract_or_literal(target)
        data = self._encode(params["signature"], params.get("args", []))
        value = int(params.get("value", 0) or 0)
        return self._send(self._sender(params), address, data,
                          f"called {params['signature']} at {address}", value=value)

    def _borrow(self, params: Dict[str, Any]) -> str:
        token = self._contract_or_literal(params["token"])
        amount = int(params["amount"])
        signature = params.get("signature", "borrow(address,uint256)")
        data = self._encode(signature, [token, amount])
        borrower = self._contract_or_literal(params.get("attacker")) \
            if params.get("attacker") else self.fork.accounts()[0]
        lender = self._contract_or_literal(params.get("lender") or self.poc.target_address)
        return self._send(borrower, lender, data, f"borrowed {amount} of {token}")

    def _drain(self, params: Dict[str, Any]) -> str:
        attacker = self._contract_or_literal(params["attacker"])
        token = params.get("token")
        token_address = self._contract_or_literal(token) if token else None
        signature = params.get("signature", "drain(address)")
        data = self._encode(signature, [token_address])
        return self._send(self._sender(params), attacker, data, f"drained via {attacker}")

    def _mint(self, params: Dict[str, Any]) -> str:
        token = self._contract_or_literal(params["token"])
        recipient = self._contract_or_literal(params["recipient"])
        amount = int(params["amount"])
        data = self._encode("mint(address,uint256)", [recipient, amount])
        return self._send(self._sender(params), token, data,
                          f"minted {amount} to {recipient}")

    def _manipulate(self, params: Dict[str, Any]) -> str:
        pool = self._contract_or_literal(params["pool"])
        token = self._contract_or_literal(params["token"])
        amount = int(params["amount"])
        signature = params.get("signature", "swap(address,uint256)")
        data = self._encode(signature, [token, amount])
        return self._send(self._sender(params), pool, data,
                          f"manipulated {pool} via {signature}")

    def _verify(self, params: Dict[str, Any]) -> str:
        """Assert a state predicate. Crashes the PoC (FAILED) when untrue."""
        kind = params["check"]
        if kind == "balance_gt":
            address = self._contract_or_literal(params["address"])
            amount = int(params["amount"])
            actual = self.fork.get_balance(address)
            if actual <= amount:
                raise AssertionError(f"balance of {address} is {actual}, expected > {amount}")
            return f"{address} holds {actual} wei (> {amount})"
        if kind == "token_balance_gt":
            token = self._contract_or_literal(params["token"])
            holder = self._contract_or_literal(params["holder"])
            amount = int(params["amount"])
            actual = self.token_balance(token, holder)
            if actual <= amount:
                raise AssertionError(
                    f"token balance of {holder} is {actual}, expected > {amount}")
            return f"{holder} holds {actual} tokens (> {amount})"
        if kind == "code_present":
            code_address = self._contract_or_literal(params["address"])
            code = self.fork.get_code(code_address)
            if not code or code == "0x":
                raise AssertionError(f"no code at {code_address}")
            return f"code present at {code_address}"
        if kind == "storage_owner_is":
            target = self._contract_or_literal(params["address"])
            expected_owner = self._contract_or_literal(params["expected"]).lower()
            slot_number = int(params.get("slot", "0"))
            raw = self.fork.get_storage_at(target, slot_number)
            stored = "0x" + str(raw)[-40:]
            if stored != expected_owner:
                raise AssertionError(f"storage slot {slot_number} is {stored}, "
                                     f"expected {expected_owner}")
            return f"storage slot {slot_number} == {expected_owner}"
        raise ValueError(f"unknown verify check: {kind}")

    def _encode(self, signature: str, args: List[Any]) -> str:
        """
        Resolve step-parameter aliases (contract names, `anvil-<n>`) to real
        addresses BEFORE ABI-encoding, then encode with the runner's encoder.

        A nested PoC-action argument is encoded here so a `bytes` parameter can
        carry the calldata of a call the target contract will make on itself:
            {"target": "Vault", "signature": "execute(bytes)",
             "args": [{"signature": "claimAndDrain(address)",
                       "args": ["anvil-1"]}]}
        """
        resolved = [
            self._encode_nested(a) if isinstance(a, dict) else
            (self._contract_or_literal(a) if isinstance(a, str) else a)
            for a in args
        ]
        return self.encoder.calldata(signature, resolved)

    def _encode_nested(self, spec: Dict[str, Any]) -> str:
        """Encode a nested call into the hex string a `bytes` parameter expects."""
        return self._encode(spec["signature"], spec.get("args", []))

    def _send(self, sender: str, target: str, data: str, success_msg: str,
              value: int = 0) -> str:
        self.fork.impersonate_account(sender)
        tx: Dict[str, Any] = {"from": sender, "to": target, "data": data}
        if value:
            tx["value"] = hex(value)
        tx_hash = self.fork.send_transaction(tx)
        self._last_tx = tx_hash
        self.fork.mine_and_receipt(tx_hash)
        return success_msg

    # -- state measurement -------------------------------------------------------------------------

    def token_balance(self, token: str, holder: str) -> int:
        data = self._encode("balanceOf(address)", [holder])
        result = self.fork.eth_call(token, data)
        return int(result, 16) if isinstance(result, str) else 0

    def snapshot_baseline(self) -> None:
        """Capture balances before exploit steps run."""
        # Track the target contract AND every deployed contract. Anvil's default
        # accounts are deliberately NOT tracked as balances: they start at
        # 10_000 ETH and would swamp the measurement with pre-existing funds.
        tracked = {self._contract_or_literal(self.poc.target_address)}
        tracked.update(self.contracts.values())
        for address in tracked:
            self.native_baseline[address] = self.fork.get_balance(address)
        # PoC steps can opt specific accounts into native tracking (e.g. a
        # receiver EOA the attacker drains to).
        for holder in self.poc.tracked_accounts:
            address = self._contract_or_literal(holder)
            self.native_baseline[address] = self.fork.get_balance(address)
            # Keep the alias so the impact report stays readable.
            self._account_labels[address] = holder
        for token in self.poc.tracked_tokens:
            token_address = self._contract_or_literal(token)
            for holder in self.fork.accounts():
                self.token_baselines[(token_address, holder)] = \
                    self.token_balance(token_address, holder)

    def measure_impact(self) -> None:
        """Diff tracked balances and record impact on the PoC."""
        # Native ETH: the target contract's loss, and any attacker gain.
        target = self._contract_or_literal(self.poc.target_address)
        before_target = self.native_baseline.get(target, 0)
        after_target = self.fork.get_balance(target)
        if after_target < before_target:
            self.impact.native_loss = before_target - after_target

        attacker_gain_total = 0
        # Only deployed CONTRACTS count as attacker gain. The `anvil-<n>`
        # aliases in `self.contracts` are bound accounts, not contracts, and
        # start at a default balance — their deltas are deploy gas, not impact.
        contract_names = set(self.fork.contracts) & set(self.contracts)
        for name in contract_names:
            address = self.contracts[name]
            before = self.native_baseline.get(address, 0)
            after = self.fork.get_balance(address)
            if after > before and address != target:
                attacker_gain_total += after - before
                self.impact.attacker_gain[name] = after - before
        # Explicitly tracked accounts (drain recipients) also count as gain.
        for account in self.poc.tracked_accounts:
            address = self._contract_or_literal(account)
            before = self.native_baseline.get(address, 0)
            after = self.fork.get_balance(address)
            if after > before and address != target:
                attacker_gain_total += after - before
                self.impact.attacker_gain[self._account_labels.get(address, address)] = \
                    after - before

        # The attacker's gain is somebody else's loss: a drain out of the
        # target contract (or out of a deployed contract the exploit hit).
        measured_loss = max(before_target - after_target if after_target <= before_target else 0,
                            attacker_gain_total)
        if measured_loss:
            self.impact.native_loss = measured_loss

        # Token balances per holder.
        for token in self.poc.tracked_tokens:
            token_address = self._contract_or_literal(token)
            for holder in self.fork.accounts():
                before = self.token_baselines.get((token_address, holder), 0)
                after = self.token_balance(token_address, holder)
                delta = after - before
                if delta > 0:
                    self.impact.attacker_gain[holder] = \
                        self.impact.attacker_gain.get(holder, 0) + delta
                    self.impact.add_token_loss(token_address, token, delta)

    def has_impact(self) -> bool:
        return bool(self.impact.native_loss or self.impact.total_token_loss())


class EvidenceBuilder:
    """Serializes a PoC run into a deterministic evidence bundle."""

    @staticmethod
    def build(ctx: PoCContext, evidence_dir: str) -> Dict[str, Any]:
        path = os.path.join(evidence_dir, ctx.poc.poc_id)
        os.makedirs(path, exist_ok=True)
        ctx.evidence_path = path

        bundle = {
            "poc_id": ctx.poc.poc_id,
            "title": ctx.poc.title,
            "target": ctx.poc.target_address,
            "vulnerability_class": ctx.poc.vulnerability_class,
            "engagement_id": ctx.poc.engagement_id,
            "network": ctx.fork.network.to_dict() if ctx.fork.network else None,
            "chain_block": ctx.fork.block_number(),
            "contracts": dict(ctx.contracts),
            "steps": [s.to_dict() for s in ctx.steps],
            "impact": ctx.impact.to_dict(),
            # Code identification for every bound real target, so a reviewer can
            # confirm the PoC ran against the supplied source and address.
            "targets": ctx.target_reports,
            "target_manifests": [m.to_dict() for m in ctx.poc.target_manifests],
            "generated_at": _now_iso(),
            # Every bundle produced here is by definition a LOCAL simulation.
            "simulation": True,
        }
        with open(os.path.join(path, "evidence.json"), "w") as f:
            json.dump(bundle, f, indent=2, default=str)
        return bundle

    @staticmethod
    def read(poc_id: str, evidence_dir: str) -> Optional[Dict[str, Any]]:
        """Read a bundle back from disk; returns None when it is absent."""
        path = os.path.join(evidence_dir, poc_id, "evidence.json")
        if not os.path.isfile(path):
            return None
        with open(path) as f:
            return json.load(f)


def _now_iso() -> str:
    return datetime.utcnow().isoformat()