"""
Web3 CLI — smart contract security research commands.

Exposes the `vorsyghta/web3` module:
    vorsyghta web3 check-env      Verify Foundry + local chain works
    vorsyghta web3 chain start    Start a local research chain
    vorsyghta web3 chain stop     Stop it
    vorsyghta web3 chain status   Show chain + safety state
    vorsyghta web3 poc list       List registered PoC definitions
    vorsyghta web3 poc run        Run one PoC against the local chain
    vorsyghta web3 poc run-all    Run the whole suite
    vorsyghta web3 report         Render the platform vuln report

Every command runs against 127.0.0.1 only; the safety controller refuses
non-loopback RPC endpoints before any request is made.
"""

import json
import logging
import os
import sys
from typing import Optional

import click

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Group
# ---------------------------------------------------------------------------

@click.group()
def web3_group():
    """Smart contract / DeFi security research (LOCAL chains only)."""
    pass


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _fork_config(mode: str, port: int, fork_url: str, foundry_dir: str):
    """Build a ForkConfig from CLI options (fork_url='' means no upstream)."""
    from vorsyghta.web3.fork import ForkConfig
    return ForkConfig(
        mode=mode,
        port=port,
        fork_url=fork_url or "",
        foundry_dir=foundry_dir or None,
    )


def _safety(engagement_id: Optional[str] = None, require_engagement: bool = True):
    from vorsyghta.web3.safety import Web3SafetyController, Web3SafetyConfig
    config = Web3SafetyConfig(require_engagement=require_engagement)
    manager = None
    if engagement_id:
        try:
            from vorsyghta.research.engagement import EngagementManager
            manager = EngagementManager()
        except Exception as exc:  # noqa: BLE001 - surfaced to caller
            logger.warning("engagement manager unavailable: %s", exc)
    return Web3SafetyController(config=config, engagement_manager=manager)


def _engagement_id(engagement: str) -> str:
    if engagement:
        return engagement
    return os.getenv("VORSYGHTA_WEB3_ENGAGEMENT", "")


def _build_suite(name: str, engagement_id: str):
    from vorsyghta.web3.poc import PoCDefinition, PoCStep, PoCSuite, StepAction
    return PoCSuite(
        name=name or "vorsyghta-web3",
        engagement_id=engagement_id,
        description="Built-in web3 proof-of-concept suite (local chain only)",
        pocs=[
            # -- Reentrancy -------------------------------------------------------
            PoCDefinition(
                poc_id="web3-reentrancy-vault",
                title="ETH vault drain via reentrant withdrawAll()",
                target_address="VulnerableVault",
                engagement_id=engagement_id,
                vulnerability_class="reentrancy",
                severity="critical",
                description=(
                    "VulnerableVault sends ETH before updating share/totalDeposits "
                    "accounting, so a recipient contract can re-enter withdrawAll() "
                    "and withdraw repeatedly against stale state."
                ),
                remediation=(
                    "Update shares and totalDeposits before the external CALL, or "
                    "guard with ReentrancyGuard."
                ),
                steps=[
                    PoCStep(action=StepAction.DEPLOY,
                            params={"name": "SimpleToken",
                                    "args": ["anvil-0"]},
                            description="Deploy the ERC20 (anvil-0 owns it)"),
                    PoCStep(action=StepAction.DEPLOY, params={"name": "VulnerableVault"},
                            description="Deploy the reentrant vault"),
                    PoCStep(action=StepAction.FUND,
                            params={"address": "anvil-1", "amount": 10 ** 20},
                            description="Fund the attacker EOA"),
                    PoCStep(action=StepAction.FUND,
                            params={"address": "anvil-2", "amount": 10 ** 20},
                            description="Fund a victim depositor"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "VulnerableVault", "signature": "deposit()",
                                    "from": "anvil-2", "value": 8 * 10 ** 18},
                            description="Victim deposits 8 ETH into the vault"),
                    PoCStep(action=StepAction.DEPLOY,
                            params={"name": "ReentrancyAttacker",
                                    "args": ["VulnerableVault"]},
                            description="Deploy reentrancy attacker bound to the vault"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "ReentrancyAttacker",
                                    "signature": "attack(uint256)", "args": [16],
                                    "from": "anvil-0", "value": 10 ** 18},
                            description="Attacker deposits 1 ETH then re-enters withdrawAll"),
                    PoCStep(action=StepAction.VERIFY,
                            params={"check": "balance_gt", "address": "ReentrancyAttacker",
                                    "amount": 4 * 10 ** 18},
                            description="Attacker contract now holds the drained ETH"),
                ],
                tracked_tokens=[],
            ),
            # -- Oracle manipulation ----------------------------------------------
            PoCDefinition(
                poc_id="web3-oracle-lending",
                title="Over-borrow against a spot-price oracle",
                target_address="VulnerableLending",
                engagement_id=engagement_id,
                vulnerability_class="oracle_manipulation",
                severity="critical",
                description=(
                    "VulnerableLending prices collateral from OraclePool's spot "
                    "reserves. Swapping the pool moves the price in the same "
                    "block, so thin collateral borrows far more than it is worth."
                ),
                remediation="Use a TWAP/multi-block oracle, never an instantaneous spot price.",
                steps=[
                    PoCStep(action=StepAction.DEPLOY,
                            params={"name": "SimpleToken", "args": ["anvil-0"]},
                            description="Collateral/borrow token"),
                    PoCStep(action=StepAction.DEPLOY, params={"name": "OraclePool"},
                            description="Manipulable spot oracle"),
                    PoCStep(action=StepAction.DEPLOY,
                            params={"name": "VulnerableLending",
                                    "args": ["SimpleToken", "OraclePool"]},
                            description="Lending protocol wired to the oracle"),
                    PoCStep(action=StepAction.DEPLOY,
                            params={"name": "OracleAttacker",
                                    "args": ["OraclePool", "VulnerableLending", "SimpleToken"]},
                            description="Attacker contract"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "OraclePool",
                                    "signature": "list(address,uint256,uint256)",
                                    "args": ["SimpleToken", 10 ** 18, 10 ** 18]},
                            description="List the token with small initial reserves"),
                    PoCStep(action=StepAction.MINT,
                            params={"token": "SimpleToken",
                                    "recipient": "OracleAttacker",
                                    "amount": 10 ** 24},
                            description="Mint collateral to the attacker contract"),
                    PoCStep(action=StepAction.MINT,
                            params={"token": "SimpleToken",
                                    "recipient": "VulnerableLending",
                                    "amount": 10 ** 25},
                            description="Fund the lending pool's borrow liquidity"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "VulnerableLending",
                                    "signature": "registerBorrowToken(address)",
                                    "args": ["SimpleToken"]},
                            description="Register the borrow token on the lending protocol"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "OracleAttacker",
                                    "signature": "setBorrowedToken(address)",
                                    "args": ["SimpleToken"]},
                            description="Point the attacker at the borrow token"),
                    PoCStep(action=StepAction.FUND,
                            params={"address": "anvil-0", "amount": 200 * 10 ** 18},
                            description="Fund the attacker EOA for the price move"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "OracleAttacker",
                                    "signature": "attack(uint256,uint256,uint256)",
                                    "args": [0, 10 ** 24, 8 * 10 ** 24],
                                    "value": 170 * 10 ** 18},
                            description="Manipulate price, post collateral, over-borrow"),
                    PoCStep(action=StepAction.VERIFY,
                            params={"check": "token_balance_gt", "token": "SimpleToken",
                                    "holder": "anvil-0", "amount": 8 * 10 ** 24 - 1},
                            description="Borrowed tokens drained to the attacker EOA"),
                ],
                tracked_tokens=["SimpleToken"],
            ),
            # -- Access control ------------------------------------------------------
            PoCDefinition(
                poc_id="web3-accesscontrol-owner",
                title="Unprotected setOwner() yields token minting",
                target_address="SimpleToken",
                engagement_id=engagement_id,
                vulnerability_class="access_control",
                severity="critical",
                description=(
                    "SimpleToken.setOwner() has no access control, so any caller "
                    "can take ownership and then mint unlimited tokens."
                ),
                remediation="Restrict privileged setters to the current owner; use Ownable2Step.",
                steps=[
                    PoCStep(action=StepAction.DEPLOY,
                            params={"name": "SimpleToken", "args": ["anvil-0"]},
                            description="Deploy the token with the unprotected setter"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "SimpleToken", "signature": "setOwner(address)",
                                    "args": ["anvil-1"]},
                            description="Attacker takes ownership"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "SimpleToken",
                                    "signature": "mint(address,uint256)",
                                    "args": ["anvil-1", 10 ** 21],
                                    "from": "anvil-1"},
                            description="New owner mints tokens to themselves"),
                    PoCStep(action=StepAction.VERIFY,
                            params={"check": "token_balance_gt", "token": "SimpleToken",
                                    "holder": "anvil-1", "amount": 10 ** 20},
                            description="Attacker holds minted tokens"),
                ],
                tracked_tokens=["SimpleToken"],
            ),
            # -- Delegatecall hijack --------------------------------------------------
            PoCDefinition(
                poc_id="web3-delegatecall-hijack",
                title="Unchecked updateImplementation() enables delegatecall hijack",
                target_address="DelegatingVault",
                engagement_id=engagement_id,
                vulnerability_class="delegatecall",
                severity="critical",
                description=(
                    "DelegatingVault.updateImplementation() is unguarded, and "
                    "execute() delegatecalls whatever implementation is set. "
                    "An attacker installs their own contract and runs code in the "
                    "vault's storage context."
                ),
                remediation="Gate the implementation setter and use an EIP-1967 proxy.",
                steps=[
                    PoCStep(action=StepAction.DEPLOY,
                            params={"name": "SimpleToken", "args": ["anvil-0"]},
                            description="Token for accounting"),
                    PoCStep(action=StepAction.DEPLOY,
                            params={"name": "DelegatecallAttacker"},
                            description="Attacker implementation contract"),
                    PoCStep(action=StepAction.DEPLOY,
                            params={"name": "DelegatingVault",
                                    "args": ["anvil-0", "anvil-0"]},
                            description="Delegating vault (anvil-0 is the legitimate owner)"),
                    PoCStep(action=StepAction.FUND,
                            params={"address": "anvil-2", "amount": 5 * 10 ** 18},
                            description="Fund a vault depositor"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "DelegatingVault", "signature": "deposit()",
                                    "from": "anvil-2", "value": 5 * 10 ** 18},
                            description="Victim deposits 5 ETH into the vault"),
                    PoCStep(action=StepAction.FUND,
                            params={"address": "anvil-1", "amount": 5 * 10 ** 18},
                            description="Fund the attacker EOA"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "DelegatingVault",
                                    "signature": "updateImplementation(address)",
                                    "args": ["DelegatecallAttacker"],
                                    "from": "anvil-1"},
                            description="Attacker installs their implementation"),
                    PoCStep(action=StepAction.CALL,
                            params={"target": "DelegatingVault",
                                    "signature": "execute(bytes)",
                                    "args": [{"signature": "claimAndDrain(address)",
                                              "args": ["anvil-1"]}]},
                            description="Trigger delegatecall in the vault's context"),
                ],
                tracked_tokens=[],
                tracked_accounts=["anvil-1"],
            ),
        ],
    )


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------

@web3_group.command(name="check-env")
@click.option("--foundry-dir", default="", help="Directory holding anvil/cast/forge")
def check_env(foundry_dir):
    """Verify Foundry tooling and the web3 module are usable."""
    from vorsyghta.web3.abi import build_encoder
    from vorsyghta.web3.fork import ForkConfig, ForkManager

    problems = []

    try:
        encoder = build_encoder(foundry_dir=foundry_dir or None)
        selector = encoder.selector("transfer(address,uint256)")
        click.echo(f"  ABI encoder       : {type(encoder).__name__} "
                   f"(transfer selector {selector})")
    except Exception as exc:  # noqa: BLE001 - reported, not raised
        problems.append(f"encoder: {exc}")
        click.echo(f"  ABI encoder       : FAILED ({exc})")

    try:
        config = ForkConfig(mode="fresh", foundry_dir=foundry_dir or None)
        manager = ForkManager(config)
        bin_path = manager._bin("anvil")
        click.echo(f"  anvil             : {bin_path}")
        command = manager.build_command()
        click.echo(f"  anvil args        : {' '.join(command[1:])}")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"anvil: {exc}")
        click.echo(f"  anvil             : FAILED ({exc})")

    try:
        from vorsyghta.web3.poc import PoCRunner
        PoCRunner()
        click.echo("  PoC runner        : importable")
    except Exception as exc:  # noqa: BLE001
        problems.append(f"runner: {exc}")
        click.echo(f"  PoC runner        : FAILED ({exc})")

    if problems:
        click.secho("\nweb3 environment has problems:", fg="red")
        for problem in problems:
            click.echo(f"  - {problem}")
        sys.exit(1)
    click.secho("web3 environment OK", fg="green")


# ---------------------------------------------------------------------------
# Chain lifecycle
# ---------------------------------------------------------------------------

@web3_group.group()
def chain():
    """Manage the local research chain."""
    pass


@chain.command(name="start")
@click.option("--mode", default="fresh", type=click.Choice(["fresh", "fork", "archive"]))
@click.option("--port", default=8545, type=int)
@click.option("--fork-url", default="", help="Loopback/private-lab upstream (fork mode)")
@click.option("--foundry-dir", default="")
@click.option("--daemon/--foreground", "daemon", default=False,
              help="Keep running in the background (default: foreground, Ctrl-C to stop)")
def chain_start(mode, port, fork_url, foundry_dir, daemon):
    """Start a local Anvil chain for research."""
    from vorsyghta.web3.fork import ForkManager

    config = _fork_config(mode, port, fork_url, foundry_dir)
    safety = _safety(require_engagement=False)
    manager = ForkManager(config, safety)
    try:
        profile = manager.start()
    except Exception as exc:  # noqa: BLE001 - operator-facing message
        click.secho(f"failed to start chain: {exc}", fg="red")
        sys.exit(1)

    click.secho(f"local chain ready: {profile.name}", fg="green")
    click.echo(f"  rpc_url  : {profile.rpc_url}")
    click.echo(f"  chain_id : {profile.chain_id}")
    click.echo(f"  anvil pid: {profile.anvil_pid}")
    click.echo(f"  mode     : {mode}")
    if profile.fork_url:
        click.echo(f"  fork     : {profile.fork_url}")

    if daemon:
        import subprocess
        # Leave the supervised process running and exit.
        project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        subprocess.Popen(
            [sys.executable, "-m", "vorsyghta", "web3", "chain", "start", "foreground",
             "--mode", mode, "--port", str(port)] +
            (["--fork-url", fork_url] if fork_url else []) +
            (["--foundry-dir", foundry_dir] if foundry_dir else []) + ["foreground"],
            cwd=project_root,
            stdout=open("/tmp/vorsyghta-web3-chain.log", "a"),
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        click.echo("  daemon  : spawned, log at /tmp/vorsyghta-web3-chain.log")
    else:
        click.echo("\nPress Ctrl-C to stop the chain.")
        try:
            manager.process.wait()
        except KeyboardInterrupt:
            click.echo("\nstopping chain")
        finally:
            manager.stop()


@chain.command(name="stop")
def chain_stop():
    """Stop any local research chain spawned by this CLI."""
    # Chains are child processes of the CLI; the running instance's exit
    # handles termination. This command exists for completeness in managed
    # deployments and reports what it found.
    click.echo("chains started by this CLI stop with the CLI process.")
    click.echo("To stop a daemonised chain, run: pkill -f 'web3 chain start'")


@chain.command(name="status")
@click.option("--rpc-url", default="http://127.0.0.1:8545")
def chain_status(rpc_url):
    """Show local chain status (defaults to 127.0.0.1:8545)."""
    from vorsyghta.web3.fork import ForkManager
    from vorsyghta.web3.safety import Web3SafetyController

    safety = _safety(require_engagement=False)
    allowed, reason, _live = safety.validate_rpc_url(rpc_url, "web3_chain_status")
    click.echo(f"  endpoint : {rpc_url}")
    click.echo(f"  allowed  : {allowed} ({reason})")
    if not allowed:
        sys.exit(1)

    manager = ForkManager(ForkConfig(port=0), safety)
    try:
        chain_id = manager._rpc("eth_chainId", [], rpc_url=rpc_url)
        block = manager._rpc("eth_blockNumber", [], rpc_url=rpc_url)
        accounts = manager._rpc("anvil_accounts", [], rpc_url=rpc_url) if False else None
        click.echo(f"  chain_id : {int(chain_id, 16)}")
        click.echo(f"  block    : {int(block, 16)}")
    except Exception as exc:  # noqa: BLE001
        click.secho(f"  status   : unreachable ({exc})", fg="yellow")


# ---------------------------------------------------------------------------
# PoC commands
# ---------------------------------------------------------------------------

@web3_group.group()
def poc():
    """Run proof-of-concept bundles against the local chain."""
    pass


# Add the real-target binding commands (build source, install code at the
# in-scope address, then run a PoC against it).
from .web3_targets import target as web3_target_group  # noqa: E402
web3_group.add_command(web3_target_group, name="target")


@poc.command(name="list")
def poc_list():
    """List the built-in PoC definitions."""
    suite = _build_suite("vorsyghta-web3", "")
    for definition in suite.pocs:
        click.echo(f"  {definition.poc_id}")
        click.echo(f"    title      : {definition.title}")
        click.echo(f"    class      : {definition.vulnerability_class}")
        click.echo(f"    severity   : {definition.severity}")
        click.echo(f"    steps      : {len(definition.steps)}")
        tracked = ", ".join(definition.tracked_tokens) or "native ETH only"
        click.echo(f"    impact     : {tracked}")
        click.echo("")


@poc.command(name="run")
@click.argument("poc_id")
@click.option("--engagement", "-e", default="",
              help="Active engagement ID (or VORSYGHTA_WEB3_ENGAGEMENT)")
@click.option("--target", "-t", default="",
              help="Deployed contract address (default: the built-in fixture)")
@click.option("--mode", default="fresh", type=click.Choice(["fresh", "fork", "archive"]))
@click.option("--port", default=8545, type=int)
@click.option("--fork-url", default="")
@click.option("--foundry-dir", default="")
@click.option("--evidence-dir", default="/tmp/vorsyghta-web3-evidence")
@click.option("--allow-no-engagement", is_flag=True,
              help="Skip engagement scope check (LOCAL fixtures only)")
def poc_run(poc_id, engagement, target, mode, port, fork_url, foundry_dir,
            evidence_dir, allow_no_engagement):
    """Run one PoC. Requires an ACTIVE engagement unless --allow-no-engagement."""
    from vorsyghta.web3.poc import PoCRunner

    engagement_id = _engagement_id(engagement)
    if not engagement_id and not allow_no_engagement:
        click.secho(
            "no engagement id. Create/approve one with `vorsyghta research engagement "
            "create` + `approve`, add your target, then pass --engagement, or use "
            "--allow-no-engagement for the built-in local fixtures.",
            fg="yellow")
        sys.exit(2)

    suite = _build_suite("vorsyghta-web3", engagement_id or "local-fixtures")
    definition = next((p for p in suite.pocs if p.poc_id == poc_id), None)
    if definition is None:
        click.secho(f"unknown poc: {poc_id}", fg="red")
        click.echo("available: " + ", ".join(p.poc_id for p in suite.pocs))
        sys.exit(2)
    if target:
        definition.target_address = target

    config = _fork_config(mode, port, fork_url, foundry_dir)
    safety = _safety(engagement_id, require_engagement=not allow_no_engagement)
    runner = PoCRunner(
        fork_config=config,
        safety=safety,
        evidence_dir=evidence_dir,
        engagement_manager=safety.engagement_manager,
    )

    click.echo(f"running PoC {poc_id} against a LOCAL chain "
               f"({config.network_profile().rpc_url})")
    result = runner.run(definition)

    _print_result(result)
    if result.status.value == "verified":
        click.secho(f"evidence bundle: {result.evidence_dir}", fg="green")
        sys.exit(0)
    if result.status.value == "negative":
        click.secho("PoC ran but produced no measurable impact.", fg="yellow")
        sys.exit(1)
    sys.exit(1)


@poc.command(name="run-all")
@click.option("--engagement", "-e", default="",
              help="Active engagement ID (or VORSYGHTA_WEB3_ENGAGEMENT)")
@click.option("--mode", default="fresh", type=click.Choice(["fresh", "fork", "archive"]))
@click.option("--port", default=8545, type=int)
@click.option("--fork-url", default="")
@click.option("--foundry-dir", default="")
@click.option("--evidence-dir", default="/tmp/vorsyghta-web3-evidence")
@click.option("--allow-no-engagement", is_flag=True)
def poc_run_all(engagement, mode, port, fork_url, foundry_dir, evidence_dir,
                allow_no_engagement):
    """Run every built-in PoC against one local chain."""
    from vorsyghta.web3.poc import PoCRunner

    engagement_id = _engagement_id(engagement)
    if not engagement_id and not allow_no_engagement:
        click.secho("no engagement id; pass --engagement or --allow-no-engagement.",
                    fg="yellow")
        sys.exit(2)

    suite = _build_suite("vorsyghta-web3", engagement_id or "local-fixtures")
    config = _fork_config(mode, port, fork_url, foundry_dir)
    safety = _safety(engagement_id, require_engagement=not allow_no_engagement)
    runner = PoCRunner(
        fork_config=config, safety=safety, evidence_dir=evidence_dir,
        engagement_manager=safety.engagement_manager,
    )

    results = runner.run_suite(suite)
    for result in results:
        _print_result(result)
        click.echo("")

    verified = sum(1 for r in results if r.status.value == "verified")
    click.secho(f"{verified}/{len(results)} PoCs verified", fg="green")
    sys.exit(0 if verified else 1)


@web3_group.command(name="report")
@click.option("--evidence-dir", default="/tmp/vorsyghta-web3-evidence")
@click.option("--engagement", "-e", default="")
@click.option("--client", "-c", default="")
@click.option("--title", "-t", default="Web3 Security Assessment")
@click.option("--format", "-f", "fmt", default="markdown",
              type=click.Choice(["markdown", "json"]))
@click.option("--output", "-o", default="")
def web3_report(evidence_dir, engagement, client, title, fmt, output):
    """Render a report from evidence bundles produced by PoC runs."""
    from vorsyghta.web3.evidence import EvidenceReporter
    from vorsyghta.web3.models import PoCResult

    if not os.path.isdir(evidence_dir):
        click.secho(f"no evidence directory: {evidence_dir}", fg="red")
        sys.exit(1)

    # Reconstruct results from the on-disk bundles.
    results = []
    reporter = EvidenceReporter(evidence_dir)
    for name in sorted(os.listdir(evidence_dir)):
        bundle_path = os.path.join(evidence_dir, name, "evidence.json")
        if not os.path.isfile(bundle_path):
            continue
        with open(bundle_path) as f:
            bundle_data = json.load(f)
        impact = bundle_data.get("impact") or {}
        from vorsyghta.web3.models import ImpactMetrics
        results.append(PoCResult(
            poc_id=bundle_data.get("poc_id", name),
            title=bundle_data.get("title", name),
            target_address=bundle_data.get("target", ""),
            network=next(iter([_network_from_bundle(bundle_data)])),
            status=_status_from_bundle(bundle_data),
            engagement_id=_engagement_id(engagement),
            impact=ImpactMetrics(
                native_loss=impact.get("native_loss"),
                token_losses=impact.get("token_losses") or {},
                attacker_gain=impact.get("attacker_gain") or {},
            ),
            evidence_dir=os.path.join(evidence_dir, name),
        ))

    if not results:
        click.secho("no evidence bundles found; run `vorsyghta web3 poc run-all` first.",
                    fg="yellow")
        sys.exit(1)

    report = reporter.to_report(results, title=title, client=client,
                                engagement_id=_engagement_id(engagement))
    if fmt == "json":
        content = report.to_json()
    else:
        content = report.to_markdown()

    if output:
        report.save(output, format=fmt)
        click.secho(f"report saved to {output}", fg="green")
    else:
        click.echo(content)


def _network_from_bundle(bundle: dict):
    from vorsyghta.web3.models import ChainFamily, NetworkProfile
    network = bundle.get("network") or {}
    return NetworkProfile(
        name=network.get("name", "vorsyghta-web3-local"),
        rpc_url=network.get("rpc_url", "http://127.0.0.1:8545"),
        chain_id=network.get("chain_id", 31337),
        family=ChainFamily(network.get("family", "local")),
        fork_url=network.get("fork_url", ""),
    )


def _status_from_bundle(bundle: dict):
    from vorsyghta.web3.models import PoCStatus, ImpactMetrics
    impact = bundle.get("impact") or {}
    if (impact.get("native_loss") or 0) or (impact.get("total_token_loss") or 0) \
            or any((impact.get("token_losses") or {}).values()):
        return PoCStatus.VERIFIED
    return PoCStatus.NEGATIVE


def _print_result(result):
    colour = {
        "verified": "green", "negative": "yellow", "failed": "red", "aborted": "red",
    }.get(result.status.value, "white")
    click.secho(f"[{result.status.value.upper()}] {result.title}", fg=colour)
    click.echo(f"  poc_id  : {result.poc_id}")
    click.echo(f"  target  : {result.target_address}")
    click.echo(f"  network : {result.network.rpc_url} (chain {result.network.chain_id})")
    if result.impact.native_loss:
        click.echo(f"  impact  : {result.impact.native_loss} wei native loss")
    if result.impact.token_losses:
        click.echo(f"  impact  : {json.dumps(result.impact.token_losses)} token units moved")
    if result.notes:
        click.echo(f"  notes   : {result.notes}")
    if result.evidence_dir:
        click.echo(f"  evidence: {result.evidence_dir}")