"""
Web3 CLI — real target binding commands.

Register a real contract (LOCAL source + in-scope address) so a PoC runs
against that code installed at that address on the local chain. Source comes
from the operator's disk: Vorsyghta never fetches it from a network.

    vorsyghta web3 target add     Register a target manifest
    vorsyghta web3 target list    List registered targets
    vorsyghta web3 target build   Build the source and show its code fingerprint
    vorsyghta web3 target run     Bind + run a PoC against it (engagement-gated)
"""

import json
import logging
import os
import sys

import click

logger = logging.getLogger(__name__)


def _library(storage_dir=None):
    from vorsyghta.web3.targets import TargetLibrary
    return TargetLibrary(storage_dir)


def _target_manager(engagement_id: str = "", require_engagement: bool = True):
    """Safety + engagement manager, matching the PoC runner's wiring."""
    from vorsyghta.web3.safety import Web3SafetyController, Web3SafetyConfig
    config = Web3SafetyConfig(require_engagement=require_engagement)
    manager = None
    if engagement_id:
        try:
            from vorsyghta.research.engagement import EngagementManager
            manager = EngagementManager()
        except Exception as exc:  # noqa: BLE001 - surfaced to caller
            logger.warning("engagement manager unavailable: %s", exc)
    return Web3SafetyController(config=config, engagement_manager=manager), manager


def _fork_config_for(fork_config, safety):
    from vorsyghta.web3.fork import ForkManager
    return ForkManager(fork_config, safety)


# ---------------------------------------------------------------------------
# Target group
# ---------------------------------------------------------------------------

@click.group()
def target():
    """Register and manage real target contracts."""
    pass


@target.command(name="add")
@click.option("--name", "-n", required=True, help="Logical name used by PoC steps")
@click.option("--address", "-a", required=True, help="In-scope deployed address")
@click.option("--contract", "-c", default="",
              help="Artifact name inside the build output (default: --name)")
@click.option("--project-dir", "-p", default="",
              help="Local foundry project containing src/")
@click.option("--source", "-s", multiple=True, help="Local .sol file (repeatable)")
@click.option("--seed-slot", "seed", multiple=True,
              help="Pre-seed storage as slot=0xvalue (repeatable)")
@click.option("--description", "-d", default="")
def target_add(name, address, contract, project_dir, source, seed, description):
    """Register a target contract from LOCAL source."""
    from vorsyghta.web3.targets import TargetManifest

    manifest = TargetManifest(
        name=name,
        address=address,
        contract_name=contract or "",
        project_dir=project_dir or None,
        source_files=list(source),
        seed_storage=dict(_parse_seed(s) for s in seed),
        description=description,
    )
    try:
        _library().add(manifest)
    except ValueError as exc:
        click.secho(f"invalid target: {exc}", fg="red")
        sys.exit(2)
    click.secho(f"registered target '{name}' at {address}", fg="green")
    click.echo(f"  build from: {project_dir or ', '.join(source)}")
    click.echo(f"  next: `vorsyghta web3 target build {name}` to verify it compiles")


def _parse_seed(raw: str):
    if "=" not in raw:
        raise click.BadParameter(f"seed must be slot=0xvalue, got {raw!r}")
    slot, value = raw.split("=", 1)
    return slot.strip(), value.strip()


@target.command(name="list")
def target_list():
    """List registered targets."""
    manifests = _library().list()
    if not manifests:
        click.echo("no targets registered. `vorsyghta web3 target add --help`")
        return
    for manifest in manifests:
        click.echo(f"  {manifest.name}")
        click.echo(f"    address  : {manifest.address}")
        click.echo(f"    contract : {manifest.resolved_contract_name()}")
        click.echo(f"    source   : {manifest.project_dir or ', '.join(manifest.source_files)}")
        if manifest.code_sha256:
            click.echo(f"    sha256   : {manifest.code_sha256[:16]}… "
                       f"({manifest.bytecode_length} bytes)")
        if manifest.seed_storage:
            click.echo(f"    seeded   : {len(manifest.seed_storage)} slots")
        if manifest.description:
            click.echo(f"    about    : {manifest.description}")
        click.echo("")


@target.command(name="build")
@click.argument("name")
@click.option("--storage-dir", default="")
def target_build(name, storage_dir):
    """Build a registered target offline and report its code fingerprint."""
    from vorsyghta.web3.targets import build_target

    manifest = _library(storage_dir or None).get(name)
    if manifest is None:
        click.secho(f"unknown target: {name}", fg="red")
        sys.exit(2)
    try:
        artifact = build_target(manifest)
    except Exception as exc:  # noqa: BLE001 - operator-facing message
        click.secho(f"build failed: {exc}", fg="red")
        sys.exit(1)

    click.secho(f"built {name} -> {manifest.resolved_contract_name()}", fg="green")
    click.echo(f"  deployed code : {manifest.bytecode_length} bytes")
    click.echo(f"  sha256        : {manifest.code_sha256}")
    click.echo(f"  artifact      : {manifest.build_root}")
    functions = artifact.functions()
    click.echo(f"  functions     : {len(functions)}")
    for signature in functions[:25]:
        click.echo(f"    {signature}")
    if len(functions) > 25:
        click.echo(f"    … {len(functions) - 25} more")


@target.command(name="fetch")
@click.option("--address", "-a", required=True, help="Deployed contract address")
@click.option("--explorer", "-x", default="etherscan",
              type=click.Choice(["etherscan", "blockscout"]))
@click.option("--chain", "-c", default="ethereum",
              help="Chain name (ethereum, polygon, base, arbitrum, ...)")
@click.option("--name", "-n", default="",
              help="Name for the local project (default: the ContractName)")
@click.option("--base-url", default="",
              help="Blockscout instance base URL (private deployments)")
@click.option("--storage-dir", default="")
@click.option("--register/--no-register", "register", default=True,
              help="Register the fetched source as a target (default: yes)")
def target_fetch(address, explorer, chain, name, base_url, storage_dir, register):
    """
    Fetch verified source and metadata from a block explorer, and write it
    into a local foundry project.
    """
    from vorsyghta.web3.explorers import ExplorerError, get_explorer, write_project

    try:
        client = get_explorer(explorer, chain, base_url=base_url or None)
        contract = client.fetch(address)
    except ExplorerError as exc:
        click.secho(f"fetch failed: {exc}", fg="red")
        sys.exit(1)

    if not contract.verified:
        click.secho(
            f"{address} is not verified on {explorer} ({chain}). Nothing to "
            "fetch; supply the source locally with `web3 target add`.",
            fg="yellow")
        sys.exit(1)

    project_name = name or contract.contract_name or "FetchedContract"
    root = os.path.join(os.path.expanduser("~/.vorsyghta/web3-targets"), "fetched")
    try:
        written = write_project(contract, root, project_name)
    except ExplorerError as exc:
        click.secho(f"write failed: {exc}", fg="red")
        sys.exit(1)

    click.secho(f"fetched {contract.contract_name or project_name} "
                f"from {explorer} ({chain})", fg="green")
    click.echo(f"  published at : {contract.explorer_url}")
    click.echo(f"  compiler     : {contract.compiler_version} "
               f"(evm {contract.evm_version or 'default'})")
    click.echo(f"  source files : {len(written.files_written) - 1}")
    for path in written.files_written:
        if not path.endswith("foundry.toml"):
            click.echo(f"    {os.path.relpath(path, written.project_dir)}")
    click.echo(f"  project      : {written.project_dir}")

    if contract.proxy:
        click.secho("  NOTE: explorer reports this address as a PROXY.", fg="yellow")
        if contract.implementation_address:
            click.echo(f"    implementation: {contract.implementation_address}")
        click.echo("    The verified source may not be the executing code — "
                   "verify the implementation separately.")

    if not register:
        return

    # Register so `web3 target build/run` can use it immediately.
    from vorsyghta.web3.targets import TargetManifest
    manifest = TargetManifest(
        name=project_name,
        address=address,
        contract_name=contract.contract_name,
        project_dir=written.project_dir,
        description=(f"{explorer} verified, chain {chain}, "
                     f"sha256 {contract.source_sha256()[:16]}…"),
    )
    try:
        _library(storage_dir or None).add(manifest)
    except ValueError as exc:
        click.secho(f"registered project written, but target register failed: {exc}",
                    fg="yellow")
        return
    click.secho(f"registered target '{project_name}' — build it with "
                f"`vorsyghta web3 target build {project_name}`", fg="green")


@target.command(name="run")
@click.argument("name")
@click.argument("poc_id")
@click.option("--engagement", "-e", default="",
              help="Active engagement ID (or VORSYGHTA_WEB3_ENGAGEMENT)")
@click.option("--storage-dir", default="")
@click.option("--mode", default="fresh", type=click.Choice(["fresh", "fork", "archive"]))
@click.option("--port", default=8545, type=int)
@click.option("--fork-url", default="")
@click.option("--foundry-dir", default="")
@click.option("--evidence-dir", default="/tmp/vorsyghta-web3-evidence")
def target_run(name, poc_id, engagement, storage_dir, mode, port, fork_url,
               foundry_dir, evidence_dir):
    """
    Bind a registered target and run a PoC against it.

    Scope: the target address must be inside an active engagement and its
    research method must be allowed. Both are checked before any code runs.
    """
    from vorsyghta.cli.web3 import _build_suite, _fork_config, _print_result
    from vorsyghta.web3.poc import PoCRunner

    engagement_id = engagement or os.getenv("VORSYGHTA_WEB3_ENGAGEMENT", "")
    if not engagement_id:
        click.secho(
            "a real target requires an active engagement. Create one, add this "
            "address to its scope, approve it, then pass --engagement.",
            fg="yellow")
        sys.exit(2)

    manifest = _library(storage_dir or None).get(name)
    if manifest is None:
        click.secho(f"unknown target: {name}", fg="red")
        sys.exit(2)

    suite = _build_suite("vorsyghta-web3", engagement_id)
    definition = next((p for p in suite.pocs if p.poc_id == poc_id), None)
    if definition is None:
        click.secho(f"unknown poc: {poc_id}", fg="red")
        sys.exit(2)

    # Attach the manifest and point the PoC at the in-scope address.
    definition.target_manifests = [manifest]
    definition.target_address = manifest.address

    safety, manager = _target_manager(engagement_id, require_engagement=True)
    runner = PoCRunner(
        fork_config=_fork_config(mode, port, fork_url, foundry_dir),
        safety=safety,
        evidence_dir=evidence_dir,
        engagement_manager=manager,
    )

    click.echo(f"binding {name} at {manifest.address} and running {poc_id} "
               f"against the LOCAL chain")
    result = runner.run(definition)
    _print_result(result)

    bundle = result.evidence_bundle or {}
    for bound, report in (bundle.get("targets") or {}).items():
        click.echo(f"  {bound}: {report.get('code_bytes')} bytes at "
                   f"{report.get('address')}")
        click.echo(f"    built sha256 : {report.get('built_code_sha256')}")
        click.echo(f"    on-chain hash: {report.get('code_at_address_sha256')}")
        click.echo(f"    match        : {report.get('matches')}")
    sys.exit(0 if result.status.value == "verified" else 1)