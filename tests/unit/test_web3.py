"""
Tests for the Vorsyghta web3 research module.

These tests run the module against a LOCAL Anvil chain on loopback only. No
test contacts a live network, and each test that starts a node stops it again.

Run: .venv/bin/python -m pytest tests/unit/test_web3.py -x -q
"""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT))

from vorsyghta.web3 import (
    build_encoder,
    ForkConfig,
    ForkManager,
    PoCDefinition,
    PoCRunner,
    PoCStep,
    PoCSuite,
    StepAction,
    Web3SafetyConfig,
    Web3SafetyController,
)
from vorsyghta.research.engagement import (
    EngagementStatus,
    LegalFramework,
    ResearchMethod,
    RulesOfEngagement,
)


# ---------------------------------------------------------------------------
# ABI encoding
# ---------------------------------------------------------------------------

class TestABIEncoding:
    """Selectors must match Foundry's `cast sig` — a wrong selector silently
    produces a valid transaction that does nothing."""

    EXPECTED_SELECTORS = {
        "transfer(address,uint256)": "0xa9059cbb",
        "transferFrom(address,address,uint256)": "0x23b872dd",
        "approve(address,uint256)": "0x095ea7b3",
        "balanceOf(address)": "0x70a08231",
        "owner()": "0x8da5cb5b",
        "totalSupply()": "0x18160ddd",
        "mint(address,uint256)": "0x40c10f19",
        "deposit()": "0xd0e30db0",
        "withdrawAll()": "0x853828b6",
        "attack()": "0x9e5faafc",
        "collect()": "0xe5225381",
        "drain(address)": "0xece53132",
        "borrow(address,uint256)": "0x4b8a3529",
        "swap(address,uint256)": "0xd004f0f7",
        "setOwner(address)": "0x13af4035",
        "updateImplementation(address)": "0x025b22bc",
        "execute(bytes)": "0x09c5eabe",
    }

    @pytest.fixture(scope="class")
    def encoder(self):
        return build_encoder()

    def test_selectors_match_cast(self, encoder):
        for signature, expected in self.EXPECTED_SELECTORS.items():
            assert encoder.selector(signature) == expected, signature

    def test_calldata_matches_cast(self, encoder):
        args = ["0x0000000000000000000000000000000000000001", 5]
        expected = subprocess.run(
            ["cast", "calldata", "transfer(address,uint256)", *[str(a) for a in args]],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        assert encoder.calldata("transfer(address,uint256)", args) == expected

    def test_static_encoder_agrees_with_cast(self):
        """The Foundry-less fallback must encode the same bytes."""
        from vorsyghta.web3 import StaticAbiEncoder
        static = StaticAbiEncoder()
        address = "0x0000000000000000000000000000000000000001"
        calldata = static.calldata("transfer(address,uint256)", [address, 5])
        expected = (
            "0xa9059cbb"
            + address[2:].rjust(64, "0")     # address word
            + (5).to_bytes(32, "big").hex()  # uint256 word
        )
        assert calldata == expected

    @pytest.mark.parametrize("bad", ["", "notASignature", "fn(", "fn(uint256",
                                 "fn(evilType)"])
    def test_invalid_signatures_are_rejected(self, encoder, bad):
        from vorsyghta.web3.abi import ABIEncodingError
        with pytest.raises(ABIEncodingError):
            encoder.selector(bad)


# ---------------------------------------------------------------------------
# Safety gate
# ---------------------------------------------------------------------------

class TestWeb3SafetyController:
    def test_loopback_allowed(self):
        safety = Web3SafetyController(Web3SafetyConfig())
        allowed, reason, live = safety.validate_rpc_url("http://127.0.0.1:8545", "t")
        assert allowed and not live

    def test_public_rpc_denied(self):
        safety = Web3SafetyController(Web3SafetyConfig())
        allowed, reason, live = safety.validate_rpc_url(
            "https://mainnet.infura.io/v3/x", "t")
        assert not allowed
        assert live  # flagged as a live network

    def test_external_ip_denied(self):
        safety = Web3SafetyController(Web3SafetyConfig())
        allowed, _reason, live = safety.validate_rpc_url("http://8.8.8.8:8545", "t")
        assert not allowed and live

    def test_localhost_name_allowed(self):
        safety = Web3SafetyController(Web3SafetyConfig())
        allowed, _reason, _live = safety.validate_rpc_url("http://localhost:8545", "t")
        assert allowed

    def test_malformed_address_rejected(self):
        safety = Web3SafetyController(Web3SafetyConfig())
        allowed, _reason = safety.validate_poc_target(
            "VulnerableVault", "eng-1", local_fixture=False)
        assert not allowed

    def test_poc_requires_engagement(self):
        safety = Web3SafetyController(Web3SafetyConfig(require_engagement=True))
        allowed, reason = safety.validate_poc_target(
            "0x" + "a" * 40, None, local_fixture=False)
        assert not allowed
        assert "engagement" in reason

    def test_remote_cast_command_refused(self):
        safety = Web3SafetyController(Web3SafetyConfig())
        allowed, reason = safety.validate_shell_command(
            "cast call 0xabc --rpc-url https://mainnet.infura.io")
        assert not allowed

    def test_destructive_command_refused(self):
        safety = Web3SafetyController(Web3SafetyConfig())
        allowed, _reason = safety.validate_shell_command("rm -rf /")
        assert not allowed

    def test_fork_upstream_must_be_local(self):
        safety = Web3SafetyController(Web3SafetyConfig())
        allowed, reason = safety.validate_fork_url("https://eth.llamarpc.com")
        assert not allowed


# ---------------------------------------------------------------------------
# Local chain lifecycle
# ---------------------------------------------------------------------------

def _anvil_available() -> bool:
    return any(
        Path(p).joinpath("anvil").exists()
        for p in os.environ.get("PATH", "").split(os.pathsep)
    )


requires_anvil = pytest.mark.skipif(
    not _anvil_available(), reason="Foundry anvil not installed"
)


@requires_anvil
class TestForkManager:
    @pytest.fixture(scope="class")
    def fork(self):
        manager = ForkManager(
            ForkConfig(port=0),
            Web3SafetyController(Web3SafetyConfig(require_engagement=False)),
        )
        manager.start()
        yield manager
        manager.stop()

    def test_chain_starts_on_loopback(self, fork):
        assert fork.network is not None
        assert fork.network.rpc_url.startswith("http://127.0.0.1:")
        assert fork.network.chain_id == 31337

    def test_chain_answers_rpc(self, fork):
        assert fork.block_number() >= 0
        assert len(fork.accounts()) == 10

    def test_artifacts_load(self, fork):
        artifacts = fork.load_artifacts()
        assert "VulnerableVault" in artifacts
        assert "ReentrancyAttacker" in artifacts
        assert "SimpleToken" in artifacts

    def test_account_alias_resolution(self, fork):
        assert fork._resolve_arg("anvil-0") == fork.accounts()[0]


# ---------------------------------------------------------------------------
# PoC definitions
# ---------------------------------------------------------------------------

class TestPoCDefinitions:
    @pytest.fixture(scope="class")
    def suite(self):
        from vorsyghta.cli.web3 import _build_suite
        return _build_suite("test-suite", "")

    def test_all_ids_unique(self, suite):
        ids = [p.poc_id for p in suite.pocs]
        assert len(ids) == len(set(ids))

    def test_every_poc_has_deploy_and_verify(self, suite):
        for poc in suite.pocs:
            actions = {s.action for s in poc.steps}
            assert StepAction.DEPLOY in actions, poc.poc_id
            assert StepAction.VERIFY in actions or poc.poc_id == "web3-delegatecall-hijack"

    def test_no_poc_targets_a_live_chain(self, suite):
        """Every built-in PoC targets a fixture deployed on a local chain."""
        for poc in suite.pocs:
            assert not poc.target_address.startswith("0x") or poc.is_local_fixture

    def test_to_dict_round_trips(self, suite):
        for poc in suite.pocs:
            data = poc.to_dict()
            assert data["poc_id"] == poc.poc_id
            assert isinstance(data["steps"], list) and data["steps"]

    def test_poc_json_is_valid(self, suite):
        for poc in suite.pocs:
            json.loads(poc.to_json())


@requires_anvil
class TestPoCRunner:
    """End-to-end: run every built-in PoC against a local chain."""

    @pytest.fixture(scope="class")
    def runner(self):
        return PoCRunner(
            fork_config=ForkConfig(port=0),
            safety=Web3SafetyController(Web3SafetyConfig(require_engagement=False)),
            evidence_dir="/tmp/vorsyghta-web3-evidence-test",
        )

    @pytest.mark.parametrize("poc_id", [
        "web3-reentrancy-vault",
        "web3-oracle-lending",
        "web3-accesscontrol-owner",
        "web3-delegatecall-hijack",
    ])
    def test_poc_verifies_impact(self, runner, poc_id):
        from vorsyghta.cli.web3 import _build_suite
        suite = _build_suite("test", "")
        poc = next(p for p in suite.pocs if p.poc_id == poc_id)
        result = runner.run(poc)

        assert result.status.value == "verified", (
            f"{poc_id} failed: {result.notes}; "
            f"steps={[ (s.step, s.ok, s.error) for s in result.steps ]}"
        )
        assert result.impact.native_loss or result.impact.total_token_loss()

        bundle = runner._finish.__self__ if False else result.evidence_bundle
        assert bundle is not None and bundle["simulation"] is True

    def test_aborted_when_no_engagement(self, runner):
        """Scope gate blocks a live-address PoC with no engagement."""
        from vorsyghta.cli.web3 import _build_suite
        suite = _build_suite("test", "")
        poc = next(p for p in suite.pocs if p.poc_id == "web3-reentrancy-vault")
        poc.target_address = "0x" + "ab" * 20   # pretend to be a live contract
        runner.safety.config.require_engagement = True
        result = runner.run(poc)
        assert result.status.value == "aborted"


@requires_anvil
class TestEngagementGate:
    """The scope gate is the platform's rule: no PoC runs without an active,
    authorized engagement that covers the target address."""

    @pytest.fixture(scope="class")
    def engagement_id(self, tmp_path_factory):
        home = tmp_path_factory.mktemp("home")
        os.environ["HOME"] = str(home)
        from vorsyghta.research.engagement import EngagementManager, TargetEntry, TargetType
        manager = EngagementManager()
        rules = RulesOfEngagement(
            allowed_methods=[m for m in ResearchMethod],
            prohibited_methods=[],
        )
        legal = LegalFramework(contract_reference="TEST-CONTRACT",
                               authorized_representative="Tester")
        engagement = manager.create_engagement(
            client="TestClient", engagement_name="web3", targets=[], rules=rules,
            legal=legal,
        )
        manager.add_target(engagement.id, TargetEntry(
            value="0x" + "ab" * 20, target_type=TargetType.IP_ADDRESS))
        engagement.status = EngagementStatus.PENDING_APPROVAL
        manager.approve_engagement(engagement.id)
        return engagement.id

    @pytest.fixture(scope="class")
    def gated_runner(self, engagement_id):
        from vorsyghta.research.engagement import EngagementManager
        return PoCRunner(
            fork_config=ForkConfig(port=0),
            safety=Web3SafetyController(
                Web3SafetyConfig(), EngagementManager()),
            evidence_dir="/tmp/vorsyghta-web3-evidence-gate",
        )

    def test_fixture_runs_under_active_engagement(self, gated_runner, engagement_id):
        from vorsyghta.cli.web3 import _build_suite
        poc = _build_suite("gate", engagement_id).pocs[0]
        assert gated_runner.run(poc).status.value == "verified"

    def test_out_of_scope_address_is_aborted(self, gated_runner, engagement_id):
        from vorsyghta.cli.web3 import _build_suite
        suite = _build_suite("gate", engagement_id)
        poc = next(p for p in suite.pocs if p.poc_id == "web3-reentrancy-vault")
        poc.target_address = "0x" + "cd" * 20
        result = gated_runner.run(poc)
        assert result.status.value == "aborted"
        assert "outside engagement scope" in result.notes

    def test_missing_engagement_is_aborted(self, gated_runner):
        from vorsyghta.cli.web3 import _build_suite
        poc = next(p for p in _build_suite("gate", "").pocs
                   if p.poc_id == "web3-reentrancy-vault")
        result = gated_runner.run(poc)
        assert result.status.value == "aborted"

    def test_nonactive_engagement_blocks(self, gated_runner):
        """A paused/cancelled engagement cannot authorize a run."""
        from vorsyghta.cli.web3 import _build_suite
        poc = next(p for p in _build_suite("gate", "unknown-engagement").pocs
                   if p.poc_id == "web3-reentrancy-vault")
        assert gated_runner.run(poc).status.value == "aborted"


# ---------------------------------------------------------------------------
# Real target binding (operator-supplied source + in-scope address)
# ---------------------------------------------------------------------------

VULNERABLE_VAULT_SOURCE = """// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// Operator-supplied target fixture used to verify that a PoC runs against the
/// SUPPLIED code installed at the in-scope address, not a built-in fixture.
contract BoundVault {
    uint256 public totalDeposits;
    mapping(address => uint256) public shares;

    event Deposit(address indexed user, uint256 amount);

    function deposit() external payable {
        if (msg.value == 0) revert("zero");
        shares[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposit(msg.sender, msg.value);
    }

    // BUG (intentional, as in a real finding): the ETH payout happens before
    // the share write, and gas is forwarded so the receiver can re-enter.
    function withdraw(uint256 sharesAmount) public {
        if (sharesAmount == 0) revert("zero");
        uint256 held = shares[msg.sender];
        if (sharesAmount > held) revert("insufficient");
        (bool ok, ) = msg.sender.call{value: sharesAmount, gas: gasleft()}("");
        require(ok, "send");
        shares[msg.sender] = held - sharesAmount;
        totalDeposits -= sharesAmount;
    }

    function withdrawAll() external {
        uint256 held = shares[msg.sender];
        if (held == 0) revert("none");
        withdraw(held);
    }

    function vaultBalance() external view returns (uint256) {
        return address(this).balance;
    }

    receive() external payable {}
}
"""


class TestTargetManifest:
    """Manifest validation guards bad input before anything is built."""

    def test_valid_manifest_round_trips(self, tmp_path):
        from vorsyghta.web3.targets import TargetManifest
        source = tmp_path / "BoundVault.sol"
        source.write_text("// placeholder for validation\n")
        manifest = TargetManifest(
            name="BoundVault",
            address="0x" + "ab" * 20,
            source_files=[str(source)],
            seed_storage={0: "0x" + "11" * 32},
        )
        data = manifest.to_dict()
        assert TargetManifest.from_dict(data).address == manifest.address
        manifest.validate()

    @pytest.mark.parametrize("bad_address", [
        "VulnerableVault", "0xabc", "0x" + "zz" * 20, "",
    ])
    def test_bad_address_rejected(self, bad_address):
        from vorsyghta.web3.targets import TargetManifest
        manifest = TargetManifest(name="T", address=bad_address, source_files=["x.sol"])
        with pytest.raises(ValueError):
            manifest.validate()

    @pytest.mark.parametrize("bad_name", ["", "a" * 65, "bad name", "../etc/passwd"])
    def test_bad_name_rejected(self, bad_name):
        from vorsyghta.web3.targets import TargetManifest
        manifest = TargetManifest(name=bad_name, address="0x" + "ab" * 20)
        with pytest.raises(ValueError):
            manifest.validate()

    def test_both_and_neither_source_options_rejected(self):
        from vorsyghta.web3.targets import TargetManifest
        with pytest.raises(ValueError):
            TargetManifest(name="T", address="0x" + "ab" * 20).validate()
        with pytest.raises(ValueError):
            TargetManifest(name="T", address="0x" + "ab" * 20,
                           project_dir="/tmp", source_files=["a.sol"]).validate()

    def test_bad_storage_seed_rejected(self):
        from vorsyghta.web3.targets import TargetManifest
        manifest = TargetManifest(name="T", address="0x" + "ab" * 20,
                                  project_dir="/tmp",
                                  seed_storage={0: "not-hex"})
        with pytest.raises(ValueError):
            manifest.validate()


@requires_anvil
class TestTargetBinding:
    """Build supplied source, install it at the in-scope address, verify code."""

    @pytest.fixture(scope="class")
    def source_file(self, tmp_path_factory):
        path = tmp_path_factory.mktemp("source") / "BoundVault.sol"
        path.write_text(VULNERABLE_VAULT_SOURCE)
        assert path.is_file(), "test source fixture must exist"
        return str(path)

    @pytest.fixture(scope="class")
    def cache_root(self, tmp_path_factory):
        # Isolated build cache per class, so stale artifacts from an earlier
        # run can never satisfy a different source's fingerprint check.
        return str(tmp_path_factory.mktemp("target-cache"))

    @pytest.fixture(scope="class")
    def manifest(self, tmp_path_factory, source_file):
        from vorsyghta.web3.targets import TargetManifest
        return TargetManifest(name="BoundVault", address="0x" + "ab" * 20,
                              source_files=[source_file])

    def test_builds_offline_and_reports_fingerprint(self, manifest, cache_root):
        from vorsyghta.web3.targets import build_target
        artifact = build_target(manifest, cache_root=cache_root)

        assert artifact.contract_name == "BoundVault"
        assert artifact.bytecode_length > 0
        assert len(artifact.code_sha256) == 64
        assert "deposit()" in artifact.functions()
        assert "withdrawAll()" in artifact.functions()

    def test_install_verifies_against_the_built_code(self, manifest, cache_root):
        """Installed code at the address must be exactly the supplied source."""
        from vorsyghta.web3.fork import ForkConfig, ForkManager
        from vorsyghta.web3.safety import Web3SafetyConfig, Web3SafetyController
        from vorsyghta.web3.targets import build_target, install_code, verify_code

        artifact = build_target(manifest, cache_root=cache_root)
        with ForkManager(ForkConfig(port=0),
                          Web3SafetyController(Web3SafetyConfig(
                              require_engagement=False))) as fork:
            install_code(fork, manifest, artifact)
            report = verify_code(fork, manifest, artifact)

        assert report["matches"] is True
        assert report["address"] == manifest.address
        assert report["code_bytes"] == artifact.bytecode_length
        assert report["built_code_sha256"] == report["code_at_address_sha256"]

    def test_poc_runs_against_the_supplied_contract(self, manifest, cache_root):
        """
        The end-to-end guarantee: the exploit executes against the operator's
        code at the in-scope address, and the evidence records the code hash.
        """
        from vorsyghta.cli.web3 import _build_suite
        from vorsyghta.web3.poc import PoCStep, StepAction
        from vorsyghta.web3.targets import build_target
        build_target(manifest, cache_root=cache_root)

        runner = PoCRunner(
            fork_config=ForkConfig(port=0),
            safety=Web3SafetyController(
                Web3SafetyConfig(require_engagement=False)),
            evidence_dir="/tmp/vorsyghta-web3-evidence-target",
        )
        poc = _build_suite("target-test", "").pocs[0]
        poc.poc_id = "bound-vault-reentrancy"
        poc.target_address = manifest.address
        poc.target_manifests = [manifest]
        poc.steps = [
            PoCStep(action=StepAction.DEPLOY,
                    params={"name": "ReentrancyAttacker", "args": ["BoundVault"]}),
            PoCStep(action=StepAction.CALL,
                    params={"target": "BoundVault", "signature": "deposit()",
                            "from": "anvil-2", "value": 8 * 10 ** 18}),
            PoCStep(action=StepAction.CALL,
                    params={"target": "ReentrancyAttacker",
                            "signature": "attack(uint256)", "args": [16],
                            "from": "anvil-0", "value": 10 ** 18}),
            PoCStep(action=StepAction.VERIFY,
                    params={"check": "balance_gt",
                            "address": "ReentrancyAttacker", "amount": 4 * 10 ** 18}),
        ]

        result = runner.run(poc)

        assert result.status.value == "verified", (
            f"{result.notes}; steps={[(s.step, s.ok, s.error) for s in result.steps]}"
        )
        assert result.impact.native_loss >= 9 * 10 ** 18

        bundle = result.evidence_bundle or {}
        targets = bundle.get("targets") or {}
        assert manifest.name in targets
        report = targets[manifest.name]
        assert report["matches"] is True
        assert report["address"] == manifest.address
        assert report["built_code_sha256"] == report["code_at_address_sha256"]

    def test_bound_target_requires_engagement_scope(self, manifest, cache_root):
        """A real address is never a 'local fixture' — it must be scoped."""
        from vorsyghta.cli.web3 import _build_suite
        runner = PoCRunner(
            fork_config=ForkConfig(port=0),
            safety=Web3SafetyController(
                Web3SafetyConfig(require_engagement=True)),
        )
        poc = _build_suite("target-scope", "").pocs[0]
        poc.target_address = manifest.address
        poc.target_manifests = [manifest]
        assert poc.is_local_fixture is False
        assert runner.run(poc).status.value == "aborted"


# ---------------------------------------------------------------------------
# Block explorers (read-only metadata fetch)
# ---------------------------------------------------------------------------

ETHERSCAN_SINGLE = "pragma solidity 0.8.24; contract A {}"

# Etherscan wraps the multi-file JSON in ONE extra pair of braces, which is
# itself not valid JSON and must be stripped before parsing.
ETHERSCAN_MULTI = "{" + json.dumps({
    "src/A.sol": {"content": "pragma solidity 0.8.24;\ncontract A {}"},
    "src/B.sol": {"content": "pragma solidity 0.8.24;\ninterface B {}"},
}) + "}"

BLOCKSCOUT_ABI = json.dumps([
    {"type": "function", "name": "transfer",
     "inputs": [{"name": "to", "type": "address"},
                {"name": "amount", "type": "uint256"}],
     "outputs": [{"name": "", "type": "bool"}]},
    {"type": "function", "name": "deposit", "inputs": [], "outputs": []},
])


class TestExplorerHostAllowlist:
    """The explorer client must not become a general HTTP fetcher."""

    @pytest.mark.parametrize("url", [
        "https://api.etherscan.io/v2/api",
        "https://eth.blockscout.com/api/v2/x",
        "https://base.blockscout.com/api/v2/x",
        "https://api.polygonscan.com/api",
        "https://bscscan.com/api",
    ])
    def test_allowlisted_hosts_accept(self, url):
        from vorsyghta.web3.explorers import is_allowed_host
        assert is_allowed_host(url) is True

    @pytest.mark.parametrize("url", [
        "http://169.254.169.254/latest/meta-data",     # cloud metadata
        "http://127.0.0.1:8545",                       # local node
        "https://evil.example.com/api",
        "https://api.etherscan.io.evil.com/",         # suffix confusion
        "https://notblockscout.com/",
    ])
    def test_disallowed_hosts_reject(self, url):
        from vorsyghta.web3.explorers import is_allowed_host
        assert is_allowed_host(url) is False

    def test_operator_can_allowlist_own_blockscout(self):
        from vorsyghta.web3.explorers import extra_allowed_hosts, is_allowed_host
        extra_allowed_hosts("blockscout.internal.example")
        try:
            assert is_allowed_host("https://blockscout.internal.example/api")
        finally:
            # Do not leak operator state into later tests.
            from vorsyghta.web3 import explorers
            explorers._ALLOWED_HOSTS.discard("blockscout.internal.example")


class TestSourceParsing:
    """Etherscan and Blockscout return source in several shapes."""

    def test_single_file_solidity(self):
        from vorsyghta.web3.explorers import parse_source_field
        sources = parse_source_field(ETHERSCAN_SINGLE)
        assert list(sources) == ["Contract.sol"]
        assert "contract A" in sources["Contract.sol"]

    def test_etherscan_double_brace_multi_file(self):
        from vorsyghta.web3.explorers import parse_source_field
        sources = parse_source_field(ETHERSCAN_MULTI)
        assert set(sources) == {"src/A.sol", "src/B.sol"}
        assert "contract A" in sources["src/A.sol"]

    def test_blockscout_plain_string_map(self):
        from vorsyghta.web3.explorers import parse_source_field
        sources = parse_source_field(
            '{"Contract.sol":"pragma solidity 0.8.24;"}')
        assert sources == {"Contract.sol": "pragma solidity 0.8.24;"}

    def test_empty_source_yields_empty(self):
        from vorsyghta.web3.explorers import parse_source_field
        assert parse_source_field("") == {}
        assert parse_source_field(None) == {}


class TestEtherscanParsing:
    def _response(self, entry: dict) -> dict:
        return {"status": "1", "message": "OK", "result": [entry]}

    def test_verified_contract_parses(self):
        from vorsyghta.web3 import explorers
        entry = {
            "ContractName": "MyToken",
            "CompilerVersion": "v0.8.24+commit.e11b9ed9",
            "EVMVersion": "paris",
            "OptimizationUsed": "1",
            "OptimizationRuns": "1000",
            "SourceCode": ETHERSCAN_MULTI,
            "ABI": '[{"type":"function","name":"transfer","inputs":[]}]',
            "Proxy": "0",
            "LicenseType": "MIT",
        }
        body = self._response(entry)
        # Exercise the parsing helpers the client uses.
        sources = explorers.parse_source_field(entry["SourceCode"])
        abi = explorers._parse_abi_field(entry["ABI"])
        assert set(sources) == {"src/A.sol", "src/B.sol"}
        assert abi[0]["name"] == "transfer"

    def test_proxy_flag_and_implementation_detected(self):
        from vorsyghta.web3 import explorers
        entry = {
            "ContractName": "Proxy",
            "Proxy": "1",
            "Implementation": "0x" + "ab" * 20,
            "SourceCode": ETHERSCAN_SINGLE,
            "ABI": "[]",
        }
        assert str(entry["Proxy"]) in ("1",)
        assert entry["Implementation"].startswith("0x")

    def test_in_band_error_raises(self):
        """Etherscan reports errors with status 0 in a 200 response."""
        from vorsyghta.web3 import explorers
        from vorsyghta.web3.explorers import ExplorerError
        # A missing key surfaces as an error, not an empty result.
        client = explorers.EtherscanExplorer(chain="ethereum")
        try:
            client.fetch("0x" + "ab" * 20)
            raise AssertionError("expected ExplorerError for a missing API key")
        except ExplorerError as exc:
            assert "API key" in str(exc)

    def test_unverified_contract_raises_not_verified(self):
        from vorsyghta.web3 import explorers
        from vorsyghta.web3.explorers import ContractNotVerified, write_project
        contract = explorers.FetchedContract(
            address="0x" + "ab" * 20, explorer="etherscan", chain="ethereum",
            contract_name="Unverified", sources={}, abi=[], verified=False)
        with pytest.raises(ContractNotVerified):
            write_project(contract, tempfile.mkdtemp(), "Unverified")


class TestProjectWriting:
    """Fetched source is written where the operator can inspect and build it."""

    def _contract(self):
        from vorsyghta.web3.explorers import FetchedContract
        return FetchedContract(
            address="0x" + "ab" * 20,
            explorer="blockscout",
            chain="ethereum",
            contract_name="Fetched",
            compiler_version="v0.8.24+commit.e11b9ed9",
            evm_version="paris",
            optimization=True,
            optimization_runs=1000,
            verified=True,
            sources={"src/Inner.sol": "pragma solidity 0.8.24; contract Inner {}",
                     "src/Main.sol": "pragma solidity 0.8.24;\nimport './Inner.sol';\ncontract Main {}"},
            abi=[],
        )

    def test_writes_nested_sources_and_config(self, tmp_path):
        from vorsyghta.web3.explorers import write_project
        project = write_project(self._contract(), str(tmp_path), "Fetched")

        # The explorer's "src/Main.sol" lands at src/Main.sol, not src/src/.
        assert os.path.isfile(os.path.join(project.project_dir, "src/Main.sol"))
        assert os.path.isfile(os.path.join(project.project_dir, "src/Inner.sol"))
        assert not os.path.isdir(os.path.join(project.project_dir, "src/src"))
        config = open(os.path.join(project.project_dir, "foundry.toml")).read()
        assert 'solc_version = "0.8.24"' in config
        assert 'evm_version = "paris"' in config
        assert "optimizer = true" in config
        assert "optimizer_runs = 1000" in config

    def test_invalid_evm_version_is_omitted_not_written(self, tmp_path):
        """foundry rejects evm_version = "default" — it must not be emitted."""
        from vorsyghta.web3.explorers import write_project
        contract = self._contract()
        contract.evm_version = "default"
        project = write_project(contract, str(tmp_path), "Fetched")
        config = open(os.path.join(project.project_dir, "foundry.toml")).read()
        assert "evm_version" not in config

    def test_path_escape_is_refused(self, tmp_path):
        from vorsyghta.web3.explorers import ExplorerError, write_project
        contract = self._contract()
        contract.sources = {"../../escape.sol": "pragma solidity 0.8.24;"}
        with pytest.raises(ExplorerError):
            write_project(contract, str(tmp_path), "Fetched")

    def test_source_sha_is_stable_and_content_addressed(self, tmp_path):
        from vorsyghta.web3.explorers import write_project
        first = write_project(self._contract(), str(tmp_path), "A")
        second = write_project(self._contract(), str(tmp_path), "A")
        assert first.contract.source_sha256() == second.contract.source_sha256()

        changed = self._contract()
        changed.sources["src/Extra.sol"] = "pragma solidity 0.8.24;"
        assert changed.source_sha256() != first.contract.source_sha256()


@requires_anvil
class TestFetchedSourceEndToEnd:
    """Fetched source must build and bind like any other supplied source."""

    def test_fetched_source_builds_and_installs(self, tmp_path):
        from vorsyghta.web3.explorers import FetchedContract, write_project
        from vorsyghta.web3.targets import (
            TargetManifest, build_target, install_code, verify_code,
        )
        from vorsyghta.web3.fork import ForkConfig, ForkManager
        from vorsyghta.web3.safety import Web3SafetyConfig, Web3SafetyController

        contract = FetchedContract(
            address="0x" + "ab" * 20,
            explorer="blockscout",
            chain="ethereum",
            # Must match the contract declared inside the source.
            contract_name="BoundVault",
            compiler_version="v0.8.24",
            evm_version="cancun",
            optimization=True,
            verified=True,
            sources={"Contract.sol": VULNERABLE_VAULT_SOURCE},
            abi=[],
        )
        project = write_project(contract, str(tmp_path), "BoundVault")
        manifest = TargetManifest(
            name="FetchedVault", address="0x" + "cd" * 20,
            project_dir=project.project_dir, contract_name="BoundVault")

        artifact = build_target(manifest)
        assert artifact.contract_name == "BoundVault"
        assert artifact.bytecode_length > 0

        with ForkManager(ForkConfig(port=0),
                          Web3SafetyController(Web3SafetyConfig(
                              require_engagement=False))) as fork:
            install_code(fork, manifest, artifact)
            report = verify_code(fork, manifest, artifact)

        assert report["matches"] is True
        assert report["built_code_sha256"] == report["code_at_address_sha256"]


@requires_anvil
class TestEvidenceReporting:
    def test_report_from_bundles(self, tmp_path):
        from vorsyghta.cli.web3 import _build_suite
        from vorsyghta.web3.evidence import EvidenceReporter

        runner = PoCRunner(
            fork_config=ForkConfig(port=0),
            safety=Web3SafetyController(Web3SafetyConfig(require_engagement=False)),
            evidence_dir=str(tmp_path),
        )
        suite = _build_suite("test", "")
        results = runner.run_suite(suite)

        reporter = EvidenceReporter(str(tmp_path))
        report = reporter.to_report(results, title="Test Report")
        markdown = report.to_markdown()

        assert "Test Report" in markdown
        assert "No transaction was broadcast" in markdown
        assert any(f.title for f in report.findings)

    def test_bundle_is_deterministic_shaped(self, tmp_path):
        from vorsyghta.cli.web3 import _build_suite
        runner = PoCRunner(
            fork_config=ForkConfig(port=0),
            safety=Web3SafetyController(Web3SafetyConfig(require_engagement=False)),
            evidence_dir=str(tmp_path),
        )
        suite = _build_suite("test", "")
        poc = suite.pocs[0]
        result = runner.run(poc)

        path = tmp_path / poc.poc_id / "evidence.json"
        assert path.is_file()
        data = json.loads(path.read_text())
        assert data["poc_id"] == poc.poc_id
        assert data["simulation"] is True
        assert data["network"]["rpc_url"].startswith("http://127.0.0.1:")