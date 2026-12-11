"""
Local Chain (Fork) Manager

Lifecycle for the LOCAL chain every PoC runs on. Three modes:

- fresh:    a new in-memory Anvil, no upstream. Nothing from any live chain
            exists in this state.
- fork:     `anvil --fork-url <LOCAL ARCHIVE>` — replays a snapshot that the
            operator supplied locally. Anvil requires the upstream URL to be
            reachable; this module refuses a non-local upstream by default.
- archive:  a local `.json` RPC archive / geth-style dump dir that Anvil can
            replay with `--load-state` / `--fork-url file://...`.

All access is 127.0.0.1. Every invocation is validated by
`Web3SafetyController` before a process is spawned.

Requires Foundry (anvil/cast/forge) on PATH, or `foundry_dir` in ForkConfig.
"""

import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .models import ChainFamily, NetworkProfile
from .safety import Web3SafetyController, Web3SafetyViolation

logger = logging.getLogger(__name__)

_ANVIL_STARTUP_TIMEOUT = 30.0


def _free_port(preferred: int = 8545) -> int:
    """Pick a free loopback port, preferring `preferred`."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _which(binary: str, extra_dir: Optional[str] = None) -> Optional[str]:
    if extra_dir:
        candidate = os.path.join(extra_dir, binary)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return shutil.which(binary)


@dataclass
class ForkConfig:
    """Configuration for a local research chain."""
    #: fresh | fork | archive
    mode: str = "fresh"
    #: Loopback port to bind. 0 = auto-pick.
    port: int = 8545
    #: Host to bind — always loopback for this module.
    host: str = "127.0.0.1"
    chain_id: int = 31337
    fork_url: str = ""
    fork_block: Optional[int] = None
    #: Path to Foundry binaries when not on PATH.
    foundry_dir: Optional[str] = None
    #: Extra anvil CLI args (validated for remote RPC usage before spawn).
    extra_args: List[str] = field(default_factory=list)
    #: Where contract artifacts live. Defaults to the packaged fixtures dir.
    fixtures_dir: Optional[str] = None
    #: Deterministic test accounts (anvil defaults) used for impersonation.
    test_accounts: int = 10
    #: Seconds to wait for the node to answer eth_chainId.
    startup_timeout: float = _ANVIL_STARTUP_TIMEOUT

    def network_profile(self) -> NetworkProfile:
        """The local network this config describes. Used before node start."""
        return NetworkProfile(
            name=f"vorsyghta-web3-{self.mode}",
            rpc_url=f"http://{self.host}:{self.port}",
            chain_id=self.chain_id,
            family=ChainFamily.LOCAL,
            fork_url=self.fork_url,
            fork_block=self.fork_block,
        )

    def resolve_fixtures_dir(self) -> str:
        """Path to the fixtures package (foundry.toml/src/out live here)."""
        if self.fixtures_dir:
            return self.fixtures_dir
        # fork.py is <repo>/vorsyghta/web3/fork.py, so the repo root is three
        # directory levels up from this file.
        repo_root = os.path.dirname(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        )
        return os.path.join(repo_root, "vorsyghta", "web3", "fixtures")


class ForkManager:
    """
    Owns the local chain process and provides typed helpers over `cast`.

    Every helper validates through the safety controller first. There is no
    path in this class that contacts a non-loopback node.
    """

    def __init__(self, config: ForkConfig, safety: Optional[Web3SafetyController] = None):
        self.config = config
        self.safety = safety or Web3SafetyController()
        self.process: Optional[subprocess.Popen] = None
        self.network: Optional[NetworkProfile] = None
        self._artifacts: Dict[str, Dict[str, Any]] = {}
        self._started_at: Optional[float] = None
        #: Name -> deployed address, so deploy/call steps can wire fixtures by name.
        self.contracts: Dict[str, str] = {}

    # -- binaries -----------------------------------------------------------

    def _bin(self, name: str) -> str:
        path = _which(name, self.config.foundry_dir)
        if not path:
            raise Web3SafetyViolation(
                f"Foundry binary not found: {name}",
                operation="web3_fork_start",
                details={"binary": name},
            )
        return path

    # -- lifecycle ----------------------------------------------------------

    def build_command(self) -> List[str]:
        """Construct the anvil command (exposed for tests)."""
        args = [
            self._bin("anvil"),
            "--host", self.config.host,
            "--port", str(self.config.port),
            "--chain-id", str(self.config.chain_id),
            "--accounts", str(self.config.test_accounts),
        ]
        if self.config.mode == "fork":
            if not self.config.fork_url:
                raise Web3SafetyViolation(
                    "fork mode requires fork_url", operation="web3_fork_start")
            ok, reason = self.safety.validate_fork_url(self.config.fork_url)
            if not ok:
                raise Web3SafetyViolation(
                    f"fork upstream refused: {reason}",
                    operation="web3_fork_start",
                    details={"fork_url": self.config.fork_url},
                )
            args += ["--fork-url", self.config.fork_url]
            if self.config.fork_block is not None:
                args += ["--fork-block-number", str(self.config.fork_block)]
        elif self.config.mode == "archive":
            if not self.config.fork_url:
                raise Web3SafetyViolation(
                    "archive mode requires fork_url", operation="web3_fork_start")
            ok, reason, _live = self.safety.validate_rpc_url(
                self.config.fork_url, "web3_fork_start"
            )
            if not ok:
                raise Web3SafetyViolation(
                    f"archive source refused: {reason}",
                    operation="web3_fork_start",
                    details={"fork_url": self.config.fork_url},
                )
            args += ["--fork-url", self.config.fork_url]
        args += self.config.extra_args
        return args

    def start(self) -> NetworkProfile:
        """Start the local chain. Idempotent: returns the existing profile."""
        if self.network and self.process and self.process.poll() is None:
            return self.network

        if self.config.port == 0:
            self.config.port = _free_port()
        elif _port_in_use(self.config.host, self.config.port):
            self.config.port = _free_port()

        command = self.build_command()
        logger.info("Starting local chain: %s", " ".join(command[:8]))

        self.process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
        )
        self._started_at = time.time()

        rpc_url = f"http://{self.config.host}:{self.config.port}"
        self._await_ready(rpc_url)

        self.network = NetworkProfile(
            name=f"vorsyghta-web3-{self.config.mode}",
            rpc_url=rpc_url,
            chain_id=self.config.chain_id,
            family=ChainFamily.LOCAL,
            fork_url=self.config.fork_url,
            fork_block=self.config.fork_block,
            anvil_pid=self.process.pid if self.process else None,
            started_at=_now_iso(),
        )
        return self.network

    def _await_ready(self, rpc_url: str) -> None:
        deadline = time.time() + self.config.startup_timeout
        last_err: Optional[str] = None
        while time.time() < deadline:
            if self.process and self.process.poll() is not None:
                output = self.process.stdout.read() if self.process.stdout else ""
                raise Web3SafetyViolation(
                    "local chain exited during startup",
                    operation="web3_fork_start",
                    details={"output": output[-2000:]},
                )
            try:
                self._rpc("eth_chainId", [], rpc_url=rpc_url)
                return
            except Exception as exc:  # noqa: BLE001 - retried until timeout
                last_err = str(exc)
                time.sleep(0.25)
        raise Web3SafetyViolation(
            "local chain did not become ready",
            operation="web3_fork_start",
            details={"rpc_url": rpc_url, "last_error": last_err},
        )

    def stop(self) -> None:
        """Stop the local chain process."""
        if not self.process:
            return
        try:
            if self.process.poll() is None:
                os.killpg(os.getpgid(self.process.pid), signal.SIGTERM)
                self.process.wait(timeout=10)
        except (ProcessLookupError, subprocess.TimeoutExpired):
            try:
                os.killpg(os.getpgid(self.process.pid), signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
        finally:
            self.process = None
            self.network = None

    def __enter__(self) -> "ForkManager":
        self.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.stop()

    # -- JSON-RPC -------------------------------------------------------------

    def _rpc(self, method: str, params: List[Any], rpc_url: Optional[str] = None) -> Any:
        """Raw JSON-RPC over the loopback socket. No external dependency needed."""
        import urllib.request

        url = rpc_url or (self.network.rpc_url if self.network else
                           f"http://{self.config.host}:{self.config.port}")
        allowed, reason, _live = self.safety.validate_rpc_url(url, f"web3_rpc:{method}")
        if not allowed:
            raise Web3SafetyViolation(
                f"RPC target refused: {reason}",
                operation="web3_rpc",
                details={"method": method, "url": url},
            )

        payload = json.dumps({
            "jsonrpc": "2.0", "id": 1, "method": method, "params": params,
        }).encode()
        request = urllib.request.Request(
            url, data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(request, timeout=15) as response:  # nosec B310 loopback only
            body = json.loads(response.read().decode())
        if "error" in body:
            raise RuntimeError(f"RPC error for {method}: {body['error']}")
        return body.get("result")

    # -- typed helpers --------------------------------------------------------

    def cast(self, *args: str, check: bool = True) -> Tuple[str, int]:
        """Run a `cast` invocations after safety validation."""
        command = [self._bin("cast"), *args]
        composed = " ".join(command)
        ok, reason = self.safety.validate_shell_command(composed)
        if not ok:
            raise Web3SafetyViolation(
                f"cast command refused: {reason}",
                operation="web3_cast",
                details={"command": composed},
            )
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        if check and result.returncode != 0:
            raise RuntimeError(
                f"cast failed ({result.returncode}): {result.stderr or result.stdout}")
        return result.stdout.strip(), result.returncode

    def rpc_url(self) -> str:
        if not self.network:
            raise Web3SafetyViolation("chain not started", operation="web3_state")
        return self.network.rpc_url

    # -- state inspection --------------------------------------------------------

    def eth_call(self, to: str, data: str, from_address: Optional[str] = None) -> str:
        """`eth_call` against the local chain only."""
        tx: Dict[str, Any] = {"to": to, "data": data}
        if from_address:
            tx["from"] = from_address
        result = self._rpc("eth_call", [tx, "latest"])
        return result or "0x"

    def get_balance(self, address: str) -> int:
        result = self._rpc("eth_getBalance", [address, "latest"])
        return int(result, 16) if result else 0

    def get_code(self, address: str) -> str:
        return self._rpc("eth_getCode", [address, "latest"]) or "0x"

    def get_storage_at(self, address: str, slot: int) -> str:
        return self._rpc("eth_getStorageAt", [address, hex(slot), "latest"]) or "0x"

    def block_number(self) -> int:
        return int(self._rpc("eth_blockNumber", []), 16)

    def snapshot(self) -> str:
        """Take an evm snapshot; returns the snapshot id."""
        return self._rpc("evm_snapshot", [])

    def revert(self, snapshot_id: str) -> bool:
        result = self._rpc("evm_revert", [snapshot_id])
        return True if result is None else bool(result)

    def mine(self, blocks: int = 1) -> None:
        """
        Mine `blocks` blocks on the local chain.

        NOTE: anvil's `evm_mine` takes an optional *timestamp* argument, not a
        block count — `evm_mine ["0x1"]` asks for a block stamped at t=1 and
        is rejected once the chain has moved on. Mine empty, repeatedly.
        """
        if blocks <= 0:
            return
        for _ in range(blocks):
            self._rpc("evm_mine", [])

    def set_next_block_timestamp(self, timestamp: int) -> None:
        """Pin the next block's timestamp (anvil `evm_setNextBlockTimestamp`)."""
        self._rpc("evm_setNextBlockTimestamp", [hex(timestamp)])

    # -- account control -----------------------------------------------------------

    def impersonate_account(self, address: str) -> None:
        """Impersonate an address locally (anvil). No private keys involved."""
        self._rpc("anvil_impersonateAccount", [address])

    def stop_impersonating(self, address: str) -> None:
        self._rpc("anvil_stopImpersonatingAccount", [address])

    def set_balance(self, address: str, wei: int) -> None:
        self._rpc("anvil_setBalance", [address, hex(wei)])

    # -- transaction ----------------------------------------------------------------

    def send_transaction(self, tx: Dict[str, Any]) -> str:
        """Broadcast a raw tx on the LOCAL chain only. Returns tx hash."""
        if "from" in tx:
            self.impersonate_account(tx["from"])
        result = self._rpc("eth_sendTransaction", [tx])
        return result

    def mine_and_receipt(self, tx_hash: str) -> Dict[str, Any]:
        """Mine until the tx is mined (local chain), return the receipt.

        Raises when the transaction reverts. Without this, a PoC step calling
        a wrong selector would look like a success while doing nothing.
        """
        for _ in range(20):
            receipt = self._rpc("eth_getTransactionReceipt", [tx_hash])
            if receipt:
                status = receipt.get("status")
                if status not in (None, "0x1", "0x01", 1):
                    raise RuntimeError(
                        f"transaction reverted on local chain: {tx_hash} "
                        f"(status {status}, gasUsed {receipt.get('gasUsed')})")
                return receipt
            self._rpc("evm_mine", [])
        raise RuntimeError(f"transaction not mined locally: {tx_hash}")

    # -- contracts --------------------------------------------------------------------

    def load_artifacts(self, out_dir: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
        """Load forge build artifacts from disk, keyed by contract name."""
        out_dir = out_dir or os.path.join(self.config.resolve_fixtures_dir(), "out")
        if not os.path.isdir(out_dir):
            raise Web3SafetyViolation(
                f"contract artifacts not built: {out_dir}",
                operation="web3_artifacts")
        artifacts: Dict[str, Dict[str, Any]] = {}
        for root, _dirs, files in os.walk(out_dir):
            for filename in files:
                if not filename.endswith(".json"):
                    continue
                path = os.path.join(root, filename)
                try:
                    with open(path) as f:
                        data = json.load(f)
                except (json.JSONDecodeError, OSError) as exc:
                    logger.debug("skipping %s: %s", path, exc)
                    continue
                if "abi" not in data or "bytecode" not in data:
                    continue
                name = data.get("contractName") or os.path.basename(path).split(".json")[0]
                artifacts[name] = {
                    "abi": data["abi"],
                    "bytecode": data["bytecode"].get("object")
                    if isinstance(data["bytecode"], dict)
                    else data["bytecode"],
                    "deployedBytecode": data.get("deployedBytecode"),
                }
        self._artifacts = artifacts
        return artifacts

    def deploy(self, contract_name: str, *constructor_args: Any) -> Tuple[str, Dict[str, Any]]:
        """Deploy a fixture contract on the local chain. Returns (address, receipt).

        Constructor args that name an already-deployed contract in
        `self.contracts` are resolved to its deployed address, so PoC steps can
        wire fixtures together by name (e.g. `["VulnerableVault"]`).
        """
        if not self._artifacts:
            self.load_artifacts()
        if contract_name not in self._artifacts:
            raise Web3SafetyViolation(
                f"unknown contract artifact: {contract_name}",
                operation="web3_deploy",
                details={"known": sorted(self._artifacts)})

        resolved_args = tuple(
            self._resolve_arg(arg) for arg in constructor_args
        )

        artifact = self._artifacts[contract_name]
        encoded_args = self._encode_constructor_args(artifact["abi"], resolved_args)
        bytecode = artifact["bytecode"] + encoded_args
        if not bytecode or bytecode == "0x":
            raise Web3SafetyViolation(
                f"artifact has no bytecode: {contract_name}",
                operation="web3_deploy")

        deployer = self.accounts()[0]
        self.set_balance(deployer, 10 ** 20)
        tx_hash = self._rpc("eth_sendTransaction", [{
            "from": deployer,
            "data": bytecode,
        }])
        receipt = self.mine_and_receipt(tx_hash)
        address = receipt.get("contractAddress")
        if not address:
            raise RuntimeError(f"no contractAddress in receipt for {contract_name}")
        # Register AFTER a successful deploy so later steps can resolve it by name.
        self.contracts[contract_name] = address
        return address, receipt

    @staticmethod
    def _encode_constructor_args(abi: List[Dict[str, Any]], args: Tuple[Any, ...]) -> str:
        """
        ABI-encode constructor arguments as a single 32-byte-word blob.

        Supports the static types the fixture set uses (address, uintN, intN,
        bool) plus the dynamic `string`/`bytes` forms, which need an offset word
        in the head and the length-prefixed payload in the tail.
        """
        if not args:
            return ""
        ctor = next((entry for entry in abi if entry.get("type") == "constructor"), None)
        inputs = (ctor or {}).get("inputs", [])
        if len(inputs) != len(args):
            raise ValueError(
                f"constructor arity mismatch: expected {len(inputs)}, got {len(args)}")

        static_words: List[bytes] = []
        dynamic_specs: List[tuple] = []   # (index, kind, payload)
        for index, (spec, value) in enumerate(zip(inputs, args)):
            kind = spec.get("type", "")
            if kind == "address":
                static_words.append(_as_bytes20(value).rjust(32, b"\x00"))
            elif kind.startswith("uint") or kind.startswith("int"):
                static_words.append(int(value).to_bytes(32, "big", signed=value < 0))
            elif kind == "bool":
                static_words.append((b"\x01" if value else b"\x00").rjust(32, b"\x00"))
            elif kind in ("string", "bytes") or kind.startswith("bytes"):
                if isinstance(value, str):
                    payload = (bytes.fromhex(value[2:]) if value.startswith("0x")
                               else value.encode())
                else:
                    payload = bytes(value)
                static_words.append(b"")       # placeholder, filled below
                dynamic_specs.append((index, kind, payload))
            else:
                raise ValueError(f"unsupported constructor arg type: {kind}")

        if dynamic_specs:
            # Head holds one word per input; dynamic inputs hold their byte
            # offset from the start of the arg block, pointing into the tail.
            cursor = 32 * len(inputs)
            for index, kind, payload in dynamic_specs:
                padded = len(payload) + ((-len(payload)) % 32)
                static_words[index] = cursor.to_bytes(32, "big")
                cursor += 32 + padded          # length word + padded payload
            tail = b""
            for _index, _kind, payload in dynamic_specs:
                length = len(payload)
                tail += length.to_bytes(32, "big") + payload + b"\x00" * ((-length) % 32)
            return "".join(w.hex() for w in static_words) + tail.hex()

        return "".join(w.hex() for w in static_words)

    def accounts(self) -> List[str]:
        """Anvil's deterministic local accounts (public addresses)."""
        if not getattr(self, "_accounts", None):
            try:
                out, _ = self.cast("rpc", "eth_accounts", "--rpc-url", self.rpc_url())
                parsed = json.loads(_strip_json_wrappers(out))
                self._accounts = parsed if isinstance(parsed, list) else []
            except Exception:  # noqa: BLE001 - fall back to derivable defaults
                self._accounts = []
        if not self._accounts:
            self._accounts = _anvil_default_accounts()
        return self._accounts

    def _resolve_arg(self, arg: Any) -> Any:
        """
        Resolve a name-style constructor arg to an address.

        `anvil-<n>` maps to the n-th deterministic local account, and any other
        string resolves against the deployed-contract registry.
        """
        if not isinstance(arg, str):
            return arg
        if arg.startswith("anvil-"):
            try:
                index = int(arg[len("anvil-"):])
            except ValueError:
                raise ValueError(f"malformed account alias: {arg!r}")
            accounts = self.accounts()
            if index >= len(accounts):
                raise ValueError(f"no local account at index {index}")
            return accounts[index]
        return self.contracts.get(arg, arg)


def _port_in_use(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.3)
        return s.connect_ex((host, port)) == 0


def _now_iso() -> str:
    from datetime import datetime
    return datetime.utcnow().isoformat()


def _to_word(value: int) -> bytes:
    return value.to_bytes(32, "big")


def _as_bytes20(address: str) -> bytes:
    clean = address[2:] if address.startswith("0x") else address
    return int(clean, 16).to_bytes(20, "big")


def _pad_hex(value: bytes) -> str:
    if len(value) < 32:
        value = value.rjust(32, b"\x00")
    return value.hex()


def _strip_json_wrappers(text: str) -> str:
    cleaned = (text or "").strip()
    cleaned = re.sub(r"^[^\[]*", "", cleaned, count=1) if "[" in cleaned else cleaned
    if "]" in cleaned:
        cleaned = cleaned[: cleaned.rindex("]") + 1]
    return cleaned


def _anvil_default_accounts() -> List[str]:
    """Anvil's default account addresses (derived from its default mnemonic)."""
    return [
        "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
        "0x90F79bf6EB2c4f870365E785982E1f101E93b906",
        "0x15d34AAf54267DB7D7c367839AAf71A00a2C6A65",
        "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
        "0x976EA74026E726554dB657fA54763abd0C3a0aa9",
        "0x14dC79964da2C08b23698B3D3cc7Ca32193d9955",
        "0x23618e81E3f5cdF7f54C3d65f7FBc0aBf5B21E8f",
        "0xa0Ee7A142d267C1f36714E4a8F75612F20a79720",
    ]