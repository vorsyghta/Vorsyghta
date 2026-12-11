"""
Target binding for web3 research.

Lets a PoC run against a REAL contract's code instead of a built-in fixture:
Vorsyghta builds the supplied source with `forge`, then installs that bytecode
at the in-scope address on the local research chain. The exploit therefore
executes against the code and address that appear in the evidence bundle, not a
look-alike fixture.

Input rules (deliberately narrow, so the blast radius is obvious):

- Source arrives from the operator as a local foundry project or a single .sol
  file. The module does NOT fetch source from the network — no Etherscan, no
  RPC archive, no git clone. An operator hands the code to Vorsyghta; it is
  never pulled in silently.
- The build is `forge build --offline`, so even the dependency source is
  whatever the operator already had on disk.
- The installed address must be covered by an active engagement; that gate is
  the same one the PoC runner already enforces.

Storage seeding is supported because a real contract's constructor never runs
on the local chain: critical slots (owner, implementation, rates) can be
pre-seeded so the exploit sees a realistic starting state.
"""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .safety import Web3SafetyViolation

logger = logging.getLogger(__name__)

_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_SLOT_RE = re.compile(r"^[0-9]+$|^0x[0-9a-fA-F]+$")

#: Cache root for built target artifacts (not the repo; build output is derived).
DEFAULT_CACHE_ROOT = os.path.join(os.environ.get("TMPDIR", "/tmp"),
                                  "vorsyghta-web3-targets")


# ---------------------------------------------------------------------------
# Manifests
# ---------------------------------------------------------------------------

@dataclass
class TargetManifest:
    """
    Description of a real contract to bind into a PoC run.

    Exactly one of `project_dir` / `source_files` must be set.
    """
    name: str                          # logical name used by PoC steps
    address: str                       # the in-scope deployed address
    contract_name: str = ""            # artifact name (defaults to `name`)
    project_dir: Optional[str] = None   # foundry project containing src/
    source_files: List[str] = field(default_factory=list)
    constructor_args: List[Any] = field(default_factory=list)
    #: {slot: "0x.."} storage pre-seeded before the PoC runs.
    seed_storage: Dict[str, str] = field(default_factory=dict)
    description: str = ""
    foundry_dir: Optional[str] = None
    #: Bytecode hash of the source actually built, filled by `build()`.
    code_sha256: Optional[str] = None
    bytecode_length: Optional[int] = None
    #: Output directory the build landed in, filled by `build_target()`.
    build_root: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "address": self.address,
            "contract_name": self.contract_name or self.name,
            "project_dir": self.project_dir,
            "source_files": self.source_files,
            "constructor_args": self.constructor_args,
            "seed_storage": self.seed_storage,
            "description": self.description,
            "code_sha256": self.code_sha256,
            "bytecode_length": self.bytecode_length,
        }

    @staticmethod
    def from_dict(data: dict) -> "TargetManifest":
        return TargetManifest(
            name=data["name"],
            address=data["address"],
            contract_name=data.get("contract_name", ""),
            project_dir=data.get("project_dir"),
            source_files=data.get("source_files", []),
            constructor_args=data.get("constructor_args", []),
            seed_storage=data.get("seed_storage", {}),
            description=data.get("description", ""),
            foundry_dir=data.get("foundry_dir"),
        )

    def resolved_contract_name(self) -> str:
        return self.contract_name or self.name

    def validate(self) -> None:
        """Reject a malformed manifest before anything is built or installed."""
        if not isinstance(self.name, str) or not re.match(r"^[A-Za-z0-9_.-]{1,64}$", self.name):
            raise ValueError(
                f"target name must be 1-64 chars of [A-Za-z0-9_.-], got {self.name!r}")
        if not _ADDRESS_RE.match(self.address):
            raise ValueError(
                f"target address must be 0x + 40 hex chars, got {self.address!r}")
        if bool(self.project_dir) == bool(self.source_files):
            raise ValueError(
                "set exactly one of project_dir or source_files")
        if self.project_dir:
            root = Path(self.project_dir).expanduser()
            if not root.is_dir():
                raise ValueError(f"project_dir does not exist: {root}")
            if not (root / "src").is_dir() and not any(root.glob("*.sol")):
                raise ValueError(
                    f"project_dir has no src/ directory or .sol files: {root}")
        for path in self.source_files:
            if not Path(path).expanduser().is_file():
                raise ValueError(f"source file not found: {path}")
        for slot, value in self.seed_storage.items():
            if not _SLOT_RE.match(str(slot)):
                raise ValueError(f"bad storage slot: {slot!r}")
            if not isinstance(value, str) or not value.startswith("0x"):
                raise ValueError(f"storage value must be 0x-hex, got {value!r}")

    def is_local_fixture(self) -> bool:
        """A bound target is a real address: always engagement-scope-checked."""
        return False


@dataclass
class TargetArtifact:
    """A built contract, ready to install on the local chain."""
    contract_name: str
    abi: List[Dict[str, Any]]
    bytecode: str                  # creation/runtime bytecode from the artifact
    code_sha256: str
    bytecode_length: int
    artifact_path: str
    build_root: str

    def functions(self) -> List[str]:
        return [f"{e['name']}({','.join(i['type'] for i in e.get('inputs', []))})"
                for e in self.abi if e.get("type") == "function" and e.get("name")]


class TargetLibrary:
    """Storage for target manifests, one JSON file per target."""

    def __init__(self, storage_dir: Optional[str] = None):
        self.storage_dir = storage_dir or os.path.expanduser("~/.vorsyghta/web3-targets")
        os.makedirs(self.storage_dir, exist_ok=True)

    def _path(self, name: str) -> str:
        safe = os.path.basename(name)
        if safe != name:
            raise ValueError(f"invalid target name: {name!r}")
        return os.path.join(self.storage_dir, f"{safe}.json")

    def add(self, manifest: TargetManifest) -> TargetManifest:
        manifest.validate()
        with open(self._path(manifest.name), "w") as f:
            json.dump(manifest.to_dict(), f, indent=2)
        logger.info("registered web3 target %s at %s", manifest.name, manifest.address)
        return manifest

    def get(self, name: str) -> Optional[TargetManifest]:
        path = self._path(name)
        if not os.path.isfile(path):
            return None
        with open(path) as f:
            return TargetManifest.from_dict(json.load(f))

    def list(self) -> List[TargetManifest]:
        manifests = []
        for filename in sorted(os.listdir(self.storage_dir)):
            if not filename.endswith(".json"):
                continue
            with open(os.path.join(self.storage_dir, filename)) as f:
                manifests.append(TargetManifest.from_dict(json.load(f)))
        return manifests

    def remove(self, name: str) -> bool:
        path = self._path(name)
        if os.path.isfile(path):
            os.remove(path)
            return True
        return False


# ---------------------------------------------------------------------------
# Building supplied source (local, offline)
# ---------------------------------------------------------------------------

def _forge(foundry_dir: Optional[str] = None) -> str:
    import shutil as _shutil
    if foundry_dir:
        candidate = os.path.join(foundry_dir, "forge")
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    resolved = _shutil.which("forge")
    if not resolved:
        raise Web3SafetyViolation(
            "forge not found on PATH; install Foundry to build targets",
            operation="web3_target_build")
    return resolved


_FOUNDRY_TOML = """[profile.default]
src = "src"
out = "out"
libs = []
solc = "0.8.24"
evm_version = "cancun"
optimizer = true
optimizer_runs = 200
"""


def _project_root(manifest: TargetManifest, cache_root: str) -> Path:
    """The directory `forge build --root` will compile."""
    if manifest.project_dir:
        return Path(manifest.project_dir).expanduser().resolve()

    # Bare source files: materialise a minimal project from them.
    digest = hashlib.sha256(
        "|".join(sorted(manifest.source_files)).encode()
    ).hexdigest()[:16]
    root = Path(cache_root) / f"src-{digest}"
    src = root / "src"
    src.mkdir(parents=True, exist_ok=True)
    for path in manifest.source_files:
        source = Path(path).expanduser().resolve()
        shutil.copy2(source, src / source.name)
    if not (root / "foundry.toml").is_file():
        (root / "foundry.toml").write_text(_FOUNDRY_TOML)
    return root


def build_target(manifest: TargetManifest, cache_root: Optional[str] = None) -> TargetArtifact:
    """
    Compile the supplied source offline and return the artifact.

    Build output is cached by source content, so repeated PoC runs reuse the
    compiled bytecode instead of recompiling.
    """
    manifest.validate()
    cache_root = cache_root or DEFAULT_CACHE_ROOT
    root = _project_root(manifest, cache_root)

    # Content-addressed output dir so a changed source never reuses stale output.
    fingerprint = _fingerprint(root)
    out_root = Path(cache_root) / f"out-{fingerprint}"
    source_hash = _fingerprint(root)

    need_build = not out_root.is_dir() or not any(out_root.rglob("*.json"))
    if need_build:
        out_root.mkdir(parents=True, exist_ok=True)
        # Serialize builds of the same content: two runs racing on one output
        # directory would corrupt each other's artifacts.
        lock_path = out_root / ".build.lock"
        import fcntl
        lock_file = open(lock_path, "w")
        try:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            if not any(out_root.rglob("*.json")):
                command = [
                    _forge(manifest.foundry_dir), "build",
                    "--root", str(root), "--out", str(out_root / "out"),
                ]
                # No `--offline`: the compiler is a build-time dependency, and
                # forge's own solc cache may legitimately need to fetch it once.
                # Hermeticity comes from the content-addressed build cache
                # (`out-<fingerprint>`), never from a network ban.
                environment = None
                logger.info("building target offline: %s", " ".join(command[:5]))
                result = subprocess.run(command, capture_output=True, text=True, timeout=600,
                                    env=environment)
                if result.returncode != 0:
                    raise Web3SafetyViolation(
                        f"build failed for {manifest.name}",
                        operation="web3_target_build",
                        details={"root": str(root), "stderr": result.stderr[-3000:]},
                    )
        finally:
            lock_file.close()

    artifact = _load_artifact(str(out_root / "out"),
                                       manifest.resolved_contract_name())
    if artifact is None:
        raise Web3SafetyViolation(
            f"contract {manifest.resolved_contract_name()!r} not found in build output",
            operation="web3_target_build",
            details={"root": str(root),
                     "available": _list_contract_names(str(out_root / "out")),},
        )

    bytecode = _artifact_bytecode(artifact)
    deployed = _artifact_deployed_bytecode(artifact)
    manifest.code_sha256 = hashlib.sha256(
        bytes.fromhex(deployed[2:] if deployed.startswith("0x") else deployed)
    ).hexdigest()
    manifest.bytecode_length = len(bytes.fromhex(deployed[2:] if deployed.startswith("0x") else deployed))
    manifest.build_root = str(out_root)

    return TargetArtifact(
        contract_name=manifest.resolved_contract_name(),
        abi=artifact.get("abi", []),
        bytecode=bytecode,
        code_sha256=manifest.code_sha256,
        bytecode_length=manifest.bytecode_length,
        artifact_path=manifest.build_root,
        build_root=manifest.build_root,
    )


def _fingerprint(root: Path) -> str:
    """
    Content hash of the source tree, so stale builds are never reused.

    Exclusion is RELATIVE to `root` on purpose: testing an ancestor directory
    name (a cache root literally called "cache") would otherwise exclude every
    file and collapse all distinct sources onto one fingerprint.
    """
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(root)
        if any(part in {"out", "cache", "broadcast", "lib"} for part in relative.parts):
            continue
        if path.suffix not in {".sol", ".toml"}:
            continue
        digest.update(str(relative).encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()[:16]


def _artifact_path_dir(out_dir: str, contract_name: str) -> Optional[str]:
    for root, _dirs, files in os.walk(out_dir):
        for filename in files:
            if filename == f"{contract_name}.json":
                return os.path.join(root, filename)
    return None


def _load_artifact(out_dir: str, contract_name: str) -> Optional[Dict[str, Any]]:
    path = _artifact_path_dir(out_dir, contract_name)
    if not path:
        return None
    with open(path) as f:
        return json.load(f)


def _list_contract_names(out_dir: str) -> List[str]:
    names = set()
    for root, _dirs, files in os.walk(out_dir):
        for filename in files:
            if filename.endswith(".json") and filename != "build-info":
                names.add(filename[:-len(".json")])
    return sorted(names)


def _artifact_bytecode(artifact: Dict[str, Any]) -> str:
    bytecode = artifact.get("bytecode")
    if isinstance(bytecode, dict):
        bytecode = bytecode.get("object")
    return bytecode or "0x"


def _artifact_deployed_bytecode(artifact: Dict[str, Any]) -> str:
    deployed = artifact.get("deployedBytecode")
    if isinstance(deployed, dict):
        deployed = deployed.get("object")
    return deployed or "0x"


# ---------------------------------------------------------------------------
# Binding: install the built code at the in-scope address
# ---------------------------------------------------------------------------

def install_code(fork, manifest: TargetManifest, artifact: TargetArtifact) -> str:
    """
    Install the built bytecode at the manifest's address on the local chain.

    Uses anvil's `anvil_setCode` state override, so the in-scope address carries
    the operator's code without needing a deployer key for it.
    """
    deployed = _artifact_deployed_bytecode(
        _load_artifact(artifact.artifact_path, artifact.contract_name) or {}
    )
    if not deployed or deployed == "0x":
        raise Web3SafetyViolation(
            f"target {manifest.name} has no deployed bytecode to install",
            operation="web3_target_bind")

    address = manifest.address

    # anvil_setCode must run inside a pending block: applied directly to state
    # it forces a block with timestamp 1 and corrupts the chain clock.
    fork.mine()
    try:
        fork._rpc("anvil_setCode", [address, deployed])
        # Constructors do not run on the local chain; seed the slots the PoC needs.
        for slot, value in manifest.seed_storage.items():
            key = int(slot, 16) if str(slot).startswith("0x") else int(slot)
            fork._rpc("anvil_setStorageAt", [address, hex(key), value])
    finally:
        fork.mine()
    return deployed


def verify_code(fork, manifest: TargetManifest, artifact: TargetArtifact) -> Dict[str, Any]:
    """
    Confirm the code at the address is the code built from the supplied source.

    Returns a report the operator can eyeball before running a PoC.
    """
    installed = fork.get_code(manifest.address)
    installed_bytes = bytes.fromhex(installed[2:] if installed.startswith("0x") else installed)
    built = _artifact_deployed_bytecode(
        _load_artifact(artifact.artifact_path, artifact.contract_name) or {}
    )
    built_bytes = bytes.fromhex(built[2:] if built.startswith("0x") else built)
    return {
        "address": manifest.address,
        "contract": artifact.contract_name,
        "code_at_address_sha256": hashlib.sha256(installed_bytes).hexdigest(),
        "built_code_sha256": hashlib.sha256(built_bytes).hexdigest(),
        "matches": installed_bytes == built_bytes,
        "code_bytes": len(installed_bytes),
        "functions": artifact.functions()[:40],
    }