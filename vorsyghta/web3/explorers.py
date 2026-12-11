"""
Block explorer clients — fetch verified contract source and metadata.

WHAT THIS IS
    Read-only metadata retrieval. Etherscan and Blockscout are the standard
    place a security researcher reads *verified public* source and ABI before
    auditing a contract, so Vorsyghta can fetch a target's code the same way.

WHAT THIS IS NOT
    Not a chain client. These calls cannot sign, broadcast, or observe state
    beyond what the explorer publishes. Execution still happens exclusively
    against the local research chain, and every PoC run remains gated by an
    active engagement.

THE VERIFICATION CAVEAT
    An explorer's "verified" badge means the published source matched the
    deployed bytecode *at the time of verification*. It does not prove the code
    at the address is still that code: proxies, delegatecall, and
    selfdestruct/upgrade patterns all break the assumption. The authoritative
    check stays `vorsyghta.web3.targets.verify_code`, which hashes the code it
    actually installed. Explorer data is a convenience for obtaining source,
    not evidence of what is deployed.

SOURCE OF AUTHORITY
    Nothing is fetched silently. A fetch only happens when an operator runs an
    explicit command or tool call, and the fetched files land in a local
    project directory the operator can read and review.
"""

import json
import logging
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class ExplorerError(RuntimeError):
    """Base class for explorer failures (network, parse, rate limit)."""


class IncompleteSourceError(ExplorerError):
    """
    The explorer published source, but not every file it imports.

    Blockscout frequently returns only the indexed compile unit, so a
    multi-file contract cannot be rebuilt from what was fetched. The operator
    must supply the missing dependencies locally (`web3 target add
    --project-dir`) rather than have Vorsyghta guess at them.
    """

    def __init__(self, missing: List[str]):
        self.missing = list(missing)
        listed = ", ".join(self.missing[:10])
        if len(self.missing) > 10:
            listed += f", … (+{len(self.missing) - 10} more)"
        super().__init__(
            f"explorer source imports files it did not publish: {listed}. "
            "Supply them locally with `vorsyghta web3 target add --project-dir`."
        )


class ExplorerHostNotAllowed(ExplorerError):
    """The requested explorer host is not on the allowlist."""


class ExplorerRateLimited(ExplorerError):
    """The explorer asked us to slow down."""


class ContractNotVerified(ExplorerError):
    """The explorer has no verified source for this address."""


# ---------------------------------------------------------------------------
# Host allowlist
# ---------------------------------------------------------------------------

#: Hosts Vorsyghta will talk to for contract metadata. Anything else is
#: refused — that keeps an operator (or a prompt-injected agent) from turning
#: this into a general HTTP fetcher aimed at internal services.
_ALLOWED_HOSTS = {
    "api.etherscan.io",
    "api.blockscout.com",
    "eth.blockscout.com",
    "optimism.blockscout.com",
    "arbitrum.blockscout.com",
    "base.blockscout.com",
    "polygon.blockscout.com",
    "gnosis.blockscout.com",
    "polygonscan.com",
    "api.polygonscan.com",
    "bscscan.com",
    "api.bscscan.com",
}

#: Chains Etherscan serves through one multichain endpoint (chainid param).
ETHERSCAN_CHAIN_IDS: Dict[str, int] = {
    "ethereum": 1,
    "sepolia": 11155111,
    "holesky": 17000,
    "polygon": 137,
    "bsc": 56,
    "arbitrum": 42161,
    "optimism": 10,
    "base": 8453,
    "avalanche": 43114,
    "fantom": 250,
    "linea": 59144,
    "scroll": 534352,
    "zksync": 324,
    "blast": 81457,
}

#: Blockscout instance base URLs, since Blockscout is self-hosted per chain.
BLOCKSCOUT_INSTANCES: Dict[str, str] = {
    "ethereum": "https://eth.blockscout.com",
    "optimism": "https://optimism.blockscout.com",
    "arbitrum": "https://arbitrum.blockscout.com",
    "base": "https://base.blockscout.com",
    "polygon": "https://polygon.blockscout.com",
    "gnosis": "https://gnosis.blockscout.com",
}


def extra_allowed_hosts(*hosts: str) -> None:
    """Add operator-trusted explorer hosts (own Blockscout deployment, etc.)."""
    for host in hosts:
        _ALLOWED_HOSTS.add(host.strip().lower())


def is_allowed_host(url: str) -> bool:
    """True when the URL's host is on the explorer allowlist."""
    from urllib.parse import urlparse
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = (parsed.hostname or "").lower()
    return host in _ALLOWED_HOSTS or host.endswith(".blockscout.com")


# ---------------------------------------------------------------------------
# Fetched data
# ---------------------------------------------------------------------------

@dataclass
class FetchedContract:
    """A contract's verified source + metadata as published by an explorer."""
    address: str
    explorer: str
    chain: str
    contract_name: str = ""
    compiler_version: str = ""
    evm_version: str = ""
    optimization: bool = False
    optimization_runs: int = 0
    verified: bool = False
    #: relative filename -> source text
    sources: Dict[str, str] = field(default_factory=dict)
    abi: List[Dict[str, Any]] = field(default_factory=list)
    #: Non-empty when the explorer reports a proxy.
    proxy: bool = False
    implementation_address: str = ""
    #: Explorer-published license / metadata, kept for the report.
    license_type: str = ""
    explorer_url: str = ""

    @property
    def is_multi_file(self) -> bool:
        return len(self.sources) > 1

    def source_sha256(self) -> str:
        """Hash of the concatenated sources, for change detection."""
        import hashlib
        digest = hashlib.sha256()
        for name in sorted(self.sources):
            digest.update(name.encode())
            digest.update(self.sources[name].encode())
        return digest.hexdigest()

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "explorer": self.explorer,
            "chain": self.chain,
            "contract_name": self.contract_name,
            "compiler_version": self.compiler_version,
            "evm_version": self.evm_version,
            "optimization": self.optimization,
            "optimization_runs": self.optimization_runs,
            "verified": self.verified,
            "files": sorted(self.sources),
            "source_sha256": self.source_sha256(),
            "proxy": self.proxy,
            "implementation_address": self.implementation_address,
            "license_type": self.license_type,
            "explorer_url": self.explorer_url,
        }


# ---------------------------------------------------------------------------
# Source parsing (Etherscan and Blockscout both use quirky formats)
# ---------------------------------------------------------------------------

def parse_source_field(raw: Any) -> Dict[str, str]:
    """
    Normalise an explorer's source field into {filename: source}.

    Three shapes occur in the wild:

    1. A single Solidity file (plain text, no JSON wrapper).
    2. A JSON object mapping filename -> {"content": "..."} (Etherscan's
       standard multi-file format).
    3. A JSON object mapping filename -> "source text" (Blockscout and some
       other publish formats).

    Etherscan wraps multi-file JSON in an extra pair of braces ("{{...}}"),
    which is not valid JSON — that wrapper is stripped here.
    """
    if raw is None:
        return {}
    if isinstance(raw, dict):
        return _flatten_source_object(raw)

    text = str(raw).strip()
    if not text:
        return {}

    # Etherscan's double-brace wrapper, and stray wrapping quotes.
    if text.startswith("{{") and text.endswith("}}"):
        text = text[1:-1]
    elif text.startswith("{") and text.endswith("}") and '"content"' in text:
        pass                                   # normal JSON envelope
    elif not text.startswith("{"):
        # Plain Solidity: the whole field is one file.
        return {"Contract.sol": text}

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        # Not JSON and not obviously Solidity — keep it, it may still compile.
        if "pragma solidity" in text or "contract " in text:
            return {"Contract.sol": text}
        raise ExplorerError(
            f"source field is neither JSON nor Solidity: {exc}") from exc

    if isinstance(parsed, str):
        return {"Contract.sol": parsed}
    if isinstance(parsed, dict):
        return _flatten_source_object(parsed)
    raise ExplorerError(f"unsupported source field type: {type(parsed).__name__}")


def _flatten_source_object(obj: Dict[str, Any]) -> Dict[str, str]:
    """Flatten {file: {"content": str}} and {file: str} into {file: str}."""
    sources: Dict[str, str] = {}
    for name, value in obj.items():
        if not isinstance(name, str):
            continue
        if isinstance(value, dict):
            content = value.get("content")
            if isinstance(content, str):
                sources[name] = content
        elif isinstance(value, str):
            sources[name] = value
    return sources


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

@dataclass
class ExplorerLimits:
    """CALL pacing so a loop does not trip the explorer's rate limit."""
    min_interval_seconds: float = 0.25       # Etherscan free tier ≈ 5/s
    timeout_seconds: float = 30.0
    max_retries: int = 3


class _Limiter:
    def __init__(self, limits: ExplorerLimits):
        self.limits = limits
        self._last = 0.0

    def wait(self) -> None:
        elapsed = time.monotonic() - self._last
        if elapsed < self.limits.min_interval_seconds:
            time.sleep(self.limits.min_interval_seconds - elapsed)
        self._last = time.monotonic()


def _http_get_json(url: str, params: Dict[str, str], limits: ExplorerLimits,
                   headers: Optional[Dict[str, str]] = None) -> Any:
    """
    GET a JSON document from an allowlisted explorer host.

    Tenacity handles transient failures; the limiter keeps us under the
    explorer's rate limit.
    """
    if not is_allowed_host(url):
        raise ExplorerHostNotAllowed(
            f"refusing to contact {url}: host is not an allowlisted explorer")

    try:
        import httpx
    except ImportError as exc:  # pragma: no cover - httpx is a core dependency
        raise ExplorerError("httpx is required for explorer calls") from exc

    limiter = _Limiter(limits)
    last_error: Optional[Exception] = None

    for attempt in range(limits.max_retries):
        limiter.wait()
        try:
            with httpx.Client(timeout=limits.timeout_seconds,
                              follow_redirects=True) as client:
                response = client.get(url, params=params, headers=headers or {})
            if response.status_code == 429:
                raise ExplorerRateLimited(
                    f"{url} rate limited this client (HTTP 429)")
            response.raise_for_status()
            return response.json()
        except ExplorerRateLimited:
            # Back off harder than the usual retry cadence.
            time.sleep(2.0 * (attempt + 1))
            last_error = ExplorerRateLimited(f"{url} rate limited (retry {attempt})")
        except Exception as exc:  # noqa: BLE001 - retried, then surfaced
            last_error = exc
            time.sleep(0.5 * (attempt + 1))

    raise ExplorerError(f"explorer request failed for {url}: {last_error}")


def _redacted_params(params: Dict[str, str]) -> Dict[str, str]:
    """Copy of params with the API key replaced, for logs and errors."""
    safe = dict(params)
    if safe.get("apikey"):
        safe["apikey"] = "***"
    return safe


# ---------------------------------------------------------------------------
# Etherscan (multichain v2)
# ---------------------------------------------------------------------------

class EtherscanExplorer:
    """
    Etherscan's v2 multichain API.

    One API key covers every supported chain (passed as `chainid`), which is
    why this is the default path. The legacy per-chain hosts still work for
    polygonscan/bscscan, so `chain` may name any of them.
    """

    BASE = "https://api.etherscan.io/v2/api"
    NAME = "etherscan"

    def __init__(self, api_key: Optional[str] = None,
                 limits: Optional[ExplorerLimits] = None,
                 chain: str = "ethereum"):
        self.api_key = api_key or os.environ.get("ETHERSCAN_API_KEY", "")
        self.limits = limits or ExplorerLimits()
        self.chain = chain

    # -- API ---------------------------------------------------------------

    def fetch(self, address: str) -> FetchedContract:
        if not self.api_key:
            raise ExplorerError(
                "Etherscan requires an API key: set ETHERSCAN_API_KEY or pass "
                "api_key=..."
            )
        chain_id = ETHERSCAN_CHAIN_IDS.get(self.chain)
        if chain_id is None:
            raise ExplorerError(
                f"chain {self.chain!r} is not served by the Etherscan v2 API; "
                f"known: {', '.join(sorted(ETHERSCAN_CHAIN_IDS))}")

        params = {
            "chainid": str(chain_id),
            "module": "contract",
            "action": "getsourcecode",
            "address": address,
            "apikey": self.api_key,
        }
        body = _http_get_json(self.BASE, params, self.limits)

        # Etherscan signals errors in-band with status "0".
        if str(body.get("status")) == "0":
            message = str(body.get("result") or body.get("message") or "unknown")
            if "rate limit" in message.lower() or "max rate" in message.lower():
                raise ExplorerRateLimited(message)
            raise ExplorerError(f"etherscan error: {message}")

        results = body.get("result") or []
        if not isinstance(results, list) or not results:
            raise ExplorerError(f"etherscan returned no result for {address}")
        entry = results[0] or {}

        sources = parse_source_field(entry.get("SourceCode"))
        abi = _parse_abi_field(entry.get("ABI"))
        verified = bool(sources) and not _is_unverified_placeholder(sources, abi)

        contract_name = str(entry.get("ContractName") or "").strip()
        proxy = str(entry.get("Proxy", "0")) in ("1", "true", "True")
        implementation = str(entry.get("Implementation") or "").strip()

        return FetchedContract(
            address=address,
            explorer=self.NAME,
            chain=self.chain,
            contract_name=contract_name,
            compiler_version=str(entry.get("CompilerVersion") or ""),
            evm_version=str(entry.get("EVMVersion") or ""),
            optimization=str(entry.get("OptimizationUsed", "0")) in ("1", "true", "True"),
            optimization_runs=_to_int(entry.get("OptimizationRuns"), 200),
            verified=verified,
            sources=sources,
            abi=abi,
            proxy=proxy,
            implementation_address=implementation if implementation not in ("", address) else "",
            license_type=str(entry.get("LicenseType") or ""),
            explorer_url=_explorer_url(self.chain, address),
        )


def _is_unverified_placeholder(sources: Dict[str, str], abi: List[Dict[str, Any]]) -> bool:
    """Etherscan returns an empty result array for unverified contracts."""
    return not sources and not abi


def _to_int(value: Any, default: int) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_abi_field(raw: Any) -> List[Dict[str, Any]]:
    if not raw:
        return []
    if isinstance(raw, list):
        return raw
    text = str(raw).strip()
    if not text or text.lower() in ("contract", "null"):
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return []
    return parsed if isinstance(parsed, list) else []


def _explorer_url(chain: str, address: str) -> str:
    hosts = {
        "ethereum": "https://etherscan.io",
        "sepolia": "https://sepolia.etherscan.io",
        "polygon": "https://polygonscan.com",
        "bsc": "https://bscscan.com",
        "arbitrum": "https://arbiscan.io",
        "optimism": "https://optimistic.etherscan.io",
        "base": "https://basescan.org",
        "avalanche": "https://snowtrace.io",
    }
    return f"{hosts.get(chain, 'https://etherscan.io')}/address/{address}"


# ---------------------------------------------------------------------------
# Blockscout (self-hosted, no key)
# ---------------------------------------------------------------------------

class BlockscoutExplorer:
    """
    Blockscout's v2 API. No API key, but each chain runs its own instance, so
    the base URL is resolved per chain and can be overridden for a private
    deployment.
    """

    NAME = "blockscout"

    def __init__(self, chain: str = "ethereum", base_url: Optional[str] = None,
                 limits: Optional[ExplorerLimits] = None):
        self.chain = chain
        self.base_url = (base_url or BLOCKSCOUT_INSTANCES.get(chain, "")).rstrip("/")
        self.limits = limits or ExplorerLimits()

    def fetch(self, address: str) -> FetchedContract:
        if not self.base_url:
            raise ExplorerError(
                f"no blockscout instance known for chain {self.chain!r}; pass "
                "base_url=... to point at one")

        url = f"{self.base_url}/api/v2/smart-contracts/{address}"
        entry = _http_get_json(url, {}, self.limits)

        sources = parse_source_field(entry.get("source_code"))
        if not sources:
            # Blockscout exposes the full tree under a different key when the
            # contract has dependencies stored separately.
            sources = parse_source_field(
                entry.get("source_code_including_dependencies")
            )

        abi = entry.get("abi") if isinstance(entry.get("abi"), list) else []
        if not abi and isinstance(entry.get("abi"), str):
            abi = _parse_abi_field(entry.get("abi"))

        verified = bool(entry.get("is_verified")) or bool(sources)

        contract_name = str(entry.get("name") or "").strip()
        proxy_type = str(entry.get("proxy_type") or "").lower()
        implementation = _blockscout_implementation(entry)

        return FetchedContract(
            address=address,
            explorer=self.NAME,
            chain=self.chain,
            contract_name=contract_name,
            compiler_version=str(entry.get("compiler_version") or ""),
            evm_version=str(entry.get("evm_version") or ""),
            optimization=_to_int(entry.get("optimization_enabled"), 0) == 1,
            optimization_runs=_to_int(entry.get("optimization_runs"), 200),
            verified=verified,
            sources=sources,
            abi=abi,
            proxy=bool(proxy_type and proxy_type != "unknown"),
            implementation_address=implementation,
            license_type=str(entry.get("license_type") or ""),
            explorer_url=f"{self.base_url}/address/{address}",
        )


def _blockscout_implementation(entry: Dict[str, Any]) -> str:
    implementations = entry.get("implementations") or []
    if not isinstance(implementations, list):
        return ""
    for item in implementations:
        if isinstance(item, dict):
            candidate = item.get("address") or item.get("address_hash")
            if candidate:
                return str(candidate)
    return ""


# ---------------------------------------------------------------------------
# Provider selection
# ---------------------------------------------------------------------------

def get_explorer(explorer: str = "etherscan", chain: str = "ethereum", **kwargs: Any):
    """
    Build an explorer client.

    Each client takes only the kwargs it understands; unsupported ones
    (e.g. `base_url` on Etherscan, which has no self-hosted form) are ignored
    rather than crashing.
    """
    name = (explorer or "etherscan").lower().strip()
    if name in ("etherscan", "etherscan-v2", "etherscan-v1"):
        accepted = ("api_key", "limits")
        return EtherscanExplorer(chain=chain, **{k: v for k, v in kwargs.items()
                                                 if k in accepted})
    if name == "blockscout":
        accepted = ("base_url", "limits")
        return BlockscoutExplorer(chain=chain, **{k: v for k, v in kwargs.items()
                                                  if k in accepted})
    raise ExplorerError(f"unknown explorer {explorer!r}")


# ---------------------------------------------------------------------------
# Materialise fetched source into a buildable local project
# ---------------------------------------------------------------------------

@dataclass
class FetchedProject:
    """A local foundry project written from explorer-fetched source."""
    project_dir: str
    files_written: List[str]
    contract: FetchedContract

    def to_dict(self) -> dict:
        return {
            "project_dir": self.project_dir,
            "files": self.files_written,
            "contract": self.contract.to_dict(),
        }


_FOUNDRY_TOML = """[profile.default]
src = "src"
out = "out"
libs = []
solc_version = "{solc}"
{evm_line}
optimizer = {optimizer}
optimizer_runs = {runs}
"""

#: EVM versions foundry accepts (older solc defaults and "default" are dropped).
_VALID_EVM_VERSIONS = {
    "homestead", "tangerinewhistle", "spuriousdragon", "byzantium",
    "constantinople", "petersburg", "istanbul", "berlin", "london",
    "paris", "shanghai", "cancun", "prague",
}


_IMPORT_RE = re.compile(
    r"""import\s+(?:[^'"]+from\s+)?['"]([^'"]+)['"]""",
)


def _missing_imports(sources: Dict[str, str]) -> List[str]:
    """
    Local imports the fetched source needs but does not contain.

    Only relative paths count: node_modules / lib imports are a build
    concern, not missing explorer source.
    """
    present = set()
    for filename in sources:
        normalised = filename.replace("\\", "/").strip("./")
        # Both "src/X.sol" and "X.sol" can appear; index both spellings.
        present.add(normalised)
        if normalised.startswith("src/"):
            present.add(normalised[len("src/"):])
        else:
            present.add("src/" + normalised)

    missing = []
    for filename, content in sources.items():
        base = filename.replace("\\", "/").rsplit("/", 1)[0] if "/" in filename else ""
        for target in _IMPORT_RE.findall(content):
            if not target.startswith("."):
                continue
            resolved = os.path.normpath(os.path.join(base, target)).replace("\\", "/")
            if resolved not in present:
                missing.append(f"{target} (from {filename})")
    return sorted(set(missing))


def write_project(contract: FetchedContract, root: str,
                  name: Optional[str] = None) -> FetchedProject:
    """
    Write the fetched source into a foundry project on disk.

    Kept deliberately readable: the operator can inspect exactly what was
    downloaded before building it.

    Explorer filenames are usually relative to the project root
    ("src/Foo.sol"). Because foundry compiles only `src/`, a leading `src/` is
    stripped so the layout stays `src/Foo.sol` and not `src/src/Foo.sol`.
    """
    target = Path(root) / (name or contract.contract_name or "FetchedContract")
    src_root = target / "src"
    src_root.mkdir(parents=True, exist_ok=True)

    files_written: List[str] = []
    for filename, content in sorted(contract.sources.items()):
        # Normalise separators; do NOT use lstrip("./") — it strips leading
        # '.' and '/' *characters*, silently eating "../" from a path escape.
        relative = filename.replace("\\", "/").strip()
        while relative.startswith("./"):
            relative = relative[2:]
        # Drop a leading "src/" so the tree stays src/Foo.sol, not src/src/Foo.sol.
        if relative.startswith("src/"):
            relative = relative[len("src/"):]
        if not relative:
            continue

        # Reject path escapes by resolving against a base that exists, then
        # comparing the normalised absolute paths.
        destination = os.path.normpath(os.path.join(str(src_root), relative))
        base = os.path.normpath(str(src_root))
        if destination != base and not destination.startswith(base + os.sep):
            raise ExplorerError(
                f"refusing to write outside src/: {filename!r}")

        os.makedirs(os.path.dirname(destination), exist_ok=True)
        with open(destination, "w") as handle:
            handle.write(content)
        files_written.append(destination)

    if not files_written:
        raise ContractNotVerified(
            f"{contract.address} has no verified source to write")

    # Surface an incomplete fetch loudly instead of letting the build fail
    # with a confusing "File not found" several steps later.
    missing = _missing_imports(contract.sources)
    if missing:
        raise IncompleteSourceError(missing)

    solc_version = _solc_from_compiler(contract.compiler_version)
    evm_version = _evm_from_compiler(contract.evm_version)
    # Emit evm_version only when it is a value foundry accepts; older
    # compilers get their own default, and "default"/empty must not appear.
    evm_line = (f'evm_version = "{evm_version}"'
                if evm_version in _VALID_EVM_VERSIONS else "")
    (target / "foundry.toml").write_text(_FOUNDRY_TOML.format(
        solc=solc_version,
        evm_line=evm_line,
        optimizer=str(contract.optimization).lower(),
        runs=contract.optimization_runs or 200,
    ))
    files_written.append(os.path.join(str(target), "foundry.toml"))

    return FetchedProject(str(target), files_written, contract)


def _solc_from_compiler(compiler_version: str) -> str:
    """'v0.8.24+commit...' -> '0.8.24'."""
    match = re.search(r"(\d+\.\d+\.\d+)", compiler_version or "")
    return match.group(1) if match else "0.8.24"


def _evm_from_compiler(evm_version: str) -> str:
    """Normalise the explorer's EVM version, or '' when it has none."""
    candidate = (evm_version or "").strip().lower()
    return candidate if candidate in _VALID_EVM_VERSIONS else ""