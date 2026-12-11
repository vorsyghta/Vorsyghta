"""
ABI encoding for the web3 research module.

Selectors and calldata are computed with Foundry's `cast` — the same tool that
verified the fixtures. A hand-rolled Keccak is a correctness trap
(Python's `hashlib.sha3_256` is NIST SHA-3, which differs from Ethereum's
Keccak-256 in padding, so it silently yields wrong selectors), and a wrong
selector produces a *valid transaction that does nothing*. `cast` is the boring,
verifiable answer.

Where Foundry is unavailable, the static fallback holds a table of selectors
taken from `cast sig` during development and refuses any signature it does not
know — it never guesses.
"""

import logging
import re
import shlex
import subprocess
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

# A conservative signature grammar: name(Type) or name(Type,Type...).
_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_TYPE_RE = re.compile(
    r"^(?:u?int(?:8|16|32|64|128|256)?|address|bool|bytes(?:[0-9]{1,3})?|string)"
    r"(?:\[[0-9]*\])*$"
)
_ADDRESS_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_HEX_RE = re.compile(r"^0x[0-9a-fA-F]*$")
_UINT_RE = re.compile(r"^-?[0-9]+$")
_SELECTOR_RE = re.compile(r"^0x[0-9a-fA-F]{8}$")


class ABIEncodingError(RuntimeError):
    """Raised when a signature or argument cannot be encoded safely."""


# ---------------------------------------------------------------------------
# Selectors captured from `cast sig` on this machine (Foundry 1.10.1).
# Used only by the static fallback; `CastAbiEncoder` recomputes live.
# ---------------------------------------------------------------------------

KNOWN_SELECTORS: Dict[str, str] = {
    "transfer(address,uint256)": "0xa9059cbb",
    "transferFrom(address,address,uint256)": "0x23b872dd",
    "approve(address,uint256)": "0x095ea7b3",
    "balanceOf(address)": "0x70a08231",
    "totalSupply()": "0x18160ddd",
    "owner()": "0x8da5cb5b",
    "mint(address,uint256)": "0x40c10f19",
    # PoC action-language signatures the runner may call.
    "deposit()": "0xd0e30db0",
    "withdrawAll()": "0x853828b6",
    "attack()": "0x9e5faafc",
    "collect()": "0xe5225381",
    "drain(address)": "0xece53132",
    "borrow(address,uint256)": "0x4b8a3529",
    "swap(address,uint256)": "0xd004f0f7",
    "getPrice(address)": "0x41976e09",
    "maxBorrowable(address)": "0x53696eb8",
    "addCollateral(address,uint256)": "0x6d75b9ee",
    "setOwner(address)": "0x13af4035",
    "updateImplementation(address)": "0x025b22bc",
    "execute(bytes)": "0x09c5eabe",
}
SELECTORS: Dict[str, str] = {
    "transfer(address,uint256)": "0xa9059cbb",
    "transferFrom(address,address,uint256)": "0x23b872dd",
    "approve(address,uint256)": "0x095ea7b3",
    "balanceOf(address)": "0x70a08231",
    "totalSupply()": "0x18160ddd",
    "owner()": "0x8da5cb5b",
}


def validate_signature(signature: str) -> None:
    """Reject anything outside the supported type grammar before it hits cast."""
    if not isinstance(signature, str) or "(" not in signature:
        raise ABIEncodingError(f"unsupported function signature: {signature!r}")
    name, _, rest = signature.partition("(")
    if not _NAME_RE.match(name) or not rest.endswith(")"):
        raise ABIEncodingError(f"unsupported function signature: {signature!r}")
    params = rest[:-1]
    if params == "":
        return                     # zero-argument function
    for param in params.split(","):
        if not _TYPE_RE.match(param):
            raise ABIEncodingError(
                f"unsupported parameter type in {signature!r}: {param!r}")


def stringify_arg(arg: Any) -> str:
    """Normalise an argument to a cast-safe CLI token."""
    if isinstance(arg, bool):
        return "true" if arg else "false"
    if isinstance(arg, int):
        return str(arg)
    if isinstance(arg, str):
        # Addresses, integers-as-strings, and raw hex (for `bytes` params) are
        # all accepted by `cast calldata`. Anything else would be interpreted
        # as a string literal — not what this module ever wants to encode.
        if _ADDRESS_RE.match(arg) or _UINT_RE.match(arg) or _HEX_RE.match(arg):
            return arg
        raise ABIEncodingError(
            f"string args must be addresses, integers, or hex, got {arg!r}")
    if isinstance(arg, (list, tuple)):
        return "[" + ",".join(stringify_arg(item) for item in arg) + "]"
    raise ABIEncodingError(f"unsupported argument type: {type(arg).__name__}")


class CastAbiEncoder:
    """
    Computes function selectors and ABI-encoded calldata via `cast`.

    Requires Foundry on PATH or at `foundry_dir`. Injected as a dependency so
    tests can substitute a deterministic encoder without spawning processes.
    """

    def __init__(self, cast_path: Optional[str] = None, foundry_dir: Optional[str] = None):
        self.cast_path = cast_path or self._resolve("cast", foundry_dir)
        self._selector_cache: Dict[str, str] = {}

    @staticmethod
    def _resolve(name: str, foundry_dir: Optional[str] = None) -> str:
        import os
        import shutil
        if foundry_dir:
            candidate = os.path.join(foundry_dir, name)
            if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                return candidate
        resolved = shutil.which(name)
        if resolved:
            return resolved
        raise ABIEncodingError(
            f"Foundry binary '{name}' not found on PATH or in {foundry_dir!r}")

    # -- public API -------------------------------------------------------------------

    def selector(self, signature: str) -> str:
        """4-byte function selector as '0x...' hex, e.g. '0xa9059cbb'."""
        cached = self._selector_cache.get(signature)
        if cached:
            return cached
        validate_signature(signature)
        selector = self._run("sig", signature).strip()
        if not _SELECTOR_RE.match(selector):
            raise ABIEncodingError(f"cast returned an invalid selector: {selector!r}")
        self._selector_cache[signature] = selector
        return selector

    def calldata(self, signature: str, args: List[Any]) -> str:
        """Full ABI-encoded calldata (selector + args) as '0x...' hex."""
        validate_signature(signature)
        command = ["calldata", signature, *(stringify_arg(a) for a in args)]
        data = self._run(*command).strip()
        if not data.startswith("0x"):
            raise ABIEncodingError(f"cast returned invalid calldata: {data!r}")
        return data

    # -- subprocess -------------------------------------------------------------------------

    def _run(self, *args: str) -> str:
        command = [self.cast_path, *args]
        logger.debug("cast: %s", shlex.join(command))
        try:
            result = subprocess.run(
                command, capture_output=True, text=True, timeout=30, shell=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ABIEncodingError(f"cast timed out: {args}") from exc
        if result.returncode != 0:
            raise ABIEncodingError(
                f"cast failed ({result.returncode}) for {args}: "
                f"{result.stderr.strip() or result.stdout.strip()}")
        return result.stdout


class StaticAbiEncoder:
    """
    Deterministic fallback encoder for tests and Foundry-less environments.

    Only supports (address / uintN / bool) arguments, known signatures, and
    refuses anything else. It never invents a selector.
    """

    def __init__(self, selectors: Optional[Dict[str, str]] = None):
        self._selectors = dict(KNOWN_SELECTORS)
        if selectors:
            self._selectors.update(selectors)
        self._calldata_cache: Dict[Any, str] = {}

    def selector(self, signature: str) -> str:
        validate_signature(signature)
        known = self._selectors.get(signature)
        if not known or not known.startswith("0x") or len(known) != 10:
            raise ABIEncodingError(
                f"static encoder has no selector for {signature!r}; install Foundry")
        return known

    def calldata(self, signature: str, args: List[Any]) -> str:
        key = (signature, tuple(stringify_arg(a) for a in args))
        cached = self._calldata_cache.get(key)
        if cached:
            return cached
        selector = self.selector(signature)[2:]
        body = []
        for arg in args:
            if isinstance(arg, bool):
                body.append((b"\x01" if arg else b"\x00").rjust(32, b"\x00").hex())
            elif isinstance(arg, int):
                body.append(arg.to_bytes(32, "big", signed=arg < 0).hex())
            elif isinstance(arg, str) and arg.startswith("0x"):
                body.append(int(arg, 16).to_bytes(32, "big").hex())
            else:
                raise ABIEncodingError(f"unsupported static arg: {arg!r}")
        data = "0x" + selector + "".join(body)
        self._calldata_cache[key] = data
        return data


def build_encoder(foundry_dir: Optional[str] = None):
    """Prefer `cast`; fall back to the static encoder when Foundry is absent."""
    try:
        return CastAbiEncoder(foundry_dir=foundry_dir)
    except (ABIEncodingError, FileNotFoundError) as exc:
        logger.warning("cast unavailable (%s); using static ABI encoder", exc)
        return StaticAbiEncoder()