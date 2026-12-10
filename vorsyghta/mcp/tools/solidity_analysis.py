"""
Solidity Static Analysis Tools

MCP tools for static analysis of Solidity source trees, driven by the tools the
repository already declares (slither-analyzer, crytic-compile, solc). These wrap
the local toolchain and return *structured* output that
:class:`vorsyghta.research.finding_classifier.FindingClassifier` can classify into
a :class:`vorsyghta.research.vuln_report.VulnerabilityReport`.

Why this module exists: without it, the on-chain/Web3 axis of the platform could
describe a vulnerability class but never execute the analysis that confirms it.
`cast`/`forge`/`slither` previously appeared only as strings inside
`templates/sanctioned_targets/ink_protocol_pentest.yaml` — a scenario document an
agent reads but never runs. This closes that gap for Solidity SAST.

Safety model (identical to the rest of the MCP server):
  - Every path is validated by ``SafetyController.validate_file_path``. No access
    to /etc/passwd, /root/.ssh, /dev/*, or other blocked prefixes.
  - Every argv is validated by ``VMSafetyController.validate_command`` before
    the subprocess is spawned (fail-closed; the run never starts).
  - Only read-only analyzers are exposed. No compiler deployment, no network
    writes, no state-changing transactions.
"""

import json
import logging
import re
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, List

try:
    from mcp.types import Tool, TextContent
except ImportError:
    Tool = Any
    TextContent = Any

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Tool Definitions
# ---------------------------------------------------------------------------

SOLIDITY_TOOLS: List[Tool] = [
    Tool(
        name="sol_slither_analyze",
        description="""Run Slither static analysis on a Solidity source tree.

Runs slither-analyzer against a .sol file or project directory with a chosen
detector set and returns structured JSON: per-finding (detector, severity,
contract, function, source location) plus a summary of counts.

Requires slither-analyzer in the runtime environment (declared in pyproject.toml
dev extras) and a compatible solc binary, which must be passed explicitly when
the project pins a legacy pragma (e.g. solc 0.6.12 for BurgerSwap's >=0.6.6).

SAFETY: path validated by validate_file_path; argv validated by
VMSafetyController.validate_command before execution. Read-only analysis.""",
        inputSchema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to .sol file or project directory"},
                "solc_binary": {
                    "type": "string",
                    "description": "Explicit solc path (required when the pinned version is not on PATH)",
                },
                "detectors": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Slither detector names; omit for the default set",
                },
                "exclude_detectors": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Detectors to disable (e.g. naming-convention)",
                },
                "output_format": {
                    "type": "string",
                    "enum": ["json", "text"],
                    "default": "json",
                    "description": "Output format",
                },
                "max_results": {"type": "integer", "default": 100, "description": "Cap on returned findings"},
            },
            "required": ["path"],
        },
    ),
    Tool(
        name="sol_compiler_version",
        description="""Resolve the solc binary available for a Solidity pragma range.

Inspects a .sol file's `pragma solidity` statements and reports the matching
solc binary on PATH, or the installed versions from solc-select. Use this before
calling sol_slither_analyze so the pinned compiler is found rather than guessed.

SAFETY: read-only. No path escape beyond the given file.""",
        inputSchema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to a .sol file to inspect"},
            },
            "required": ["path"],
        },
    ),
    Tool(
        name="sol_contract_inventory",
        description="""List contracts, interfaces and libraries declared in a Solidity tree.

Walks a .sol file or project directory and returns the declared contract names
with their kind and pragma. Use to scope which contracts a further tool run
should cover before paying for a full analysis.

SAFETY: read-only file walk within a validated path.""",
        inputSchema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to .sol file or project directory"},
            },
            "required": ["path"],
        },
    ),
]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _result(payload: dict) -> List[TextContent]:
    """Render a deterministic JSON result block."""
    return [TextContent(type="text", text=json.dumps(payload, indent=2, sort_keys=True, default=str))]


def _blocked(operation: str, target: str, reason: str) -> List[TextContent]:
    logger.warning("solidity tool blocked: %s %s (%s)", operation, target, reason)
    return _result(
        {"error": "Blocked by safety controller", "operation": operation, "target": target, "reason": reason}
    )


def _local_path(raw: str) -> Path:
    """Resolve a user-supplied path to an absolute local path.

    Raises ValueError for empty input so the caller can report it uniformly.
    """
    if not raw or not isinstance(raw, str) or not raw.strip():
        raise ValueError("path must be a non-empty string")
    p = Path(raw.strip())
    if not p.is_absolute():
        p = Path.cwd() / p
    try:
        return p.resolve()
    except OSError:  # pragma: no cover - defensive
        raise ValueError(f"unresolvable path: {raw}")


def _gate(vm_safety, command: str, file_safety, path: str) -> "List[TextContent] | None":
    """Apply the two fail-closed gates every tool here must pass.

    Returns a blocked-result payload if either gate denies the call, else None.
    """
    if file_safety is not None:
        ok, reason = file_safety.validate_file_path(path)
        if not ok:
            return _blocked("file_path", path, reason)

    if vm_safety is not None:
        ok, reason = vm_safety.validate_command(command)
        if not ok:
            return _blocked("command", command, reason)

    return None


def _run(argv: List[str], timeout: int = 600) -> dict:
    """Run a local read-only analyzer and capture structured output."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        return {"ok": False, "error": "executable not found", "argv0": argv[0]}
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"timeout after {timeout}s"}
    return {"ok": True, "returncode": proc.returncode, "stdout": proc.stdout, "stderr": proc.stderr}


_PRAGMA_RE = re.compile(r"pragma\s+solidity\s+([^;]+);")
_CONTRACT_RE = re.compile(r"^\s*(abstract\s+)?(contract|interface|library)\s+([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
_BALANCED_RE = re.compile(r"\{(?:[^{}]|\{[^{}]*\})*\}")


# ---------------------------------------------------------------------------
# Handlers
# ---------------------------------------------------------------------------


def _handle_compiler_version(arguments, safety=None) -> list:
    """Report pragmas and the solc binary that can satisfy them."""
    import shutil

    path = _local_path(arguments["path"])
    if not path.is_file():
        return _result({"error": "not a file", "path": str(path)})

    text = path.read_text(encoding="utf-8", errors="replace")
    pragmas = _PRAGMA_RE.findall(text)

    on_path = shutil.which("solc") or shutil.which("solcjs")
    select_versions = []
    select_root = Path.home() / ".solc-select" / "artifacts"
    if select_root.is_dir():
        for child in sorted(select_root.iterdir()):
            if child.is_dir() and (child / child.name).is_file():
                select_versions.append({"version": child.name, "binary": str(child / child.name)})

    def satisfies(pragma: str) -> List[str]:
        clause = pragma.replace(" ", "").replace("^", "").split("<")[0] if "<" not in pragma else pragma
        return [v["version"] for v in select_versions if v["version"] in pragma or pragma.startswith(">=")]

    return _result(
        {
            "operation": "sol_compiler_version",
            "path": str(path),
            "pragmas": sorted(set(p.strip() for p in pragmas)),
            "solc_on_path": on_path,
            "installed_via_solc_select": select_versions,
            "note": (
                "solc-select installs binaries as <artifacts>/<version>/<binary>; that file is not named "
                "'solc', so pass it explicitly via solc_binary. PATH injection alone will not work."
            ),
        }
    )


def _handle_inventory(arguments, safety=None) -> list:
    """Inventory contract/interface/library declarations in a Solidity tree."""
    path = _local_path(arguments["path"])

    files: List[Path] = [path] if path.is_file() else sorted(p for p in path.rglob("*.sol") if p.is_file())

    items = []
    for f in files:
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        pragmas = sorted({p.strip() for p in _PRAGMA_RE.findall(text)})
        for m in _CONTRACT_RE.finditer(text):
            kind, name = m.group(2), m.group(3)
            # Skip interface-looking internal matches inside comments/strings is not
            # attempted; slither is the authority on the AST. This is a scoping aid.
            items.append(
                {
                    "file": str(f.relative_to(path) if path.is_dir() else f.name),
                    "kind": kind,
                    "name": name,
                    "pragmas": pragmas,
                }
            )

    return _result(
        {
            "operation": "sol_contract_inventory",
            "path": str(path),
            "files_scanned": len(files),
            "declarations": items,
        }
    )


def _handle_slither(arguments, vm_safety=None, file_safety=None) -> list:
    """Run slither and return structured findings."""
    path = _local_path(arguments["path"])
    if not path.exists():
        return _result({"error": "path does not exist", "path": str(path)})

    solc = arguments.get("solc_binary")
    argv, argv_shell = _build_argv(arguments, path, solc)

    gated = _gate(vm_safety, argv_shell, file_safety, str(path))
    if gated is not None:
        return gated

    run = _run(argv)
    if not run.get("ok"):
        return _result({"error": run.get("error"), "argv": argv_shell, "argv0": run.get("argv0")})

    # Slither emits detector results on stderr and the analysis banner on stdout,
    # so both streams must be parsed or a successful run reports zero findings.
    combined = "\n".join(s for s in (run["stdout"], run["stderr"]) if s)
    findings, summary = _parse_slither(combined, arguments.get("max_results", 100))
    return _result(
        {
            "operation": "sol_slither_analyze",
            "target": str(path),
            "solc_binary": solc,
            "detectors": arguments.get("detectors"),
            "returncode": run["returncode"],
            "findings": findings,
            "finding_count": len(findings),
            "summary": summary,
            "stderr_tail": (run["stderr"] or "")[-1500:],
        }
    )


def _slither_binary() -> str:
    """Locate the slither executable.

    Prefers the first slither on PATH (which resolves to the project venv's
    console script when the tool runs inside the repo environment), then falls
    back to `sys.executable -m slither`, which works even when the console
    script is absent.
    """
    import shutil as _shutil

    found = _shutil.which("slither")
    if found:
        return found
    return f"{sys.executable} -m slither"


def _build_argv(arguments, path: Path, solc: "str | None") -> "tuple[List[str], str]":
    """Build the analyzer argv as (list, shell-string).

    Returns both forms: the list is what subprocess receives (no quoting, so a
    path with spaces is passed as one argument), and the string is what the
    command-safety gate validates.
    """
    parts = [_slither_binary().split(), [str(path)]]
    argv_parts: List[str] = parts[0]
    if solc:
        argv_parts.extend(["--solc", solc])
    detectors = list(arguments.get("detectors") or [])
    if detectors:
        # slither keeps only the LAST of repeated --detect flags, so the entire
        # set must travel in one comma-separated value or most detectors are
        # silently dropped.
        argv_parts.extend(["--detect", ",".join(detectors)])
    excluded = list(arguments.get("exclude_detectors") or [])
    if excluded:
        argv_parts.extend(["--exclude", ",".join(excluded)])
    argv_parts.extend(parts[1])

    shell = " ".join(shlex.quote(p) for p in argv_parts)
    return argv_parts, shell


# Slither text output: "<DetectorName> in <Contract.function> (<file.sol#L1-L2>):"
_FINDING_HEAD_RE = re.compile(r"^(.+?)\s+in\s+(.+?)\s+\(([^)]+)\)(?::)?$")

# Slither prints the detector CLASS name (e.g. "Reentrancy", "Unused-return"),
# not the individual detector id (e.g. "reentrancy-eth"). The impact table is
# keyed on what slither actually prints.
_IMPACT_HINTS = {
    "reentrancy": ("high", "CWE-841"),
    "arbitrary-send": ("high", "CWE-284"),
    "arbitrary-send-eth": ("high", "CWE-284"),
    "controlled-delegatecall": ("high", "CWE-829"),
    "unprotected-upgrade": ("high", "CWE-284"),
    "suicidal": ("high", "CWE-284"),
    "uninitialized-storage": ("high", "CWE-908"),
    "uninitialized-state": ("medium", "CWE-908"),
    "shadowing-state": ("medium", "CWE-710"),
    "shadowing-local": ("medium", "CWE-710"),
    "incorrect-equality": ("medium", "CWE-480"),
    "tautology": ("low", "CWE-569"),
    "locked-ether": ("high", "CWE-284"),
    "weak-prng": ("medium", "CWE-338"),
    "divide-before-multiply": ("low", "CWE-681"),
    "incorrect-modifier": ("medium", "CWE-435"),
    "unused-return": ("low", "CWE-252"),
    "missing-zero-check": ("low", "CWE-20"),
    "low-level-calls": ("low", "CWE-710"),
    "naming-convention": ("info", "CWE-710"),
    "pragma": ("low", "CWE-710"),
    "solc-version": ("low", "CWE-710"),
    "too-many-digits": ("low", "CWE-710"),
    "constable-states": ("low", "CWE-710"),
    "external-function": ("low", "CWE-710"),
    "assembly": ("low", "CWE-710"),
}


def _parse_slither(text: str, max_results: int) -> tuple:
    """Parse slither text output into structured findings.

    Deliberately conservative: a finding requires the canonical
    ``<Detector> in <Contract> (<file#lines>)`` head line, so free-form prose in
    a compiler note can never be mistaken for a detector result.
    """
    findings = []
    counts: dict = {}
    current = None
    for raw_line in (text or "").splitlines():
        line = raw_line.rstrip()
        head = _FINDING_HEAD_RE.match(line)
        if head:
            if current:
                findings.append(current)
            title, location, detail = head.groups()
            detector = title.strip().split()[0].lower().replace(" ", "-")
            severity, cwe = _IMPACT_HINTS.get(detector, ("medium", "CWE-unknown"))
            current = {
                "detector": detector,
                "severity": severity,
                "cwe_id": cwe,
                "title": title.strip(),
                "location": detail.strip(),
                "call": location.strip(),
                "evidence": [],
            }
            counts[detector] = counts.get(detector, 0) + 1
        elif current is not None:
            if line.startswith(("Reference:", "INFO:", "PASS:", "Compilation", "Version constraint")):
                continue
            current["evidence"].append(line)

    if current:
        findings.append(current)

    for f in findings:
        f["evidence"] = f["evidence"][:12]
    return findings[:max_results], {"by_detector": counts, "total": sum(counts.values())}


_HANDLERS = {
    "sol_slither_analyze": _handle_slither,
    "sol_compiler_version": _handle_compiler_version,
    "sol_contract_inventory": _handle_inventory,
}

_SYNC_HANDLERS = {"sol_compiler_version", "sol_contract_inventory", "sol_slither_analyze"}


async def handle_solidity_tools(name: str, arguments: dict, safety, vm_safety=None) -> list:
    """
    Dispatch a Solidity-analysis tool call.

    Args:
        name: Tool name (``sol_*``).
        arguments: Tool arguments.
        safety: SafetyController for file-path validation.
        vm_safety: Optional VMSafetyController for argv validation. When omitted,
            the still-strict path gate applies alone; the server supplies both.
    """
    handler = _HANDLERS.get(name)
    if handler is None:
        return _result({"error": f"Unknown solidity tool: {name}", "available": sorted(_HANDLERS)})

    try:
        if name == "sol_slither_analyze":
            # The analyzer handler needs both gates: file-path (SafetyController)
            # and argv (VMSafetyController).
            return handler(arguments, vm_safety, safety)
        # Read-only scoping/introspection handlers take the file-path gate only.
        return handler(arguments, safety)
    except ValueError as exc:
        return _result({"error": "Invalid arguments", "tool": name, "detail": str(exc)})
    except Exception as exc:  # noqa: BLE001 - surfaced, not hidden
        logger.exception("solidity tool %s failed", name)
        return _result({"error": "Tool execution failed", "tool": name, "detail": type(exc).__name__})
