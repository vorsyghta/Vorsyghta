"""
Reverse Engineering Module

Structured binary reverse engineering for Vorsyghta zero-day research.
Composes the existing MCP binary-analysis command shapes (radare2/rabin2
as used by ``discovery_radare2``, Ghidra headless as used by
``discovery_ghidra_headless``, symbol/function diffing as used by
``discovery_binary_diff``) and parses their output into the structured
model layer of ``vorsyghta.research.re_models``.

Pipeline (``analyze_binary``):
    1. Verify the binary exists on the attacker VM (+ sha256)
    2. Profile: rabin2 -I  → BinaryProfile incl. NX/PIE/canary/RELRO
       (missing mitigations become CWE-693 findings)
    3. Functions: r2 afl  → FunctionRecord list
    4. Strings: rabin2 -z → StringRecord list, matched against the
       FunctionPatternRegistry (hardcoded creds, embedded keys, SQL, ...)
    5. Decompile notable functions (r2ghidra ``pdg``) → ReversedFunction,
       matched against the pattern registry (strcpy/gets/sprintf/
       format-string/system/...) → REFinding list
    6. Assemble REAnalysisResult (to_dict / to_json / save)

All commands execute on the attacker VM via the existing
``execute_ssh_command`` SSH executor and pass through the
``SafetyController`` (fail-closed when a controller is available).

Authorization: callers must hold an active engagement covering the
target (see ``vorsyghta.research.engagement``); the MCP routing layer
enforces attacker/target network validation before this module runs.

Owner: Vorsyghta Core Team
"""

import logging
import shlex
import time
from typing import Any, Dict, List, Optional

from .re_models import (
    Architecture,
    BinaryFormat,
    BinaryProfile,
    FunctionRecord,
    MitigationStatus,
    Mitigations,
    REAnalysisResult,
    REFinding,
    RESessionError,
    ReversedFunction,
    StringRecord,
)
from .re_patterns import FunctionPatternRegistry, MITIGATION_CHECKS

logger = logging.getLogger(__name__)

# Dangerous-API name fragments used to pick "notable" functions to decompile.
_DANGEROUS_NAME_FRAGMENTS = (
    "strcpy", "strcat", "sprintf", "gets", "system", "popen", "exec",
    "memcpy", "read", "recv", "scanf", "setuid", "setgid", "eval",
)

# rabin2 -I keys mapped onto BinaryProfile fields
_TRUTHY = {"true", "yes", "1"}


def _parse_bool(value: str) -> Optional[bool]:
    v = value.strip().lower()
    if v in _TRUTHY:
        return True
    if v in ("false", "no", "0"):
        return False
    return None


def _parse_mitigation_status(value: str) -> MitigationStatus:
    b = _parse_bool(value)
    if b is True:
        return MitigationStatus.ENABLED
    if b is False:
        return MitigationStatus.DISABLED
    v = value.strip().lower()
    if v in ("none", "disabled", "off", "no relro"):
        return MitigationStatus.DISABLED
    if v in ("partial", "full"):
        return MitigationStatus.ENABLED
    return MitigationStatus.UNKNOWN


def _parse_rabin2_info(output: str) -> Dict[str, str]:
    """Parse ``rabin2 -I`` key/value output into a flat dict."""
    info: Dict[str, str] = {}
    for line in output.splitlines():
        line = line.strip()
        if not line or " " not in line:
            continue
        key, _, value = line.partition(" ")
        key = key.strip()
        value = value.strip()
        if key and value:
            info[key] = value
    return info


def _parse_r2_afl(output: str) -> List[FunctionRecord]:
    """Parse ``r2 -q -c afl`` output: addr nbbs size [-> realsize] name."""
    import re

    functions: List[FunctionRecord] = []
    seen = set()
    line_re = re.compile(
        r"^(0x[0-9a-fA-F]+)\s+(\d+)\s+(\d+)(?:\s*->\s*\d+)?\s+(\S+)\s*$"
    )
    for line in output.splitlines():
        m = line_re.match(line.strip())
        if not m:
            continue
        addr, _nbbs, size, name = m.groups()
        if name in seen:
            continue
        seen.add(name)
        functions.append(FunctionRecord(
            name=name, address=addr, size=int(size),
        ))
    return functions


def _parse_rabin2_strings(output: str, max_strings: int) -> List[StringRecord]:
    """Parse ``rabin2 -z`` output (vaddr=0x... ... string=... lines)."""
    strings: List[StringRecord] = []
    for line in output.splitlines():
        line = line.strip()
        if "string=" not in line:
            continue
        head, _, value = line.partition("string=")
        fields: Dict[str, str] = {}
        for token in head.split():
            if "=" in token:
                k, _, v = token.partition("=")
                fields[k] = v
        strings.append(StringRecord(
            value=value,
            address=fields.get("vaddr", ""),
            section=fields.get("section", ""),
            length=int(fields.get("sz", "0") or 0),
        ))
        if len(strings) >= max_strings:
            break
    return strings


def _select_notable(
    functions: List[FunctionRecord], limit: int
) -> List[FunctionRecord]:
    """Pick functions worth decompiling: ``main``/``entry0`` first, then
    dangerous-API-named functions, then the largest remaining."""
    def rank(f: FunctionRecord):
        name_l = f.name.lower()
        danger = any(frag in name_l for frag in _DANGEROUS_NAME_FRAGMENTS)
        is_main = name_l in ("main", "entry0")
        return (0 if is_main else 1, 0 if danger else 1, -f.size)

    ranked = sorted(functions, key=rank)
    selected: List[FunctionRecord] = []
    seen = set()
    for f in ranked:
        if f.name in seen:
            continue
        seen.add(f.name)
        selected.append(f)
        if len(selected) >= limit:
            break
    return selected


class ReverseEngineeringModule:
    """Orchestrates binary reverse engineering on an attacker VM.

    Args:
        ssh_username: SSH username for the attacker VM
        ssh_password: SSH password (env-provided in production)
        safety: Optional SafetyController; when provided every command is
            validated (fail-closed). When omitted, the module attempts to
            build one from the MCP config and logs a warning if it can't.
        pattern_registry: Optional custom FunctionPatternRegistry
            (defaults to the built-in registry).
        ssh_timeout: Default per-command SSH timeout in seconds.
    """

    def __init__(
        self,
        ssh_username: str = "root",
        ssh_password: str = "",
        safety: Any = None,
        pattern_registry: Optional[FunctionPatternRegistry] = None,
        ssh_timeout: int = 300,
    ):
        self.ssh_username = ssh_username
        self.ssh_password = ssh_password
        self.safety = safety if safety is not None else self._default_safety()
        self.registry = pattern_registry or FunctionPatternRegistry()
        self.ssh_timeout = ssh_timeout

    # ------------------------------------------------------------------
    # Command execution
    # ------------------------------------------------------------------

    @staticmethod
    def _default_safety():
        """Best-effort default SafetyController from MCP config."""
        try:
            from vorsyghta.mcp.config import MCPConfig
            from vorsyghta.mcp.safety import SafetyController
            return SafetyController(MCPConfig().safety)
        except Exception as exc:  # pragma: no cover - config-dependent
            logger.warning("RE module running without safety validation: %s", exc)
            return None

    async def _run(self, vm_ip: str, command: str, timeout: int = 0, tool: str = "radare2") -> Dict[str, Any]:
        """Validate (fail-closed) then execute a command on the attacker VM."""
        if self.safety is not None:
            is_safe, reason = self.safety.validate_command(command)
            if not is_safe:
                raise RESessionError(
                    f"Command blocked by safety controller: {reason}",
                    tool=tool, vm_ip=vm_ip,
                )
        from vorsyghta.mcp.tools.vm_execute import execute_ssh_command

        return await execute_ssh_command(
            vm_ip, command,
            self.ssh_username, self.ssh_password,
            timeout=timeout or self.ssh_timeout,
        )

    def _require_success(self, result: Dict[str, Any], what: str, vm_ip: str, tool: str) -> Dict[str, Any]:
        if result.get("exit_code") != 0 and not result.get("stdout", "").strip():
            raise RESessionError(
                f"{what} failed on {vm_ip}: {result.get('stderr', '')[:300]}",
                tool=tool, vm_ip=vm_ip,
            )
        return result

    # ------------------------------------------------------------------
    # Pipeline steps
    # ------------------------------------------------------------------

    async def _verify_binary(self, target_binary: str, vm_ip: str) -> Dict[str, Any]:
        """Check the binary exists; return {'sha256':..., 'size':...}."""
        q = shlex.quote(target_binary)
        cmd = f"test -f {q} && sha256sum {q} | cut -d' ' -f1 && stat -c %s {q}"
        result = await self._run(vm_ip, cmd, timeout=15, tool="verify")
        lines = [l.strip() for l in result.get("stdout", "").splitlines() if l.strip()]
        if result.get("exit_code") != 0 or not lines:
            raise RESessionError(
                f"Binary not found on attacker VM {vm_ip}: {target_binary}",
                tool="verify", vm_ip=vm_ip,
            )
        sha = lines[0] if len(lines) >= 2 else ""
        size = int(lines[-1]) if lines[-1].isdigit() else 0
        return {"sha256": sha, "size": size}

    async def _profile(self, target_binary: str, vm_ip: str, verify: Dict[str, Any]) -> BinaryProfile:
        """rabin2 -I → BinaryProfile with mitigations."""
        q = shlex.quote(target_binary)
        result = await self._run(vm_ip, f"rabin2 -I {q}", timeout=30, tool="rabin2")
        if result.get("exit_code") != 0:
            raise RESessionError(
                f"rabin2 failed on {vm_ip} (is radare2 installed?): "
                f"{result.get('stderr', '')[:300]}",
                tool="rabin2", vm_ip=vm_ip,
            )
        info = _parse_rabin2_info(result.get("stdout", ""))

        mitigations = Mitigations(
            nx=_parse_mitigation_status(info.get("nx", "")),
            pie=_parse_mitigation_status(info.get("pic", "")),
            canary=_parse_mitigation_status(info.get("canary", "")),
            relro=info.get("relro", "unknown").strip().lower() or "unknown",
            rpath=info.get("rpath", ""),
            runpath=info.get("runpath", ""),
        )
        try:
            bits = int(info.get("bits", "0") or 0)
        except ValueError:
            bits = 0
        arch_raw = info.get("arch", "").lower()
        arch_map = {
            "x86": Architecture.X64 if bits == 64 else Architecture.X86,
            "arm": Architecture.ARM if bits < 64 else Architecture.ARM64,
            "mips": Architecture.MIPS,
            "riscv": Architecture.RISCV,
            "ppc": Architecture.PPC,
        }
        fmt_raw = info.get("format", "unknown").lower()
        fmt_map = {"elf": BinaryFormat.ELF, "pe": BinaryFormat.PE,
                   "mach0": BinaryFormat.MACH_O, "wasm": BinaryFormat.WASM}

        return BinaryProfile(
            path=target_binary,
            sha256=verify.get("sha256", ""),
            size_bytes=verify.get("size", 0),
            format=fmt_map.get(fmt_raw, BinaryFormat.UNKNOWN),
            arch=arch_map.get(arch_raw, Architecture.UNKNOWN),
            bits=bits,
            endian=info.get("endian", ""),
            os_name=info.get("os", ""),
            compiler=info.get("compiler", ""),
            stripped=_parse_bool(info.get("stripped", "")) or False,
            static=_parse_bool(info.get("static", "")) or False,
            language=info.get("lang", ""),
            pic=(_parse_mitigation_status(info.get("pic", "")) == MitigationStatus.ENABLED),
            mitigations=mitigations,
        )

    async def _functions(self, target_binary: str, vm_ip: str) -> List[FunctionRecord]:
        q = shlex.quote(target_binary)
        result = await self._run(vm_ip, f"r2 -q -c 'afl' {q} 2>/dev/null", timeout=60, tool="radare2")
        return _parse_r2_afl(result.get("stdout", ""))

    async def _strings(self, target_binary: str, vm_ip: str, max_strings: int) -> List[StringRecord]:
        q = shlex.quote(target_binary)
        result = await self._run(
            vm_ip, f"rabin2 -z {q} 2>/dev/null", timeout=60, tool="rabin2",
        )
        return _parse_rabin2_strings(result.get("stdout", ""), max_strings)

    async def _decompile_function(
        self, target_binary: str, address: str, vm_ip: str
    ) -> str:
        """Decompile one function via r2ghidra (``pdg``); '' if unavailable."""
        q = shlex.quote(target_binary)
        result = await self._run(
            vm_ip, f"r2 -q -c 'pdg @ {shlex.quote(address)}' {q} 2>/dev/null",
            timeout=60, tool="r2ghidra",
        )
        out = result.get("stdout", "")
        # pdg missing (no r2ghidra plugin) → empty output, non-zero exit
        if result.get("exit_code") != 0 or "Unknown command" in out:
            return ""
        return out

    def _mitigation_findings(self, profile: BinaryProfile) -> List[REFinding]:
        """Missing binary mitigations → CWE-693 findings."""
        findings: List[REFinding] = []
        m = profile.mitigations
        relro_val = m.relro.lower()
        for check in MITIGATION_CHECKS:
            if check.name == "relro":
                disabled = relro_val in ("none", "partial", "unknown")
            elif check.name == "nx":
                disabled = m.nx == MitigationStatus.DISABLED
            elif check.name == "pie":
                disabled = m.pie == MitigationStatus.DISABLED
            else:  # canary
                disabled = m.canary == MitigationStatus.DISABLED
            if not disabled:
                continue
            findings.append(REFinding(
                pattern_id=f"mitigation_{check.name}_missing",
                title=f"Mitigation disabled: {check.name.upper()}",
                description=(
                    f"The binary was built without {check.name.upper()}. "
                    f"Remediation: {check.remediation}"
                ),
                cwe_id=check.cwe_id,
                cvss_score=4.0 if check.name != "relro" else 3.0,
                severity="low",
                address="",
                function_name="",
                evidence=f"rabin2 -I: {check.key}={getattr(m, check.key, m.relro)}",
                tool="rabin2",
            ))
        return findings

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def analyze_binary(
        self,
        target_binary: str,
        attacker_vm_ip: str,
        decompile_notable: int = 5,
        include_strings: bool = True,
        max_strings: int = 500,
        ssh_timeout: int = 0,
    ) -> REAnalysisResult:
        """Full RE pipeline on one binary. See module docstring for stages.

        Args:
            target_binary: Path to the binary on the attacker VM
            attacker_vm_ip: IP of the attacker VM (must be safety-allowed)
            decompile_notable: How many notable functions to decompile
            include_strings: Extract and pattern-match strings
            max_strings: Cap on extracted strings
            ssh_timeout: Per-command SSH timeout override

        Returns:
            REAnalysisResult

        Raises:
            RESessionError: binary missing, radare2 absent, or safety block.
        """
        if ssh_timeout:
            self.ssh_timeout = ssh_timeout
        started = time.monotonic()
        result = REAnalysisResult(
            target_binary=target_binary,
            attacker_vm_ip=attacker_vm_ip,
        )

        # 1. Verify binary
        verify = await self._verify_binary(target_binary, attacker_vm_ip)

        # 2. Profile + mitigation findings
        profile = await self._profile(target_binary, attacker_vm_ip, verify)
        result.profile = profile
        result.tools_used.append("rabin2")
        result.findings.extend(self._mitigation_findings(profile))

        # 3. Functions
        functions = await self._functions(target_binary, attacker_vm_ip)
        result.functions = functions
        result.tools_used.append("radare2")

        # 4. Strings + string-kind pattern findings
        if include_strings:
            strings = await self._strings(target_binary, attacker_vm_ip, max_strings)
            result.strings = strings
            result.findings.extend(self.registry.match_strings(strings, tool="rabin2"))

        # 5. Decompile notable functions + code patterns
        notable = _select_notable(functions, max(0, decompile_notable))
        decompiler_available = True
        for func in notable:
            code = await self._decompile_function(target_binary, func.address, attacker_vm_ip)
            if not code:
                decompiler_available = False
                continue
            hits = self.registry.match_decompiled(
                name=func.name, address=func.address, c_code=code, tool="r2ghidra",
            )
            result.reversed_functions.append(ReversedFunction(
                name=func.name,
                address=func.address,
                decompiled_c=code[:20000],
                decompiler="r2ghidra",
                notable=bool(hits),
                matched_patterns=[h.pattern_id for h in hits],
            ))
            result.findings.extend(hits)
        if notable and not decompiler_available:
            result.errors.append(
                "r2ghidra decompiler (pdg) unavailable on attacker VM; "
                "code-pattern stage skipped. Install r2ghidra or use the "
                "discovery_ghidra_headless MCP tool for decompilation."
            )

        # De-duplicate findings by (pattern_id, address, function_name)
        seen = set()
        unique: List[REFinding] = []
        for f in result.findings:
            key = (f.pattern_id, f.address, f.function_name)
            if key in seen:
                continue
            seen.add(key)
            unique.append(f)
        result.findings = unique

        result.duration_seconds = round(time.monotonic() - started, 2)
        logger.info(
            "RE analysis of %s on %s: %d functions, %d strings, %d findings",
            target_binary, attacker_vm_ip,
            len(result.functions), len(result.strings), len(result.findings),
        )
        return result

    async def check_mitigations(
        self, target_binary: str, attacker_vm_ip: str
    ) -> Dict[str, Any]:
        """Standalone mitigation check (checksec equivalent).

        Returns:
            {'profile': dict, 'missing': [str], 'findings': [dict]}
        """
        verify = await self._verify_binary(target_binary, attacker_vm_ip)
        profile = await self._profile(target_binary, attacker_vm_ip, verify)
        findings = self._mitigation_findings(profile)
        return {
            "profile": profile.to_dict(),
            "missing": profile.mitigations.disabled(),
            "findings": [f.to_dict() for f in findings],
        }

    async def find_rop_gadgets(
        self,
        target_binary: str,
        attacker_vm_ip: str,
        grep: str = "",
        limit: int = 50,
    ) -> Dict[str, Any]:
        """Discover ROP gadgets (exploit-development support).

        Args:
            grep: Optional gadget filter, e.g. 'pop rdi' (uses ``/R/``)
            limit: Max gadgets returned

        Returns:
            {'gadgets': [str], 'count': int, 'raw': str}
        """
        q = shlex.quote(target_binary)
        if grep:
            search = f"/R/ {shlex.quote(grep)}"
        else:
            search = "/R"
        cmd = f"r2 -q -c {shlex.quote(search)} {q} 2>/dev/null | head -n {int(limit)}"
        result = await self._run(attacker_vm_ip, cmd, timeout=60, tool="radare2")
        gadgets = [l for l in result.get("stdout", "").splitlines() if l.strip()]
        return {
            "gadgets": gadgets[:limit],
            "count": len(gadgets),
            "raw": result.get("stdout", "")[:10000],
            "grep": grep,
        }

    async def diff_binaries(
        self,
        binary_old: str,
        binary_new: str,
        attacker_vm_ip: str,
        output_dir: str = "/tmp/bindiff_results",
    ) -> Dict[str, Any]:
        """Diff two binary versions (patch analysis).

        Reuses the ``discovery_binary_diff`` command shape (rabin2 symbols +
        r2 afl function lists) and additionally parses the function diff
        into added/removed lists.

        Returns:
            {'added_functions': [...], 'removed_functions': [...],
             'symbol_diff': str, 'function_diff': str, 'output_dir': str}
        """
        qo, qn, qd = shlex.quote(binary_old), shlex.quote(binary_new), shlex.quote(output_dir)
        await self._run(attacker_vm_ip, f"mkdir -p {qd}", timeout=10, tool="verify")
        cmd = (
            f"rabin2 -s {qo} > {qd}/old_symbols.txt 2>&1; "
            f"rabin2 -s {qn} > {qd}/new_symbols.txt 2>&1; "
            f"diff {qd}/old_symbols.txt {qd}/new_symbols.txt > {qd}/symbol_diff.txt 2>&1; "
            f"r2 -q -c 'afl' {qo} > {qd}/old_functions.txt 2>&1; "
            f"r2 -q -c 'afl' {qn} > {qd}/new_functions.txt 2>&1; "
            f"diff {qd}/old_functions.txt {qd}/new_functions.txt > {qd}/function_diff.txt 2>&1; "
            f"echo '=== DIFF COMPLETE ==='; "
            f"wc -l {qd}/*_diff.txt"
        )
        result = await self._run(attacker_vm_ip, cmd, timeout=120, tool="radare2")

        fetch = await self._run(
            attacker_vm_ip,
            f"cat {qd}/function_diff.txt 2>/dev/null | head -200",
            timeout=15, tool="verify",
        )
        func_diff = fetch.get("stdout", "")
        added, removed = [], []
        for line in func_diff.splitlines():
            line = line.rstrip()
            # r2 afl diff lines end in the function name; keep just the name
            if line.startswith("> ") and len(line) > 2:
                tokens = line[2:].strip().split()
                if tokens:
                    added.append(tokens[-1])
            elif line.startswith("< ") and len(line) > 2:
                tokens = line[2:].strip().split()
                if tokens:
                    removed.append(tokens[-1])

        symbols = await self._run(
            attacker_vm_ip,
            f"cat {qd}/symbol_diff.txt 2>/dev/null | head -100",
            timeout=15, tool="verify",
        )

        return {
            "binary_old": binary_old,
            "binary_new": binary_new,
            "added_functions": added,
            "removed_functions": removed,
            "symbol_diff": symbols.get("stdout", "")[:8000],
            "function_diff": func_diff[:10000],
            "output_dir": output_dir,
            "exit_code": result.get("exit_code"),
        }

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    def generate_report(
        self,
        result: REAnalysisResult,
        client: str = "",
        engagement_id: str = "",
        target_description: str = "",
    ) -> Any:
        """Convert an REAnalysisResult into a client-ready VulnerabilityReport.

        Reuses ``vorsyghta.research.vuln_report`` models; discovery_method
        is set to 'binary_analysis'.
        """
        from .vuln_report import VulnerabilityFinding, VulnerabilityReport

        findings: List[VulnerabilityFinding] = []
        for rf in result.notable_findings:
            findings.append(VulnerabilityFinding(
                title=rf.title,
                cwe_id=rf.cwe_id,
                cvss_score=rf.cvss_score,
                severity=rf.severity,
                description=rf.description,
                affected_component=result.target_binary,
                attack_vector="local",
                attack_complexity="low",
                proof_of_concept=rf.evidence,
                reproduction_steps=[
                    f"Locate {rf.address or rf.function_name} in {result.target_binary}",
                    f"Observe {rf.pattern_id} evidence from {rf.tool}",
                ],
                remediation=(
                    "Replace the dangerous construct with its bounded "
                    "counterpart and rebuild with full mitigations "
                    "(PIE, NX, canary, full RELRO)."
                ),
                references=[f"https://cwe.mitre.org/data/definitions/{rf.cwe_id.split('-')[-1]}.html"] if rf.cwe_id else [],
                discovered_at=rf.discovered_at,
                discovery_method="binary_analysis",
            ))

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: severity_order.get(f.severity, 5))

        profile = result.profile
        return VulnerabilityReport(
            title=f"Binary Analysis Report — {target_description or result.target_binary}",
            client=client,
            engagement_id=engagement_id,
            scope=target_description or result.target_binary,
            executive_summary=(
                f"Reverse engineering of {result.target_binary} "
                f"({profile.bits}-bit {profile.format.value}, "
                f"{len(result.functions)} functions) produced "
                f"{len(findings)} findings, highest severity "
                f"{findings[0].severity if findings else 'none'}."
            ),
            findings=findings,
            methodology=(
                "Static reverse engineering: radare2/rabin2 profiling and "
                "string extraction, r2ghidra decompilation of notable "
                "functions, pattern matching against the Vorsyghta "
                "vulnerability pattern registry (CWE-mapped), and binary "
                "hardening (checksec) verification."
            ),
            tools_used=result.tools_used or ["radare2", "rabin2"],
        )
