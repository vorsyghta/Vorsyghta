"""
Reverse-Engineering Vulnerability Pattern Registry

Registry of binary vulnerability patterns that the reverse-engineering
module matches against decompiled C (Ghidra/r2ghidra) and extracted strings.
Each pattern maps to a CWE and an estimated CVSS so hits flow straight into
``vorsyghta.research.vuln_report``.

Complements (never replaces) the existing crash-type → CWE mapping in
``vorsyghta.research.crash_pipeline``: that pipeline classifies *runtime*
crashes; this registry classifies *static* RE evidence.

Owner: Vorsyghta Core Team
"""

import logging
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Pattern

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class FunctionPattern:
    """One dangerous-API / code-shape pattern to match in decompiled C."""
    pattern_id: str
    title: str
    description: str
    cwe_id: str
    cvss_score: float
    severity: str                    # critical | high | medium | low | info
    # Matched against decompiled C; case-insensitive, compiled with DOTALL.
    regex: Pattern[str]
    # Optional qualifier: extra conditions the evidence must also contain.
    requires_any: tuple = ()         # lowercase keywords, any-of
    # Tools whose output this pattern applies to.
    evidence_kinds: tuple = ("decompile", "disasm")


# NOTE: regexes deliberately tolerate Ghidra/r2 decompiler naming variants
# (e.g. "strcpy", "FUN_00401234(...)  // __strcpy") and whitespace noise.
DEFAULT_FUNCTION_PATTERNS: List[FunctionPattern] = [
    FunctionPattern(
        pattern_id="strcpy_unbounded",
        title="Unbounded string copy (strcpy)",
        description=(
            "Calls strcpy() with attacker-controllable input: no bound on the "
            "copy, classic stack/heap overflow primitive."
        ),
        cwe_id="CWE-120",
        cvss_score=9.0,
        severity="high",
        regex=re.compile(r"\bstrcpy\s*\(", re.I),
        requires_any=("input", "argv", "buf", "buffer", "src", "read", "recv", "param"),
    ),
    FunctionPattern(
        pattern_id="strcat_unbounded",
        title="Unbounded string concatenation (strcat)",
        description=(
            "Calls strcat() with unbounded source data — cumulative overflow "
            "primitive when the destination is stack or heap allocated."
        ),
        cwe_id="CWE-120",
        cvss_score=8.5,
        severity="high",
        regex=re.compile(r"\bstrcat\s*\(", re.I),
    ),
    FunctionPattern(
        pattern_id="sprintf_unbounded",
        title="Unbounded formatted write (sprintf)",
        description=(
            "Calls sprintf() instead of snprintf() — formatted output can "
            "exceed the destination buffer size."
        ),
        cwe_id="CWE-134",
        cvss_score=8.0,
        severity="high",
        regex=re.compile(r"\bsprintf\s*\(", re.I),
        requires_any=("buf", "buffer", "%s", "dest", "out"),
    ),
    FunctionPattern(
        pattern_id="gets_call",
        title="Use of gets()",
        description=(
            "gets() cannot be used safely; any call is a guaranteed "
            "stack-based buffer overflow primitive."
        ),
        cwe_id="CWE-242",
        cvss_score=9.8,
        severity="critical",
        regex=re.compile(r"\bgets\s*\(", re.I),
    ),
    FunctionPattern(
        pattern_id="system_exec",
        title="Command execution via system()/popen()",
        description=(
            "Binary shells out via system()/popen(). If any argument derives "
            "from external input, this is command injection."
        ),
        cwe_id="CWE-78",
        cvss_score=9.0,
        severity="high",
        regex=re.compile(r"\b(system|popen)\s*\(", re.I),
        requires_any=("cmd", "command", "argv", "input", "param", "user"),
    ),
    FunctionPattern(
        pattern_id="format_string",
        title="Format string passed as runtime data",
        description=(
            "A printf-family function receives a non-literal format string "
            "derived from user data — format-string vulnerability."
        ),
        cwe_id="CWE-134",
        cvss_score=9.0,
        severity="high",
        regex=re.compile(
            r"\b(printf|fprintf|snprintf|syslog|err|warn)\s*\(\s*[^,()]*\b"
            r"(argv|input|buf|buffer|user|data|msg|payload|param)\w*\s*[,)]",
            re.I,
        ),
    ),
    FunctionPattern(
        pattern_id="unsafe_strcpy_wn",
        title="Partial bounds check on strncpy-family copy",
        description=(
            "strncpy-style copy without explicit NUL termination or with an "
            "off-by-one sized bound; audit the size expression."
        ),
        cwe_id="CWE-170",
        cvss_score=6.5,
        severity="medium",
        regex=re.compile(r"\bstrncpy\s*\([^,]*,[^,]*,\s*\w+\s*\+\s*1\s*\)", re.I),
    ),
    FunctionPattern(
        pattern_id="alloca_stack_alloc",
        title="Variable-size stack allocation (alloca / VLA)",
        description=(
            "alloca()/VLA sized by runtime data can smash the stack when the "
            "size is attacker-controlled."
        ),
        cwe_id="CWE-770",
        cvss_score=7.0,
        severity="medium",
        regex=re.compile(r"\balloca\s*\(", re.I),
    ),
    FunctionPattern(
        pattern_id="fixed_stack_buffer",
        title="Fixed-size stack buffer with copy",
        description=(
            "char[N] stack buffer followed by a copy operation into it — "
            "audit the copy length against N."
        ),
        cwe_id="CWE-121",
        cvss_score=7.5,
        severity="high",
        regex=re.compile(
            r"char\s+\w+\s*\[\s*(\d+)\s*\][^;]*;\s*[^;]*"
            r"\b(strcpy|strcat|memcpy|read|gets)\s*\(",
            re.I,
        ),
    ),
    FunctionPattern(
        pattern_id="memcpy_unbounded",
        title="memcpy with runtime-derived length",
        description=(
            "memcpy whose size argument references runtime data — verify the "
            "length is bounded by the destination capacity."
        ),
        cwe_id="CWE-787",
        cvss_score=8.0,
        severity="high",
        regex=re.compile(
            r"\bmemcpy\s*\([^,]*,[^,]*,\s*(?!sizeof\s*\()(\w+)",
            re.I,
        ),
    ),
    FunctionPattern(
        pattern_id="hardcoded_credential",
        title="Hardcoded credential string",
        description=(
            "Password/secret material embedded in the binary — recoverable by "
            "anyone with the executable."
        ),
        cwe_id="CWE-798",
        cvss_score=8.5,
        severity="high",
        regex=re.compile(
            r"\b(pass(word|wd)?|secret|api[-_]?key|token|credential)\b"
            r"|[a-z]*?(pass(word|wd)?|secret|token)[_-]?[a-z0-9]*\d",
            re.I,
        ),
        evidence_kinds=("strings",),
    ),
    FunctionPattern(
        pattern_id="sql_in_string",
        title="SQL statement built in binary",
        description=(
            "SQL statements embedded near formatting/copy calls — audit for "
            "string-built queries from external input (SQL injection)."
        ),
        cwe_id="CWE-89",
        cvss_score=8.0,
        severity="high",
        regex=re.compile(
            r"\b(select\s+.*\s+from\s+|insert\s+into\s+|update\s+\w+\s+set\s+|delete\s+from\s+)",
            re.I,
        ),
        evidence_kinds=("strings", "decompile"),
    ),
    FunctionPattern(
        pattern_id="private_key_embedded",
        title="Embedded private key material",
        description=(
            "PEM private-key material inside the binary — key compromise."
        ),
        cwe_id="CWE-321",
        cvss_score=9.0,
        severity="critical",
        regex=re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"),
        evidence_kinds=("strings",),
    ),
    FunctionPattern(
        pattern_id="setuid_operation",
        title="Privilege operations in binary",
        description=(
            "setuid/setgid/seteuid calls — combined with a memory-corruption "
            "primitive this elevates impact; audit the call sites."
        ),
        cwe_id="CWE-250",
        cvss_score=6.0,
        severity="medium",
        regex=re.compile(r"\b(set[ue]?[gp]id|seteuid|setresuid)\s*\(", re.I),
    ),
]


@dataclass(frozen=True)
class MitigationCheck:
    """One binary hardening mitigation and the weakness when missing."""
    key: str                          # key in parsed `iI` output
    name: str                         # human name (nx, pie, canary, relro)
    enabled_values: tuple             # parsed values meaning "on"
    cwe_id: str                       # weakness when disabled
    remediation: str


MITIGATION_CHECKS: List[MitigationCheck] = [
    MitigationCheck(
        key="nx",
        name="nx",
        enabled_values=("nx", "nx_enabled"),
        cwe_id="CWE-693",
        remediation="Link with -z noexecstack (NX/DEP).",
    ),
    MitigationCheck(
        key="pic",
        name="pie",
        enabled_values=("pic", "relocation_exec"),
        cwe_id="CWE-693",
        remediation="Build with -fPIE -pie (ASLR for the image).",
    ),
    MitigationCheck(
        key="canary",
        name="canary",
        enabled_values=("canary", "__stack_chk_fail"),
        cwe_id="CWE-693",
        remediation="Build with -fstack-protector-all / -fstack-protector-strong.",
    ),
    MitigationCheck(
        key="relro",
        name="relro",
        enabled_values=("full", "partial"),
        cwe_id="CWE-693",
        remediation="Link with -Wl,-z,relro,-z,now (full RELRO).",
    ),
]


class FunctionPatternRegistry:
    """Registry of RE vulnerability patterns.

    Usage:
        registry = FunctionPatternRegistry()
        hits = registry.match_decompiled(name="main", address="0x401234", c_code=code)
        hits = registry.match_strings(strings=[...])
        registry.register(custom_pattern)
    """

    def __init__(self, include_defaults: bool = True):
        self._patterns: Dict[str, FunctionPattern] = {}
        if include_defaults:
            for p in DEFAULT_FUNCTION_PATTERNS:
                self.register(p)

    def register(self, pattern: FunctionPattern) -> None:
        """Register or replace a pattern by its id."""
        self._patterns[pattern.pattern_id] = pattern

    def get(self, pattern_id: str) -> Optional[FunctionPattern]:
        return self._patterns.get(pattern_id)

    def list_ids(self) -> List[str]:
        return sorted(self._patterns)

    def __len__(self) -> int:
        return len(self._patterns)

    # -- Matching ----------------------------------------------------------

    def match_decompiled(
        self,
        name: str,
        address: str,
        c_code: str,
        tool: str = "ghidra",
    ) -> List:
        """Match decompiled C against function patterns → REFinding list."""
        from .re_models import REFinding

        findings: List = []
        if not c_code:
            return findings
        for pattern in self._patterns.values():
            if "decompile" not in pattern.evidence_kinds:
                continue
            m = pattern.regex.search(c_code)
            if not m:
                continue
            if pattern.requires_any:
                lowered = c_code.lower()
                if not any(kw in lowered for kw in pattern.requires_any):
                    continue
            span = c_code[max(0, m.start() - 80):m.end() + 80]
            findings.append(REFinding(
                pattern_id=pattern.pattern_id,
                title=f"{pattern.title} in {name}",
                description=pattern.description,
                cwe_id=pattern.cwe_id,
                cvss_score=pattern.cvss_score,
                severity=pattern.severity,
                address=address,
                function_name=name,
                evidence=span.strip(),
                tool=tool,
            ))
        return findings

    def match_strings(self, strings: List, tool: str = "rabin2") -> List:
        """Match extracted strings against string-kind patterns → REFinding list."""
        from .re_models import REFinding

        findings: List = []
        for s in strings:
            value = getattr(s, "value", "")
            if not value:
                continue
            for pattern in self._patterns.values():
                if "strings" not in pattern.evidence_kinds:
                    continue
                if not pattern.regex.search(value):
                    continue
                span = value[:200]
                findings.append(REFinding(
                    pattern_id=pattern.pattern_id,
                    title=pattern.title,
                    description=pattern.description,
                    cwe_id=pattern.cwe_id,
                    cvss_score=pattern.cvss_score,
                    severity=pattern.severity,
                    address=getattr(s, "address", ""),
                    function_name="",
                    evidence=span,
                    tool=tool,
                ))
        return findings
