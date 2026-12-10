"""
Tests for the reverse-engineering module
(vorsyghta.research.reverse_engineering, re_models, re_patterns).

All SSH execution is mocked — no attacker VM required. Parsers are tested
against realistic radare2/rabin2 output shapes.
"""

import json

import pytest

from vorsyghta.research.re_models import (
    Architecture,
    BinaryFormat,
    BinaryProfile,
    FunctionRecord,
    MitigationStatus,
    REAnalysisResult,
    REFinding,
    RESessionError,
    ReversedFunction,
    StringRecord,
)
from vorsyghta.research.re_patterns import FunctionPattern, FunctionPatternRegistry
from vorsyghta.research.reverse_engineering import (
    ReverseEngineeringModule,
    _parse_r2_afl,
    _parse_rabin2_info,
    _parse_rabin2_strings,
)


# ---------------------------------------------------------------------------
# Parsers
# ---------------------------------------------------------------------------

RABIN2_INFO_OUTPUT = """\
arch     x86
bits     64
endian   little
format   elf
iomaps   0
laddr    0x0
lang     c
linenum  false
lsyms    false
machine  amd 64
maxopsz  5
minopsz  1
nx       false
os       linux
cc       gcc
pic      true
canary   false
large    true
sanitiz  false
static   false
relro    partial
"""

R2_AFL_OUTPUT = """\
0x00401090    1 33           entry0
0x00401180    4 41   -> 34   sym.deregister_tm_clones
0x004011c0    4 57   -> 50   sym.register_tm_clones
0x00401200    3 33   -> 28   sym.__do_global_dtors_aux
0x00401230    1 6            sym.frame_dummy
0x00401236    1 87           main
0x00401290    2 95   -> 74   sym.handle_connection
"""

RABIN2_STRINGS_OUTPUT = """\
vaddr=0x00402004 paddr=0x002004 ord=0001 fwd=NONE sz=6 szstr=7 section=.rodata string=Hello!
vaddr=0x0040200b paddr=0x00200b ord=0002 fwd=NONE sz=5 szstr=6 section=.rodata string=Usage:
vaddr=0x00402015 paddr=0x002015 ord=0003 fwd=NONE sz=22 szstr=23 section=.rodata string=SuperSecretPassword1
vaddr=0x00402030 paddr=0x002030 ord=0004 fwd=NONE sz=26 szstr=27 section=.data string=SELECT * FROM users WHERE
"""


class TestParsers:
    def test_parse_rabin2_info(self):
        info = _parse_rabin2_info(RABIN2_INFO_OUTPUT)
        assert info["arch"] == "x86"
        assert info["bits"] == "64"
        assert info["nx"] == "false"
        assert info["pic"] == "true"
        assert info["canary"] == "false"
        assert info["relro"] == "partial"

    def test_parse_rabin2_info_skips_junk(self):
        info = _parse_rabin2_info("garbage\n\nx\nkey value\n")
        assert info.get("key") == "value"
        assert "garbage" not in info

    def test_parse_r2_afl(self):
        funcs = _parse_r2_afl(R2_AFL_OUTPUT)
        names = [f.name for f in funcs]
        assert "main" in names
        assert "sym.handle_connection" in names
        assert "entry0" in names
        main = next(f for f in funcs if f.name == "main")
        assert main.address == "0x00401236"
        assert main.size == 87

    def test_parse_r2_afl_empty(self):
        assert _parse_r2_afl("") == []
        assert _parse_r2_afl("r2 output garbage line") == []

    def test_parse_rabin2_strings(self):
        strings = _parse_rabin2_strings(RABIN2_STRINGS_OUTPUT, max_strings=100)
        assert len(strings) == 4
        assert strings[0].value == "Hello!"
        assert strings[0].address == "0x00402004"
        assert strings[0].section == ".rodata"
        assert strings[2].value == "SuperSecretPassword1"

    def test_parse_rabin2_strings_respects_cap(self):
        strings = _parse_rabin2_strings(RABIN2_STRINGS_OUTPUT, max_strings=2)
        assert len(strings) == 2


# ---------------------------------------------------------------------------
# Pattern registry
# ---------------------------------------------------------------------------

class TestFunctionPatternRegistry:
    def test_registry_has_defaults(self):
        reg = FunctionPatternRegistry()
        assert len(reg) >= 10
        assert "strcpy_unbounded" in reg.list_ids()
        assert "gets_call" in reg.list_ids()

    def test_match_strcpy_in_decompiled(self):
        reg = FunctionPatternRegistry()
        code = (
            "undefined8 handle_request(char *input) {\n"
            "  char buf [64];\n"
            "  strcpy(buf, input);\n"
            "  return 0;\n"
            "}"
        )
        findings = reg.match_decompiled(name="handle_request", address="0x401236", c_code=code)
        ids = {f.pattern_id for f in findings}
        assert "strcpy_unbounded" in ids
        f = next(f for f in findings if f.pattern_id == "strcpy_unbounded")
        assert f.cwe_id == "CWE-120"
        assert f.function_name == "handle_request"
        assert "strcpy" in f.evidence

    def test_match_strcpy_requires_context(self):
        # strcpy with a literal only → no requires_any keyword → no hit
        reg = FunctionPatternRegistry()
        code = 'void f(void) { strcpy(dest, "constant"); }'
        findings = reg.match_decompiled(name="f", address="0x1000", c_code=code)
        assert not any(f.pattern_id == "strcpy_unbounded" for f in findings)

    def test_match_gets(self):
        reg = FunctionPatternRegistry()
        code = "void read_name(void) { char buf[32]; gets(buf); }"
        findings = reg.match_decompiled(name="read_name", address="0x1000", c_code=code)
        assert any(f.pattern_id == "gets_call" and f.severity == "critical" for f in findings)

    def test_match_format_string(self):
        reg = FunctionPatternRegistry()
        code = 'void show(char *user_msg) { printf(user_msg); }'
        findings = reg.match_decompiled(name="show", address="0x1000", c_code=code)
        assert any(f.pattern_id == "format_string" for f in findings)

    def test_match_system_requires_context(self):
        reg = FunctionPatternRegistry()
        code = "int run(char *user_cmd) { return system(user_cmd); }"
        findings = reg.match_decompiled(name="run", address="0x1000", c_code=code)
        assert any(f.pattern_id == "system_exec" for f in findings)

    def test_match_strings_credentials(self):
        reg = FunctionPatternRegistry()
        strings = [StringRecord(value="SuperSecretPassword1", address="0x402015")]
        findings = reg.match_strings(strings)
        assert any(f.pattern_id == "hardcoded_credential" for f in findings)
        assert findings[0].address == "0x402015"

    def test_match_strings_private_key(self):
        reg = FunctionPatternRegistry()
        strings = [StringRecord(value="-----BEGIN RSA PRIVATE KEY-----", address="0x403000")]
        findings = reg.match_strings(strings)
        assert any(f.pattern_id == "private_key_embedded" for f in findings)
        assert any(f.severity == "critical" for f in findings)

    def test_match_strings_sql(self):
        reg = FunctionPatternRegistry()
        strings = [StringRecord(value="SELECT * FROM users WHERE id = ", address="0x402030")]
        findings = reg.match_strings(strings)
        assert any(f.pattern_id == "sql_in_string" for f in findings)

    def test_benign_strings_no_hits(self):
        reg = FunctionPatternRegistry()
        strings = [StringRecord(value="Usage: app [-v] input", address="0x1")]
        assert reg.match_strings(strings) == []

    def test_custom_pattern_registration(self):
        reg = FunctionPatternRegistry()
        reg.register(FunctionPattern(
            pattern_id="custom_marker",
            title="Custom marker",
            description="test",
            cwe_id="CWE-9999",
            cvss_score=1.0,
            severity="info",
            regex=__import__("re").compile(r"VORSYGHTA_MARKER"),
            evidence_kinds=("strings",),
        ))
        hits = reg.match_strings([StringRecord(value="data VORSYGHTA_MARKER end")])
        assert hits[0].pattern_id == "custom_marker"

    def test_empty_code_no_hits(self):
        reg = FunctionPatternRegistry()
        assert reg.match_decompiled(name="x", address="0x0", c_code="") == []


# ---------------------------------------------------------------------------
# REAnalysisResult model
# ---------------------------------------------------------------------------

class TestREAnalysisResult:
    def _sample(self):
        result = REAnalysisResult(target_binary="/tmp/target")
        result.profile = BinaryProfile(
            path="/tmp/target", format=BinaryFormat.ELF, arch=Architecture.X64, bits=64,
        )
        result.functions = [FunctionRecord(name="main", address="0x401236", size=87)]
        result.strings = [StringRecord(value="Hello!", address="0x402004")]
        result.findings = [REFinding(
            pattern_id="strcpy_unbounded", title="t", cwe_id="CWE-120",
            cvss_score=9.0, severity="high", address="0x401236",
            function_name="main", evidence="strcpy(buf, input)", tool="r2ghidra",
        )]
        result.reversed_functions = [ReversedFunction(name="main", address="0x401236")]
        return result

    def test_summary(self):
        s = self._sample().summary()
        assert s["functions"] == 1
        assert s["findings"] == 1
        assert s["top_findings"][0]["pattern_id"] == "strcpy_unbounded"

    def test_notable_findings_sorted_by_cvss(self):
        result = self._sample()
        result.findings.append(REFinding(
            pattern_id="low_thing", title="low", cwe_id="CWE-693",
            cvss_score=3.0, severity="low",
        ))
        ranked = result.notable_findings
        assert ranked[0].cvss_score >= ranked[-1].cvss_score

    def test_to_dict_json_roundtrip(self):
        result = self._sample()
        d = result.to_dict()
        parsed = json.loads(result.to_json())
        assert parsed["summary"]["findings"] == d["summary"]["findings"]
        assert parsed["profile"]["arch"] == "x86-64"

    def test_save_creates_file(self, tmp_path):
        result = self._sample()
        path = tmp_path / "nested" / "out.json"
        result.save(str(path))
        saved = json.loads(path.read_text())
        assert saved["target_binary"] == "/tmp/target"


# ---------------------------------------------------------------------------
# Module pipeline (SSH mocked)
# ---------------------------------------------------------------------------

class FakeSafety:
    """Safety controller stub: allows everything, records commands."""

    def __init__(self):
        self.commands = []

    def validate_command(self, command):
        self.commands.append(command)
        return True, ""


class BlockingSafety:
    def validate_command(self, command):
        return False, "blocked by policy"


def _mock_ssh(monkeypatch, responses):
    """Replace execute_ssh_command with a canned dispatcher.

    responses: callable(command: str) -> dict(stdout=..., stderr=..., exit_code=...)
    """
    calls = []

    async def fake_execute(host, command, username="root", password="", timeout=60):
        calls.append({"host": host, "command": command, "timeout": timeout})
        return responses(command)

    monkeypatch.setattr(
        "vorsyghta.mcp.tools.vm_execute.execute_ssh_command", fake_execute
    )
    return calls


def _vm_responses():
    """Canned VM responses matching the pipeline's exact command shapes."""
    def respond(command):
        if command.startswith("test -f"):
            return {"stdout": "abc123deadbeef\n4096", "stderr": "", "exit_code": 0}
        if "rabin2 -I" in command:
            return {"stdout": RABIN2_INFO_OUTPUT, "stderr": "", "exit_code": 0}
        if "r2 -q -c 'afl'" in command:
            return {"stdout": R2_AFL_OUTPUT, "stderr": "", "exit_code": 0}
        if "rabin2 -z" in command:
            return {"stdout": RABIN2_STRINGS_OUTPUT, "stderr": "", "exit_code": 0}
        if "pdg @" in command:
            return {
                "stdout": (
                    "undefined8 handle_connection(char *input) {\n"
                    "  char buf [64];\n"
                    "  strcpy(buf, input);\n"
                    "  return 0;\n"
                    "}\n"
                ),
                "stderr": "", "exit_code": 0,
            }
        return {"stdout": "", "stderr": "", "exit_code": 0}
    return respond


@pytest.fixture
def module():
    return ReverseEngineeringModule(safety=FakeSafety())


class TestAnalyzeBinary:
    @pytest.mark.asyncio
    async def test_full_pipeline(self, monkeypatch, module):
        calls = _mock_ssh(monkeypatch, _vm_responses())
        result = await module.analyze_binary("/tmp/target", "10.0.100.5")

        # Profile parsed correctly
        assert result.profile.format == BinaryFormat.ELF
        assert result.profile.arch == Architecture.X64
        assert result.profile.sha256 == "abc123deadbeef"
        assert result.profile.mitigations.nx == MitigationStatus.DISABLED
        assert result.profile.mitigations.pie == MitigationStatus.ENABLED

        # Functions and strings collected
        assert any(f.name == "main" for f in result.functions)
        assert any(s.value == "Hello!" for s in result.strings)

        # String-kind finding: hardcoded password
        assert any(f.pattern_id == "hardcoded_credential" for f in result.findings)
        # Missing-mitigation findings (nx, canary, partial relro)
        assert any(f.pattern_id == "mitigation_nx_missing" for f in result.findings)
        assert any(f.pattern_id == "mitigation_canary_missing" for f in result.findings)
        # Code finding from decompiled main-adjacent function
        assert any(f.pattern_id == "strcpy_unbounded" for f in result.findings)

        # Decompilation happened for notable functions (main + handler)
        assert result.reversed_functions, "expected notable functions decompiled"
        assert result.reversed_functions[0].name in ("main", "sym.handle_connection")

        # Every executed command passed through the safety controller
        assert module.safety.commands, "safety validation must have run"
        assert result.tools_used

    @pytest.mark.asyncio
    async def test_findings_deduplicated(self, monkeypatch, module):
        calls = _mock_ssh(monkeypatch, _vm_responses())
        result = await module.analyze_binary("/tmp/target", "10.0.100.5")
        keys = [(f.pattern_id, f.address, f.function_name) for f in result.findings]
        assert len(keys) == len(set(keys))

    @pytest.mark.asyncio
    async def test_binary_missing_raises(self, monkeypatch, module):
        def respond(command):
            return {"stdout": "", "stderr": "No such file", "exit_code": 1}
        _mock_ssh(monkeypatch, respond)
        with pytest.raises(RESessionError, match="Binary not found"):
            await module.analyze_binary("/missing", "10.0.100.5")

    @pytest.mark.asyncio
    async def test_safety_block_raises(self, monkeypatch):
        module = ReverseEngineeringModule(safety=BlockingSafety())
        _mock_ssh(monkeypatch, _vm_responses())
        with pytest.raises(RESessionError, match="blocked by safety controller"):
            await module.analyze_binary("/tmp/target", "10.0.100.5")

    @pytest.mark.asyncio
    async def test_rabin2_missing_raises(self, monkeypatch, module):
        def respond(command):
            if "rabin2 -I" in command:
                return {"stdout": "", "stderr": "rabin2: command not found", "exit_code": 127}
            return {"stdout": "abc123\n4096", "stderr": "", "exit_code": 0}
        _mock_ssh(monkeypatch, respond)
        with pytest.raises(RESessionError, match="rabin2"):
            await module.analyze_binary("/tmp/target", "10.0.100.5")

    @pytest.mark.asyncio
    async def test_no_decompiler_recorded_as_error(self, monkeypatch, module):
        def respond(command):
            if "pdg @" in command:
                return {"stdout": "", "stderr": "", "exit_code": 1}
            return _vm_responses()(command)
        _mock_ssh(monkeypatch, respond)
        result = await module.analyze_binary("/tmp/target", "10.0.100.5")
        assert result.reversed_functions == []
        assert any("pdg" in e or "r2ghidra" in e for e in result.errors)
        # String + mitigation findings still produced
        assert any(f.pattern_id == "hardcoded_credential" for f in result.findings)

    @pytest.mark.asyncio
    async def test_all_commands_shlex_quoted(self, monkeypatch, module):
        calls = _mock_ssh(monkeypatch, _vm_responses())
        await module.analyze_binary("/tmp/target with spaces; rm -rf /", "10.0.100.5")
        for call in calls:
            assert "rm -rf /" not in call["command"].replace(
                "/tmp/target with spaces; rm -rf /", "QUOTED"
            )
        # The binary path must appear quoted
        assert any("'/tmp/target with spaces; rm -rf /'" in call["command"] for call in calls)


class TestNotableSelection:
    def test_main_and_dangerous_first(self):
        from vorsyghta.research.reverse_engineering import _select_notable
        funcs = [
            FunctionRecord(name="sym.print_banner", address="0x1", size=500),
            FunctionRecord(name="sym.system_helper", address="0x2", size=400),
            FunctionRecord(name="main", address="0x3", size=100),
            FunctionRecord(name="sym.strcpy_wrapper", address="0x4", size=300),
        ]
        selected = _select_notable(funcs, limit=3)
        assert selected[0].name == "main"
        assert any(f.name == "sym.strcpy_wrapper" for f in selected[:3])
        assert len(selected) == 3


class TestStandaloneModes:
    @pytest.mark.asyncio
    async def test_check_mitigations(self, monkeypatch, module):
        _mock_ssh(monkeypatch, _vm_responses())
        data = await module.check_mitigations("/tmp/target", "10.0.100.5")
        assert "nx" in data["missing"]
        assert "canary" in data["missing"]
        assert "partial relro" in data["missing"]
        assert data["profile"]["bits"] == 64
        assert data["findings"][0]["cwe_id"] == "CWE-693"

    @pytest.mark.asyncio
    async def test_find_rop_gadgets(self, monkeypatch, module):
        def respond(command):
            if "/R" in command:
                return {
                    "stdout": "0x0040123a 5e  pop rsi; ret\n0x00401241 5f  pop rdi; ret\n",
                    "stderr": "", "exit_code": 0,
                }
            return {"stdout": "abc123deadbeef\n4096", "stderr": "", "exit_code": 0}
        _mock_ssh(monkeypatch, respond)
        data = await module.find_rop_gadgets("/tmp/target", "10.0.100.5", grep="pop rdi")
        assert data["count"] == 2
        assert "pop rdi; ret" in data["gadgets"][1]

    @pytest.mark.asyncio
    async def test_diff_binaries(self, monkeypatch, module):
        def respond(command):
            if "function_diff.txt" in command and "head -200" in command:
                return {
                    "stdout": (
                        "4a5,6\n"
                        "> 0x00401300 1 42 sym.patched_check\n"
                        "> 0x00401400 1 20 sym.new_helper\n"
                        "7a9\n"
                        "< 0x00401300 1 45 sym.vuln_check\n"
                    ),
                    "stderr": "", "exit_code": 0,
                }
            if "symbol_diff.txt" in command and "head -100" in command:
                return {"stdout": "12a13\n> 43: 0x00401300 FUNC GLOBAL patched_check", "stderr": "", "exit_code": 0}
            if "mkdir -p" in command:
                return {"stdout": "", "stderr": "", "exit_code": 0}
            if command.startswith("rabin2 -s"):
                return {"stdout": "symbols...", "stderr": "", "exit_code": 0}
            if "r2 -q -c 'afl'" in command:
                return {"stdout": R2_AFL_OUTPUT, "stderr": "", "exit_code": 0}
            return {"stdout": "=== DIFF COMPLETE ===", "stderr": "", "exit_code": 0}
        _mock_ssh(monkeypatch, respond)
        data = await module.diff_binaries("/tmp/old", "/tmp/new", "10.0.100.5")
        assert "sym.patched_check" in data["added_functions"]
        assert "sym.vuln_check" in data["removed_functions"]


# ---------------------------------------------------------------------------
# Reporting bridge
# ---------------------------------------------------------------------------

class TestReporting:
    def test_module_generate_report(self, module):
        result = REAnalysisResult(target_binary="/tmp/target")
        result.profile = BinaryProfile(path="/tmp/target", format=BinaryFormat.ELF, bits=64)
        result.findings = [REFinding(
            pattern_id="gets_call", title="Use of gets()",
            description="d", cwe_id="CWE-242", cvss_score=9.8, severity="critical",
            address="0x401300", function_name="main", evidence="gets(buf)",
            tool="r2ghidra",
        )]
        result.tools_used = ["rabin2", "radare2", "r2ghidra"]
        report = module.generate_report(result, client="Acme")
        assert report.client == "Acme"
        assert report.findings[0].cwe_id == "CWE-242"
        assert report.findings[0].discovery_method == "binary_analysis"
        assert "binary" in report.methodology.lower()

    def test_report_generator_from_re_findings(self):
        from vorsyghta.research.vuln_report import ReportGenerator
        result = REAnalysisResult(target_binary="/tmp/target")
        result.findings = [
            REFinding(pattern_id="a", title="High finding", cwe_id="CWE-120",
                      cvss_score=9.0, severity="high", evidence="strcpy(x, y)"),
            REFinding(pattern_id="b", title="Low finding", cwe_id="CWE-693",
                      cvss_score=3.0, severity="low", evidence="no pie"),
        ]
        report = ReportGenerator().generate_from_re_findings(result)
        assert report.findings[0].severity == "high"
        assert report.findings[0].discovery_method == "binary_analysis"
        assert "cwe.mitre.org" in report.findings[0].references[0]

    def test_report_generator_accepts_dicts(self):
        from vorsyghta.research.vuln_report import ReportGenerator

        class _Result:
            findings = [{"title": "Dict finding", "cwe_id": "CWE-78",
                         "cvss_score": 9.0, "severity": "high", "evidence": "system(x)"}]
            target_binary = "/tmp/target"
            tools_used = ["radare2"]

        report = ReportGenerator().generate_from_re_findings(_Result())
        assert report.findings[0].cwe_id == "CWE-78"


# ---------------------------------------------------------------------------
# MCP integration
# ---------------------------------------------------------------------------

class TestMCPRegistration:
    def test_tool_registered_in_discovery_list(self):
        from vorsyghta.mcp.tools.discovery_tools import DISCOVERY_TOOLS
        names = [t.name for t in DISCOVERY_TOOLS]
        assert "discovery_re_analyze" in names

    def test_tool_schema(self):
        from vorsyghta.mcp.tools.discovery_tools import DISCOVERY_TOOLS
        tool = next(t for t in DISCOVERY_TOOLS if t.name == "discovery_re_analyze")
        assert tool.inputSchema["required"] == ["attacker_vm_id", "target_binary"]
        modes = tool.inputSchema["properties"]["mode"]["enum"]
        assert set(modes) == {"analyze", "mitigations", "rop", "diff"}

    def test_server_routes_tool(self):
        from vorsyghta.mcp.server import VorsyghtaMCPServer
        server = VorsyghtaMCPServer()
        names = [t.name for t in server.get_tools()]
        assert "discovery_re_analyze" in names

    def test_handler_routes_re_analyze(self):
        """handle_discovery_tools dispatches discovery_re_analyze."""
        import inspect
        from vorsyghta.mcp.tools import discovery_tools
        src = inspect.getsource(discovery_tools.handle_discovery_tools)
        assert "discovery_re_analyze" in src

    def test_exports(self):
        import vorsyghta.research as research
        assert hasattr(research, "ReverseEngineeringModule")
        assert hasattr(research, "REAnalysisResult")
        assert hasattr(research, "FunctionPatternRegistry")
        assert "ReverseEngineeringModule" in research.__all__
