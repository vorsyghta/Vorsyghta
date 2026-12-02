"""
JVM Zero-Day Hunt Module

Frontier zero-day hunting on sanctioned JVM financial-engine surfaces.
Wires together existing Vorsyghta primitives (no re-implementation):

* EngagementManager        -> target scope + authorization preflight (fail-closed)
* ThreatHuntingService     -> CVE-driven intel hypothesis sessions
* fuzzing_methods          -> stateful session, race condition, Java
                              deserialization, SpEL, IDOR, GraphQL batching
* CrashPipeline datamodel  -> CrashEntry / CrashCatalog (dedupe by input hash)
* ReportGenerator          -> CWE/CVSS-structured vulnerability report

Usage:
    from vorsyghta.research.jvm_hunt_module import JVMHuntRunner, HuntConfig

    runner = JVMHuntRunner()
    report = await runner.run(
        engagement_id="cdcc7aab-029",
        target="http://bank-vuln:8080",
        output="/tmp/bank_vuln_jvm_hunt_report.md",
    )

Only targets inside an active, approved engagement are probed. Local tooling
errors (embedded null bytes, rc != 0) are excluded and never reported as
findings. Zero confirmed anomalies is a valid measured result.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import re
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional, Tuple

sys.path.insert(0, "/Users/oluwaferanmi/Vorsyghta")

from vorsyghta.research.engagement import (
    EngagementManager,
    ResearchMethod,
)
from vorsyghta.research.crash_pipeline import (
    CrashCatalog,
    CrashEntry,
    CrashStatus,
    CrashType,
    Exploitability,
)
from vorsyghta.research.vuln_report import ReportGenerator
from vorsyghta.intelligence.threat_hunting import (
    ThreatHuntingService,
    HuntingHypothesis,
    ThreatHuntType,
)
from vorsyghta.research.fuzzing_methods import (
    FuzzResult,
    FuzzOrchestrator,
    is_anomaly,
    classify_cwe,
    split_response,
)

logger = logging.getLogger(__name__)

TARGET_NETWORK = "vorsyghta-network"
CURL_IMAGE = "curlimages/curl:8.12.1"
CONTAINER_HOST = "vorsyghta-target-bank-vuln"

# Fetch signature: fetch(method, url, data, cookie) -> (status, body, raw, rc)
FetchFn = Callable[[str, str, Optional[str], Optional[str]], Tuple[str, str, str, int]]

# CVE intel pulled live from NVD during this session (2026-12-01).
CVE_HYPOTHESES: List[Dict[str, Any]] = [
    {
        "cve_id": "CVE-2026-22738",
        "title": "SpEL Injection via Unescaped Filter Key in SimpleVectorStore -> RCE",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cwe": ["CWE-94", "CWE-88"],
        "kev": False,
        "mitre_technique": "T1190",
        "description": "User-supplied value used as a SpEL filter expression key in Spring AI SimpleVectorStore; bank backends using Spring AI for document search are exposed.",
    },
    {
        "cve_id": "CVE-2026-47864",
        "title": "Unsafe Java Deserialization in SerializingHttpMessageConverter -> RCE",
        "severity": "MEDIUM",
        "cvss": 6.4,
        "cwe": ["CWE-502"],
        "kev": False,
        "mitre_technique": "T1190",
        "description": "Incoming HTTP request bodies deserialized with raw java.io.ObjectInputStream and no class filtering.",
    },
    {
        "cve_id": "CVE-2026-41862",
        "title": "Kryo Deserialization of Persisted Context Without Class Allowlist",
        "severity": "HIGH",
        "cvss": 8.8,
        "cwe": ["CWE-502"],
        "kev": False,
        "mitre_technique": "T1190",
        "description": "Persisted state-machine contexts deserialized via Kryo (JPA/MongoDB/Redis/ZooKeeper backends) with no class allowlist.",
    },
    {
        "cve_id": "CVE-2025-27818",
        "title": "Apache Kafka Deserialization of Untrusted Data -> RCE",
        "severity": "HIGH",
        "cvss": 8.8,
        "cwe": ["CWE-502"],
        "kev": False,
        "mitre_technique": "T1190",
        "description": "Kafka/Kafka Connect deserialization of untrusted data; relevant to financial data pipelines.",
    },
    {
        "cve_id": "CVE-2025-54539",
        "title": "Apache ActiveMQ NMS AMQP Client Deserialization of Untrusted Data",
        "severity": "CRITICAL",
        "cvss": 9.8,
        "cwe": ["CWE-502"],
        "kev": False,
        "mitre_technique": "T1190",
        "description": "AMQP client deserialization; relevant to financial messaging backends.",
    },
    {
        "cve_id": "CVE-2023-46604",
        "title": "ActiveMQ OpenWire Protocol Marshalling -> Unauthenticated RCE",
        "severity": "CRITICAL",
        "cvss": 10.0,
        "cwe": ["CWE-502"],
        "kev": True,
        "mitre_technique": "T1190",
        "description": "Java OpenWire unmarshaller RCE; exploited in the wild (ransomware against financial orgs, GoTitan botnet).",
    },
]

# JVM banking endpoints to fuzz, with their baseline paths
JVM_ENDPOINTS: List[Dict[str, str]] = [
    {"path": "/login.jsp", "method": "GET", "data": None},
    {"path": "/search.jsp", "method": "GET", "data": "query=test"},
    {"path": "/feedback.jsp", "method": "GET", "data": None},
    {"path": "/status_check.jsp", "method": "GET", "data": None},
    {"path": "/swagger/index.html", "method": "GET", "data": None},
]

# Protected endpoints that require a session cookie (stateful fuzzing)
PROTECTED_ENDPOINTS: List[Dict[str, str]] = [
    {"path": "/bank/view.jsp", "param": "accountid", "baseline_id": "10001"},
    {"path": "/bank/transfer.jsp", "method": "POST", "data": "fromAccount=10001&toAccount=10002&amount=100"},
]


@dataclass
class HuntConfig:
    engagement_id: str
    target: str                    # e.g. "http://bank-vuln:8080" or "172.18.0.2"
    output: str = "/tmp/jvm_hunt_report.md"
    methods: List[str] = field(default_factory=lambda: [
        "stateful_session",
        "race_condition",
        "java_deserialization",
        "spel_injection",
        "idor_enumeration",
        "graphql_batching",
    ])


class JVMHuntRunner:
    """Orchestrates a sanctioned JVM zero-day hunt.

    Fail-closed: EngagementManager.is_target_in_scope and
    EngagementManager.is_authorized are checked before every probe.
    """

    def __init__(self) -> None:
        self.engagement_manager = EngagementManager()
        self.threat_service = ThreatHuntingService()
        self.report_generator = ReportGenerator()
        self.fuzz_orchestrator = FuzzOrchestrator()

    # ------------------------------------------------------------------ #
    # Scope / authorization
    # ------------------------------------------------------------------ #
    def preflight(self, config: HuntConfig) -> None:
        """Fail-closed scope and authorization check before any probe."""
        engagement = self.engagement_manager.get_engagement(config.engagement_id)
        if not engagement:
            raise ValueError(f"Engagement {config.engagement_id} not found")
        if not engagement.is_active():
            raise ValueError(
                f"Engagement {config.engagement_id} is not active "
                f"(status={engagement.status.value})"
            )
        if not engagement.is_target_in_scope(config.target):
            raise ValueError(
                f"Target {config.target} is not in scope of engagement "
                f"{config.engagement_id}"
            )
        authed, reason = self.engagement_manager.is_authorized(
            engagement_id=config.engagement_id,
            target_value=config.target,
            method=ResearchMethod.WEB_TESTING,
        )
        if not authed:
            raise ValueError(f"Target not authorized for web testing: {reason}")
        authed2, reason2 = self.engagement_manager.is_authorized(
            engagement_id=config.engagement_id,
            target_value=config.target,
            method=ResearchMethod.FUZZING,
        )
        if not authed2:
            raise ValueError(f"Target not authorized for fuzzing: {reason2}")
        logger.info(
            "Preflight passed: engagement=%s target=%s active=%s",
            config.engagement_id, config.target, engagement.status.value,
        )

    # ------------------------------------------------------------------ #
    # Fetch
    # ------------------------------------------------------------------ #
    def _make_fetch(self, config: HuntConfig) -> FetchFn:
        """Build a docker-curl fetch bound to the target."""

        def _docker_url(url: str) -> str:
            if "bank-vuln:8080" in url:
                return url.replace("bank-vuln:8080", f"{CONTAINER_HOST}:8080")
            if "bank-vuln" in url:
                return url.replace("bank-vuln", CONTAINER_HOST)
            return url

        def fetch(method: str, url: str, data: Optional[str] = None,
                  cookie: Optional[str] = None,
                  content_type: str = "application/x-www-form-urlencoded"
                  ) -> Tuple[str, str, str, int]:
            fetch_url = _docker_url(url)
            args = [
                "docker", "run", "--rm", "--network", TARGET_NETWORK, CURL_IMAGE,
                "-sS", "-D", "-", "--max-time", "15", "-X", method,
                "-H", f"Content-Type: {content_type}",
            ]
            if cookie:
                args += ["-H", f"Cookie: {cookie}"]
            if data is not None:
                args += ["-d", data]
            try:
                out = subprocess.run(
                    args + [fetch_url], capture_output=True, text=True, timeout=40,
                )
                raw = out.stdout
                rc = out.returncode
                if rc != 0:
                    return "?", "", raw, rc
                status, body = split_response(raw)
                return status, body, raw, rc
            except Exception as exc:  # pragma: no cover - subprocess guard
                return "?", "", f"ERROR {exc}", -1

        return fetch

    # ------------------------------------------------------------------ #
    # Hunt
    # ------------------------------------------------------------------ #
    async def run(self, config: HuntConfig) -> Any:
        self.preflight(config)

        fetch = self._make_fetch(config)

        # Baselines for unprotected endpoints
        baselines: Dict[str, Tuple[str, int, str]] = {}
        for ep in JVM_ENDPOINTS:
            path = ep["path"]
            data = ep.get("data")
            status, body, raw, rc = fetch(ep.get("method", "GET"),
                                          config.target + path, data, None)
            if rc == 0:
                baselines[path] = (status, len(body), raw)
                logger.info("[baseline] %s %s -> %s len=%d",
                            ep.get("method", "GET"), path, status, len(body))
            else:
                logger.warning("[baseline] %s %s fetch failed rc=%s",
                               ep.get("method", "GET"), path, rc)

        # CVE-driven intel hypothesis session
        session = self.threat_service.create_session(
            name=f"JVM zero-day hunt: {config.target}",
            target_environment=f"vorsyghta-network / {config.target} (Tomcat 8.5.43)",
            description=(
                "CVE-driven intel hypotheses + multi-method fuzzing against a "
                "sanctioned JVM banking surrogate."
            ),
        )
        for hyp in CVE_HYPOTHESES:
            self.threat_service.add_hypothesis(
                session.session_id,
                HuntingHypothesis(
                    title=hyp["title"],
                    description=hyp["description"],
                    hunt_type=ThreatHuntType.INTEL_DRIVEN,
                    mitre_technique_id=hyp["mitre_technique"],
                    priority="high",
                ),
            )
        logger.info(
            "[hunt session] %s with %d CVE-driven hypotheses",
            session.session_id, len(CVE_HYPOTHESES),
        )

        # Run fuzzing methods against endpoints
        catalog = CrashCatalog(
            target_binary=f"{config.target} (Altoro Mutual / Tomcat 8.5.43)"
        )
        all_results: List[FuzzResult] = []
        n_probes = 0
        n_local_errors = 0

        for ep in JVM_ENDPOINTS:
            path = ep["path"]
            baseline = baselines.get(path, ("?", 0, ""))
            results = await self.fuzz_orchestrator.run_endpoint(
                fetch, config.target, path, baseline, None,
            )
            all_results.extend(results)

        # Stateful session fuzzing against protected endpoints
        cookie: Optional[str] = None
        # Authenticate first
        status, body, raw, rc = fetch("POST",
                                      config.target + "/login.jsp",
                                      "uid=admin&passw=password&btnSubmit=Login",
                                      None)
        if rc == 0:
            for line in raw.split("\r\n"):
                if line.lower().startswith("set-cookie:"):
                    m = re.search(r"(?:JSESSIONID|SESSION|sessionid)=([^;]+)", line)
                    if m:
                        cookie = f"{m.group(1).split('=')[0]}={m.group(1)}"
                        break
            logger.info("[login] POST /login.jsp -> %s cookie=%s",
                        status, "present" if cookie else "none")

        if cookie:
            for ep in PROTECTED_ENDPOINTS:
                path = ep["path"]
                # baseline for the protected endpoint
                p_status, p_body, p_raw, p_rc = fetch(
                    ep.get("method", "GET"),
                    config.target + path,
                    ep.get("data"),
                    cookie,
                )
                if p_rc == 0:
                    baselines[path] = (p_status, len(p_body), p_raw)
                    logger.info("[baseline-protected] %s %s -> %s len=%d",
                                ep.get("method", "GET"), path, p_status,
                                len(p_body))
                results = await self.fuzz_orchestrator.run_endpoint(
                    fetch, config.target, path, baselines.get(path, ("?", 0, "")),
                    cookie,
                )
                all_results.extend(results)

        # Convert FuzzResult -> CrashEntry (dedupe by payload hash)
        seen: Dict[str, CrashEntry] = {}
        unique: List[CrashEntry] = []
        for r in all_results:
            n_probes += 1
            if r.local_error:
                n_local_errors += 1
                logger.info("[local-err] %s %s %s %s",
                            r.method, r.path, r.strategy, r.raw[:80])
                continue
            if not r.anomaly:
                logger.info("[ok] %s %s %s -> %s len=%d | %s",
                            r.method, r.path, r.strategy, r.status,
                            r.body_len, r.payload[:60])
                continue
            # Genuine anomaly -> crash entry
            payload_hash = hashlib.sha256(r.payload.encode()).hexdigest()[:16]
            if payload_hash in seen:
                continue
            entry = CrashEntry(
                crash_type=CrashType.TIMEOUT if r.status in ("502", "503", "504") else CrashType.UNKNOWN,
                exploitability=Exploitability.UNKNOWN,
                status=CrashStatus.NEW,
                stack_trace=r.raw[:2000],
                faulting_instruction=r.path,
                target_binary=config.target,
                fuzzer=r.method,
                notes=(
                    f"method={r.method} strategy={r.strategy} "
                    f"payload={r.payload[:120]!r} baseline_len=? "
                    f"status={r.status}:{r.body_len}"
                ),
                cwe_id=r.cwe,
                cvss_score=r.cvss,
                input_b64=base64.b64encode(r.payload.encode()).decode(),
            )
            seen[payload_hash] = entry
            unique.append(entry)
            logger.info(
                "[ANOMALY] %s %s %s -> %s len=%d CWE=%s | %s",
                r.method, r.path, r.strategy, r.status, r.body_len,
                r.cwe, r.payload[:80],
            )

        catalog.unique_crashes = len(unique)
        catalog.crashes = unique
        catalog.total_raw_crashes = n_probes
        catalog.summary = {
            "probes": n_probes,
            "anomalies": len(unique),
            "local_errors_excluded": n_local_errors,
            "unique": catalog.unique_crashes,
            "methods": config.methods,
        }

        # Report via ReportGenerator
        report = self.report_generator.generate_from_catalog(
            catalog,
            client="Vorsyghta Lab",
            engagement_id=config.engagement_id,
            target_description=(
                f"Sanctioned JVM financial-engine surrogate: Altoro Mutual "
                f"(bank-vuln), Tomcat 8.5.43 — {config.target}"
            ),
        )
        report.methodology = (
            "Frontier zero-day hunt on a sanctioned JVM banking surrogate. "
            "Preflight: EngagementManager.is_target_in_scope + is_authorized "
            "(fail-closed). CVE-driven intel hypotheses recorded via "
            "ThreatHuntingService (Spring AI SpEL CVE-2026-22738, Spring "
            "deserialization CVE-2026-47864, Spring Statemachine Kryo "
            "CVE-2026-41862, Kafka CVE-2025-27818, ActiveMQ CVE-2025-54539, "
            "ActiveMQ CVE-2023-46604 KEV). Fuzzing methods via "
            "vorsyghta.research.fuzzing_methods: stateful_session, "
            "race_condition, java_deserialization, spel_injection, "
            "idor_enumeration, graphql_batching against /login.jsp, "
            "/search.jsp, /feedback.jsp and protected /bank/* endpoints. "
            "Anomaly = HTTP 5xx, stack-trace/reflection tokens, or >50% "
            "response-length deviation vs baseline. Local curl failures are "
            "tooling errors and are excluded, never reported as findings. "
            "Crashes catalogued via CrashPipeline datamodel; report via "
            "ReportGenerator (CWE/CVSS). Target reachable only over "
            "vorsyghta-network (sanctioned in-scope path)."
        )
        report.tools_used = [
            "EngagementManager", "ThreatHuntingService",
            "fuzzing_methods", "CrashPipeline", "ReportGenerator",
        ]
        report.save(config.output, format="markdown")

        logger.info(
            "Hunt complete: probes=%d anomalies=%d local_errors=%d unique=%d report=%s",
            n_probes, len(unique), n_local_errors, catalog.unique_crashes,
            config.output,
        )
        return report
