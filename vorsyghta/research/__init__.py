"""
Zero-Day Research Module (community edition)

This package contains the discovery and vulnerability research toolchain
that extends Vorsyghta beyond known-vulnerability scanning into finding
*new* (zero-day) vulnerabilities.

Modules:
    - fuzzing_methods: Smart fuzzing input generation methods
    - finding_classifier: Classify and score discovered findings
    - vuln_report: Vulnerability report generation with CVSS scoring
    - engagement: Client engagement scope manager (rules of engagement,
                  target inventories, legal framework, authorization)
    - disclosure: Vulnerability disclosure workflow (CVE coordination,
                  vendor notification, embargo tracking, public disclosure)
    - re_models: RE data models (BinaryProfile, REFinding, REAnalysisResult)
    - re_patterns: Binary vulnerability pattern registry (CWE-mapped)
    - llm_mutator: LLM-guided mutation for smart fuzz input generation
"""

from .fuzzing_methods import (
    FuzzResult, FuzzMethod, StatefulSessionFuzzer, RaceConditionFuzzer,
    JavaDeserializationFuzzer, SpELInjectionFuzzer, IDORFuzzer,
    split_response, is_anomaly, classify_cwe,
)
from .finding_classifier import ClassifiedFinding
from .vuln_report import VulnerabilityFinding, VulnerabilityReport, ReportGenerator
from .engagement import (
    EngagementManager, Engagement, RulesOfEngagement, LegalFramework,
    TargetEntry, TargetType, ResearchMethod, EngagementStatus, AuthorizationType,
)
from .disclosure import (
    DisclosureManager, DisclosureRecord, VendorContact, VendorResponse,
    DisclosureStatus, DisclosureTimeline,
)
from .re_models import (
    Architecture, BinaryFormat, MitigationStatus, Mitigations,
    BinaryProfile, FunctionRecord, StringRecord, REFinding,
    ReversedFunction, REAnalysisResult, RESessionError,
)
from .re_patterns import (
    FunctionPattern, FunctionPatternRegistry, MITIGATION_CHECKS,
)
from .llm_mutator import LLMMutator, MutationStrategy, MutationResult

__all__ = [
    # Fuzzing
    "FuzzResult",
    "FuzzMethod",
    "StatefulSessionFuzzer",
    "RaceConditionFuzzer",
    "JavaDeserializationFuzzer",
    "SpELInjectionFuzzer",
    "IDORFuzzer",
    "split_response",
    "is_anomaly",
    "classify_cwe",
    # Finding classification
    "ClassifiedFinding",
    # Vulnerability reporting
    "VulnerabilityFinding",
    "VulnerabilityReport",
    "ReportGenerator",
    # Engagement management
    "EngagementManager",
    "Engagement",
    "RulesOfEngagement",
    "LegalFramework",
    "TargetEntry",
    "TargetType",
    "ResearchMethod",
    "EngagementStatus",
    "AuthorizationType",
    # Disclosure workflow
    "DisclosureManager",
    "DisclosureRecord",
    "VendorContact",
    "VendorResponse",
    "DisclosureStatus",
    "DisclosureTimeline",
    # Reverse engineering models
    "Architecture",
    "BinaryFormat",
    "MitigationStatus",
    "Mitigations",
    "BinaryProfile",
    "FunctionRecord",
    "StringRecord",
    "REFinding",
    "ReversedFunction",
    "REAnalysisResult",
    "RESessionError",
    "FunctionPattern",
    "FunctionPatternRegistry",
    "MITIGATION_CHECKS",
    # LLM mutation
    "LLMMutator",
    "MutationStrategy",
    "MutationResult",
]
