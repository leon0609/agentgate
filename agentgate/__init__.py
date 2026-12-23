"""AgentGate Suite — Unified AI Agent Security & Anti-Test-Slop Verification Suite.

Zero-dependency Python 3.12 stdlib product suite unifying:
- SkillGuard (SW-20261222-C01): Offline coding-agent skill & dotfile security scanner (SEC-01..SEC-07)
- TestGate (C02-A4): Hardened Diff AST anti-test-slop analyzer (TSG-01..05, TSG-07) + <=60s micro-mutation
"""

from __future__ import annotations

__version__ = "0.1.0"
SUITE_NAME = "AgentGate Suite"
FAMILY_ID = "FAM-AGENTGATE"

from .skill_scanner import (
    SKILL_RULES,
    SkillAuditReport,
    SkillFinding,
    SkillWaiverRecord,
    audit_skill_path,
    audit_skill_text,
    list_skill_rules,
)
from .test_slop import (
    MUTATION_OPERATORS_CATALOG,
    STATIC_RULES_CATALOG,
    FileDiffPair,
    Finding,
    MutantRecord,
    MutationReport,
    TestSlopReport,
    WaiverRecord,
    analyze_python_diff,
    analyze_ts_diff,
    run_targeted_micro_mutation,
    run_test_slop_scan,
)

__all__ = [
    "__version__",
    "SUITE_NAME",
    "FAMILY_ID",
    "SKILL_RULES",
    "SkillAuditReport",
    "SkillFinding",
    "SkillWaiverRecord",
    "audit_skill_path",
    "audit_skill_text",
    "list_skill_rules",
    "STATIC_RULES_CATALOG",
    "MUTATION_OPERATORS_CATALOG",
    "FileDiffPair",
    "Finding",
    "MutantRecord",
    "MutationReport",
    "TestSlopReport",
    "WaiverRecord",
    "analyze_python_diff",
    "analyze_ts_diff",
    "run_targeted_micro_mutation",
    "run_test_slop_scan",
]
