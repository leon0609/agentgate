"""Metadata-only data models for AgentGate Test-Slop static analysis and micro-mutation."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal["BLOCK", "WARN", "INFO"]
Language = Literal["python", "typescript", "javascript"]
MutantStatus = Literal["KILLED", "TIMEOUT_KILLED", "ESCAPED", "SKIPPED_BUDGET", "ERROR"]
MutationRunStatus = Literal[
    "NOT_RUN",
    "COMPLETED",
    "PARTIAL_BUDGET_REACHED",
    "DEGRADED_ASYNC_RECOMMENDED",
    "BASELINE_FAILED",
    "NO_MUTANTS",
]


@dataclass(frozen=True)
class Finding:
    """A single deterministic static-analysis finding (metadata-safe, no raw code)."""

    rule_id: str
    severity: Severity
    category: str
    file: str
    line: int
    test_name: str
    message: str

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "file": self.file,
            "line": self.line,
            "test_name": self.test_name,
            "message": self.message,
        }


@dataclass(frozen=True)
class WaiverRecord:
    """An audited inline or `.agentgateignore` waiver."""

    rule_id: str
    file: str
    line: int
    test_name: str
    reason: str
    source: str = "inline"

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "file": self.file,
            "line": self.line,
            "test_name": self.test_name,
            "source": self.source,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class FileDiffPair:
    """Before/after file contents and changed line numbers for a single file."""

    path: str
    language: Language
    is_test_file: bool
    before_content: str | None
    after_content: str | None
    added_lines: frozenset[int] = field(default_factory=frozenset)
    removed_lines: frozenset[int] = field(default_factory=frozenset)
    disk_path: str | None = None


@dataclass(frozen=True)
class MutantRecord:
    """Result for a single deterministic micro-mutant (metadata-safe)."""

    operator: str
    file: str
    line: int
    status: MutantStatus
    duration_ms: int
    description: str

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "operator": self.operator,
            "file": self.file,
            "line": self.line,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "description": self.description,
        }


@dataclass
class MutationReport:
    """Summary report for targeted diff micro-mutation."""

    status: MutationRunStatus = "NOT_RUN"
    notice: str = ""
    effective_test_cmd: list[str] = field(default_factory=list)
    coverage_stripped: bool = False
    baseline_seconds: float = 0.0
    baseline_limit_seconds: float = 25.0
    elapsed_seconds: float = 0.0
    timeout_cap_seconds: float = 60.0
    total_mutants: int = 0
    executed_mutants: int = 0
    killed: int = 0
    timeout_killed: int = 0
    escaped: int = 0
    skipped_budget: int = 0
    mutants: list[MutantRecord] = field(default_factory=list)

    @property
    def kill_rate(self) -> float | None:
        if self.executed_mutants == 0:
            return None
        return round((self.killed + self.timeout_killed) / self.executed_mutants * 100.0, 2)

    @property
    def escaped_mutants(self) -> list[MutantRecord]:
        return [m for m in self.mutants if m.status == "ESCAPED"]

    def escaped_operator_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for m in self.escaped_mutants:
            counts[m.operator] = counts.get(m.operator, 0) + 1
        return dict(sorted(counts.items()))

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "notice": self.notice,
            "coverage_stripped": self.coverage_stripped,
            "baseline_seconds": round(self.baseline_seconds, 3),
            "baseline_limit_seconds": self.baseline_limit_seconds,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "timeout_cap_seconds": self.timeout_cap_seconds,
            "total_mutants": self.total_mutants,
            "executed_mutants": self.executed_mutants,
            "killed": self.killed,
            "timeout_killed": self.timeout_killed,
            "escaped": self.escaped,
            "skipped_budget": self.skipped_budget,
            "kill_rate_pct": self.kill_rate,
            "escaped_mutants": [m.to_metadata_dict() for m in self.escaped_mutants],
            "all_mutants": [m.to_metadata_dict() for m in self.mutants],
        }


@dataclass
class TestSlopReport:
    """Top-level AgentGate anti-test-slop scan result (100% offline, metadata-safe)."""

    version: str
    mode: str
    files_scanned: int
    test_files_scanned: int
    production_files_scanned: int
    elapsed_ms: int
    findings: list[Finding] = field(default_factory=list)
    waivers_used: list[WaiverRecord] = field(default_factory=list)
    mutation: MutationReport | None = None
    blocked: bool = False

    @property
    def block_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "BLOCK")

    @property
    def warn_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "WARN")

    @property
    def verdict(self) -> Literal["PASS", "WARN", "BLOCK"]:
        if self.blocked:
            return "BLOCK"
        if self.warn_count > 0 or (self.mutation is not None and self.mutation.escaped > 0):
            return "WARN"
        return "PASS"

    def rule_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
        return dict(sorted(counts.items()))

    def to_metadata_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool": "agentgate",
            "module": "test_slop",
            "version": self.version,
            "mode": self.mode,
            "zero_source_egress": True,
            "metadata_only": True,
            "offline": True,
            "network_calls": 0,
            "verdict": self.verdict,
            "status": "BLOCKED" if self.blocked else "PASS",
            "summary": {
                "files_scanned": self.files_scanned,
                "test_files_scanned": self.test_files_scanned,
                "production_files_scanned": self.production_files_scanned,
                "block_count": self.block_count,
                "warn_count": self.warn_count,
                "waivers_used_count": len(self.waivers_used),
                "elapsed_ms": self.elapsed_ms,
            },
            "rule_counts": self.rule_counts(),
            "findings": [f.to_metadata_dict() for f in self.findings],
            "waivers_used": [w.to_metadata_dict() for w in self.waivers_used],
        }
        if self.mutation is not None:
            payload["mutation"] = self.mutation.to_metadata_dict()
        return payload
