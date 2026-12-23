"""Terminal, metadata-only JSON, and zero-source-leak Markdown Badge reporter for AgentGate Suite."""

from __future__ import annotations

import json
import sys
from typing import Any, Union

from ._models import MutationReport, TestSlopReport
from .skill_scanner import SKILL_RULE_IDS, SkillAuditReport
from .test_slop import MUTATION_OPERATOR_IDS, TSG_RULE_IDS

AgentGateReport = Union[SkillAuditReport, TestSlopReport]

ALLOWED_RULE_IDS: frozenset[str] = SKILL_RULE_IDS | TSG_RULE_IDS
ALLOWED_VERDICTS: frozenset[str] = frozenset({"PASS", "WARN", "BLOCK"})
ALLOWED_MUTATION_STATUSES: frozenset[str] = frozenset(
    {
        "NOT_RUN",
        "COMPLETED",
        "PARTIAL_BUDGET_REACHED",
        "DEGRADED_ASYNC_RECOMMENDED",
        "BASELINE_FAILED",
        "NO_MUTANTS",
    }
)


def _c(text: str, code: str, use_color: bool) -> str:
    if not use_color:
        return text
    return f"\033[{code}m{text}\033[0m"


def supports_color() -> bool:
    return hasattr(sys.stdout, "isatty") and sys.stdout.isatty()


def format_json_report(report: AgentGateReport) -> str:
    """Serialize strictly metadata-only JSON (zero_source_egress: true, zero raw source snippets)."""
    if isinstance(report, SkillAuditReport):
        payload = report.to_metadata_dict(include_excerpts=False)
    else:
        payload = report.to_metadata_dict()
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _safe_rule_counts(raw_counts: dict[str, int]) -> list[tuple[str, int]]:
    safe: list[tuple[str, int]] = []
    for rule_id, count in sorted(raw_counts.items()):
        if rule_id in ALLOWED_RULE_IDS and isinstance(count, int) and count > 0:
            safe.append((rule_id, count))
    return safe


def _safe_operator_counts(mutation: MutationReport) -> list[tuple[str, int]]:
    raw = mutation.escaped_operator_counts()
    safe: list[tuple[str, int]] = []
    for op, count in sorted(raw.items()):
        if op in MUTATION_OPERATOR_IDS and isinstance(count, int) and count > 0:
            safe.append((op, count))
    return safe


def format_markdown_badge(report: AgentGateReport) -> str:
    """Render a strictly zero-source-leak, zero-secret Markdown PR comment & community Audit Badge.

    Security invariant: ONLY allowlisted rule IDs, allowlisted mutation operator IDs,
    verdict enums, and numeric counters are emitted. ZERO source snippets, ZERO secrets,
    ZERO file paths, ZERO test names, ZERO waiver reasons, and ZERO external CDN/image URLs.
    """
    verdict = report.verdict if report.verdict in ALLOWED_VERDICTS else "BLOCK"
    lines: list[str] = []

    if isinstance(report, SkillAuditReport):
        rule_counts = _safe_rule_counts(report.rule_counts())
        rules_summary = ", ".join(f"`{rid}` (x{cnt})" for rid, cnt in rule_counts) if rule_counts else "`none`"

        lines.append(f"### AgentGate Suite v{report.version} — Skill & Config Security Audit (`{verdict}`)")
        lines.append("")
        lines.append(
            f"> **Verdict:** `{verdict}` | **Files Scanned:** `{int(report.files_scanned)}` | "
            f"**HIGH:** `{int(report.high_count)}` | **MEDIUM:** `{int(report.medium_count)}` | "
            f"**LOW:** `{int(report.low_count)}` | **Waivers:** `{len(report.waivers_used)}`"
        )
        lines.append("")
        lines.append("| Metric | Value |")
        lines.append("| --- | --- |")
        lines.append(f"| Audit Scope | Skill & Dotfile Supply-Chain (`SEC-01..SEC-07`) |")
        lines.append(f"| Verdict | `{verdict}` |")
        lines.append(f"| Files Scanned | `{int(report.files_scanned)}` |")
        lines.append(f"| Findings (HIGH / MEDIUM / LOW) | `{int(report.high_count)}` / `{int(report.medium_count)}` / `{int(report.low_count)}` |")
        lines.append(f"| Rules Triggered | {rules_summary} |")
        lines.append(f"| Audited Waivers Applied | `{len(report.waivers_used)}` |")
        lines.append(f"| Rejected Reasonless Waivers | `{len(report.invalid_waivers)}` |")
        lines.append("")
        lines.append(
            "<sub>Verified locally by AgentGate Suite (`zero_source_egress: true`, `offline: true`, "
            "`network_calls: 0`). Strictly metadata-only counts — zero raw source snippets, file paths, or secrets included.</sub>"
        )
        return "\n".join(lines)

    # TestSlopReport
    rule_counts = _safe_rule_counts(report.rule_counts())
    rules_summary = ", ".join(f"`{rid}` (x{cnt})" for rid, cnt in rule_counts) if rule_counts else "`none`"
    mutation = report.mutation

    kill_rate_str = "N/A"
    mut_status = "NOT_RUN"
    escaped_ops_summary = "`none`"
    if mutation is not None:
        mut_status = mutation.status if mutation.status in ALLOWED_MUTATION_STATUSES else "NOT_RUN"
        if mutation.kill_rate is not None:
            kill_rate_str = f"{float(mutation.kill_rate):.1f}%"
        escaped_ops = _safe_operator_counts(mutation)
        if escaped_ops:
            escaped_ops_summary = ", ".join(f"`{op}` (x{cnt})" for op, cnt in escaped_ops)

    lines.append(f"### AgentGate Suite v{report.version} — PR Anti-Test-Slop Audit (`{verdict}`)")
    lines.append("")
    lines.append(
        f"> **Verdict:** `{verdict}` | **Test Files:** `{int(report.test_files_scanned)}` | "
        f"**BLOCK:** `{int(report.block_count)}` | **WARN:** `{int(report.warn_count)}` | "
        f"**Waivers:** `{len(report.waivers_used)}` | **Mutation Kill Rate:** `{kill_rate_str}`"
    )
    lines.append("")
    lines.append("| Metric | Value |")
    lines.append("| --- | --- |")
    lines.append("| Audit Scope | Diff AST Anti-Test-Slop (`TSG-01..05`, `TSG-07`) + Targeted Micro-Mutation |")
    lines.append(f"| Verdict | `{verdict}` |")
    lines.append(f"| Files Scanned (Test / Production) | `{int(report.test_files_scanned)}` / `{int(report.production_files_scanned)}` |")
    lines.append(f"| Static Findings (BLOCK / WARN) | `{int(report.block_count)}` / `{int(report.warn_count)}` |")
    lines.append(f"| Rules Triggered | {rules_summary} |")
    lines.append(f"| Audited Waivers Applied | `{len(report.waivers_used)}` |")
    if mutation is not None:
        killed_total = int(mutation.killed) + int(mutation.timeout_killed)
        lines.append(f"| Micro-Mutation Status | `{mut_status}` (cov stripped: `{bool(mutation.coverage_stripped)}`) |")
        lines.append(
            f"| Mutants (Killed / Escaped / Executed / Total) | "
            f"`{killed_total}` / `{int(mutation.escaped)}` / `{int(mutation.executed_mutants)}` / `{int(mutation.total_mutants)}` |"
        )
        lines.append(f"| Mutation Kill Rate | `{kill_rate_str}` (baseline T0: `{float(mutation.baseline_seconds):.2f}s`) |")
        lines.append(f"| Escaped Mutation Operators | {escaped_ops_summary} |")
    lines.append("")
    lines.append(
        "<sub>Verified locally by AgentGate Suite (`zero_source_egress: true`, `offline: true`, "
        "`network_calls: 0`). Strictly metadata-only counts — zero raw source snippets, file paths, or secrets included.</sub>"
    )
    return "\n".join(lines)


def format_terminal_report(
    report: AgentGateReport,
    *,
    use_color: bool = True,
    github_annotations: bool = False,
) -> str:
    """Format a readable terminal report for SkillAuditReport or TestSlopReport."""
    if isinstance(report, SkillAuditReport):
        return _format_skill_terminal(report, use_color=use_color, github_annotations=github_annotations)
    return _format_slop_terminal(report, use_color=use_color, github_annotations=github_annotations)


def _format_skill_terminal(
    report: SkillAuditReport,
    *,
    use_color: bool,
    github_annotations: bool,
) -> str:
    lines: list[str] = []
    badge_color = "1;31" if report.verdict == "BLOCK" else ("1;33" if report.verdict == "WARN" else "1;32")
    badge = _c(report.verdict, badge_color, use_color)
    header = _c(f"AgentGate Suite v{report.version} [SkillGuard]", "1;36", use_color)
    lines.append(f"{header}  [{badge}]  offline=true  zero_source_egress=true  elapsed={report.elapsed_ms}ms")
    lines.append(
        f"  Target: {report.target}  |  Files: {report.files_scanned}  |  Lines: {report.lines_scanned}  |  "
        f"HIGH: {report.high_count}  MEDIUM: {report.medium_count}  LOW: {report.low_count}  |  "
        f"Waivers: {len(report.waivers_used)}"
    )

    if report.findings:
        lines.append("")
        lines.append(_c("Skill & Config Security Findings (Redacted Excerpts):", "1", use_color))
        for f in report.findings:
            sev_color = "1;31" if f.severity == "HIGH" else ("1;33" if f.severity == "MEDIUM" else "36")
            sev = _c(f.severity, sev_color, use_color)
            rid = _c(f.rule_id, "1;35", use_color)
            cp_note = f" codepoints={','.join(f.codepoints)}" if f.codepoints else ""
            lines.append(f"  [{sev}] {rid} {f.file}:{f.line} - {f.title}{cp_note}")
            if f.redacted_excerpt:
                lines.append(f"         excerpt: {f.redacted_excerpt}")
            if github_annotations:
                level = "error" if f.severity == "HIGH" else "warning"
                lines.append(f"::{level} file={f.file},line={f.line}::{f.rule_id} {f.title}")
    else:
        lines.append("")
        lines.append(_c("  No skill/config security findings detected.", "32", use_color))

    if report.waivers_used:
        lines.append("")
        lines.append(_c(f"Audited Waivers Applied ({len(report.waivers_used)}):", "1;33", use_color))
        for w in report.waivers_used:
            lines.append(f'  - {w.rule_id} at {w.file}:{w.line} [{w.source}] reason="{w.reason}"')

    if report.invalid_waivers:
        lines.append("")
        lines.append(_c(f"Rejected Invalid Waivers ({len(report.invalid_waivers)}):", "1;31", use_color))
        for iw in report.invalid_waivers:
            lines.append(f"  - {iw.source}:{iw.line} ({iw.rule_id}) - {iw.detail}")

    return "\n".join(lines)


def _format_slop_terminal(
    report: TestSlopReport,
    *,
    use_color: bool,
    github_annotations: bool,
) -> str:
    lines: list[str] = []
    status_text = "BLOCKED" if report.blocked else "PASS"
    status_badge = _c(status_text, "1;31" if report.blocked else "1;32", use_color)
    header = _c(f"AgentGate Suite v{report.version} [TestGate]", "1;36", use_color)
    lines.append(
        f"{header}  [{status_badge}]  mode={report.mode}  offline=true  zero_source_egress=true  elapsed={report.elapsed_ms}ms"
    )
    lines.append(
        f"  Scanned: {report.files_scanned} file(s) "
        f"({report.test_files_scanned} test, {report.production_files_scanned} production)  |  "
        f"BLOCK: {report.block_count}  WARN: {report.warn_count}  Waivers: {len(report.waivers_used)}"
    )

    if report.findings:
        lines.append("")
        lines.append(_c("Static AST / Diff Findings:", "1", use_color))
        for f in report.findings:
            sev = _c(f.severity, "1;31" if f.severity == "BLOCK" else "1;33", use_color)
            rule = _c(f.rule_id, "1;35", use_color)
            lines.append(f"  [{sev}] {rule} {f.file}:{f.line} ({f.test_name}) - {f.message}")
            if github_annotations:
                level = "error" if f.severity == "BLOCK" else "warning"
                lines.append(f"::{level} file={f.file},line={f.line}::{f.rule_id} ({f.test_name}): {f.message}")
    else:
        lines.append("")
        lines.append(_c("  No static test-slop findings detected.", "32", use_color))

    if report.waivers_used:
        lines.append("")
        lines.append(_c(f"Audited Waivers Applied ({len(report.waivers_used)}):", "1;33", use_color))
        for w in report.waivers_used:
            lines.append(f'  - {w.rule_id} at {w.file}:{w.line} ({w.test_name}) [{w.source}] reason="{w.reason}"')

    if report.mutation is not None:
        m = report.mutation
        lines.append("")
        lines.append(_c("Targeted Diff Micro-Mutation:", "1", use_color))
        kill_str = f"{m.kill_rate:.1f}%" if m.kill_rate is not None else "N/A"
        lines.append(
            f"  Status: {m.status}  |  Baseline T0: {m.baseline_seconds:.2f}s  |  "
            f"Elapsed: {m.elapsed_seconds:.2f}s / {m.timeout_cap_seconds:.0f}s  |  "
            f"Cov stripped: {m.coverage_stripped}"
        )
        lines.append(
            f"  Mutants: {m.executed_mutants}/{m.total_mutants} executed  |  "
            f"Killed: {m.killed + m.timeout_killed} (timeout={m.timeout_killed})  |  "
            f"Escaped: {m.escaped}  |  Skipped(budget): {m.skipped_budget}  |  Kill rate: {kill_str}"
        )
        if m.notice:
            lines.append(f"  Notice: {m.notice}")
        if m.escaped_mutants:
            lines.append(_c("  Escaped Mutants (tests stayed green despite injected bug):", "1;31", use_color))
            for em in m.escaped_mutants:
                lines.append(f"    - [{em.operator}] {em.file}:{em.line} - {em.description}")
                if github_annotations:
                    lines.append(
                        f"::warning file={em.file},line={em.line}::AgentGate Escaped Mutant [{em.operator}]: {em.description}"
                    )

    return "\n".join(lines)


def format_rules_catalog_dict(version: str, skill_rules: list[dict[str, Any]], static_rules: list[dict[str, Any]], mutation_ops: list[dict[str, Any]]) -> dict[str, Any]:
    """Unified structured catalog of all AgentGate Suite rules and operators."""
    return {
        "ok": True,
        "tool": "agentgate",
        "version": version,
        "zero_source_egress": True,
        "metadata_only": True,
        "offline": True,
        "network_calls": 0,
        "skill_security_rules": skill_rules,
        "test_slop_rules": static_rules,
        "mutation_operators": mutation_ops,
        "waiver_syntax": {
            "agentgateignore": '<path-glob> : <SEC-01..07|TSG-01..07|*> -- reason="<non-empty explanation>"',
            "inline_skill": '# agentgate-ignore: <SEC-01..07|*> -- reason="<non-empty explanation>"',
            "inline_test_python": '# agentgate-ignore: <TSG-01..07> -- reason="<non-empty explanation>"',
            "inline_test_ts": '// agentgate-ignore: <TSG-01..07> -- reason="<non-empty explanation>"',
        },
        "scannable_dotfiles": [
            ".cursorrules",
            ".clinerules",
            ".windsurfrules",
            ".env",
            "AGENTS",
            "SKILL",
            "Dockerfile",
            "Makefile",
        ],
    }
