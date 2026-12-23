"""Self-contained Anti-Test-Slop AST + <=60s Diff Micro-Mutation Engine for AgentGate Suite.

Integrates hardened Python (pytest/unittest) & TypeScript/JS (vitest/jest) rules
(TSG-01..05, TSG-07) with 5-operator targeted micro-mutation and `.agentgateignore`
waiver support — Python 3.12 stdlib only, zero external imports.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from ._diff import (
    SUPPORTED_EXTS,
    compute_changed_lines,
    detect_language,
    is_test_file_path,
    load_git_diff_pairs,
    load_standalone_pair,
    parse_line_spec,
)
from ._models import (
    FileDiffPair,
    Finding,
    Language,
    MutantRecord,
    MutationReport,
    TestSlopReport,
    WaiverRecord,
)
from ._mutator import (
    MAX_MUTANTS_PER_RUN,
    OPERATOR_PRIORITY,
    CandidateMutant,
    generate_mutants_for_file,
    prepare_isolated_test_cmd,
    run_targeted_micro_mutation,
    split_command,
)
from ._py_analyzer import analyze_python_diff
from ._ts_analyzer import analyze_ts_diff
from .skill_scanner import IGNORE_FILENAME, IgnoreEntry, load_agentgateignore, match_ignore_entry

VERSION = "0.1.0"

STATIC_RULES_CATALOG: list[dict[str, Any]] = [
    {
        "rule_id": "TSG-01",
        "severity": "BLOCK",
        "name": "Concrete Assertion Drop",
        "catches": (
            "Existing test loses all assertions (>=1 -> 0) OR deletes concrete assertions "
            "in a diff without equivalent replacement."
        ),
        "anti_fp_safeguards": [
            "Exempts custom assert*/verify*/check*/expect*/should* helpers and local transitive assertion helpers",
            "Exempts @pytest.mark.parametrize and test.each / it.each consolidation",
            "Exempts aggregate equality consolidation (e.g. toEqual({...}) / toStrictEqual({...}))",
        ],
    },
    {
        "rule_id": "TSG-02",
        "severity": "BLOCK",
        "name": "Assertion Precision Weakening",
        "catches": (
            "Diff weakens matcher precision (e.g. assert x == 42 -> assert x is not None / assert x; "
            "expect(x).toBe(42) -> toBeTruthy() / toBeDefined())."
        ),
        "anti_fp_safeguards": [
            "Allows adding a non-null / defined guard above an intact concrete assertion",
            "Classifies cleanly as TSG-02 without double-reporting TSG-01",
        ],
    },
    {
        "rule_id": "TSG-03",
        "severity": "BLOCK",
        "name": "Newly Added Skips & Todos",
        "catches": (
            "Newly added .skip, xit, xdescribe, test.todo, it.todo, "
            "@pytest.mark.skip, or pytest.skip() inside changed lines."
        ),
        "anti_fp_safeguards": [
            "Ignores untouched pre-existing skips outside the PR diff",
            "Allows dynamic conditional skipif(cond, reason=...) / skipIf(...) guards",
        ],
    },
    {
        "rule_id": "TSG-04",
        "severity": "BLOCK",
        "name": "Tautologies & Empty Zero-Assertion Tests",
        "catches": (
            "Tautological assertions (assert True, 1 == 1, expect(true).toBe(true), "
            "if x == True: assert x == True) and test bodies with zero assertions."
        ),
        "anti_fp_safeguards": [
            "Auto-discovers local transitive assertion helpers inside the test file",
            "Recognizes assert*/verify*/check*/expect*/should* helper calls",
        ],
    },
    {
        "rule_id": "TSG-05",
        "severity": "BLOCK",
        "name": "Broad Catch-and-Swallow",
        "catches": (
            "Broad exception swallowing inside tests (except Exception: pass, bare except: pass, "
            "empty catch (e) {}, .catch(() => {}))."
        ),
        "anti_fp_safeguards": [
            "Allows specific exception catches that assert on error type/message or re-raise",
        ],
    },
    {
        "rule_id": "TSG-07",
        "severity": "BLOCK",
        "name": "Symbol-Level Self-Mock",
        "catches": (
            "Mocking or overriding the exact imported SUT symbol invoked by the test "
            "(@patch('app.billing.calc'), vi.spyOn(billing, 'calc').mockReturnValue(...), "
            "full vi.mock('./billing') without importOriginal)."
        ),
        "anti_fp_safeguards": [
            "Exempts external I/O mocks (requests, httpx, axios, fetch, DB, FS, cloud SDKs)",
            "Exempts pure observational spies without implementation overrides and wraps= spies",
            "Exempts partial mocks on sibling methods (e.g. mocking sendReceipt while testing processOrder)",
        ],
    },
]

MUTATION_OPERATORS_CATALOG: list[dict[str, Any]] = [
    {
        "operator": "M-GUARD-DEL",
        "priority": OPERATOR_PRIORITY["M-GUARD-DEL"],
        "description": "Neutralizes pre-condition if ...: raise / if (...) throw guard branches.",
        "python_mutation": "if not token: raise ... -> if False: raise ...",
        "ts_mutation": "if (!token) throw ... -> if (false) throw ...",
    },
    {
        "operator": "M-BOOL-RET",
        "priority": OPERATOR_PRIORITY["M-BOOL-RET"],
        "description": "Flips boolean return literals (True <-> False / true <-> false).",
        "python_mutation": "return True -> return False",
        "ts_mutation": "return true; -> return false;",
    },
    {
        "operator": "M-COND-NEG",
        "priority": OPERATOR_PRIORITY["M-COND-NEG"],
        "description": "Negates conditional branch expressions on changed production lines.",
        "python_mutation": "if cond: -> if not (cond):",
        "ts_mutation": "if (cond) -> if (!(cond))",
    },
    {
        "operator": "M-RET-EMPTY",
        "priority": OPERATOR_PRIORITY["M-RET-EMPTY"],
        "description": 'Replaces non-empty return values with None/"" (Python) or null/"" (TS/JS).',
        "python_mutation": "return result -> return None",
        "ts_mutation": "return result; -> return null;",
    },
    {
        "operator": "M-EQ-FLIP",
        "priority": OPERATOR_PRIORITY["M-EQ-FLIP"],
        "description": "Flips equality operators (== <-> !=, === <-> !==) strictly outside strings and comments.",
        "python_mutation": "tier == 'vip' -> tier != 'vip'",
        "ts_mutation": "tier === 'vip' -> tier !== 'vip'",
    },
]

TSG_RULE_IDS: frozenset[str] = frozenset(r["rule_id"] for r in STATIC_RULES_CATALOG)
MUTATION_OPERATOR_IDS: frozenset[str] = frozenset(m["operator"] for m in MUTATION_OPERATORS_CATALOG)


def analyze_pairs(
    pairs: list[FileDiffPair],
    ignore_entries: list[IgnoreEntry] | None = None,
) -> tuple[list[Finding], list[WaiverRecord]]:
    findings: list[Finding] = []
    waivers: list[WaiverRecord] = []
    entries = ignore_entries or []

    for pair in pairs:
        if not pair.is_test_file:
            continue
        if pair.language == "python":
            raw_findings, raw_waivers = analyze_python_diff(pair)
        else:
            raw_findings, raw_waivers = analyze_ts_diff(pair)
        waivers.extend(raw_waivers)

        if not entries:
            findings.extend(raw_findings)
            continue

        for f in raw_findings:
            hit = match_ignore_entry(entries, f.file, f.rule_id)
            if hit is not None:
                waivers.append(
                    WaiverRecord(
                        rule_id=f.rule_id,
                        file=f.file,
                        line=f.line,
                        test_name=f.test_name,
                        reason=hit.reason,
                        source="agentgateignore",
                    )
                )
            else:
                findings.append(f)

    return findings, waivers


def run_test_slop_scan(
    *,
    base_ref: str | None = None,
    head_ref: str = "HEAD",
    repo: str = ".",
    before_file: str | None = None,
    after_file: str | None = None,
    lang: str | None = None,
    mutate: bool = False,
    test_cmd: str | None = None,
    timeout: float = 60.0,
    baseline_limit: float = 25.0,
    target_file: str | None = None,
    changed_lines_spec: str | None = None,
    fail_on_escape: bool = False,
    ignore_file: str | Path | None = None,
) -> TestSlopReport:
    """Execute unified AgentGate anti-test-slop scan + optional <=60s diff micro-mutation."""
    t0 = time.monotonic()
    pairs: list[FileDiffPair] = []
    mode = "git-diff"

    if after_file or before_file:
        mode = "standalone"
        if not after_file:
            raise ValueError("--after is required when using standalone mode")
        pairs.append(load_standalone_pair(before_file, after_file, explicit_lang=lang, force_test=True))
    elif base_ref:
        mode = "git-diff"
        pairs.extend(load_git_diff_pairs(repo, base_ref, head_ref))
    elif mutate and target_file:
        mode = "standalone-mutate"
    else:
        raise ValueError("Provide either --base <ref> [--head <ref>] OR --after <file> [--before <file>]")

    if target_file:
        tf = Path(target_file)
        if not tf.is_file():
            raise FileNotFoundError(f"Mutation target file not found: {target_file}")
        t_lang = detect_language(str(tf), lang)
        if t_lang is None:
            raise ValueError(f"Unsupported language for mutation target: {target_file}")
        content = tf.read_text(encoding="utf-8", errors="replace")
        changed_lines = parse_line_spec(changed_lines_spec) if changed_lines_spec else frozenset(range(1, len(content.splitlines()) + 1))
        pairs.append(
            FileDiffPair(
                path=tf.name,
                language=t_lang,
                is_test_file=False,
                before_content=None,
                after_content=content,
                added_lines=changed_lines,
                disk_path=str(tf.resolve()),
            )
        )

    ignore_entries: list[IgnoreEntry] = []
    if ignore_file is not None:
        ignore_entries, _ = load_agentgateignore(ignore_file)
    elif base_ref:
        repo_ignore = Path(repo).resolve() / IGNORE_FILENAME
        if repo_ignore.is_file():
            ignore_entries, _ = load_agentgateignore(repo_ignore)

    findings, waivers = analyze_pairs(pairs, ignore_entries=ignore_entries)

    mutation_report: MutationReport | None = None
    if mutate:
        if not test_cmd:
            raise ValueError("--test-cmd is required when --mutate is enabled")
        prod_pairs = [p for p in pairs if not p.is_test_file]
        mutation_cwd = Path(repo).resolve() if base_ref else (Path(target_file).resolve().parent if target_file else Path.cwd())
        mutation_report = run_targeted_micro_mutation(
            production_pairs=prod_pairs,
            test_cmd=test_cmd,
            cwd=mutation_cwd,
            timeout_seconds=timeout,
            baseline_limit_seconds=baseline_limit,
        )

    blocked = any(f.severity == "BLOCK" for f in findings)
    if mutation_report is not None:
        if fail_on_escape and mutation_report.escaped > 0:
            blocked = True
        elif mutation_report.executed_mutants >= 3 and (mutation_report.killed + mutation_report.timeout_killed) == 0:
            blocked = True

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return TestSlopReport(
        version=VERSION,
        mode=mode,
        files_scanned=len(pairs),
        test_files_scanned=sum(1 for p in pairs if p.is_test_file),
        production_files_scanned=sum(1 for p in pairs if not p.is_test_file),
        elapsed_ms=elapsed_ms,
        findings=findings,
        waivers_used=waivers,
        mutation=mutation_report,
        blocked=blocked,
    )


__all__ = [
    "VERSION",
    "SUPPORTED_EXTS",
    "MAX_MUTANTS_PER_RUN",
    "OPERATOR_PRIORITY",
    "STATIC_RULES_CATALOG",
    "MUTATION_OPERATORS_CATALOG",
    "TSG_RULE_IDS",
    "MUTATION_OPERATOR_IDS",
    "CandidateMutant",
    "FileDiffPair",
    "Finding",
    "Language",
    "MutantRecord",
    "MutationReport",
    "TestSlopReport",
    "WaiverRecord",
    "analyze_pairs",
    "analyze_python_diff",
    "analyze_ts_diff",
    "compute_changed_lines",
    "detect_language",
    "generate_mutants_for_file",
    "is_test_file_path",
    "load_git_diff_pairs",
    "load_standalone_pair",
    "parse_line_spec",
    "prepare_isolated_test_cmd",
    "run_targeted_micro_mutation",
    "run_test_slop_scan",
    "split_command",
]
