"""Unified CLI for AgentGate Suite (zero-dependency Python 3.12 stdlib).

Subcommands:
- audit-skills <path> [--json] [--markdown-badge]
- scan-diff --repo <path> --base <ref> --head <ref> [--mutate --test-cmd ... --timeout 60 --json --markdown-badge]
- scan-files --before <file> --after <file> [--json --markdown-badge]
- list-rules [--json]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .reporter import (
    format_json_report,
    format_markdown_badge,
    format_rules_catalog_dict,
    format_terminal_report,
    supports_color,
)
from .skill_scanner import audit_skill_path, list_skill_rules
from .test_slop import (
    MUTATION_OPERATORS_CATALOG,
    STATIC_RULES_CATALOG,
    run_test_slop_scan,
)


def _format_rules_terminal() -> str:
    lines: list[str] = [
        f"AgentGate Suite v{__version__} - Deterministic Rules & Mutation Operators (100% Offline)",
        "",
        "Skill & Config Security Rules (SEC-01..SEC-07):",
    ]
    for r in list_skill_rules():
        lines.append(f"  [{r['severity']:6s}] {r['id']}  {r['title']}")
    lines.append("")
    lines.append("PR Anti-Test-Slop Diff AST Rules (TSG-01..05, TSG-07):")
    for r in STATIC_RULES_CATALOG:
        lines.append(f"  [{r['severity']:6s}] {r['rule_id']}  {r['name']}")
    lines.append("")
    lines.append("Targeted <=60s Diff Micro-Mutation Operators:")
    for op in MUTATION_OPERATORS_CATALOG:
        lines.append(f"  [P{op['priority']}]     {op['operator']:11s}  {op['description']}")
    lines.append("")
    lines.append('Waiver syntax (.agentgateignore): <path-glob> : <RULE_ID|*> -- reason="<non-empty>"')
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentgate",
        description="AgentGate Suite - Zero-dependency AI Agent Skill Security + PR Anti-Test-Slop & <=60s Micro-Mutation Gate",
    )
    parser.add_argument("--version", action="version", version=f"agentgate {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    # 1. audit-skills <path>
    p_skills = sub.add_parser(
        "audit-skills",
        help="Scan a local coding-agent skill directory, file, or dotfile (.cursorrules/SKILL.md) for SEC-01..SEC-07",
    )
    p_skills.add_argument("path", help="Local file or directory path to audit offline")
    p_skills.add_argument("--ignore-file", help="Optional explicit path to .agentgateignore")
    p_skills.add_argument("--fail-on-warn", action="store_true", help="Exit with code 1 on WARN as well as BLOCK")
    p_skills.add_argument("--json", dest="as_json", action="store_true", help="Emit metadata-only JSON report (zero_source_egress: true)")
    p_skills.add_argument("--json-out", help="Write metadata-only JSON report to file path")
    p_skills.add_argument("--markdown-badge", action="store_true", help="Emit zero-secret, zero-source-leak Markdown Audit Badge")
    p_skills.add_argument("--github-annotations", action="store_true", help="Emit GitHub Actions workflow annotations in terminal mode")
    p_skills.add_argument("--no-color", action="store_true", help="Disable ANSI color codes")

    # 2. scan-diff --repo <path> --base <ref> --head <ref>
    p_diff = sub.add_parser(
        "scan-diff",
        help="Scan a git diff for AI test-slop (TSG-01..05, TSG-07) with optional <=60s micro-mutation",
    )
    p_diff.add_argument("--repo", default=".", help="Path to git repository (default: current directory)")
    p_diff.add_argument("--base", dest="base_ref", required=True, help="Base git ref (e.g. main, HEAD~1)")
    p_diff.add_argument("--head", dest="head_ref", default="HEAD", help="Head git ref or WORKTREE (default: HEAD)")
    p_diff.add_argument("--ignore-file", help="Optional explicit path to .agentgateignore")
    p_diff.add_argument("--mutate", action="store_true", help="Enable targeted diff micro-mutation on changed production lines")
    p_diff.add_argument("--test-cmd", dest="test_cmd", help="Isolated single-file test command (auto-strips --cov)")
    p_diff.add_argument("--timeout", type=float, default=60.0, help="Hard wall-clock mutation cap in seconds (default: 60)")
    p_diff.add_argument("--baseline-limit", type=float, default=25.0, help="Baseline T0 cap before graceful async degrade (default: 25)")
    p_diff.add_argument("--fail-on-escape", action="store_true", help="Exit with code 1 if any micro-mutant escapes")
    p_diff.add_argument("--json", dest="as_json", action="store_true", help="Emit metadata-only JSON report (zero_source_egress: true)")
    p_diff.add_argument("--json-out", help="Write metadata-only JSON report to file path")
    p_diff.add_argument("--markdown-badge", action="store_true", help="Emit zero-secret, zero-source-leak Markdown PR Audit Badge")
    p_diff.add_argument("--github-annotations", action="store_true", help="Emit GitHub Actions workflow annotations in terminal mode")
    p_diff.add_argument("--no-color", action="store_true", help="Disable ANSI color codes")

    # 3. scan-files --before <file> --after <file>
    p_files = sub.add_parser(
        "scan-files",
        help="Scan standalone before/after test files (no git required) for TSG-01..05, TSG-07",
    )
    p_files.add_argument("--before", dest="before_file", help="Optional baseline (before) test file path")
    p_files.add_argument("--after", dest="after_file", required=True, help="Modified (after) test file path")
    p_files.add_argument("--lang", choices=["python", "ts", "js", "typescript", "javascript"], help="Optional language override")
    p_files.add_argument("--ignore-file", help="Optional explicit path to .agentgateignore")
    p_files.add_argument("--mutate", action="store_true", help="Enable standalone micro-mutation when --target-file is provided")
    p_files.add_argument("--target-file", help="Standalone production file to mutate without git")
    p_files.add_argument("--changed-lines", help="Changed lines spec for --target-file (e.g. '10-25,30')")
    p_files.add_argument("--test-cmd", dest="test_cmd", help="Isolated test command for --mutate")
    p_files.add_argument("--timeout", type=float, default=60.0, help="Hard wall-clock mutation cap in seconds (default: 60)")
    p_files.add_argument("--baseline-limit", type=float, default=25.0, help="Baseline T0 cap before graceful async degrade (default: 25)")
    p_files.add_argument("--fail-on-escape", action="store_true", help="Exit with code 1 if any micro-mutant escapes")
    p_files.add_argument("--json", dest="as_json", action="store_true", help="Emit metadata-only JSON report (zero_source_egress: true)")
    p_files.add_argument("--json-out", help="Write metadata-only JSON report to file path")
    p_files.add_argument("--markdown-badge", action="store_true", help="Emit zero-secret, zero-source-leak Markdown PR Audit Badge")
    p_files.add_argument("--github-annotations", action="store_true", help="Emit GitHub Actions workflow annotations in terminal mode")
    p_files.add_argument("--no-color", action="store_true", help="Disable ANSI color codes")

    # 4. list-rules
    p_rules = sub.add_parser(
        "list-rules",
        help="List all SEC-01..SEC-07, TSG-01..05/TSG-07 rules and 5 micro-mutation operators",
    )
    p_rules.add_argument("--json", dest="as_json", action="store_true", help="Emit rules catalog as JSON")

    return parser


def _emit_report(report: object, args: argparse.Namespace) -> None:
    json_payload = format_json_report(report)  # type: ignore[arg-type]
    if getattr(args, "json_out", None):
        Path(args.json_out).write_text(json_payload + "\n", encoding="utf-8")

    if getattr(args, "markdown_badge", False):
        print(format_markdown_badge(report))  # type: ignore[arg-type]
    elif getattr(args, "as_json", False):
        print(json_payload)
    else:
        use_color = (not getattr(args, "no_color", False)) and supports_color()
        print(
            format_terminal_report(
                report,  # type: ignore[arg-type]
                use_color=use_color,
                github_annotations=getattr(args, "github_annotations", False),
            )
        )


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "list-rules":
        if args.as_json:
            payload = format_rules_catalog_dict(
                __version__,
                list_skill_rules(),
                STATIC_RULES_CATALOG,
                MUTATION_OPERATORS_CATALOG,
            )
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(_format_rules_terminal())
        return 0

    if args.command == "audit-skills":
        try:
            report = audit_skill_path(args.path, ignore_file=args.ignore_file)
        except Exception as exc:
            print(f"agentgate error: {exc}", file=sys.stderr)
            return 2
        _emit_report(report, args)
        if report.verdict == "BLOCK":
            return 1
        if args.fail_on_warn and report.verdict == "WARN":
            return 1
        return 0

    if args.command == "scan-diff":
        try:
            report = run_test_slop_scan(
                base_ref=args.base_ref,
                head_ref=args.head_ref,
                repo=args.repo,
                mutate=args.mutate,
                test_cmd=args.test_cmd,
                timeout=args.timeout,
                baseline_limit=args.baseline_limit,
                fail_on_escape=args.fail_on_escape,
                ignore_file=args.ignore_file,
            )
        except Exception as exc:
            print(f"agentgate error: {exc}", file=sys.stderr)
            return 2
        _emit_report(report, args)
        return 1 if report.blocked else 0

    if args.command == "scan-files":
        try:
            report = run_test_slop_scan(
                before_file=args.before_file,
                after_file=args.after_file,
                lang=args.lang,
                mutate=args.mutate,
                test_cmd=args.test_cmd,
                timeout=args.timeout,
                baseline_limit=args.baseline_limit,
                target_file=args.target_file,
                changed_lines_spec=args.changed_lines,
                fail_on_escape=args.fail_on_escape,
                ignore_file=args.ignore_file,
            )
        except Exception as exc:
            print(f"agentgate error: {exc}", file=sys.stderr)
            return 2
        _emit_report(report, args)
        return 1 if report.blocked else 0

    return 2
