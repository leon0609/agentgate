"""Targeted Diff Micro-Mutator (5 deterministic operators, <=60s cap, try...finally byte restore)."""

from __future__ import annotations

import io
import os
import re
import shlex
import subprocess
import time
import tokenize
from dataclasses import dataclass
from pathlib import Path

from ._models import FileDiffPair, Language, MutantRecord, MutationReport

OPERATOR_PRIORITY = {
    "M-GUARD-DEL": 1,
    "M-BOOL-RET": 2,
    "M-COND-NEG": 3,
    "M-RET-EMPTY": 4,
    "M-EQ-FLIP": 5,
}

MAX_MUTANTS_PER_RUN = 15

_PY_SKIP_LINE_RE = re.compile(r"^\s*(?:#|import\s|from\s|logger\.|logging\.|print\(|@|def\s|class\s|$)")
_TS_SKIP_LINE_RE = re.compile(r"^\s*(?://|/\*|\*|import\s|export\s+type\s|console\.|logger\.|$)")

_PY_IF_RE = re.compile(r"^(\s*)(if|elif)\s+(.+?)\s*:(.*)$")
_PY_BOOL_RET_RE = re.compile(r"^(\s*return\s+)(True|False)\b(.*)$")
_PY_RET_RE = re.compile(r"^(\s*return\s+)(.+?)\s*$")
_PY_EMPTY_RETURNS = frozenset({"None", "True", "False", '""', "''", "[]", "{}", "()", "set()"})

_TS_IF_RE = re.compile(r"^(\s*if\s*)\((.+)\)(.*)$")
_TS_BOOL_RET_RE = re.compile(r"^(\s*return\s+)(true|false)\b(.*)$")
_TS_RET_RE = re.compile(r"^(\s*return\s+)(.+?)(;?\s*)$")
_TS_EMPTY_RETURNS = frozenset({"null", "undefined", "true", "false", '""', "''", "``", "[]", "{}"})


@dataclass(frozen=True)
class CandidateMutant:
    operator: str
    file: str
    disk_path: str
    line: int
    mutated_source: str
    description: str


def split_command(cmd_str: str) -> list[str]:
    """Cross-platform command splitter preserving Windows backslashes safely."""
    if os.name == "nt":
        raw_parts = shlex.split(cmd_str, posix=False)
        cleaned: list[str] = []
        for part in raw_parts:
            if len(part) >= 2 and part[0] == part[-1] and part[0] in ('"', "'"):
                cleaned.append(part[1:-1])
            else:
                cleaned.append(part)
        return cleaned
    return shlex.split(cmd_str, posix=True)


def prepare_isolated_test_cmd(cmd_parts: list[str]) -> tuple[list[str], bool]:
    """Strip --cov / --coverage overhead and enforce fail-fast isolated execution."""
    cleaned: list[str] = []
    coverage_stripped = False
    skip_next = False

    for part in cmd_parts:
        if skip_next:
            skip_next = False
            coverage_stripped = True
            continue
        low = part.lower()
        if low in ("--cov", "--cov-report", "--cov-config", "--cov-fail-under"):
            skip_next = True
            coverage_stripped = True
            continue
        if (
            low.startswith(("--cov=", "--cov-report=", "--cov-config=", "--cov-fail-under=", "--coverage="))
            or low == "--coverage"
            or low == "--coverage.enabled=true"
        ):
            coverage_stripped = True
            continue
        cleaned.append(part)

    joined_low = " ".join(cleaned).lower()
    is_pytest = "pytest" in joined_low
    is_vitest = "vitest" in joined_low
    is_jest = "jest" in joined_low and not is_vitest

    if is_pytest:
        has_addopts_override = any("addopts=" in c for c in cleaned)
        if not has_addopts_override:
            cleaned.extend(["-o", "addopts="])
            coverage_stripped = True
        if "-x" not in cleaned and "--exitfirst" not in cleaned:
            cleaned.append("-x")
        if "-q" not in cleaned and "--quiet" not in cleaned:
            cleaned.append("-q")
    elif is_vitest:
        if not any("coverage" in c for c in cleaned):
            cleaned.append("--coverage.enabled=false")
            coverage_stripped = True
        if "--bail" not in cleaned:
            cleaned.extend(["--bail", "1"])
        if "--no-file-parallelism" not in cleaned:
            cleaned.append("--no-file-parallelism")
    elif is_jest:
        if not any("coverage" in c for c in cleaned):
            cleaned.append("--coverage=false")
            coverage_stripped = True
        if "--bail" not in cleaned:
            cleaned.append("--bail")

    return cleaned, coverage_stripped


def _replace_line(lines: list[str], line_idx_0: int, new_line: str) -> str:
    updated = list(lines)
    updated[line_idx_0] = new_line
    return "\n".join(updated) + "\n"


def _is_valid_python(source: str) -> bool:
    try:
        compile(source, "<agentgate-mutant>", "exec")
        return True
    except SyntaxError:
        return False


def _py_next_indented_line(lines: list[str], idx0: int, base_indent: int) -> str:
    for j in range(idx0 + 1, len(lines)):
        stripped = lines[j].strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(lines[j]) - len(lines[j].lstrip(" \t"))
        if indent > base_indent:
            return stripped
        return ""
    return ""


def _py_flip_equality_on_line(line_text: str) -> str | None:
    """Use stdlib tokenize to flip == <-> != outside strings/comments."""
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(line_text).readline))
    except tokenize.TokenError:
        return None
    for tok in toks:
        if tok.type == tokenize.OP and tok.string in ("==", "!="):
            start_col = tok.start[1]
            end_col = tok.end[1]
            replacement = "!=" if tok.string == "==" else "=="
            return line_text[:start_col] + replacement + line_text[end_col:]
    return None


def _ts_flip_equality_on_line(line_text: str) -> str | None:
    """Flip === <-> !== or == <-> != outside strings and comments."""
    in_quote: str | None = None
    i = 0
    n = len(line_text)
    while i < n:
        ch = line_text[i]
        if in_quote:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_quote:
                in_quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            in_quote = ch
            i += 1
            continue
        if ch == "/" and i + 1 < n and line_text[i + 1] == "/":
            break
        for old_op, new_op in (("===", "!=="), ("!==", "==="), ("==", "!="), ("!=", "==")):
            if line_text.startswith(old_op, i):
                if len(old_op) == 2 and i + 2 < n and line_text[i + 2] == "=":
                    continue
                return line_text[:i] + new_op + line_text[i + len(old_op) :]
        i += 1
    return None


def generate_mutants_for_file(
    rel_path: str,
    disk_path: str,
    language: Language,
    source: str,
    changed_lines: frozenset[int],
) -> list[CandidateMutant]:
    """Generate deterministic micro-mutants strictly on changed lines of a non-test file."""
    lines = source.splitlines()
    candidates: list[CandidateMutant] = []
    target_lines = sorted(ln for ln in changed_lines if 1 <= ln <= len(lines))

    for lineno in target_lines:
        idx0 = lineno - 1
        raw_line = lines[idx0]

        if language == "python":
            if _PY_SKIP_LINE_RE.match(raw_line):
                continue

            code_part = raw_line.split("#", 1)[0].rstrip()

            m_if = _PY_IF_RE.match(code_part)
            if m_if:
                indent_str, kw, cond, inline_body = m_if.group(1), m_if.group(2), m_if.group(3), m_if.group(4).strip()
                next_stmt = inline_body if inline_body else _py_next_indented_line(lines, idx0, len(indent_str))
                is_guard = (
                    kw == "if"
                    and (
                        next_stmt.startswith("raise ")
                        or next_stmt == "raise"
                        or next_stmt in ("return", "return None", "return False", 'return ""', "return []", "return {}")
                    )
                )
                if is_guard:
                    mutated_line = f"{indent_str}if False:{(' ' + inline_body) if inline_body else ''}"
                    mutated_src = _replace_line(lines, idx0, mutated_line)
                    if _is_valid_python(mutated_src):
                        candidates.append(
                            CandidateMutant(
                                operator="M-GUARD-DEL",
                                file=rel_path,
                                disk_path=disk_path,
                                line=lineno,
                                mutated_source=mutated_src,
                                description="Removed pre-condition guard branch",
                            )
                        )
                else:
                    mutated_line = f"{indent_str}{kw} not ({cond}):{(' ' + inline_body) if inline_body else ''}"
                    mutated_src = _replace_line(lines, idx0, mutated_line)
                    if _is_valid_python(mutated_src):
                        candidates.append(
                            CandidateMutant(
                                operator="M-COND-NEG",
                                file=rel_path,
                                disk_path=disk_path,
                                line=lineno,
                                mutated_source=mutated_src,
                                description="Negated conditional branch expression",
                            )
                        )

            flipped_eq = _py_flip_equality_on_line(raw_line)
            if flipped_eq is not None and flipped_eq != raw_line:
                mutated_src = _replace_line(lines, idx0, flipped_eq)
                if _is_valid_python(mutated_src):
                    candidates.append(
                        CandidateMutant(
                            operator="M-EQ-FLIP",
                            file=rel_path,
                            disk_path=disk_path,
                            line=lineno,
                            mutated_source=mutated_src,
                            description="Flipped equality comparison operator",
                        )
                    )

            m_bool = _PY_BOOL_RET_RE.match(code_part)
            if m_bool and m_bool.group(3).strip() == "":
                flipped_bool = "False" if m_bool.group(2) == "True" else "True"
                mutated_line = f"{m_bool.group(1)}{flipped_bool}"
                mutated_src = _replace_line(lines, idx0, mutated_line)
                if _is_valid_python(mutated_src):
                    candidates.append(
                        CandidateMutant(
                            operator="M-BOOL-RET",
                            file=rel_path,
                            disk_path=disk_path,
                            line=lineno,
                            mutated_source=mutated_src,
                            description="Flipped boolean return value",
                        )
                    )
            else:
                m_ret = _PY_RET_RE.match(code_part)
                if m_ret:
                    expr = m_ret.group(2).strip()
                    if expr and expr not in _PY_EMPTY_RETURNS and not expr.endswith(("\\", "(", "[", "{")):
                        empty_val = '""' if expr.startswith(('"', "'", 'f"', "f'")) else "None"
                        mutated_line = f"{m_ret.group(1)}{empty_val}"
                        mutated_src = _replace_line(lines, idx0, mutated_line)
                        if _is_valid_python(mutated_src):
                            candidates.append(
                                CandidateMutant(
                                    operator="M-RET-EMPTY",
                                    file=rel_path,
                                    disk_path=disk_path,
                                    line=lineno,
                                    mutated_source=mutated_src,
                                    description="Replaced non-empty return value with empty/None",
                                )
                            )
        else:
            if _TS_SKIP_LINE_RE.match(raw_line):
                continue

            code_part = raw_line.split("//", 1)[0].rstrip()

            m_if = _TS_IF_RE.match(code_part)
            if m_if:
                prefix, cond, rest = m_if.group(1), m_if.group(2), m_if.group(3)
                next_nonempty = ""
                for j in range(idx0 + 1, min(len(lines), idx0 + 4)):
                    s = lines[j].strip()
                    if s and not s.startswith("//"):
                        next_nonempty = s
                        break
                combined = f"{rest} {next_nonempty}"
                is_guard = (
                    "throw " in combined
                    or re.search(r"\breturn\s*(?:null|undefined|false|;)", combined) is not None
                )
                if is_guard:
                    mutated_line = f"{prefix}(false){rest}"
                    candidates.append(
                        CandidateMutant(
                            operator="M-GUARD-DEL",
                            file=rel_path,
                            disk_path=disk_path,
                            line=lineno,
                            mutated_source=_replace_line(lines, idx0, mutated_line),
                            description="Removed pre-condition guard branch",
                        )
                    )
                else:
                    mutated_line = f"{prefix}(!({cond})){rest}"
                    candidates.append(
                        CandidateMutant(
                            operator="M-COND-NEG",
                            file=rel_path,
                            disk_path=disk_path,
                            line=lineno,
                            mutated_source=_replace_line(lines, idx0, mutated_line),
                            description="Negated conditional branch expression",
                        )
                    )

            flipped_eq = _ts_flip_equality_on_line(raw_line)
            if flipped_eq is not None and flipped_eq != raw_line:
                candidates.append(
                    CandidateMutant(
                        operator="M-EQ-FLIP",
                        file=rel_path,
                        disk_path=disk_path,
                        line=lineno,
                        mutated_source=_replace_line(lines, idx0, flipped_eq),
                        description="Flipped equality comparison operator",
                    )
                )

            m_bool = _TS_BOOL_RET_RE.match(code_part)
            if m_bool and m_bool.group(3).strip() in ("", ";"):
                flipped_bool = "false" if m_bool.group(2) == "true" else "true"
                mutated_line = f"{m_bool.group(1)}{flipped_bool}{m_bool.group(3)}"
                candidates.append(
                    CandidateMutant(
                        operator="M-BOOL-RET",
                        file=rel_path,
                        disk_path=disk_path,
                        line=lineno,
                        mutated_source=_replace_line(lines, idx0, mutated_line),
                        description="Flipped boolean return value",
                    )
                )
            else:
                m_ret = _TS_RET_RE.match(code_part)
                if m_ret:
                    expr = m_ret.group(2).strip()
                    semi = m_ret.group(3)
                    if expr and expr not in _TS_EMPTY_RETURNS and not expr.endswith(("{", "(", "[")):
                        empty_val = '""' if expr.startswith(('"', "'", "`")) else "null"
                        mutated_line = f"{m_ret.group(1)}{empty_val}{semi}"
                        candidates.append(
                            CandidateMutant(
                                operator="M-RET-EMPTY",
                                file=rel_path,
                                disk_path=disk_path,
                                line=lineno,
                                mutated_source=_replace_line(lines, idx0, mutated_line),
                                description="Replaced non-empty return value with empty/null",
                            )
                        )

    return candidates


def _clear_python_pycache(target_file: Path) -> None:
    """Remove cached .pyc files for target_file so equal-size mutations (e.g. == <-> !=) are never skipped or leaked."""
    if target_file.suffix.lower() != ".py":
        return
    cache_dir = target_file.parent / "__pycache__"
    if not cache_dir.is_dir():
        return
    prefix = f"{target_file.stem}."
    for pyc in cache_dir.iterdir():
        if pyc.is_file() and pyc.name.startswith(prefix) and pyc.suffix.lower() == ".pyc":
            try:
                pyc.unlink()
            except OSError:
                pass


def _run_subprocess(cmd: list[str], cwd: Path, timeout_sec: float) -> tuple[int | None, int, bool]:
    t0 = time.monotonic()
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        return proc.returncode, int((time.monotonic() - t0) * 1000), False
    except subprocess.TimeoutExpired:
        return None, int((time.monotonic() - t0) * 1000), True


def run_targeted_micro_mutation(
    production_pairs: list[FileDiffPair],
    test_cmd: str,
    cwd: str | Path,
    timeout_seconds: float = 60.0,
    baseline_limit_seconds: float = 25.0,
    max_mutants: int = MAX_MUTANTS_PER_RUN,
) -> MutationReport:
    """Execute targeted diff micro-mutation with guaranteed try...finally byte restoration."""
    run_start = time.monotonic()
    deadline = run_start + timeout_seconds
    work_dir = Path(cwd).resolve()

    raw_cmd = split_command(test_cmd)
    if not raw_cmd:
        raise ValueError("Empty --test-cmd provided for micro-mutation")
    effective_cmd, coverage_stripped = prepare_isolated_test_cmd(raw_cmd)

    report = MutationReport(
        effective_test_cmd=effective_cmd,
        coverage_stripped=coverage_stripped,
        baseline_limit_seconds=baseline_limit_seconds,
        timeout_cap_seconds=timeout_seconds,
    )

    all_candidates: list[CandidateMutant] = []
    for pair in production_pairs:
        if pair.is_test_file or not pair.disk_path or not pair.after_content or not pair.added_lines:
            continue
        p = Path(pair.disk_path)
        if not p.is_file():
            continue
        disk_source = p.read_text(encoding="utf-8", errors="replace")
        all_candidates.extend(
            generate_mutants_for_file(
                rel_path=pair.path,
                disk_path=str(p),
                language=pair.language,
                source=disk_source,
                changed_lines=pair.added_lines,
            )
        )

    all_candidates.sort(key=lambda c: (OPERATOR_PRIORITY.get(c.operator, 99), c.file, c.line))
    selected = all_candidates[:max_mutants]
    report.total_mutants = len(selected)

    if not selected:
        report.status = "NO_MUTANTS"
        report.notice = "No eligible logic mutations found on changed lines of non-test files."
        report.elapsed_seconds = time.monotonic() - run_start
        return report

    baseline_timeout = max(timeout_seconds, baseline_limit_seconds + 5.0)
    rc, base_ms, timed_out = _run_subprocess(effective_cmd, work_dir, baseline_timeout)
    t0 = base_ms / 1000.0
    report.baseline_seconds = t0

    if timed_out or rc != 0:
        report.status = "BASELINE_FAILED"
        report.notice = (
            "Baseline test command timed out before mutation."
            if timed_out
            else f"Baseline test command failed (exit code {rc}); skipped micro-mutation."
        )
        report.elapsed_seconds = time.monotonic() - run_start
        return report

    if t0 > baseline_limit_seconds:
        report.status = "DEGRADED_ASYNC_RECOMMENDED"
        report.notice = (
            f"Baseline T0={t0:.2f}s exceeds {baseline_limit_seconds:.1f}s synchronous cap even after "
            "coverage stripping. Degraded gracefully without timeout: keeping <5s AST + Self-Mock blocking gate "
            "and recommending non-blocking async micro-mutation mode (<=180s cap)."
        )
        report.skipped_budget = len(selected)
        report.mutants = [
            MutantRecord(
                operator=c.operator,
                file=c.file,
                line=c.line,
                status="SKIPPED_BUDGET",
                duration_ms=0,
                description=c.description,
            )
            for c in selected
        ]
        report.elapsed_seconds = time.monotonic() - run_start
        return report

    budget_exhausted = False
    for idx, cand in enumerate(selected):
        remaining = deadline - time.monotonic()
        if remaining <= 0.5:
            budget_exhausted = True
            for skipped in selected[idx:]:
                report.skipped_budget += 1
                report.mutants.append(
                    MutantRecord(
                        operator=skipped.operator,
                        file=skipped.file,
                        line=skipped.line,
                        status="SKIPPED_BUDGET",
                        duration_ms=0,
                        description=skipped.description,
                    )
                )
            break

        per_mutant_timeout = min(max(3.0 * t0, 4.0), 8.0, max(remaining, 0.5))
        target_file = Path(cand.disk_path)
        original_bytes = target_file.read_bytes()
        _clear_python_pycache(target_file)
        try:
            target_file.write_text(cand.mutated_source, encoding="utf-8")
            m_rc, m_ms, m_timed_out = _run_subprocess(effective_cmd, work_dir, per_mutant_timeout)
        finally:
            target_file.write_bytes(original_bytes)
            _clear_python_pycache(target_file)

        report.executed_mutants += 1
        if m_timed_out:
            report.timeout_killed += 1
            m_status = "TIMEOUT_KILLED"
        elif m_rc != 0:
            report.killed += 1
            m_status = "KILLED"
        else:
            report.escaped += 1
            m_status = "ESCAPED"

        report.mutants.append(
            MutantRecord(
                operator=cand.operator,
                file=cand.file,
                line=cand.line,
                status=m_status,
                duration_ms=m_ms,
                description=cand.description,
            )
        )

    report.elapsed_seconds = time.monotonic() - run_start
    if budget_exhausted:
        report.status = "PARTIAL_BUDGET_REACHED"
        report.notice = (
            f"Hard {timeout_seconds:.0f}s budget cap reached: executed "
            f"{report.executed_mutants}/{report.total_mutants} mutants in {report.elapsed_seconds:.2f}s."
        )
    else:
        report.status = "COMPLETED"
        report.notice = (
            f"Executed {report.executed_mutants}/{report.total_mutants} mutants in {report.elapsed_seconds:.2f}s "
            f"(baseline T0={report.baseline_seconds:.2f}s)."
        )
    return report
