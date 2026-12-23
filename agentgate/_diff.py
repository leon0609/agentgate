"""Git diff & standalone before/after file loader (Python 3.12 stdlib only)."""

from __future__ import annotations

import difflib
import re
import subprocess
from pathlib import Path

from ._models import FileDiffPair, Language

PYTHON_EXTS = {".py"}
TS_EXTS = {".ts", ".tsx", ".mts", ".cts"}
JS_EXTS = {".js", ".jsx", ".mjs", ".cjs"}
SUPPORTED_EXTS = PYTHON_EXTS | TS_EXTS | JS_EXTS

HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def detect_language(path: str, explicit_lang: str | None = None) -> Language | None:
    if explicit_lang:
        norm = explicit_lang.strip().lower()
        if norm in ("py", "python"):
            return "python"
        if norm in ("ts", "tsx", "typescript"):
            return "typescript"
        if norm in ("js", "jsx", "javascript"):
            return "javascript"
        raise ValueError(f"Unsupported language override: {explicit_lang}")
    suffix = Path(path).suffix.lower()
    if suffix in PYTHON_EXTS:
        return "python"
    if suffix in TS_EXTS:
        return "typescript"
    if suffix in JS_EXTS:
        return "javascript"
    return None


def is_test_file_path(path: str) -> bool:
    norm = path.replace("\\", "/")
    lower = norm.lower()
    name = Path(norm).name.lower()
    parts = [p.lower() for p in Path(norm).parts]

    if name.endswith(".d.ts"):
        return False

    if name.endswith(".py"):
        if name.startswith("test_") or name.endswith("_test.py"):
            return True
        if name == "conftest.py":
            return False
        if any(p in ("tests", "test", "__tests__") for p in parts[:-1]):
            return name.startswith("test") or name.endswith("_test.py") or "test_" in name
        return False

    for marker in (".test.", ".spec.", "_test.", "_spec."):
        if marker in name:
            return True
    if any(p in ("__tests__", "tests", "test") for p in parts[:-1]):
        return True
    if lower.endswith(("test.ts", "test.tsx", "test.js", "test.jsx", "spec.ts", "spec.tsx", "spec.js", "spec.jsx")):
        return True
    return False


def compute_changed_lines(before_text: str | None, after_text: str | None) -> tuple[frozenset[int], frozenset[int]]:
    """Return (added_lines_in_after, removed_lines_in_before) using 1-based indices."""
    before_lines = (before_text or "").splitlines()
    after_lines = (after_text or "").splitlines()
    matcher = difflib.SequenceMatcher(None, before_lines, after_lines, autojunk=False)
    added: set[int] = set()
    removed: set[int] = set()
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag in ("insert", "replace"):
            added.update(range(j1 + 1, j2 + 1))
        if tag in ("delete", "replace"):
            removed.update(range(i1 + 1, i2 + 1))
    return frozenset(added), frozenset(removed)


def parse_unified_diff_hunks(diff_text: str) -> dict[str, tuple[set[int], set[int]]]:
    """Parse `git diff --unified=0` into {path: (added_lines, removed_lines)}."""
    result: dict[str, tuple[set[int], set[int]]] = {}
    current_file: str | None = None

    for line in diff_text.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:].strip()
            result.setdefault(current_file, (set(), set()))
        elif line.startswith("+++ /dev/null"):
            current_file = None
        elif current_file is not None and line.startswith("@@"):
            m = HUNK_HEADER_RE.match(line)
            if not m:
                continue
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            added, removed = result[current_file]
            if new_count > 0:
                added.update(range(new_start, new_start + new_count))
            if old_count > 0:
                removed.update(range(old_start, old_start + old_count))
    return result


def _run_git(repo: Path, args: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed (code {proc.returncode}): {proc.stderr.strip()}")
    return proc


def _git_show_file(repo: Path, ref: str, rel_path: str) -> str | None:
    if ref == "WORKTREE":
        p = repo / rel_path
        if not p.is_file():
            return None
        return p.read_text(encoding="utf-8", errors="replace")
    proc = _run_git(repo, ["show", f"{ref}:{rel_path}"], check=False)
    if proc.returncode != 0:
        return None
    return proc.stdout


def load_git_diff_pairs(repo_path: str | Path, base_ref: str, head_ref: str = "HEAD") -> list[FileDiffPair]:
    """Load changed supported files between base_ref and head_ref (or WORKTREE)."""
    repo = Path(repo_path).resolve()
    if head_ref == "WORKTREE":
        diff_args = ["diff", "--unified=0", "--no-color", base_ref]
    else:
        diff_args = ["diff", "--unified=0", "--no-color", base_ref, head_ref]

    diff_proc = _run_git(repo, diff_args, check=True)
    hunks_by_file = parse_unified_diff_hunks(diff_proc.stdout)

    pairs: list[FileDiffPair] = []
    for rel_path, (added, removed) in sorted(hunks_by_file.items()):
        lang = detect_language(rel_path)
        if lang is None:
            continue
        if rel_path.lower().endswith(".d.ts"):
            continue
        before_content = _git_show_file(repo, base_ref, rel_path)
        after_content = _git_show_file(repo, head_ref, rel_path)
        disk_candidate = repo / rel_path
        disk_path = str(disk_candidate) if disk_candidate.is_file() else None
        pairs.append(
            FileDiffPair(
                path=rel_path,
                language=lang,
                is_test_file=is_test_file_path(rel_path),
                before_content=before_content,
                after_content=after_content,
                added_lines=frozenset(added),
                removed_lines=frozenset(removed),
                disk_path=disk_path,
            )
        )
    return pairs


def load_standalone_pair(
    before_path: str | None,
    after_path: str,
    explicit_lang: str | None = None,
    force_test: bool = True,
) -> FileDiffPair:
    """Load a standalone --before / --after file pair without requiring git."""
    after_file = Path(after_path)
    if not after_file.is_file():
        raise FileNotFoundError(f"After file not found: {after_path}")

    after_content = after_file.read_text(encoding="utf-8", errors="replace")
    before_content: str | None = None
    if before_path:
        before_file = Path(before_path)
        if not before_file.is_file():
            raise FileNotFoundError(f"Before file not found: {before_path}")
        before_content = before_file.read_text(encoding="utf-8", errors="replace")

    lang = detect_language(str(after_file), explicit_lang)
    if lang is None:
        raise ValueError(f"Could not detect supported language (.py/.ts/.js) for: {after_path}")

    added, removed = compute_changed_lines(before_content, after_content)
    return FileDiffPair(
        path=after_file.name,
        language=lang,
        is_test_file=True if force_test else is_test_file_path(str(after_file)),
        before_content=before_content,
        after_content=after_content,
        added_lines=added,
        removed_lines=removed,
        disk_path=str(after_file.resolve()),
    )


def parse_line_spec(spec: str) -> frozenset[int]:
    """Parse a line specification like '12,15-20,25' into a frozenset of 1-based lines."""
    lines: set[int] = set()
    for chunk in spec.split(","):
        part = chunk.strip()
        if not part:
            continue
        if "-" in part:
            start_s, end_s = part.split("-", 1)
            start_i, end_i = int(start_s.strip()), int(end_s.strip())
            if end_i < start_i:
                start_i, end_i = end_i, start_i
            lines.update(range(start_i, end_i + 1))
        else:
            lines.add(int(part))
    return frozenset(lines)
