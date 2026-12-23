"""Unified Zero-Dependency Stdio MCP Server (JSON-RPC 2.0) for AgentGate Suite.

Supports BOTH standard MCP newline-delimited JSON-RPC 2.0 (`ndjson`) and
`Content-Length` (LSP-style) framing over stdio using Python 3.12 stdlib only.

Exposes 6 unified tools inside Claude Code, Cursor, Codex, and Antigravity:
1. agentgate_audit_skills
2. agentgate_scan_diff
3. agentgate_scan_files
4. agentgate_micro_mutate
5. agentgate_markdown_badge
6. agentgate_list_rules
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__
from .reporter import format_markdown_badge, format_rules_catalog_dict
from .skill_scanner import (
    audit_skill_path,
    audit_skill_text,
    list_skill_rules,
    load_agentgateignore,
)
from .test_slop import (
    MAX_MUTANTS_PER_RUN,
    MUTATION_OPERATORS_CATALOG,
    STATIC_RULES_CATALOG,
    SUPPORTED_EXTS,
    detect_language,
    run_test_slop_scan,
)

DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {
    "name": "agentgate-mcp",
    "version": __version__,
}
SERVER_INSTRUCTIONS = (
    "AgentGate Suite deterministic offline security & verification MCP server: "
    "audits coding-agent skills/dotfiles (SEC-01..SEC-07), stops AI PR test-slop "
    "(TSG-01..05, TSG-07), runs <=60s targeted diff micro-mutation, and generates "
    "zero-secret Markdown PR/community Audit Badges. 100% offline, zero source egress."
)

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "agentgate_audit_skills",
        "description": (
            "Audit a local skill/config directory or file (including extensionless dotfiles like "
            ".cursorrules, .clinerules, .windsurfrules, .env, AGENTS, SKILL) OR inline text "
            "offline against SEC-01..SEC-07 with .agentgateignore waiver support."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_path": {
                    "type": "string",
                    "description": "Local file or directory path to audit offline.",
                },
                "content": {
                    "type": "string",
                    "description": "Inline skill/config content to audit (alternative to target_path).",
                },
                "filename": {
                    "type": "string",
                    "description": "Logical filename when auditing inline content (default: 'inline.md').",
                    "default": "inline.md",
                },
                "ignore_file": {
                    "type": "string",
                    "description": "Optional explicit path to a .agentgateignore waiver file.",
                },
                "include_excerpts": {
                    "type": "boolean",
                    "description": "If true, include secret-redacted excerpts in findings (default: false, strictly metadata-only).",
                    "default": False,
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "agentgate_scan_diff",
        "description": (
            "Scan a local git repository diff (base..head) for AI test-slop using hardened "
            "Python/TypeScript Diff AST rules (TSG-01..05, TSG-07). Returns metadata-only JSON "
            "(zero_source_egress: true, 100% offline)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {
                    "type": "string",
                    "description": "Path to the local git repository (default: '.').",
                    "default": ".",
                },
                "base": {
                    "type": "string",
                    "description": "Base git ref to diff against (e.g. 'main', 'HEAD~1').",
                },
                "head": {
                    "type": "string",
                    "description": "Head git ref or 'WORKTREE' for uncommitted changes (default: 'HEAD').",
                    "default": "HEAD",
                },
                "ignore_file": {
                    "type": "string",
                    "description": "Optional path to .agentgateignore.",
                },
            },
            "required": ["base"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentgate_scan_files",
        "description": (
            "Scan standalone before/after test files on disk (before_path & after_path) OR inline "
            "code snippets (before_code, after_code, filename) for TSG-01..05, TSG-07. Returns "
            "metadata-only findings with zero source code egress."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "before_path": {
                    "type": "string",
                    "description": "Optional path to baseline (before) test file on disk.",
                },
                "after_path": {
                    "type": "string",
                    "description": "Path to modified (after) test file on disk.",
                },
                "before_code": {
                    "type": "string",
                    "description": "Optional inline baseline (before) test source code.",
                },
                "after_code": {
                    "type": "string",
                    "description": "Inline modified (after) test source code (alternative to after_path).",
                },
                "filename": {
                    "type": "string",
                    "description": "Logical filename with extension (e.g. 'test_billing.py' or 'billing.test.ts').",
                },
                "lang": {
                    "type": "string",
                    "enum": ["python", "typescript", "javascript", "ts", "js"],
                    "description": "Optional language override.",
                },
                "ignore_file": {
                    "type": "string",
                    "description": "Optional path to .agentgateignore.",
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "agentgate_micro_mutate",
        "description": (
            "Run targeted <=60s diff micro-mutation (5 deterministic operators on changed production lines) "
            "with automatic --cov/--coverage stripping, baseline T0>25s graceful async degradation, "
            "and guaranteed try...finally exact byte restoration."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {
                    "type": "string",
                    "description": "Path to local git repository (default: '.').",
                    "default": ".",
                },
                "base": {
                    "type": "string",
                    "description": "Base git ref (e.g. 'main', 'HEAD~1'). Required unless target_file is given.",
                },
                "head": {
                    "type": "string",
                    "description": "Head git ref or 'WORKTREE' (default: 'HEAD').",
                    "default": "HEAD",
                },
                "test_cmd": {
                    "type": "string",
                    "description": "Isolated single-file test command (auto-strips --cov/--coverage).",
                },
                "timeout": {
                    "type": "number",
                    "description": "Hard wall-clock mutation budget in seconds (default: 60, max: 180).",
                    "default": 60,
                },
                "baseline_limit": {
                    "type": "number",
                    "description": "Max baseline T0 seconds before graceful async-mode notice (default: 25).",
                    "default": 25,
                },
                "target_file": {
                    "type": "string",
                    "description": "Optional standalone non-test production file to mutate without git.",
                },
                "changed_lines": {
                    "type": "string",
                    "description": "Optional changed line spec for target_file (e.g. '10-25,30').",
                },
                "fail_on_escape": {
                    "type": "boolean",
                    "description": "If true, sets status=BLOCKED whenever any mutant escapes (default: false).",
                    "default": False,
                },
            },
            "required": ["test_cmd"],
            "additionalProperties": False,
        },
    },
    {
        "name": "agentgate_markdown_badge",
        "description": (
            "Run a skill/config security audit OR a test-slop diff/file audit and generate a strictly "
            "zero-secret, zero-source-leak Markdown PR comment & community Audit Badge (showing only "
            "verdict, rule counts, waivers count, and mutation kill rate)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["skills", "diff", "files"],
                    "description": "Audit mode ('skills', 'diff', or 'files'). Auto-inferred if omitted.",
                },
                "target_path": {
                    "type": "string",
                    "description": "Skill file or directory path (skills mode).",
                },
                "content": {
                    "type": "string",
                    "description": "Inline skill/config text (skills mode).",
                },
                "filename": {
                    "type": "string",
                    "description": "Logical filename for inline skills or inline test files.",
                },
                "repo_path": {
                    "type": "string",
                    "description": "Git repository path (diff mode, default: '.').",
                    "default": ".",
                },
                "base": {
                    "type": "string",
                    "description": "Base git ref (diff mode).",
                },
                "head": {
                    "type": "string",
                    "description": "Head git ref or WORKTREE (diff mode, default: 'HEAD').",
                    "default": "HEAD",
                },
                "before_path": {"type": "string", "description": "Before test file path (files mode)."},
                "after_path": {"type": "string", "description": "After test file path (files mode)."},
                "before_code": {"type": "string", "description": "Inline before test code (files mode)."},
                "after_code": {"type": "string", "description": "Inline after test code (files mode)."},
                "lang": {
                    "type": "string",
                    "enum": ["python", "typescript", "javascript", "ts", "js"],
                    "description": "Optional language override (files mode).",
                },
                "mutate": {
                    "type": "boolean",
                    "description": "Run <=60s micro-mutation alongside diff/file audit (default: false).",
                    "default": False,
                },
                "test_cmd": {
                    "type": "string",
                    "description": "Isolated test command when mutate=true.",
                },
                "timeout": {"type": "number", "default": 60},
                "ignore_file": {"type": "string", "description": "Optional path to .agentgateignore."},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "agentgate_list_rules",
        "description": (
            "List all AgentGate Suite rules: SEC-01..SEC-07 skill/dotfile security rules, "
            "TSG-01..05 & TSG-07 anti-test-slop Diff AST rules, waiver syntax, and 5 deterministic "
            "micro-mutation operators."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
]


def _tool_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(payload, indent=2, ensure_ascii=False),
            }
        ],
        "isError": is_error,
    }


def _tool_error(code: str, message: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {
        "ok": False,
        "error_code": code,
        "error": message,
    }
    if details:
        body["details"] = details
    return _tool_result(body, is_error=True)


def _handle_remove_readonly(func: Any, path: str, _exc_info: Any) -> None:
    try:
        os.chmod(path, stat.S_IWRITE)
        func(path)
    except OSError:
        pass


def _make_safe_tempdir() -> Path:
    try:
        return Path(tempfile.mkdtemp(prefix="agentgate_mcp_"))
    except PermissionError:
        fallback_base = Path(__file__).resolve().parent.parent / ".tmp_mcp_runs"
        fallback_base.mkdir(exist_ok=True)
        return Path(tempfile.mkdtemp(prefix="agentgate_mcp_", dir=str(fallback_base)))


def _require_non_empty_str(args: dict[str, Any], key: str) -> str:
    val = args.get(key)
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Parameter '{key}' must be a non-empty string.")
    return val.strip()


def _optional_str(args: dict[str, Any], key: str) -> str | None:
    val = args.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"Parameter '{key}' must be a string when provided.")
    return val


def _optional_bool(args: dict[str, Any], key: str, default: bool = False) -> bool:
    val = args.get(key, default)
    if not isinstance(val, bool):
        raise ValueError(f"Parameter '{key}' must be a boolean.")
    return val


def _run_skills_from_args(args: dict[str, Any]) -> Any:
    target_path = _optional_str(args, "target_path")
    content = _optional_str(args, "content")
    filename = _optional_str(args, "filename") or "inline.md"
    ignore_file = _optional_str(args, "ignore_file")

    has_path = target_path is not None and bool(target_path.strip())
    has_content = content is not None

    if has_path and has_content:
        raise ValueError("Provide either 'target_path' OR 'content', not both.")
    if has_path:
        return audit_skill_path(target_path.strip(), ignore_file=ignore_file)
    if has_content:
        entries = []
        invalid_from_file = []
        if ignore_file and ignore_file.strip():
            entries, invalid_from_file = load_agentgateignore(ignore_file.strip())
        report = audit_skill_text(content, filename=filename.strip() or "inline.md", ignore_entries=entries)
        if invalid_from_file:
            report.invalid_waivers.extend(invalid_from_file)
        return report
    raise ValueError("Provide either 'target_path' (local file/dir) OR 'content' (inline text).")


def _run_files_from_args(args: dict[str, Any]) -> Any:
    before_path = _optional_str(args, "before_path")
    after_path = _optional_str(args, "after_path")
    before_code = _optional_str(args, "before_code")
    after_code = _optional_str(args, "after_code")
    filename = _optional_str(args, "filename")
    lang = _optional_str(args, "lang")
    ignore_file = _optional_str(args, "ignore_file")

    has_disk = after_path is not None or before_path is not None
    has_inline = after_code is not None or before_code is not None

    if has_disk and has_inline:
        raise ValueError("Provide either disk paths (before_path/after_path) OR inline code (before_code/after_code), not both.")

    if has_disk:
        if not after_path or not after_path.strip():
            raise ValueError("Parameter 'after_path' is required when scanning files on disk.")
        return run_test_slop_scan(
            before_file=before_path.strip() if before_path and before_path.strip() else None,
            after_file=after_path.strip(),
            lang=lang,
            mutate=False,
            ignore_file=ignore_file,
        )

    if has_inline:
        if after_code is None:
            raise ValueError("Parameter 'after_code' is required when scanning inline code.")
        raw_name = Path(filename).name if filename and filename.strip() else ""
        if raw_name and Path(raw_name).suffix.lower() in SUPPORTED_EXTS:
            safe_name = raw_name
        else:
            inferred_lang = detect_language(raw_name or "inline", lang) if lang else None
            if inferred_lang == "python":
                safe_name = raw_name if raw_name.endswith(".py") else "test_inline.py"
            elif inferred_lang == "typescript":
                safe_name = raw_name if raw_name.endswith((".ts", ".tsx")) else "inline.test.ts"
            elif inferred_lang == "javascript":
                safe_name = raw_name if raw_name.endswith((".js", ".jsx")) else "inline.test.js"
            else:
                raise ValueError(
                    "Provide 'filename' with a supported extension (.py/.ts/.tsx/.js/.jsx) or specify 'lang'."
                )

        tmp_dir = _make_safe_tempdir()
        try:
            after_dir = tmp_dir / "after"
            after_dir.mkdir(parents=True, exist_ok=True)
            tmp_after = after_dir / safe_name
            tmp_after.write_text(after_code, encoding="utf-8")

            tmp_before_str: str | None = None
            if before_code is not None:
                before_dir = tmp_dir / "before"
                before_dir.mkdir(parents=True, exist_ok=True)
                tmp_before = before_dir / safe_name
                tmp_before.write_text(before_code, encoding="utf-8")
                tmp_before_str = str(tmp_before)

            return run_test_slop_scan(
                before_file=tmp_before_str,
                after_file=str(tmp_after),
                lang=lang,
                mutate=False,
                ignore_file=ignore_file,
            )
        finally:
            shutil.rmtree(tmp_dir, onerror=_handle_remove_readonly)

    raise ValueError("Provide either 'after_path' (disk mode) OR 'after_code' + 'filename' (inline mode).")


def _handle_audit_skills(args: dict[str, Any]) -> dict[str, Any]:
    include_excerpts = _optional_bool(args, "include_excerpts", default=False)
    report = _run_skills_from_args(args)
    return _tool_result(report.to_metadata_dict(include_excerpts=include_excerpts), is_error=False)


def _handle_scan_diff(args: dict[str, Any]) -> dict[str, Any]:
    base = _require_non_empty_str(args, "base")
    head = _optional_str(args, "head") or "HEAD"
    repo_path = _optional_str(args, "repo_path") or "."
    ignore_file = _optional_str(args, "ignore_file")
    if not Path(repo_path).is_dir():
        raise ValueError(f"Git repository directory not found: {repo_path}")

    report = run_test_slop_scan(
        base_ref=base,
        head_ref=head,
        repo=repo_path,
        mutate=False,
        ignore_file=ignore_file,
    )
    return _tool_result(report.to_metadata_dict(), is_error=False)


def _handle_scan_files(args: dict[str, Any]) -> dict[str, Any]:
    report = _run_files_from_args(args)
    return _tool_result(report.to_metadata_dict(), is_error=False)


def _handle_micro_mutate(args: dict[str, Any]) -> dict[str, Any]:
    test_cmd = _require_non_empty_str(args, "test_cmd")
    base = _optional_str(args, "base")
    head = _optional_str(args, "head") or "HEAD"
    repo_path = _optional_str(args, "repo_path") or "."
    target_file = _optional_str(args, "target_file")
    changed_lines = _optional_str(args, "changed_lines")
    fail_on_escape = _optional_bool(args, "fail_on_escape", default=False)

    timeout_raw = args.get("timeout", 60.0)
    if isinstance(timeout_raw, bool) or not isinstance(timeout_raw, (int, float)):
        raise ValueError("Parameter 'timeout' must be a positive number (<= 180 seconds).")
    timeout = float(timeout_raw)
    if timeout <= 0 or timeout > 180.0:
        raise ValueError("Parameter 'timeout' must be > 0 and <= 180 seconds.")

    baseline_raw = args.get("baseline_limit", 25.0)
    if isinstance(baseline_raw, bool) or not isinstance(baseline_raw, (int, float)):
        raise ValueError("Parameter 'baseline_limit' must be a positive number.")
    baseline_limit = float(baseline_raw)
    if baseline_limit <= 0:
        raise ValueError("Parameter 'baseline_limit' must be > 0.")

    if not (base and base.strip()) and not (target_file and target_file.strip()):
        raise ValueError("Provide either 'base' (git diff mode) OR 'target_file' (standalone mutation mode).")

    if base and base.strip() and not Path(repo_path).is_dir():
        raise ValueError(f"Git repository directory not found: {repo_path}")

    report = run_test_slop_scan(
        base_ref=base.strip() if base and base.strip() else None,
        head_ref=head,
        repo=repo_path,
        mutate=True,
        test_cmd=test_cmd,
        timeout=timeout,
        baseline_limit=baseline_limit,
        target_file=target_file.strip() if target_file and target_file.strip() else None,
        changed_lines_spec=changed_lines.strip() if changed_lines and changed_lines.strip() else None,
        fail_on_escape=fail_on_escape,
    )
    return _tool_result(report.to_metadata_dict(), is_error=False)


def _handle_markdown_badge(args: dict[str, Any]) -> dict[str, Any]:
    mode = _optional_str(args, "mode")
    if mode is None:
        if args.get("target_path") is not None or args.get("content") is not None:
            mode = "skills"
        elif args.get("base") is not None:
            mode = "diff"
        elif args.get("after_path") is not None or args.get("after_code") is not None:
            mode = "files"
        else:
            raise ValueError(
                "Could not infer audit mode. Provide 'mode' ('skills'|'diff'|'files') with matching inputs."
            )

    if mode == "skills":
        report = _run_skills_from_args(args)
    elif mode == "diff":
        base = _require_non_empty_str(args, "base")
        head = _optional_str(args, "head") or "HEAD"
        repo_path = _optional_str(args, "repo_path") or "."
        mutate = _optional_bool(args, "mutate", default=False)
        test_cmd = _optional_str(args, "test_cmd")
        ignore_file = _optional_str(args, "ignore_file")
        timeout = float(args.get("timeout", 60.0))
        if not Path(repo_path).is_dir():
            raise ValueError(f"Git repository directory not found: {repo_path}")
        report = run_test_slop_scan(
            base_ref=base,
            head_ref=head,
            repo=repo_path,
            mutate=mutate,
            test_cmd=test_cmd,
            timeout=timeout,
            ignore_file=ignore_file,
        )
    elif mode == "files":
        report = _run_files_from_args(args)
    else:
        raise ValueError(f"Unsupported mode '{mode}'. Use 'skills', 'diff', or 'files'.")

    badge = format_markdown_badge(report)
    return _tool_result(
        {
            "ok": True,
            "tool": "agentgate",
            "mode": mode,
            "verdict": report.verdict,
            "zero_source_egress": True,
            "metadata_only": True,
            "offline": True,
            "network_calls": 0,
            "markdown_badge": badge,
        },
        is_error=False,
    )


def _handle_list_rules(_args: dict[str, Any]) -> dict[str, Any]:
    payload = format_rules_catalog_dict(
        __version__,
        list_skill_rules(),
        STATIC_RULES_CATALOG,
        MUTATION_OPERATORS_CATALOG,
    )
    payload["slow_repo_safeguards"] = {
        "auto_strip_coverage": True,
        "default_timeout_seconds": 60,
        "baseline_degrade_limit_seconds": 25,
        "max_mutants_per_run": MAX_MUTANTS_PER_RUN,
        "file_restoration": "try...finally bit-for-bit byte restoration",
    }
    return _tool_result(payload, is_error=False)


_TOOL_HANDLERS = {
    "agentgate_audit_skills": _handle_audit_skills,
    "agentgate_scan_diff": _handle_scan_diff,
    "agentgate_scan_files": _handle_scan_files,
    "agentgate_micro_mutate": _handle_micro_mutate,
    "agentgate_markdown_badge": _handle_markdown_badge,
    "agentgate_list_rules": _handle_list_rules,
}


def _jsonrpc_result(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Any = None) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def handle_jsonrpc_message(message: Any) -> dict[str, Any] | None:
    """Dispatch a single JSON-RPC 2.0 MCP message and return a response dict (or None for notifications)."""
    if not isinstance(message, dict):
        return _jsonrpc_error(None, -32600, "Invalid Request: message must be a JSON object.")

    req_id = message.get("id")
    is_notification = "id" not in message
    method = message.get("method")
    params = message.get("params")

    if not isinstance(method, str) or not method:
        if is_notification:
            return None
        return _jsonrpc_error(req_id, -32600, "Invalid Request: missing or invalid 'method'.")

    if method == "notifications/initialized" or method.startswith("notifications/"):
        return None
    if is_notification and method in ("initialized", "$/cancelRequest"):
        return None

    if method == "initialize":
        p = params if isinstance(params, dict) else {}
        client_version = p.get("protocolVersion")
        negotiated = client_version if isinstance(client_version, str) and client_version.strip() else DEFAULT_PROTOCOL_VERSION
        return _jsonrpc_result(
            req_id,
            {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": SERVER_INFO,
                "instructions": SERVER_INSTRUCTIONS,
            },
        )

    if method == "ping":
        return _jsonrpc_result(req_id, {})

    if method == "tools/list":
        return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

    if method == "tools/call":
        if not isinstance(params, dict):
            return _jsonrpc_result(req_id, _tool_error("INVALID_PARAMS", "tools/call requires a 'params' object."))
        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(tool_name, str) or not tool_name:
            return _jsonrpc_result(req_id, _tool_error("INVALID_PARAMS", "tools/call requires a non-empty tool 'name'."))
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _jsonrpc_result(req_id, _tool_error("INVALID_PARAMS", "Tool 'arguments' must be a JSON object."))

        handler = _TOOL_HANDLERS.get(tool_name)
        if handler is None:
            return _jsonrpc_result(
                req_id,
                _tool_error(
                    "UNKNOWN_TOOL",
                    f"Unknown tool '{tool_name}'. Available tools: {', '.join(sorted(_TOOL_HANDLERS))}.",
                ),
            )
        try:
            result = handler(arguments)
            return _jsonrpc_result(req_id, result)
        except (ValueError, FileNotFoundError) as exc:
            return _jsonrpc_result(req_id, _tool_error("INVALID_PARAMS", str(exc)))
        except Exception as exc:
            return _jsonrpc_result(req_id, _tool_error("EXECUTION_ERROR", str(exc)))

    if is_notification:
        return None
    return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")


def read_mcp_message(in_stream: BinaryIO) -> tuple[str | None, str | None]:
    """Read one JSON-RPC payload supporting both newline-delimited JSON and Content-Length framing."""
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            return None, None
        stripped = raw_line.strip()
        if not stripped:
            continue

        lower = stripped.lower()
        if lower.startswith(b"content-length:") or (not stripped.startswith((b"{", b"[")) and b":" in stripped):
            headers: dict[str, str] = {}
            line = stripped
            while True:
                if b":" in line:
                    k, v = line.split(b":", 1)
                    headers[k.decode("ascii", errors="ignore").strip().lower()] = v.decode("ascii", errors="ignore").strip()
                next_line = in_stream.readline()
                if not next_line:
                    return None, None
                if next_line in (b"\r\n", b"\n"):
                    break
                line = next_line.strip()

            length_str = headers.get("content-length")
            if not length_str or not length_str.isdigit():
                return "{invalid-content-length}", "content-length"
            length = int(length_str)
            body_bytes = in_stream.read(length)
            if len(body_bytes) < length:
                return None, None
            return body_bytes.decode("utf-8", errors="replace"), "content-length"

        return stripped.decode("utf-8", errors="replace"), "ndjson"


def write_mcp_message(out_stream: BinaryIO, payload: dict[str, Any], framing: str = "ndjson") -> None:
    """Write a JSON-RPC response using the negotiated framing ('ndjson' or 'content-length')."""
    encoded = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if framing == "content-length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        out_stream.write(header + encoded)
    else:
        out_stream.write(encoded + b"\n")
    out_stream.flush()


def serve_stdio(in_stream: BinaryIO | None = None, out_stream: BinaryIO | None = None) -> int:
    """Run the AgentGate Suite MCP stdio server loop until EOF."""
    reader = in_stream if in_stream is not None else sys.stdin.buffer
    writer = out_stream if out_stream is not None else sys.stdout.buffer

    while True:
        raw_text, framing = read_mcp_message(reader)
        if raw_text is None or framing is None:
            break

        try:
            msg = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            write_mcp_message(writer, _jsonrpc_error(None, -32700, f"Parse error: {exc.msg}"), framing=framing)
            continue

        response = handle_jsonrpc_message(msg)
        if response is not None:
            write_mcp_message(writer, response, framing=framing)

    return 0


def main() -> int:
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
