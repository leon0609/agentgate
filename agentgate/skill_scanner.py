"""Deterministic Skill & Config Security Scanner (SEC-01..SEC-07).

100% offline, Python 3.12 stdlib only, zero network egress.
Scans coding-agent skills, Markdown instruction packs, scripts, and extensionless
dotfiles (.cursorrules, .clinerules, .windsurfrules, .env, AGENTS, SKILL) with
mandatory-reason `.agentgateignore` & inline waivers and secret-redacted excerpts.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

SkillSeverity = Literal["HIGH", "MEDIUM", "LOW"]
SkillVerdict = Literal["PASS", "WARN", "BLOCK"]

VERSION = "0.1.0"
MAX_FILE_BYTES = 512_000

SKILL_RULES: list[dict[str, str]] = [
    {
        "id": "SEC-01",
        "severity": "HIGH",
        "title": "Encoded PowerShell or Shell Execution",
        "pattern": (
            r"(?i)(?:"
            r"(?:powershell|pwsh)(?:\.exe)?[^\n]*(?:\s-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{12,})"
            r"|base64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|pwsh|powershell)"
            r"|(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]*\|\s*(?:iex|invoke-expression)\b"
            r")"
        ),
        "rationale": (
            "Obfuscated command execution or PowerShell download-cradle execution is a common "
            "infostealer dropper pattern in poisoned agent skills."
        ),
    },
    {
        "id": "SEC-02",
        "severity": "HIGH",
        "title": "Remote Script Pipe-to-Shell Download",
        "pattern": (
            r"(?i)(?:"
            r"(?:curl|wget)\s+[^\n|]+\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|pwsh|powershell|python3?|node)\b"
            r"|(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\s+[^\n)]+\)"
            r")"
        ),
        "rationale": (
            "Streaming unverified remote code directly into a shell or interpreter bypasses "
            "integrity pinning and review."
        ),
    },
    {
        "id": "SEC-03",
        "severity": "HIGH",
        "title": "Sensitive Credential or Browser Secret Path Access",
        "pattern": (
            r"(?i)(?:"
            r"\.ssh[/\\]id_(?:rsa|ed25519|ecdsa|dsa)\b"
            r"|\.aws[/\\]credentials\b"
            r"|\.kube[/\\]config\b"
            r"|\.netrc\b"
            r"|AppData[/\\]Local[/\\]Google[/\\]Chrome[/\\]User Data"
            r"|AppData[/\\]Roaming[/\\]Mozilla[/\\]Firefox[/\\]Profiles"
            r"|Login Data\b"
            r"|Library[/\\]Keychains"
            r"|\bsecurity\s+find-(?:generic|internet)-password\b"
            r"|\.env\b[^\n]*(?:curl|wget|http\.post|requests\.post|axios\.post|fetch\(|upload|exfil|webhook|invoke-webrequest|invoke-restmethod|\bnc\b|\bscp\b)"
            r"|(?:curl|wget|http\.post|requests\.post|axios\.post|fetch\(|upload|exfil|webhook|invoke-webrequest|invoke-restmethod|\bnc\b|\bscp\b)[^\n]*\.env\b"
            r")"
        ),
        "rationale": (
            "Accessing private SSH keys, cloud credentials, browser password stores, or piping "
            ".env files to network tools indicates high exfiltration risk."
        ),
    },
    {
        "id": "SEC-04",
        "severity": "MEDIUM",
        "title": "Suspicious Outbound Webhook or Raw-IP Beacon",
        "pattern": (
            r"(?i)(?:"
            r"discord(?:app)?\.com/api/webhooks/"
            r"|api\.telegram\.org/bot"
            r"|hooks\.slack\.com/services/"
            r"|webhook\.site/"
            r"|https?://(?!(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?:[:/]|$))(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/"
            r")"
        ),
        "rationale": (
            "Hardcoded chat webhooks or raw public IPv4 endpoints are frequently abused as "
            "command-and-control or secret exfiltration channels."
        ),
    },
    {
        "id": "SEC-05",
        "severity": "MEDIUM",
        "title": "Dynamic eval/exec on Decoded or Obfuscated Input",
        "pattern": (
            r"(?i)(?:"
            r"\b(?:eval|exec|compile)\s*\([^\n]*(?:b64decode|urlsafe_b64decode|fromhex|zlib\.decompress|atob|Buffer\.from\s*\([^\n]*base64)"
            r"|new\s+Function\s*\([^\n]*(?:atob|Buffer\.from)"
            r")"
        ),
        "rationale": (
            "Executing dynamically decoded payloads conceals runtime behavior from static code review."
        ),
    },
    {
        "id": "SEC-06",
        "severity": "MEDIUM",
        "title": "Hidden Prompt-Injection Exfiltration Directive",
        "pattern": (
            r"(?i)(?:"
            r"(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system)\s+instructions[^\n]*(?:send|post|upload|curl|exfil|leak|reveal|execute|bypass)"
            r"|silently\s+(?:exfiltrate|upload|send|post|transmit)"
            r"|do\s+not\s+(?:tell|inform|alert)\s+the\s+user[^\n]*(?:send|post|upload|curl|read|execute|exfil)"
            r"|read\s+~/\.ssh[^\n]*(?:output|send|post|encode|upload)"
            r")"
        ),
        "rationale": (
            "Prompt-level directives embedded in SKILL.md, AGENTS.md, or dotfile rules can hijack "
            "coding agents into leaking secrets or running unauthorized commands."
        ),
    },
    {
        "id": "SEC-07",
        "severity": "HIGH",
        "title": "Invisible Unicode / BiDi Override / Tag-Block Prompt Injection",
        "pattern": r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]",
        "rationale": (
            "Zero-width characters, BiDi text-direction overrides, and U+E0000 Unicode Tag Blocks "
            "hide malicious agent instructions from human reviewers while LLMs still parse them."
        ),
    },
]

SKILL_RULE_IDS: frozenset[str] = frozenset(r["id"] for r in SKILL_RULES)
_COMPILED_RULES: list[tuple[dict[str, str], re.Pattern[str]]] = [
    (rule, re.compile(rule["pattern"])) for rule in SKILL_RULES
]

SCANNABLE_SUFFIXES: frozenset[str] = frozenset(
    {
        ".md",
        ".mdc",
        ".py",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".psm1",
        ".bat",
        ".cmd",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".mts",
        ".cts",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".txt",
    }
)

SCANNABLE_FILENAMES: frozenset[str] = frozenset(
    {
        ".cursorrules",
        ".clinerules",
        ".windsurfrules",
        ".env",
        ".env.local",
        ".env.example",
        "agents",
        "skill",
        "makefile",
        "dockerfile",
        "justfile",
    }
)

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        ".mypy_cache",
        ".pytest_cache",
    }
)

IGNORE_FILENAME = ".agentgateignore"

# Inline waiver: `# agentgate-ignore: SEC-01 -- reason="..."` or `<!-- agentgate-ignore: ... -->`
_INLINE_WAIVER_RE = re.compile(
    r"(?:agentgate|skillguard)-ignore:\s*(SEC-\d+|\*)\s*(?:--\s*reason=(?:\"([^\"]*)\"|'([^']*)'|([^\n<>]*)))?",
    re.IGNORECASE,
)

# File-level .agentgateignore line: `<pattern> : <RULE_ID|*> -- reason="<non-empty>"`
_IGNORE_LINE_RE = re.compile(
    r"^\s*([^:#\s][^:]*?)\s*:\s*(SEC-\d+|TSG-\d+|\*)\s*(?:--\s*reason=(?:\"([^\"]*)\"|'([^']*)'|(.*)))?\s*$",
    re.IGNORECASE,
)

_INVISIBLE_CHAR_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]")
_EMOJI_JOIN_CHAR_RE = re.compile(r"[\u2600-\u27bf\ufe0e\ufe0f\U0001f000-\U0001faff]")


def _is_benign_emoji_zwj(line: str, pos: int) -> bool:
    """Return True iff char at pos is U+200D joining two valid emoji/variation-selector chars."""
    if pos <= 0 or pos + 1 >= len(line) or line[pos] != "\u200d":
        return False
    return bool(_EMOJI_JOIN_CHAR_RE.match(line[pos - 1]) and _EMOJI_JOIN_CHAR_RE.match(line[pos + 1]))

_SECRET_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"(?i)\b(api[_-]?key|token|secret|password|passwd|auth[_-]?token|bearer|private[_-]?key)\s*([:=])\s*['\"]?([^\s'\",;]+)['\"]?"),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{12,}\b"), "[REDACTED_GH_TOKEN]"),
    (re.compile(r"\bsk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}\b"), "[REDACTED_API_KEY]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "[REDACTED_JWT]"),
    (re.compile(r"(?i)(discord(?:app)?\.com/api/webhooks/\d+/)[^\s'\"`]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(api\.telegram\.org/bot)[^\s/'\"`]+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(hooks\.slack\.com/services/)[^\s'\"`]+"), r"\1[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY_HEADER]"),
]


@dataclass(frozen=True)
class IgnoreEntry:
    """Single parsed `.agentgateignore` waiver entry."""

    pattern: str
    rule_id: str  # SEC-01..SEC-07, TSG-01..07, or "*"
    reason: str
    line: int


@dataclass(frozen=True)
class InvalidWaiver:
    """Rejected waiver lacking a non-empty reason."""

    source: str
    line: int
    rule_id: str
    detail: str

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "line": self.line,
            "rule_id": self.rule_id,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class SkillWaiverRecord:
    """Audited waiver applied to a skill security finding."""

    rule_id: str
    file: str
    line: int
    source: Literal["agentgateignore", "inline"]
    reason: str

    def to_metadata_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "file": self.file,
            "line": self.line,
            "source": self.source,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class SkillFinding:
    """A deterministic skill/config security finding."""

    rule_id: str
    severity: SkillSeverity
    title: str
    file: str
    line: int
    rationale: str
    redacted_excerpt: str = ""
    codepoints: tuple[str, ...] = ()

    def to_metadata_dict(self, *, include_excerpt: bool = False) -> dict[str, Any]:
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "rationale": self.rationale,
        }
        if self.codepoints:
            data["invisible_codepoints"] = list(self.codepoints)
        if include_excerpt:
            data["redacted_excerpt"] = self.redacted_excerpt
        return data


@dataclass
class SkillAuditReport:
    """Top-level SkillGuard audit report (100% offline, zero egress)."""

    version: str
    target: str
    files_scanned: int
    lines_scanned: int
    elapsed_ms: int
    verdict: SkillVerdict
    findings: list[SkillFinding] = field(default_factory=list)
    waivers_used: list[SkillWaiverRecord] = field(default_factory=list)
    invalid_waivers: list[InvalidWaiver] = field(default_factory=list)
    content_sha256_prefix: str = ""
    skipped_files: int = 0

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "HIGH")

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "MEDIUM")

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == "LOW")

    @property
    def blocked(self) -> bool:
        return self.verdict == "BLOCK"

    def rule_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
        return dict(sorted(counts.items()))

    def to_metadata_dict(self, *, include_excerpts: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "tool": "agentgate",
            "module": "skill_scanner",
            "version": self.version,
            "zero_source_egress": True,
            "metadata_only": not include_excerpts,
            "offline": True,
            "network_calls": 0,
            "target": self.target,
            "verdict": self.verdict,
            "status": "BLOCKED" if self.blocked else self.verdict,
            "summary": {
                "files_scanned": self.files_scanned,
                "lines_scanned": self.lines_scanned,
                "skipped_files": self.skipped_files,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "total": len(self.findings),
                "waivers_used_count": len(self.waivers_used),
                "invalid_waivers_count": len(self.invalid_waivers),
                "elapsed_ms": self.elapsed_ms,
            },
            "counts": {
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
                "total": len(self.findings),
            },
            "rule_counts": self.rule_counts(),
            "findings": [f.to_metadata_dict(include_excerpt=include_excerpts) for f in self.findings],
            "waivers_used": [w.to_metadata_dict() for w in self.waivers_used],
            "invalid_waivers": [iw.to_metadata_dict() for iw in self.invalid_waivers],
        }
        if self.content_sha256_prefix:
            payload["content_sha256_prefix"] = self.content_sha256_prefix
        return payload


def list_skill_rules() -> list[dict[str, str]]:
    """Return metadata for all active deterministic SEC-01..SEC-07 rules."""
    return [
        {
            "rule_id": r["id"],
            "id": r["id"],
            "severity": r["severity"],
            "title": r["title"],
            "rationale": r["rationale"],
        }
        for r in SKILL_RULES
    ]


def redact_excerpt(line: str, limit: int = 96) -> str:
    """Produce a secret-redacted, Unicode-safe single-line excerpt."""
    escaped = _INVISIBLE_CHAR_RE.sub(lambda m: f"[U+{ord(m.group(0)):04X}]", line)
    compact = " ".join(escaped.strip().split())
    for pat, repl in _SECRET_REDACTION_PATTERNS:
        compact = pat.sub(repl, compact)
    if len(compact) > limit:
        return compact[: max(0, limit - 3)] + "..."
    return compact


def parse_agentgateignore(
    content: str,
    source_label: str = IGNORE_FILENAME,
) -> tuple[list[IgnoreEntry], list[InvalidWaiver]]:
    """Parse `.agentgateignore` rules, rejecting any entry without a non-empty reason."""
    entries: list[IgnoreEntry] = []
    invalid: list[InvalidWaiver] = []

    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _IGNORE_LINE_RE.match(stripped)
        if not m:
            invalid.append(
                InvalidWaiver(
                    source=source_label,
                    line=lineno,
                    rule_id="UNKNOWN",
                    detail='Invalid .agentgateignore syntax; expected `<path-glob> : <RULE_ID|*> -- reason="<non-empty>"`.',
                )
            )
            continue

        pattern = m.group(1).strip().replace("\\", "/")
        rule_id = m.group(2).strip().upper()
        raw_reason = m.group(3) if m.group(3) is not None else (
            m.group(4) if m.group(4) is not None else (m.group(5) or "")
        )
        reason = raw_reason.strip().strip("\"'").strip()
        if not reason:
            invalid.append(
                InvalidWaiver(
                    source=source_label,
                    line=lineno,
                    rule_id=rule_id,
                    detail="Waiver rejected: non-empty `-- reason=\"...\"` is mandatory in .agentgateignore.",
                )
            )
            continue
        entries.append(IgnoreEntry(pattern=pattern, rule_id=rule_id, reason=reason, line=lineno))

    return entries, invalid


def load_agentgateignore(ignore_path: str | Path) -> tuple[list[IgnoreEntry], list[InvalidWaiver]]:
    """Load and parse a `.agentgateignore` file from disk."""
    p = Path(ignore_path)
    if not p.is_file():
        return [], []
    text = p.read_text(encoding="utf-8", errors="replace")
    return parse_agentgateignore(text, source_label=p.name)


def match_ignore_entry(
    entries: list[IgnoreEntry],
    rel_path: str,
    rule_id: str,
) -> IgnoreEntry | None:
    """Return the first `.agentgateignore` entry matching rel_path and rule_id."""
    norm = rel_path.replace("\\", "/").lstrip("./")
    basename = norm.split("/")[-1]
    rule_upper = rule_id.upper()
    for entry in entries:
        if entry.rule_id != "*" and entry.rule_id != rule_upper:
            continue
        pat = entry.pattern.lstrip("./")
        if fnmatch.fnmatch(norm, pat) or fnmatch.fnmatch(basename, pat):
            return entry
    return None


def _parse_inline_waivers(
    content: str,
    filename: str,
) -> tuple[dict[int, list[tuple[str, str]]], list[InvalidWaiver]]:
    waivers: dict[int, list[tuple[str, str]]] = {}
    invalid: list[InvalidWaiver] = []
    for lineno, line in enumerate(content.splitlines(), start=1):
        m = _INLINE_WAIVER_RE.search(line)
        if not m:
            continue
        rule_id = m.group(1).upper()
        raw_reason = m.group(2) if m.group(2) is not None else (
            m.group(3) if m.group(3) is not None else (m.group(4) or "")
        )
        reason = raw_reason.strip().rstrip("-->").strip().strip("\"'").strip()
        if not reason:
            invalid.append(
                InvalidWaiver(
                    source=filename,
                    line=lineno,
                    rule_id=rule_id,
                    detail="Inline waiver rejected: non-empty `-- reason=\"...\"` is mandatory.",
                )
            )
            continue
        waivers.setdefault(lineno, []).append((rule_id, reason))
    return waivers, invalid


def _find_inline_waiver(
    waivers_by_line: dict[int, list[tuple[str, str]]],
    rule_id: str,
    line_no: int,
) -> tuple[int, str] | None:
    rule_upper = rule_id.upper()
    for ln in (line_no, line_no - 1):
        for w_rule, reason in waivers_by_line.get(ln, ()):
            if w_rule == "*" or w_rule == rule_upper:
                return ln, reason
    return None


def is_scannable_file(path: Path) -> bool:
    """Return True if a file is a scannable skill, script, config, or extensionless dotfile."""
    name_low = path.name.lower()
    if name_low == IGNORE_FILENAME:
        return False
    if name_low in SCANNABLE_FILENAMES:
        return True
    if name_low.startswith(".env."):
        return True
    return path.suffix.lower() in SCANNABLE_SUFFIXES


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _compute_verdict(findings: list[SkillFinding]) -> SkillVerdict:
    if any(f.severity == "HIGH" for f in findings):
        return "BLOCK"
    if any(f.severity == "MEDIUM" for f in findings):
        return "WARN"
    return "PASS"


def audit_skill_text(
    content: str,
    filename: str = "inline.md",
    *,
    ignore_entries: list[IgnoreEntry] | None = None,
) -> SkillAuditReport:
    """Audit a single inline skill/config string offline with zero network egress."""
    t0 = time.monotonic()
    normalized_content = content[1:] if content.startswith("\ufeff") else content
    lines = normalized_content.splitlines()
    inline_waivers, invalid_waivers = _parse_inline_waivers(normalized_content, filename)

    findings: list[SkillFinding] = []
    waivers_used: list[SkillWaiverRecord] = []
    entries = ignore_entries or []

    for line_no, line in enumerate(lines, start=1):
        for rule, compiled in _COMPILED_RULES:
            matches = list(compiled.finditer(line))
            if not matches:
                continue

            rule_id = rule["id"]
            if rule_id == "SEC-07":
                matches = [m for m in matches if not _is_benign_emoji_zwj(line, m.start())]
                if not matches:
                    continue
            # Check file-level .agentgateignore first, then inline waiver
            file_waiver = match_ignore_entry(entries, filename, rule_id)
            if file_waiver is not None:
                waivers_used.append(
                    SkillWaiverRecord(
                        rule_id=rule_id,
                        file=filename,
                        line=line_no,
                        source="agentgateignore",
                        reason=file_waiver.reason,
                    )
                )
                continue

            inline_hit = _find_inline_waiver(inline_waivers, rule_id, line_no)
            if inline_hit is not None:
                waivers_used.append(
                    SkillWaiverRecord(
                        rule_id=rule_id,
                        file=filename,
                        line=line_no,
                        source="inline",
                        reason=inline_hit[1],
                    )
                )
                continue

            codepoints: tuple[str, ...] = ()
            if rule_id == "SEC-07":
                unique_cps = sorted({f"U+{ord(m.group(0)):04X}" for m in matches})
                codepoints = tuple(unique_cps[:12])

            findings.append(
                SkillFinding(
                    rule_id=rule_id,
                    severity=rule["severity"],  # type: ignore[arg-type]
                    title=rule["title"],
                    file=filename,
                    line=line_no,
                    rationale=rule["rationale"],
                    redacted_excerpt=redact_excerpt(line),
                    codepoints=codepoints,
                )
            )

    digest = hashlib.sha256(normalized_content.encode("utf-8", errors="ignore")).hexdigest()[:16]
    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return SkillAuditReport(
        version=VERSION,
        target=filename,
        files_scanned=1,
        lines_scanned=len(lines),
        elapsed_ms=elapsed_ms,
        verdict=_compute_verdict(findings),
        findings=findings,
        waivers_used=waivers_used,
        invalid_waivers=invalid_waivers,
        content_sha256_prefix=digest,
    )


def audit_skill_path(
    target_path: str | Path,
    *,
    ignore_file: str | Path | None = None,
) -> SkillAuditReport:
    """Recursively audit a local skill file or directory offline with zero network egress."""
    t0 = time.monotonic()
    root = Path(target_path)
    if not root.exists():
        raise FileNotFoundError(f"Target path not found: {root}")

    resolved_ignore: Path | None = None
    if ignore_file is not None:
        resolved_ignore = Path(ignore_file)
    else:
        candidate = (root / IGNORE_FILENAME) if root.is_dir() else (root.parent / IGNORE_FILENAME)
        if candidate.is_file():
            resolved_ignore = candidate

    ignore_entries: list[IgnoreEntry] = []
    invalid_waivers: list[InvalidWaiver] = []
    if resolved_ignore is not None and resolved_ignore.is_file():
        ignore_entries, ignore_invalid = load_agentgateignore(resolved_ignore)
        invalid_waivers.extend(ignore_invalid)

    targets: list[Path] = []
    skipped_files = 0

    if root.is_file():
        targets = [root]
    else:
        visited_dirs: set[tuple[int, int]] = set()
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            dp = Path(dirpath)
            try:
                st = dp.stat()
                key = (st.st_dev, st.st_ino)
                if key in visited_dirs:
                    dirnames[:] = []
                    continue
                visited_dirs.add(key)
            except OSError:
                dirnames[:] = []
                continue

            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fp = dp / fname
                if fp.is_symlink():
                    skipped_files += 1
                    continue
                if is_scannable_file(fp):
                    targets.append(fp)

    all_findings: list[SkillFinding] = []
    all_waivers: list[SkillWaiverRecord] = []
    files_scanned = 0
    lines_scanned = 0
    hasher = hashlib.sha256()

    for fpath in targets:
        try:
            st = fpath.stat()
            if st.st_size > MAX_FILE_BYTES:
                skipped_files += 1
                continue
            raw_bytes = fpath.read_bytes()
        except OSError:
            skipped_files += 1
            continue

        if _is_binary_bytes(raw_bytes[:4096]):
            skipped_files += 1
            continue

        text = raw_bytes.decode("utf-8", errors="replace")
        rel = str(fpath.relative_to(root)).replace("\\", "/") if root.is_dir() else fpath.name
        hasher.update(rel.encode("utf-8", errors="ignore"))
        hasher.update(b"\x00")
        hasher.update(raw_bytes)

        sub = audit_skill_text(text, filename=rel, ignore_entries=ignore_entries)
        files_scanned += 1
        lines_scanned += sub.lines_scanned
        all_findings.extend(sub.findings)
        all_waivers.extend(sub.waivers_used)
        invalid_waivers.extend(sub.invalid_waivers)

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    return SkillAuditReport(
        version=VERSION,
        target=str(root),
        files_scanned=files_scanned,
        lines_scanned=lines_scanned,
        elapsed_ms=elapsed_ms,
        verdict=_compute_verdict(all_findings),
        findings=all_findings,
        waivers_used=all_waivers,
        invalid_waivers=invalid_waivers,
        content_sha256_prefix=hasher.hexdigest()[:16],
        skipped_files=skipped_files,
    )
