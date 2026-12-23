# AgentGate Suite (`FAM-AGENTGATE`)

> **Unified Zero-Dependency AI Agent Security & Anti-Test-Slop Verification Suite**
> Python 3.12 stdlib only · 100% Offline · Zero Source Egress · Unified CLI + 6-Tool Stdio MCP Server

**AgentGate Suite** genuinely unifies two complementary verification engines into one codebase, one CLI, one 6-tool stdio MCP server, one `.agentgateignore` waiver contract, and one zero-secret Markdown Audit Badge:

1. **SkillGuard (`SW-20261222-C01` — Free 10-Second Acquisition Hook):** Deterministic offline supply-chain scanner (`SEC-01..SEC-07`) for `.cursorrules`, `.clinerules`, `.windsurfrules`, `.env`, `AGENTS`, `SKILL`, `SKILL.md`, and scripts — catching obfuscated PowerShell/shell droppers, curl-pipe-shell installs, credential harvesting, outbound webhooks/raw-IP beacons, decoded `eval`/`exec`, prompt-injection exfiltration, and invisible Unicode BiDi / `U+E0000` Tag Block injections.
2. **TestGate (`PROTO-C02-A4` — Daily AI PR Retention Engine):** Hardened Before/After Diff AST anti-test-slop analyzer (`TSG-01..05`, `TSG-07` symbol-level self-mock) for Python (`pytest`/`unittest`) & TypeScript/JS (`vitest`/`jest`), paired with 5-operator `<=60s` targeted diff micro-mutation (`M-GUARD-DEL`, `M-BOOL-RET`, `M-COND-NEG`, `M-RET-EMPTY`, `M-EQ-FLIP`), automatic `--cov` stripping, `T0 > 25s` graceful async notice, and `try...finally` exact byte restoration.

> **Epistemic Status:** `offer_commitment: unobserved`. Local MIT CLI/MCP is ready for zero-cost offline verification; commercial `$49/mo` BSL Private-Repo CI Team Pack is strictly in 7-day validation (`zero_cold_outreach: true`, `zero_unauthorized_spend: true`, `human_publish_gate: true`).

---

## Repository Structure

```text
agentgate-suite/
├── agentgate/
│   ├── __init__.py          # Suite exports & version
│   ├── __main__.py          # `python -m agentgate` CLI entrypoint
│   ├── skill_scanner.py     # SEC-01..SEC-07 scanner, dotfile allowlist, .agentgateignore waivers, redaction
│   ├── test_slop.py         # Self-contained TestGate orchestration + rule & mutation catalogs
│   ├── _models.py           # Metadata-only (zero_source_egress: true) dataclasses
│   ├── _diff.py             # Git diff & standalone before/after loader
│   ├── _py_analyzer.py      # Hardened Python stdlib AST analyzer (TSG-01..05, TSG-07)
│   ├── _ts_analyzer.py      # Hardened TS/JS lexer & structural parser (TSG-01..05, TSG-07)
│   ├── _mutator.py          # 5-operator <=60s micro-mutator with --cov strip & try...finally restore
│   ├── reporter.py          # Terminal, metadata-only JSON, & zero-secret --markdown-badge reporter
│   ├── cli.py               # Unified CLI (`audit-skills`, `scan-diff`, `scan-files`, `list-rules`)
│   └── mcp_server.py        # 6-tool JSON-RPC 2.0 stdio MCP server (ndjson + Content-Length)
├── agentgate_cli.py         # Direct executable CLI wrapper
├── agentgate_mcp.py         # Direct executable stdio MCP server wrapper
├── landing/
│   └── index.html           # Zero-CDN GEO landing page (10 FAQs, SoftwareApplication+FAQPage JSON-LD, offline demo)
├── tests/
│   └── test_agentgate.py    # Comprehensive pure-stdlib unittest suite
├── family_manifest.json     # Family governance manifest (`FAM-AGENTGATE`)
├── FAMILY_BEHAVIOR_LOOP.md  # Cross-product 7-stage behavioral closed loop
├── SETUP.md                 # AI-executable setup & .mcp.json snippets (Claude Code, Cursor, Codex, Antigravity)
├── CONTENT_5ROLE_KIT.md     # 5-role human-in-the-loop validation content kit
└── VALIDATION_PLAYBOOK.md   # 7-day $0 validation schedule & Pass/Kill gates
```

---

## Quick CLI Commands

### 1. Run the Complete Automated Test Suite (Zero External Dependencies)
```powershell
python -m unittest discover -s tests -v
```

### 2. Audit Coding-Agent Skills & Dotfiles (`SEC-01..SEC-07`)
```powershell
python agentgate_cli.py audit-skills .
python agentgate_cli.py audit-skills . --json
python agentgate_cli.py audit-skills . --markdown-badge
```

### 3. Scan a Git Diff for AI Test-Slop + Optional `<=60s` Micro-Mutation
```powershell
python agentgate_cli.py scan-diff --repo /path/to/repo --base main --head HEAD --markdown-badge
python agentgate_cli.py scan-diff --repo /path/to/repo --base HEAD~1 --head HEAD --mutate --test-cmd "python -m pytest tests/test_billing.py --cov=billing" --timeout 60
```

### 4. Scan Standalone Before/After Test Files (No Git Required)
```powershell
python agentgate_cli.py scan-files --before before_test.py --after after_test.py --json
python agentgate_cli.py scan-files --before before.test.ts --after after.test.ts --markdown-badge
```

### 5. List All Rules & Mutation Operators
```powershell
python agentgate_cli.py list-rules
python agentgate_cli.py list-rules --json
```

---

## Waiver Contract (`.agentgateignore`)

Waivers NEVER allow silent bypasses — every waiver **must** include a non-empty `-- reason="..."` or it is rejected and continues to block:

```text
# .agentgateignore
tests/fixtures/*.md : SEC-01 -- reason="Synthetic security unit test fixture"
docs/security_guide.md : * -- reason="Documents known attack patterns for training"
tests/legacy/test_old.py : TSG-03 -- reason="Tracked in JIRA-412 pending upstream fix"
```

Inline comments are also supported:
- Skills/configs: `# agentgate-ignore: SEC-04 -- reason="Internal staging IP documentation"`
- Python tests: `# agentgate-ignore: TSG-03 -- reason="Requires GPU runner (ISSUE-88)"`
- TS/JS tests: `// agentgate-ignore: TSG-03 -- reason="Requires browser sandbox (ISSUE-89)"`

---

## Unified 6-Tool Stdio MCP Server

Start with `python agentgate_mcp.py` (see [SETUP.md](./SETUP.md) for copy-paste configs for Claude Code, Cursor, OpenAI Codex CLI, and Antigravity):

| MCP Tool | Purpose |
|---|---|
| `agentgate_audit_skills` | Offline `SEC-01..07` scan of local skill/config directories, dotfiles, or inline text |
| `agentgate_scan_diff` | Metadata-only `TSG-01..05, TSG-07` diff scan on a local git repo |
| `agentgate_scan_files` | Metadata-only scan of disk or inline before/after test files |
| `agentgate_micro_mutate` | Targeted `<=60s` diff micro-mutation with `--cov` strip & `try...finally` byte restore |
| `agentgate_markdown_badge` | Generates strictly zero-secret, zero-source-leak Markdown PR/community Audit Badge |
| `agentgate_list_rules` | Full catalog of `SEC-01..07`, `TSG-01..05,07`, waiver syntaxes, and 5 mutation operators |

---

## Open-Core Commercial Boundary

- **MIT License (`$0`, forever):** Complete local CLI, 6-tool stdio MCP server, `SEC-01..07`, `TSG-01..05,07`, local `<=60s` micro-mutation, `.agentgateignore`, and zero-secret `--markdown-badge`.
- **BSL Private-Repo CI Team Pack (`$49/mo` flat, unlimited seats, 5 private repos — validation status: `offer_commitment: unobserved`):** Control-plane Policy-Hash Lock, inline PR annotations, CI runner micro-mutation orchestration, and audited CODEOWNERS waiver approval.
