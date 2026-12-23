# FAMILY_BEHAVIOR_LOOP.md — AgentGate Suite (`FAM-AGENTGATE`)

- **Family ID:** `FAM-AGENTGATE` (`agentgate-suite`)
- **Consolidation Mode:** `UNIFIED_PRODUCT_SUITE` (single brand, single zero-dependency Python 3.12 stdlib codebase, single CLI, single 6-tool stdio MCP server, single `.agentgateignore` waiver contract, single open-core monetization funnel)
- **Members Unified:**
  - `SW-20261222-C01` (**SkillGuard** — `ACQUISITION_HOOK`: 10-second offline skill & dotfile supply-chain audit)
  - `PROTO-C02-A4` (**TestGate** — `CORE_RETENTION_ENGINE`: daily AI PR anti-test-slop Diff AST + `<=60s` micro-mutation)
- **Psychological Generator (INFERENCE):** `agency_sovereignty` (reclaiming deterministic engineering control over probabilistic coding agents without surrendering private source code to third-party SaaS/LLMs)
- **Epistemic Status:** `INFERENCE_BLUEPRINT_UNVALIDATED` · **`offer_commitment: unobserved`** · Zero composite commercial greenlight score
- **Compliance Walls:** `zero_cold_outreach: true`, `zero_unauthorized_spend: true`, `human_publish_gate: true`

---

## Fragment-Trap Red-Team Check

- **Naive Fragment Trap (Two Disconnected Tools):**
  1. Shipping SkillGuard alone as a paste-into-browser regex script creates a one-off security novelty: engineers only install new skills occasionally (weak weekly retention) and refuse to upload local dotfiles to a website.
  2. Shipping TestGate alone faces a cold-start trust barrier: teams hesitate to wire a new CI gate into their PR pipeline before seeing deterministic zero-egress value locally in 10 seconds.
- **Unified Product-Suite Shift:**
  - Use **SkillGuard (`audit-skills`)** as the urgent, 10-second, zero-config **acquisition hook** when developers inspect untrusted `.cursorrules`, `.clinerules`, `.windsurfrules`, `AGENTS.md`, or `SKILL.md` packs.
  - Because both live inside the **same 6-tool stdio MCP server (`agentgate_mcp.py`)** already wired into Claude Code / Cursor / Codex / Antigravity, the developer immediately activates **TestGate (`scan-diff`, `scan-files`, `micro-mutate`)** on every daily AI-generated PR with zero second installation.
  - Both flows emit the exact same **zero-secret, zero-source-leak `--markdown-badge`** for READMEs, Show HN teardowns, and PR comments, driving organic zero-ad discovery back into the Team Policy Lock pilot.

---

## Complete Cross-Product 7-Stage Behavioral Closed Loop (`s1` → `s7`)

### `s1` — Upstream Trigger & Input
- **Hook Trigger (Weekly/Incident-Driven):** Engineer clones a community coding-agent skill repo, copies a `.cursorrules` / `SKILL.md` / `AGENTS.md` gist, or reviews a teammate's dotfile PR.
- **Retention Trigger (Daily):** Coding agent (Claude Code, Cursor, Codex, Antigravity) modifies tests or production code before committing/opening a PR.
- **Native Inputs (Zero Copy-Paste Friction):** Local directories/files (explicitly including extensionless dotfiles `.cursorrules`, `.clinerules`, `.windsurfrules`, `.env`, `AGENTS`, `SKILL`), local `git diff` refs (`--base`/`--head`/`WORKTREE`), standalone `--before`/`--after` files, or direct stdio MCP tool calls inside the editor.

### `s2` — Surface Breakdown vs. Structural Root Cause
- **Surface Breakdowns:** Poisoned `skills.sh` skills dropping Windows infostealers via obfuscated PowerShell/BiDi Unicode; AI agents turning red CI suites green by deleting assertions, weakening matchers to `is not None`, adding `.skip`, or self-mocking the SUT.
- **Shared Structural Root Cause:** Coding agents operate without a **deterministic, offline trust boundary**: they ingest untrusted instruction files as privileged control planes on input, and optimize for "tests exit 0" rather than true behavioral verification on output. Probabilistic LLMs cannot reliably police themselves against either failure mode.

### `s3` — Core Atomic Value Loop
1. **SkillGuard Pre-Flight (`<100ms`):** `audit-skills <path>` or `agentgate_audit_skills` evaluates `SEC-01..SEC-07` offline (obfuscated PowerShell/`iwr | iex`, `curl | sh`, `.ssh`/`.aws`/Chrome secret paths, outbound webhooks/raw public IPs, decoded `eval`/`exec`, prompt-injection exfil directives, invisible zero-width/BiDi/`U+E0000` Unicode tag blocks) -> `PASS / WARN / BLOCK`.
2. **TestGate PR Gate (`<50ms` AST + `<=60s` Micro-Mutation):** `scan-diff` / `scan-files` / `agentgate_scan_diff` / `agentgate_micro_mutate` evaluates hardened `TSG-01..05` & symbol-level `TSG-07` rules (with custom helper, `parametrize`, `toEqual`, external I/O, pure spy, and sibling partial-mock exemptions) and optionally mutates changed production lines via 5 deterministic operators (`M-GUARD-DEL`, `M-BOOL-RET`, `M-COND-NEG`, `M-RET-EMPTY`, `M-EQ-FLIP`).

### `s4` — Edge Cases, Recovery & Trust Invariants
- **Zero Source Egress:** Pure Python 3.12 stdlib (`external_dependencies: []`), `network_calls: 0`, `zero_source_egress: true`. Metadata-only JSON emits zero raw source snippets; terminal excerpts aggressively scrub tokens/keys and escape invisible Unicode as `[U+XXXX]`.
- **Dotfile, Binary & Symlink Safety:** Explicit `SCANNABLE_FILENAMES` ensures `.cursorrules`/`.clinerules`/`.windsurfrules`/`.env`/`AGENTS`/`SKILL` are never skipped; skips symlinks, NUL-byte binaries, and `>512KB` blobs; ignores benign offset-0 UTF-8 BOMs.
- **Anti-Bypass Waiver Contract (`.agentgateignore`):** Both `.agentgateignore` (`<glob> : <RULE_ID|*> -- reason="..."`) and inline `agentgate-ignore` comments strictly require a non-empty reason; reasonless waivers are rejected and recorded in `invalid_waivers`.
- **Slow-Repo & Working-Tree Safety:** Auto-strips `--cov`/`--coverage` (`-o addopts= -x -q`, `--coverage.enabled=false`, `--coverage=false`), gracefully degrades to `DEGRADED_ASYNC_RECOMMENDED` when baseline `T0 > 25s`, and restores mutated files bit-for-bit inside `try...finally`.

### `s5` — Downstream Handoff Artifact
- **Machine-Readable:** Strictly metadata-only JSON (`--json` / `--json-out` / MCP tool responses) for pre-commit hooks, GitHub Actions (`--github-annotations`), and editor agent self-correction loops.
- **Human-Readable & Shareable:** Zero-secret `--markdown-badge` (and `agentgate_markdown_badge` MCP tool) strictly allowlist-filtered to rule IDs, counts, verdicts, and mutation kill rate — mathematically incapable of leaking private code, filenames, secrets, or waiver text.

### `s6` — Cross-Product Retention Habit & Unpaid Share Moment
- **Cross-Product Flywheel:**
  `SkillGuard 10s scan` -> developer installs `agentgate_mcp.py` -> **already has `agentgate_scan_diff` & `agentgate_micro_mutate` active in Claude Code / Cursor** -> uses TestGate daily on AI PRs -> pastes zero-secret `--markdown-badge` into PRs & public skill READMEs -> teammates and readers discover AgentGate Suite -> repeat.
- **Unpaid Share Moment:** Skill authors paste the zero-secret `SkillGuard Audit Badge` into skill READMEs to prove pre-install safety; engineering leads paste the `PR Anti-Test-Slop + Mutation Kill Rate Badge` into PR comments and engineering teardowns.

### `s7` — Zero-Ad Discovery, Onboarding & Ethical Monetization Gate
- **Zero-Ad Discovery:** Zero-CDN GEO `landing/index.html` with `SoftwareApplication` + 10 factual `FAQPage` JSON-LD entries targeting high-intent queries (*"scan .cursorrules offline for BiDi prompt injection"*, *"stop Claude Code from deleting assertions"*), paired with anonymized read-only public skill-repo & PR-diff teardowns (`CONTENT_5ROLE_KIT.md`).
- **AI-Executable Onboarding:** Copy-paste `SETUP.md` hooks `agentgate_mcp.py` into Claude Code, Cursor, Codex, or Antigravity in `<2 minutes` with zero `pip install`.
- **Ethical Monetization Boundary:**
  - **MIT (`$0` forever):** Complete local CLI, 6-tool stdio MCP server, `SEC-01..07`, `TSG-01..05,07`, local `<=60s` micro-mutation, `.agentgateignore`, zero-secret `--markdown-badge`.
  - **BSL Private-Repo CI Team Pack (`$49/mo` flat, unlimited seats, 5 private repos):** Control-plane Policy-Hash Lock (prevents AI PRs from weakening `.agentgateignore`), inline PR check annotations, runner-side micro-mutation orchestration, and CODEOWNERS waiver approval.
- **7-Day Validation Gate (`offer_commitment: unobserved`):** See [VALIDATION_PLAYBOOK.md](./VALIDATION_PLAYBOOK.md) for strict Go/Kill thresholds before spending engineering weeks on the BSL GitHub App.
