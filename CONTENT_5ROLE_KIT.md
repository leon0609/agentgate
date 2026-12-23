# CONTENT_5ROLE_KIT.md — 5-Role Human-in-the-Loop Validation Content Kit

- **Family ID:** `FAM-AGENTGATE` (`agentgate-suite`)
- **Unified Suite:** AgentGate Suite (`SkillGuard SEC-01..07` + `TestGate TSG-01..05,07` + `<=60s` Micro-Mutation + 6-Tool Stdio MCP)
- **Epistemic Status:** `offer_commitment: unobserved` (validation stage only — NEVER fabricate user counts, stars, views, customer logos, or revenue!)
- **Compliance Walls:** `zero_cold_outreach: true`, `zero_unauthorized_spend: true`, `human_publish_gate: true`

---

## Role 1: Scout (Public Question & Pain Discovery — Read-Only)
- Collect 5–10 real public threads (Hacker News, `r/ExperiencedDevs`, `r/ClaudeAI`, `r/cursor`, GitHub Discussions) asking concrete engineering questions about:
  1. Auditing third-party `.cursorrules`, `AGENTS.md`, or `SKILL.md` files for obfuscated PowerShell/shell droppers or invisible Unicode BiDi prompt injection before enabling them;
  2. Stopping AI coding agents from turning failing test suites green by deleting assertions, weakening matchers to `is not None`, adding `.skip`, or mocking the function under test.
- Log exact public URLs only. Never scrape behind logins, never cold-DM thread authors, and never open unsolicited PRs or Issues.

## Role 2: Writer (25–30s Factual Terminal & MCP Demo Script)
- **Hook (0–5s):** Split screen inside an editor: an untrusted `.cursorrules` with an invisible BiDi `U+202E` override + `powershell -enc` dropper on the left; an AI PR weakening `assert total == 80` to `assert res is not None` (while keeping 96% line coverage) on the right.
- **Proof (5–20s):** Run ONE offline stdlib CLI/MCP command (`agentgate_cli.py audit-skills . --markdown-badge` and `agentgate_cli.py scan-diff ... --mutate --markdown-badge`). Show:
  - `SEC-01` + `SEC-07 (U+202E)` caught in `<50ms`;
  - `TSG-02` + `0%` mutant kill rate caught in `<10s` with exact file byte restoration;
  - Paste-ready zero-secret Markdown Audit Badge (`zero_source_egress: true`, zero raw source lines or secrets).
- **Honest CTA (20–28s):** Point to the MIT `$0` local CLI / 6-tool stdio MCP server and the open `$49/mo` private-repo CI pilot form (`offer_commitment: unobserved`). Zero hype, zero artificial urgency.

## Role 3: Critic (Epistemic, Privacy & Overclaim Gate)
Reject any draft before human publication if it:
- Claims unverified user counts, adoption figures, savings percentages, or revenue;
- Exposes any real maintainer handle, private repo name, secret token, or proprietary source line (every shared example must be synthetic or strictly anonymized);
- Conflates MIT local downloads with commercial `offer_commitment` (always keep `category_sales_clue != past_user_spend != offer_commitment` separate);
- Suggests unsolicited outreach, cold DMs, or paid ad spend.

## Role 4: Repurposer (Multi-Format Adaptation — Strict Human Publish Gate)
Adapt the Critic-approved factual teardown into:
1. **Short Terminal Video (25–30s):** Real local screen recording of `audit-skills` catching invisible BiDi + `scan-diff --mutate` exposing a 96%-coverage fake-green PR.
2. **Engineering Teardown Post (Show HN / Dev Blog):** *"We ran an offline stdlib scanner across public coding-agent skills and AI test diffs: invisible BiDi overrides in `.cursorrules` and 95%-coverage PRs with 0% mutant kill rates"* — linking reproducible MIT commands and `landing/index.html`.
3. **Community Audit Badge Template:** Show how skill maintainers can attach a zero-secret `AgentGate Suite` Markdown Audit Badge to their `README.md` or PR description.
- **Human Publish Gate:** A human operator MUST review and manually click publish on every external post. Zero automated posting.

## Role 5: Friday Analyst (7-Day Signal Accounting)
Record strictly real observed numbers in a neutral weekly log:
- Organic landing page visits & README/CLI runs reported by developers;
- Real True Positive vs False Positive counts across `SEC-01..07` and `TSG-01..07`;
- Unpaid `--markdown-badge` shares in public repos or PRs;
- Qualified `$49/mo` private-repo pilot submissions (`team_size >= 5`, work email, explicit WTP response) — updating `offer_commitment` ONLY from real observed pilot/payment outcomes.
