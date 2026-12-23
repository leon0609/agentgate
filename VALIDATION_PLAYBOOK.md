# AgentGate Suite (`FAM-AGENTGATE`) — 7-Day `$0` Validation Playbook

> **Mission:** Validate at `$0` cash spend within 7 days whether the unified **SkillGuard (10s hook) -> TestGate (daily PR retention) -> BSL `$49/mo` Private-Repo CI Team Pack** loop produces real commercial willingness to pay (`offer_commitment` currently `unobserved`), or cleanly stop commercial buildout while retaining the MIT CLI/MCP as an open-source asset.

---

## Non-Negotiable Compliance Redlines

1. **Read-Only Local Audits Only:** Clone public skill repos and code repos into a temporary scratch directory outside this workspace.
2. **Zero Cold Outreach:** NEVER open unsolicited PRs, Issues, review comments, cold emails, or cold DMs.
3. **Strict Anonymization & Zero Secret Egress:** Share only anonymized patterns and strictly metadata-only `--markdown-badge` outputs.
4. **Zero Unauthorized Spend:** `$0` paid ads, `$0` paid APIs, `$0` paid scraping. All runs execute locally on Python 3.12 stdlib.
5. **Human Publish Gate (`human_publish_gate: true`):** Every public landing deploy, Show HN / community teardown post, or pricing offer requires explicit human review and human approval before publishing.

---

## Day-by-Day `$0` Execution Schedule

| Day | Objective | Concrete Actions | Measurable Output |
|---|---|---|---|
| **Day 1** | Lock Offline Suite & 0% FP Baseline | Run `python -m unittest discover -s tests -v` (confirm 100% pass across `SEC-01..07`, `TSG-01..05,07`, live micro-mutation, badge taint test, and 6-tool stdio MCP). Smoke-test `agentgate_mcp.py` in Claude Code / Cursor. | Green stdlib suite; `<50ms` static scans. |
| **Day 2** | Read-Only Audit of 15 Public Agent Skills / Dotfile Repos | Clone 15 public skill packs / `.cursorrules` collections locally into a scratch dir; run `python agentgate_cli.py audit-skills <dir> --json`. Manually label every finding TP vs FP and verify `.agentgateignore` ergonomics. | Skill audit TP/FP table (`SEC-01..07` FP `< 10%`). |
| **Day 3** | Read-Only Audit of 5 Public AI-Heavy TS/Python Repos | Run `scan-diff` across the last 20 test-touching commits per repo (read-only) + test `--mutate --timeout 60` on 1 Python and 1 TS repo to verify `--cov` strip, `T0`, and exact byte restoration. | 5-repo TP/FP table (`TSG` overall FP `< 15%`, red-card `< 5%`) + mutation latency log. |
| **Day 4** | Deploy `$0` GEO Landing Page + MIT Suite | Wire Formspree or Cloudflare Worker URL into `landing/index.html` (`<form id="pilotForm" data-endpoint="...">`), deploy `landing/` to Cloudflare Pages (`$0`), and publish MIT CLI/MCP + `SETUP.md`. | Live landing page + working pilot qualification webhook. |
| **Day 5** | Human-Gated Technical Teardown (Zero Spam) | Publish 1 factual engineering teardown (per `CONTENT_5ROLE_KIT.md`) demonstrating both the 10s `.cursorrules` BiDi/dropper catch and 95%-coverage 0%-kill-rate AI PRs, including reproducible offline commands and zero-secret Markdown badges. | Live teardown + inbound CLI/MCP runs. |
| **Day 6** | Structured Developer Interviews & Cross-Product Loop Check | Ask inbound engineers 4 concrete questions (below) measuring (a) SkillGuard -> TestGate cross-use, (b) FP rate & mutation `T0`, and (c) `$49/mo` Policy-Hash Lock paywall viability. | Private-repo feedback ledger (`N >= 15` distinct devs/teams target). |
| **Day 7** | Mechanical Go / Kill Gate Decision | Score Day 1–6 real telemetry against the Pass/Kill gates below. Update `offer_commitment` honestly from observed evidence only. | Signed Go / Kill Decision Memo. |

---

## Read-Only Local Batch Audit Snippet (PowerShell)

```powershell
$Scratch = "$env:TEMP\agentgate-readonly-audit"
$Cli = ".\agentgate_cli.py"
New-Item -ItemType Directory -Force -Path $Scratch | Out-Null

# 1. Read-only skill/dotfile audit
python $Cli audit-skills "$Scratch\sample-skill-repo" --markdown-badge

# 2. Read-only git commit test-slop audit
python $Cli scan-diff --repo "$Scratch\sample-code-repo" --base HEAD~1 --head HEAD --markdown-badge
```

---

## Day 6 Structured Interview Questions (4 Mandatory Prompts)

1. **Hook-to-Retention Conversion:** *"If you installed AgentGate MCP for the 10-second `.cursorrules`/`SKILL.md` security scan, did you also run `agentgate_scan_diff` or `agentgate_micro_mutate` on a real PR this week?"*
2. **Precision (TP vs FP):** *"Across your real skills and last 20 PRs, how many findings were real risks/test-slop vs false positives?"*
3. **Micro-Mutation `T0`:** *"After automatic `--cov` stripping, did single-file micro-mutation finish within `<=60s` or degrade cleanly to `DEGRADED_ASYNC_RECOMMENDED`?"*
4. **Commercial Paywall Reality:** *"With local CLI/MCP free under MIT, would your team pay **$49/mo flat (unlimited seats, 5 private repos)** for BSL Policy-Hash Lock (blocking AI PRs from weakening `.agentgateignore`), inline PR annotations, and runner micro-mutation — or is free MIT/DIY YAML enough?"*

---

## Hard Quantitative Pass Gate & Kill Gate

### PASS GATE — All 4 Criteria Required to Greenlight BSL GitHub App Build
| # | Metric | Threshold |
|---|---|---|
| **1** | **Real Usage Sample** | `>= 15` distinct developers/teams run AgentGate locally on real skills or TS/Python repos and share structured results. |
| **2** | **Precision & Signal** | Overall FP `< 15%`, red-card (`SEC-01..03,07`, `TSG-01..07`) FP `< 5%`, and `>= 1` confirmed real finding per active repo/skill batch. |
| **3** | **Cross-Product + Mutation Viability** | `>= 40%` of SkillGuard hook users also run TestGate diff/file scans, AND `>= 65%` of tested unit-test suites finish micro-mutation within `<= 60s`. |
| **4** | **Commercial Paywall Proof** | `>= 5` engineering leads (`5+` dev teams) submit qualified `$49/mo` private-repo pilot requests with work email AND `>= 3` explicitly confirm willingness to pay for Policy-Hash Lock + CI enforcement over DIY free YAML. |

### KILL GATE — Any 1 Trigger = Stop Commercial Buildout Immediately (`$0` Sunk Cash)
| # | Failure Mode | Hard Kill Trigger |
|---|---|---|
| **1** | **False Positives Too High** | Overall FP `> 15%` or red-card FP `> 5%` after allowlist tuning. |
| **2** | **Weak Real-World Signal** | `< 1` confirmed real issue per active repo across 15+ real runs. |
| **3** | **Micro-Mutation Unusable** | `> 40%` of unit-test repos fail to run isolated micro-mutation cleanly even after `--cov` stripping. |
| **4** | **Open-Core Paywall Rejected** | `< 3` qualified `$49/mo` private-repo pilots in 7 days OR `>= 70%` state free MIT/DIY CI is sufficient and refuse `$49/mo`. |
