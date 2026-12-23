/**
 * Cloudflare Pages / Worker Function — POST/GET /api/pilot
 * Zero-dependency engineering feedback & team CI early-access intake for AgentGate Suite.
 *
 * Cloudflare Pages bindings (configured in Cloudflare Dashboard -> Pages -> Settings -> Functions):
 *   - KV Namespace binding (required for persistence): PILOT_LEADS
 *   - Optional secret: NOTIFY_WEBHOOK_URL (Discord/Slack/Feishu/ntfy webhook for instant ping)
 *   - Optional secret: ADMIN_EXPORT_TOKEN (enables authenticated GET /api/pilot?export=1)
 *
 * Epistemic & privacy guard:
 *   - Never exposes submitted emails or leads on unauthenticated GET requests.
 *   - Never silently drops submissions if KV is not yet bound (returns HTTP 503 KV_NOT_BOUND so
 *     the browser cleanly falls back to localStorage + JSON download).
 */

const MAX_BODY_BYTES = 8192;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const ALLOWED_TEAM_SIZES = new Set(["1-4", "5-15", "16-50", "51+"]);
const ALLOWED_REPOS = new Set(["1-2", "3-5", "6+"]);
const ALLOWED_PAINS = new Set(["both", "skills", "test_slop"]);
const ALLOWED_PREFS = new Set([
  "diy_mit_cli",
  "managed_github_app",
  "custom_rules",
  "yes_49_mo",
  "maybe_after_pilot",
  "no_mit_only",
]);

function jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function sanitizeStr(val, maxLen = 400) {
  return String(val ?? "").trim().slice(0, maxLen);
}

export async function onRequestGet(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const kvBound = Boolean(env && env.PILOT_LEADS && typeof env.PILOT_LEADS.put === "function");

  if (url.searchParams.get("export") === "1") {
    const adminToken = (env && env.ADMIN_EXPORT_TOKEN ? String(env.ADMIN_EXPORT_TOKEN) : "").trim();
    const authHeader = request.headers.get("Authorization") || "";
    const provided = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
    if (!adminToken || !provided || provided !== adminToken) {
      return jsonResp({ ok: false, error: "UNAUTHORIZED" }, 401);
    }
    if (!kvBound) {
      return jsonResp({ ok: false, error: "KV_NOT_BOUND" }, 503);
    }
    const list = await env.PILOT_LEADS.list({ prefix: "lead:", limit: 200 });
    const leads = [];
    for (const key of list.keys || []) {
      const raw = await env.PILOT_LEADS.get(key.name);
      if (raw) {
        try {
          leads.push(JSON.parse(raw));
        } catch (_err) {
          // skip malformed entry
        }
      }
    }
    return jsonResp({ ok: true, count: leads.length, leads }, 200);
  }

  return jsonResp(
    {
      ok: true,
      endpoint: "/api/pilot",
      product: "agentgate-suite",
      offer_commitment_status: "unobserved",
      kv_configured: kvBound,
    },
    200
  );
}

export async function onRequestPost(context) {
  const { request, env } = context;
  const contentType = request.headers.get("Content-Type") || "";
  if (!contentType.toLowerCase().includes("application/json")) {
    return jsonResp({ ok: false, error: "INVALID_CONTENT_TYPE" }, 415);
  }

  const rawBody = await request.text();
  if (!rawBody || rawBody.length > MAX_BODY_BYTES) {
    return jsonResp({ ok: false, error: "PAYLOAD_TOO_LARGE_OR_EMPTY" }, 400);
  }

  let body;
  try {
    body = JSON.parse(rawBody);
  } catch (_err) {
    return jsonResp({ ok: false, error: "INVALID_JSON" }, 400);
  }

  const email = sanitizeStr(body.email, 160).toLowerCase();
  if (!EMAIL_RE.test(email)) {
    return jsonResp({ ok: false, error: "INVALID_EMAIL" }, 400);
  }

  const teamSize = ALLOWED_TEAM_SIZES.has(body.team_size) ? body.team_size : "unknown";
  const privateRepos = ALLOWED_REPOS.has(body.private_repos) ? body.private_repos : "unknown";
  const primaryPain = ALLOWED_PAINS.has(body.primary_pain) ? body.primary_pain : "both";
  const rawPref = body.deployment_preference ?? body.willingness_to_pay_49;
  const deploymentPref = ALLOWED_PREFS.has(rawPref) ? rawPref : "unknown";
  const aiTools = Array.isArray(body.ai_tools)
    ? body.ai_tools.map((t) => sanitizeStr(t, 40)).filter(Boolean).slice(0, 10)
    : [];
  const notes = sanitizeStr(body.notes, 600);

  const kvBound = Boolean(env && env.PILOT_LEADS && typeof env.PILOT_LEADS.put === "function");
  if (!kvBound) {
    return jsonResp(
      {
        ok: false,
        error: "KV_NOT_BOUND",
        hint: "Bind a Cloudflare KV namespace named PILOT_LEADS in Pages -> Settings -> Functions.",
      },
      503
    );
  }

  const nowIso = new Date().toISOString();
  const id = crypto.randomUUID ? crypto.randomUUID().slice(0, 12) : String(Date.now());
  const record = {
    id,
    received_at: nowIso,
    family_id: "FAM-AGENTGATE",
    product: "agentgate-suite",
    offer_commitment_status: "unobserved",
    email,
    team_size: teamSize,
    private_repos: privateRepos,
    primary_pain: primaryPain,
    ai_tools: aiTools,
    deployment_preference: deploymentPref,
    notes,
    cf_country: request.cf && request.cf.country ? String(request.cf.country) : "unknown",
  };

  const kvKey = `lead:${nowIso}:${id}`;
  await env.PILOT_LEADS.put(kvKey, JSON.stringify(record));

  // Optional non-blocking webhook alert if owner configured NOTIFY_WEBHOOK_URL secret
  const notifyUrl = (env && env.NOTIFY_WEBHOOK_URL ? String(env.NOTIFY_WEBHOOK_URL) : "").trim();
  if (notifyUrl && /^https:\/\//i.test(notifyUrl)) {
    const summaryText =
      `[AgentGate Feedback] ${id} | team=${teamSize} | repos=${privateRepos} | pain=${primaryPain} | pref=${deploymentPref} | country=${record.cf_country}`;
    try {
      await fetch(notifyUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content: summaryText, text: summaryText }),
      });
    } catch (_webhookErr) {
      // KV persistence already succeeded; never fail user response due to optional webhook
    }
  }

  return jsonResp({ ok: true, id, received_at: nowIso }, 201);
}
