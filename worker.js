/**
 * Cloudflare Worker entrypoint for AgentGate Suite (`agentgate.<subdomain>.workers.dev`).
 * Serves static assets from `./landing` via `env.ASSETS` and routes `/api/pilot`
 * to the shared handler in `./functions/api/pilot.js` (so both Cloudflare Workers
 * with Static Assets AND Cloudflare Pages work out of the box).
 */

import { onRequestGet, onRequestPost } from "./functions/api/pilot.js";

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/api/pilot" || url.pathname === "/api/pilot/") {
      const context = { request, env, ctx };
      if (request.method === "GET") {
        return onRequestGet(context);
      }
      if (request.method === "POST") {
        return onRequestPost(context);
      }
      return new Response(JSON.stringify({ ok: false, error: "METHOD_NOT_ALLOWED" }), {
        status: 405,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          Allow: "GET, POST",
        },
      });
    }

    if (env && env.ASSETS && typeof env.ASSETS.fetch === "function") {
      return env.ASSETS.fetch(request);
    }
    return new Response("Not Found", { status: 404 });
  },
};
