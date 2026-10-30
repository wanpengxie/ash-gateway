// Public entry: routing, basic request hygiene, then hand the API to the space's GatewayHub Durable Object.
// The Worker keeps no state.
//
// The gateway is a channel only: it claims, authenticates, registers pairings, routes and relays. It serves no page
// and no content.
//
// Two shapes share this code:
//   - public relay: every owner phone has its own space, /s/<space>/v1/...; <space> is the owner's device id
//     (derived from its public key), so only the holder of that key can claim it. A Registry counts requests per IP,
//     keeps the operator's bans and the list of spaces, and serves the local admin CLI under /admin/.
//   - single-owner deployment (BOOTSTRAP_SECRET set): the legacy /v1/... space, claimed with the one-time secret.

import type { Env } from "./env";
import { json } from "./http";
import { GATEWAY_VERSION, GatewayHub } from "./hub";
import { LIMITS, PROTOCOL } from "./protocol";
import { Registry } from "./registry";

export { GatewayHub, Registry };

/** Headers only the Worker may set on requests to the hub; client copies are dropped. */
const INTERNAL_HEADERS = ["x-ash-origin", "x-ash-space", "x-ash-ip"];
const SPACE = /^\/s\/([A-Za-z0-9_-]{22})(\/v1\/.*)$/;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/admin/")) return admin(request, env);
    const spaced = SPACE.exec(url.pathname);
    const path = spaced ? spaced[2]! : url.pathname;
    const space = spaced ? spaced[1]! : null;
    if (!path.startsWith("/v1/")) return json(404, { error: "not_found" });
    if (space && !env.REGISTRY) return json(404, { error: "not_found" });
    if (!space && !env.BOOTSTRAP_SECRET && env.REGISTRY) {
      // A public-only relay has no single-owner space; its health answers here, for the operator's checks.
      return path === "/v1/health" && request.method === "GET"
        ? json(200, { ok: true, protocol: PROTOCOL, version: GATEWAY_VERSION, public: true })
        : json(404, { error: "not_found" });
    }

    // Native clients send no Origin; a browser would, on cross-site POST and WebSocket requests.
    // A foreign Origin is refused before anything reaches the hub. This is a CSRF guard only —
    // every state change is still signature-checked.
    const origin = request.headers.get("origin");
    if (origin !== null && origin !== url.origin) return json(403, { error: "origin_not_allowed" });

    const length = Number(request.headers.get("content-length") ?? "0");
    if (length > LIMITS.maxBodyBytes) return json(413, { error: "body_too_large" });

    const ip = clientIp(request, env);
    if (env.REGISTRY && space) {
      const kind = path === "/v1/bootstrap/challenge" ? "claim" : "request";
      const refusal = await registry(env).admit(ip, kind, space);
      if (refusal) return json(refusal === "rate_limited" ? 429 : 403, { error: refusal });
    }

    const headers = new Headers(request.headers);
    for (const h of INTERNAL_HEADERS) headers.delete(h);
    headers.set("x-ash-origin", url.origin);
    if (space) headers.set("x-ash-space", space);
    if (ip) headers.set("x-ash-ip", ip);

    // The object name is routing, not a credential: what a space accepts is decided by signatures inside it.
    const hub = env.HUB.get(env.HUB.idFromName(space ? `s:${space}` : "hub"));
    const inner = new URL(request.url); inner.pathname = path;
    return hub.fetch(new Request(inner, new Request(request, { headers })));
  },
} satisfies ExportedHandler<Env>;

function registry(env: Env) { return env.REGISTRY!.get(env.REGISTRY!.idFromName("registry")); }

/** The caller's address: Cloudflare's header, or the local reverse proxy's when it is trusted. */
function clientIp(request: Request, env: Env): string {
  return request.headers.get("cf-connecting-ip") ?? (env.TRUST_PROXY === "1" ? request.headers.get("x-real-ip") ?? "" : "");
}

/**
 * The operator's local CLI. Needs ADMIN_TOKEN, and the public reverse proxy never forwards /admin/ (only /v1/ and
 * /s/), so it is reachable only on the machine itself. Answers counts and bans, never content.
 */
async function admin(request: Request, env: Env): Promise<Response> {
  const token = env.ADMIN_TOKEN;
  if (!token || !env.REGISTRY || request.headers.get("authorization") !== `Bearer ${token}`) return json(404, { error: "not_found" });
  const url = new URL(request.url);
  // A space's own view (devices, online state) comes from the space; wiping one is done by the space too.
  const id = url.searchParams.get("id") ?? "";
  if (url.pathname === "/admin/space/devices" || url.pathname === "/admin/space/purge") {
    if (!/^[A-Za-z0-9_-]{22}$/.test(id)) return json(400, { error: "bad_space" });
    const hub = env.HUB.get(env.HUB.idFromName(`s:${id}`));
    return hub.fetch(new Request(`https://space${url.pathname}`, { method: request.method }));
  }
  return registry(env).fetch(request);
}
