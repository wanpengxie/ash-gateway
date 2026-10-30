// Registry: the one global Durable Object of a public relay. It knows which spaces exist (one per owner phone),
// keeps per-IP request counters and the operator's bans, and answers the local admin CLI. It never sees what a
// space relays: spaces report only counts (devices, bytes, last seen).

import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env";
import { json } from "./http";

/**
 * Per-IP budgets: new spaces an hour, API requests a minute, and relayed bytes a day (both directions, every space the
 * address uses together).
 */
export const IP_LIMITS = { claimPerHour: 5, requestsPerMinute: 120, bytesPerDay: 5 * 1024 ** 3 } as const;

/** The per-address daily relay budget: IP_BYTES_PER_DAY when set, else the default. */
export function ipBytesPerDay(env: Env): number {
  const n = Number(env.IP_BYTES_PER_DAY);
  return Number.isSafeInteger(n) && n > 0 ? n : IP_LIMITS.bytesPerDay;
}

export interface SpaceRow {
  id: string; created_at: number; last_seen: number; devices: number; day: string; bytes_day: number;
  creator_ip: string; banned: number; [k: string]: SqlStorageValue;
}

const TABLES = [
  `CREATE TABLE IF NOT EXISTS spaces (id TEXT PRIMARY KEY, created_at INTEGER NOT NULL, last_seen INTEGER NOT NULL,
    devices INTEGER NOT NULL DEFAULT 0, day TEXT NOT NULL DEFAULT '', bytes_day INTEGER NOT NULL DEFAULT 0,
    creator_ip TEXT NOT NULL DEFAULT '', banned INTEGER NOT NULL DEFAULT 0)`,
  "CREATE TABLE IF NOT EXISTS hits (ip TEXT NOT NULL, kind TEXT NOT NULL, at INTEGER NOT NULL)",
  "CREATE INDEX IF NOT EXISTS hits_ip ON hits(ip, kind, at)",
  "CREATE TABLE IF NOT EXISTS banned_ips (ip TEXT PRIMARY KEY, at INTEGER NOT NULL, note TEXT NOT NULL DEFAULT '')",
  "CREATE TABLE IF NOT EXISTS traffic (ip TEXT NOT NULL, day TEXT NOT NULL, bytes INTEGER NOT NULL, PRIMARY KEY (ip, day))",
];

export class Registry extends DurableObject<Env> {
  private readonly sql: SqlStorage;
  constructor(state: DurableObjectState, env: Env) {
    super(state, env);
    this.sql = state.storage.sql;
    for (const t of TABLES) this.sql.exec(t);
  }

  /** Called by the Worker before a request reaches a space. Returns a refusal, or null to let it through. */
  admit(ip: string, kind: "claim" | "request", space: string | null, now = Date.now()): string | null {
    if (ip && this.sql.exec("SELECT 1 FROM banned_ips WHERE ip = ?", ip).toArray().length) return "ip_banned";
    if (space && this.space(space)?.banned) return "space_banned";
    if (!ip) return null; // no trustworthy address (direct local call): nothing to count against
    const window = kind === "claim" ? 3_600_000 : 60_000;
    const budget = kind === "claim" ? IP_LIMITS.claimPerHour : IP_LIMITS.requestsPerMinute;
    this.sql.exec("DELETE FROM hits WHERE at < ?", now - 3_600_000);
    const used = this.sql.exec<{ n: number }>("SELECT COUNT(*) AS n FROM hits WHERE ip = ? AND kind = ? AND at >= ?", ip, kind, now - window).one().n;
    if (used >= budget) return "rate_limited";
    this.sql.exec("INSERT INTO hits (ip, kind, at) VALUES (?, ?, ?)", ip, kind, now);
    return null;
  }

  /** Adds relayed bytes for an address today; returns how many it has used and whether it is over its daily budget. */
  traffic(ip: string, bytes: number, now = Date.now()): { used: number; over: boolean } {
    const day = new Date(now).toISOString().slice(0, 10);
    this.sql.exec("DELETE FROM traffic WHERE day < ?", new Date(now - 7 * 86_400_000).toISOString().slice(0, 10));
    this.sql.exec("INSERT INTO traffic (ip, day, bytes) VALUES (?, ?, ?) ON CONFLICT(ip, day) DO UPDATE SET bytes = bytes + excluded.bytes", ip, day, bytes);
    const used = this.sql.exec<{ bytes: number }>("SELECT bytes FROM traffic WHERE ip = ? AND day = ?", ip, day).one().bytes;
    return { used, over: used >= ipBytesPerDay(this.env) };
  }

  private space(id: string): SpaceRow | null {
    return this.sql.exec<SpaceRow>("SELECT * FROM spaces WHERE id = ?", id).toArray()[0] ?? null;
  }

  /** A space was claimed. */
  created(id: string, ip: string, now = Date.now()): void {
    this.sql.exec("INSERT INTO spaces (id, created_at, last_seen, creator_ip) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET last_seen = excluded.last_seen",
      id, now, now, ip);
  }

  /** A space's counts, reported now and then by the space itself. */
  report(id: string, r: { last_seen: number; devices: number; day: string; bytes_day: number }): void {
    this.sql.exec("UPDATE spaces SET last_seen = ?, devices = ?, day = ?, bytes_day = ? WHERE id = ?", r.last_seen, r.devices, r.day, r.bytes_day, id);
  }

  /** The space wiped itself (inactive, or purged by the operator). */
  removed(id: string): void { this.sql.exec("DELETE FROM spaces WHERE id = ?", id); }

  isBanned(id: string): boolean { return !!this.space(id)?.banned; }

  // ------------------------------------------------------------------ admin (local CLI only)

  override async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const body = request.method === "POST" ? await request.json().catch(() => ({})) as Record<string, string> : {};
    switch (`${request.method} ${url.pathname}`) {
      case "GET /admin/spaces":
        return json(200, { spaces: this.sql.exec<SpaceRow>("SELECT * FROM spaces ORDER BY last_seen DESC").toArray() });
      case "GET /admin/space": {
        const s = this.space(url.searchParams.get("id") ?? "");
        return s ? json(200, s) : json(404, { error: "unknown_space" });
      }
      case "GET /admin/ips": {
        const busy = this.sql.exec("SELECT ip, kind, COUNT(*) AS hits FROM hits GROUP BY ip, kind ORDER BY hits DESC LIMIT 50").toArray();
        const banned = this.sql.exec("SELECT * FROM banned_ips ORDER BY at DESC").toArray();
        const today = this.sql.exec("SELECT ip, bytes FROM traffic WHERE day = ? ORDER BY bytes DESC LIMIT 50", new Date().toISOString().slice(0, 10)).toArray();
        return json(200, { last_hour: busy, today, banned, limits: { ...IP_LIMITS, bytesPerDay: ipBytesPerDay(this.env) } });
      }
      case "POST /admin/ban": {
        if (body.ip) this.sql.exec("INSERT INTO banned_ips (ip, at, note) VALUES (?, ?, ?) ON CONFLICT(ip) DO NOTHING", body.ip, Date.now(), body.note ?? "");
        if (body.space) this.sql.exec("UPDATE spaces SET banned = 1 WHERE id = ?", body.space);
        return json(200, { ok: true });
      }
      case "POST /admin/unban": {
        if (body.ip) this.sql.exec("DELETE FROM banned_ips WHERE ip = ?", body.ip);
        if (body.space) this.sql.exec("UPDATE spaces SET banned = 0 WHERE id = ?", body.space);
        return json(200, { ok: true });
      }
    }
    return json(404, { error: "not_found" });
  }
}
