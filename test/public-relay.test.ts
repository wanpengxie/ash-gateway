// A public relay on a real workerd: phones claim their own spaces without a secret, nobody can take another's, a
// computer pairs through the space, per-IP limits and the operator's bans hold, and the local console sees counts only.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { createServer } from "node:net";
import { buildBundle } from "../scripts/build-bundle";
import { DeviceKey, GatewayClient, GatewayError } from "../client/client";

const root = resolve(import.meta.dirname, "..");
const ADMIN = "test-admin-token";

async function freePort(): Promise<number> {
  return new Promise((ok) => { const s = createServer(); s.listen(0, "127.0.0.1", () => { const p = (s.address() as { port: number }).port; s.close(() => ok(p)); }); });
}

async function relay(t: { after(fn: () => void): void }, extra = "") {
  const dir = mkdtempSync(join(tmpdir(), "ash-public-relay-"));
  await buildBundle(dir);
  const port = await freePort();
  writeFileSync(join(dir, "test.capnp"), `using Workerd = import "/workerd/workerd.capnp";
const config :Workerd.Config = (
  services = [
    (name = "relay", worker = (
      modules = [(name = "ash-gateway.mjs", esModule = embed "ash-gateway.mjs")],
      compatibilityDate = "2026-09-01",
      bindings = [
        (name = "HUB", durableObjectNamespace = "GatewayHub"),
        (name = "REGISTRY", durableObjectNamespace = "Registry"),
        (name = "ADMIN_TOKEN", text = "${ADMIN}"),
        (name = "TRUST_PROXY", text = "1")${extra}
      ],
      durableObjectNamespaces = [
        (className = "GatewayHub", uniqueKey = "t-GatewayHub", enableSql = true),
        (className = "Registry", uniqueKey = "t-Registry", enableSql = true)
      ],
      durableObjectStorage = (localDisk = "storage")
    )),
    (name = "storage", disk = (path = "${join(dir, "do")}", writable = true))
  ],
  sockets = [(name = "http", address = "127.0.0.1:${port}", http = (), service = "relay")]
);`);
  const { mkdirSync } = await import("node:fs"); mkdirSync(join(dir, "do"));
  const proc: ChildProcess = spawn(join(root, "node_modules/.bin/workerd"), ["serve", "--experimental", "test.capnp"], { cwd: dir, stdio: process.env.RELAY_LOG ? "inherit" : "ignore" });
  t.after(() => { proc.kill(); rmSync(dir, { recursive: true, force: true }); });
  const base = `http://127.0.0.1:${port}`;
  for (let i = 0; i < 300; i++) {
    try { await fetch(`${base}/v1/health`); break; } catch { await new Promise((r) => setTimeout(r, 100)); }
  }
  return base;
}

async function code(p: Promise<unknown>): Promise<string> {
  try { await p; return "ok"; } catch (e) { return e instanceof GatewayError ? e.code : String(e); }
}

test("phones claim their own spaces, a computer pairs through one, and the operator sees counts and bans", { timeout: 60_000 }, async (t) => {
  const base = await relay(t);
  const admin = (path: string, init: RequestInit = {}) =>
    fetch(base + path, { ...init, headers: { authorization: `Bearer ${ADMIN}`, "content-type": "application/json" } }).then(async (r) => ({ status: r.status, body: await r.json() as any }));

  // No single-owner space without a secret (only the relay's own health answers); nothing outside the API.
  assert.equal(((await (await fetch(`${base}/v1/health`)).json()) as { public: boolean }).public, true);
  assert.equal((await fetch(`${base}/v1/auth/challenge`, { method: "POST", body: "{}" })).status, 404);
  assert.equal((await fetch(`${base}/`)).status, 404);

  // A phone claims the space named after its key, with no secret.
  const phoneKey = await DeviceKey.generate();
  const phone = new GatewayClient(GatewayClient.spaceUrl(base, phoneKey.id), phoneKey);
  const claimed = await phone.claimSpace("test phone");
  assert.equal(claimed.owner_id, phoneKey.id);
  assert.equal((await phone.health()).public, true);

  // Another key cannot claim it, nor any space not named after itself.
  const intruder = new GatewayClient(GatewayClient.spaceUrl(base, phoneKey.id), await DeviceKey.generate());
  assert.match(await code(intruder.claimSpace()), /wrong_space|already_claimed/);

  // A computer pairs through the space and talks to the phone.
  const ownerConn = await phone.connect(await phone.authenticate());
  const ticket = await phone.createPairTicket(ownerConn);
  const laptop = new GatewayClient(GatewayClient.spaceUrl(base, phoneKey.id), await DeviceKey.generate());
  const pr = await laptop.requestPairing(ticket, "test laptop");
  assert.equal(pr.owner_key, phoneKey.publicKey);
  const note = await ownerConn.next((f) => f.op === "pair.request");
  await phone.approve(ownerConn, { request_id: pr.request_id, client_id: note.client_id as string, pubkey: note.pubkey as string }, ["chat"], 1);
  await laptop.waitForApproval(pr.request_id, phoneKey.publicKey);
  const lc = await laptop.connect(await laptop.authenticate());
  const msg = await laptop.envelope("agent.message", "owner", { text: "hi" });
  lc.send(msg);
  const got = await ownerConn.next((f) => f.message_id === msg.message_id);
  assert.equal(JSON.parse(got.payload as string).text, "hi");

  // The laptop's key is not known in a different space.
  const other = await DeviceKey.generate();
  await new GatewayClient(GatewayClient.spaceUrl(base, other.id), other).claimSpace("second phone");
  assert.equal(await code(new GatewayClient(GatewayClient.spaceUrl(base, other.id), laptop.key).authenticate()), "unknown_device");

  // The console: no token, nothing; with it, counts and devices, never keys or traffic.
  assert.equal((await fetch(`${base}/admin/spaces`)).status, 404);
  const spaces = (await admin("/admin/spaces")).body.spaces as { id: string }[];
  assert.deepEqual(spaces.map((s) => s.id).sort(), [phoneKey.id, other.id].sort());
  const view = (await admin(`/admin/space/devices?id=${phoneKey.id}`)).body;
  assert.deepEqual(view.devices.map((d: { role: string }) => d.role).sort(), ["client", "owner"]);
  assert.ok(!JSON.stringify(view).includes(phoneKey.publicKey));

  // A banned space is refused at the door; unbanning lets it back.
  await admin("/admin/ban", { method: "POST", body: JSON.stringify({ space: phoneKey.id }) });
  assert.equal(await code(laptop.authenticate()), "space_banned");
  await admin("/admin/unban", { method: "POST", body: JSON.stringify({ space: phoneKey.id }) });
  assert.equal((await laptop.authenticate()).role, "client");

  // Purge wipes a space; its phone can claim it again.
  await admin(`/admin/space/purge?id=${other.id}`, { method: "POST" });
  assert.deepEqual((await admin("/admin/spaces")).body.spaces.map((s: { id: string }) => s.id), [phoneKey.id]);
  assert.equal((await new GatewayClient(GatewayClient.spaceUrl(base, other.id), other).claimSpace()).owner_id, other.id);
  ownerConn.close(); lc.close();
});

test("one address may create only a few spaces an hour, and a banned address gets nothing", { timeout: 60_000 }, async (t) => {
  const base = await relay(t);
  const from = (ip: string) => ({ headers: { "x-real-ip": ip, "content-type": "application/json" } });
  const challenge = async (ip: string) => {
    const k = await DeviceKey.generate();
    return (await fetch(`${GatewayClient.spaceUrl(base, k.id)}/v1/bootstrap/challenge`, { method: "POST", body: "{}", ...from(ip) })).status;
  };
  const statuses = [];
  for (let i = 0; i < 6; i++) statuses.push(await challenge("198.51.100.7"));
  assert.deepEqual(statuses, [200, 200, 200, 200, 200, 429]);
  assert.equal(await challenge("198.51.100.8"), 200);
  await fetch(`${base}/admin/ban`, { method: "POST", headers: { authorization: `Bearer ${ADMIN}` }, body: JSON.stringify({ ip: "198.51.100.8" }) });
  assert.equal(await challenge("198.51.100.8"), 403);
});

test("an address over its daily relay budget is stopped, and the owner sees its space's usage", { timeout: 60_000 }, async (t) => {
  const base = await relay(t, `,\n        (name = "IP_BYTES_PER_DAY", text = "20000")`);
  // ws (a dev dependency through wrangler) lets the test set the address header; it ships no types.
  const WebSocket = ((await import(["ws"][0]!)) as { default: any }).default;
  const phoneKey = await DeviceKey.generate();
  const phone = new GatewayClient(GatewayClient.spaceUrl(base, phoneKey.id), phoneKey);
  await phone.claimSpace();
  const session = await phone.authenticate();
  // A raw socket so the test can say which address it comes from (nginx would set X-Real-IP).
  const ws = new WebSocket(`${GatewayClient.spaceUrl(base, phoneKey.id).replace(/^http/, "ws")}/v1/ws`, ["ash.v1", `ash.bearer.${session.token}`], { headers: { "x-real-ip": "203.0.113.9" } });
  const frames: Record<string, unknown>[] = [];
  ws.on("message", (m: unknown) => frames.push(JSON.parse(String(m))));
  await new Promise((ok) => ws.on("open", ok));
  const pad = "x".repeat(4000);
  for (let i = 0; i < 12; i++) { ws.send(JSON.stringify({ t: "gw", op: "presence", id: `p${i}`, pad })); await new Promise((r) => setTimeout(r, 150)); }
  for (let i = 0; i < 50 && !frames.some((f) => f.code === "quota_exceeded"); i++) await new Promise((r) => setTimeout(r, 100));
  assert.ok(frames.some((f) => f.code === "quota_exceeded"), "the address is stopped once over its budget");
  ws.close();
  // The owner's own view of its space (another address, so it is not stopped).
  const conn = await phone.connect(await phone.authenticate());
  const usage = await conn.request({ op: "space.usage" });
  assert.ok(Number(usage.bytes_day) >= 20000);
  assert.equal(usage.ip_bytes_per_day, 20000);
  assert.deepEqual((usage.devices as { id: string }[]).map((d) => d.id), [phoneKey.id]);
  conn.close();
});
