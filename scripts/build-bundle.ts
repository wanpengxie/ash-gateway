// Builds the relay as one ES module file plus the upload metadata, for the hub's one-tap relay
// setup (Cloudflare "upload worker module" API). Nothing here talks to Cloudflare.
//
//   npm run build:bundle  ->  dist/ash-gateway.mjs, dist/ash-gateway.metadata.json, dist/wrangler.jsonc, dist/upgrade.sh,
//                             dist/SHA256SUMS (all of them; self-hosted relays check against it when they upgrade)
//
// The metadata is the multipart `metadata` part of the upload. The deployer adds the account-specific
// bindings (for example the BOOTSTRAP_SECRET `secret_text`) before sending.
import { build } from "esbuild";
import { createHash } from "node:crypto";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

/** Keep in step with wrangler.jsonc (compatibility date, the HUB binding, migration v1). */
export const WORKER_METADATA = {
  main_module: "ash-gateway.mjs",
  compatibility_date: "2026-09-01",
  bindings: [
    { type: "durable_object_namespace", name: "HUB", class_name: "GatewayHub" },
  ],
  migrations: { new_tag: "v1", new_sqlite_classes: ["GatewayHub"] },
  // A redeploy keeps variables set in the dashboard (RESET_EPOCH) and the claim secret.
  keep_bindings: ["plain_text", "secret_text"],
  observability: { enabled: true },
} as const;

export const SELF_HOST_FILES = ["upgrade.sh", "workerd.capnp", "ash-relay.service", "healthcheck.sh", "ash-relay-health.service", "ash-relay-health.timer", "ash-relay-admin"] as const;

export async function buildBundle(outDir = join(root, "dist")): Promise<{ file: string; metadata: string; sha256: string; bytes: number }> {
  mkdirSync(outDir, { recursive: true });
  const file = join(outDir, "ash-gateway.mjs");
  await build({
    entryPoints: [join(root, "src/worker.ts")],
    outfile: file,
    bundle: true,
    format: "esm",
    platform: "neutral",
    target: "es2022",
    mainFields: ["module", "main"],
    conditions: ["workerd", "worker", "browser"],
    external: ["cloudflare:*"],
    minify: true,
    legalComments: "none",
    logLevel: "warning",
  });
  const metadata = join(outDir, "ash-gateway.metadata.json");
  writeFileSync(metadata, JSON.stringify(WORKER_METADATA, null, 2) + "\n");
  // A deploy-ready config beside the module: `npx wrangler deploy` uploads it as built, with no source and no bundling.
  // Set "name" (and add "routes" for your own domain) before deploying.
  const deploy = {
    name: "ash-gateway",
    main: WORKER_METADATA.main_module,
    no_bundle: true,
    compatibility_date: WORKER_METADATA.compatibility_date,
    workers_dev: true,
    durable_objects: { bindings: [{ name: "HUB", class_name: "GatewayHub" }] },
    migrations: [{ tag: WORKER_METADATA.migrations.new_tag, new_sqlite_classes: [...WORKER_METADATA.migrations.new_sqlite_classes] }],
    keep_vars: true,
    observability: { enabled: true },
  };
  writeFileSync(join(outDir, "wrangler.jsonc"), JSON.stringify(deploy, null, 2) + "\n");
  // A self-hosted relay upgrades itself with this script (scripts/self-host/upgrade.sh): it ships with each release.
  for (const name of SELF_HOST_FILES) copyFileSync(join(root, "scripts/self-host", name), join(outDir, name));
  const data = readFileSync(file);
  const sha256 = createHash("sha256").update(data).digest("hex");
  writeFileSync(join(outDir, "ash-gateway.mjs.sha256"), `${sha256}  ash-gateway.mjs\n`);
  const sums = ["ash-gateway.mjs", "ash-gateway.metadata.json", "wrangler.jsonc", ...SELF_HOST_FILES]
    .map((name) => `${createHash("sha256").update(readFileSync(join(outDir, name))).digest("hex")}  ${name}`);
  writeFileSync(join(outDir, "SHA256SUMS"), sums.join("\n") + "\n");
  return { file, metadata, sha256, bytes: data.length };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const r = await buildBundle();
  console.log(`${r.file}\n${r.metadata}\nsha256 ${r.sha256} (${r.bytes} bytes)`);
}
