import type { GatewayHub } from "./hub";
import type { Registry } from "./registry";

export interface Env {
  HUB: DurableObjectNamespace<GatewayHub>;
  /** Public relay only: per-IP limits, bans and the list of spaces. Absent on a single-owner deployment. */
  REGISTRY?: DurableObjectNamespace<Registry>;
  /** Single-owner deployment: the one-time claim secret. Unset → the legacy /v1/ space refuses claiming. */
  BOOTSTRAP_SECRET?: string;
  /** Changing this value from the Cloudflare account wipes the gateway (lost-phone reset). */
  RESET_EPOCH?: string;
  /** Public relay: the operator's token for the local admin CLI. Unset → /admin/ is 404. */
  ADMIN_TOKEN?: string;
  /** "1" when a local reverse proxy (nginx) sets X-Real-IP; otherwise only CF-Connecting-IP is trusted. */
  TRUST_PROXY?: string;
  /** Overrides the per-address daily relay budget in bytes (default 5 GiB). */
  IP_BYTES_PER_DAY?: string;
}
