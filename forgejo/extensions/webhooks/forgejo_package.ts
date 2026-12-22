/**
 * `@dmc/forgejo-package` — a `swamp serve` webhook scheme for Forgejo package
 * webhooks. It accepts a delivery only with a correct signature, and starts a
 * run only when the configured owner publishes one of the configured packages
 * under one of the configured versions (for a container: tags).
 *
 * - `verify`: HMAC-SHA256 of the raw body with the webhook's secret, compared in
 *   constant time to `X-Forgejo-Signature` (64 lowercase hex characters).
 * - `transform`: the workflow sees only the fields in {@link PackageEvent}, not
 *   the whole payload.
 * - `respond`: a verified delivery that is not the wanted event gets
 *   `200 {"status":"ignored"}` and starts no run.
 *
 * A package payload has no digest, and a signature has no time: a delivery that
 * somebody recorded can be sent again. So let the workflow read what to deploy
 * from the registry (`@dmc/forgejo/registry` resolveImage), and let it stop when
 * that digest is already deployed. The delivery ID cannot do that work: it comes
 * from a header that the signature does not cover, so it is for tracing only.
 *
 * Header and payload facts follow the Forgejo source (branch `forgejo`):
 * `services/webhook/shared/payloader.go`, `modules/webhook/type.go`,
 * `modules/structs/hook.go`.
 *
 * @module
 */
import { z } from "npm:zod@4";

/** The signature: HMAC-SHA256 of the raw body, lowercase hex, no prefix. */
const SIGNATURE_HEADER = "x-forgejo-signature";

/** The event. Not `X-Forgejo-Event`: Forgejo leaves that empty for packages. */
const EVENT_HEADER = "x-forgejo-event-type";

/** A UUID per delivery. The signature does not cover it: for tracing only. */
const DELIVERY_HEADER = "x-forgejo-delivery";

/** One entry of an allowlist: not empty and no whitespace in it. */
const Exact = z.string().min(1).max(255).regex(
  /^\S+$/,
  "must not hold whitespace",
);

/** The route's `config`. Every field is an exact match (only the case of the
 *  owner does not matter): no pattern, no default for what may start a run. A
 *  container tag that is not lower case is refused, because it can never match. */
export const PackageWebhookConfig = z.strictObject({
  owner: Exact.describe("Login of the package owner, e.g. acme"),
  packages: z.array(Exact).min(1).describe(
    "Package names that may start a run, without the owner: my-repo/my-image for the container acme/my-repo/my-image",
  ),
  versions: z.array(Exact).min(1).describe(
    "Versions that may start a run; for a container these are tags in lower case, e.g. testing",
  ),
  type: Exact.default("container").describe("Package type, e.g. container"),
}).superRefine((c, ctx) => {
  // Other types keep the case of a version, e.g. Maven's 1.0-SNAPSHOT.
  if (c.type !== "container") return;
  c.versions.forEach((v, i) => {
    if (v === v.toLowerCase()) return;
    ctx.addIssue({
      code: "custom",
      path: ["versions", i],
      message:
        "must be lower case (Forgejo writes container tags in lower case)",
    });
  });
});

/** The parsed `config` of a route. */
export type PackageWebhookConfigT = z.infer<typeof PackageWebhookConfig>;

/** What the workflow gets as `webhook.body`. A field that the delivery does not
 *  have, or that is not a string, is an empty string. `owner` is in lower case,
 *  as in an image reference. `event` and `deliveryId` come from headers, which
 *  the signature does not cover. */
export interface PackageEvent {
  event: string;
  action: string;
  type: string;
  owner: string;
  name: string;
  version: string;
  deliveryId: string;
}

/** The payload swamp gives to `respond`. */
interface Payload {
  body: unknown;
  headers: Record<string, string>;
  route: string;
}

/** The answer of `respond`. */
interface Answer {
  status: number;
  body?: unknown;
  enqueue: boolean;
}

/** A field of an object; undefined when `o` is no object. */
function field(o: unknown, key: string): unknown {
  return typeof o === "object" && o !== null && Object.hasOwn(o, key)
    ? (o as Record<string, unknown>)[key]
    : undefined;
}

/** A string, or an empty string for every other value. */
function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

/** The bytes of a hex SHA-256; null unless it is 64 lowercase hex characters. */
export function hexDigest(hex: string): Uint8Array<ArrayBuffer> | null {
  if (!/^[0-9a-f]{64}$/.test(hex)) return null;
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** True when the signature header is the HMAC-SHA256 of the raw body. The
 *  compare is WebCrypto's HMAC verify, which takes constant time. */
export async function verifySignature(
  body: Uint8Array,
  signature: string,
  secret: string,
): Promise<boolean> {
  // An empty secret would make a signature that anybody can compute.
  if (!secret) return false;
  const mac = hexDigest(signature);
  if (!mac) return false;
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["verify"],
  );
  return await crypto.subtle.verify("HMAC", key, mac, new Uint8Array(body));
}

/** Keep the fields that the filter and the workflow use. */
export function toPackageEvent(
  body: unknown,
  headers: Record<string, string>,
): PackageEvent {
  const pkg = field(body, "package");
  return {
    event: str(headers[EVENT_HEADER]),
    action: str(field(body, "action")),
    type: str(field(pkg, "type")),
    // A login keeps the case it was made in, but an image reference is lower case.
    owner: str(field(field(pkg, "owner"), "login")).toLowerCase(),
    name: str(field(pkg, "name")),
    version: str(field(pkg, "version")),
    deliveryId: str(headers[DELIVERY_HEADER]),
  };
}

/** Why an event starts no run; null when it starts one. The text names the
 *  check only, never a value of the payload or of the config. */
export function ignoreReason(
  e: PackageEvent,
  c: PackageWebhookConfigT,
): string | null {
  if (e.event !== "package") return "not a package event";
  if (e.action !== "created") return "not a created action";
  if (e.type !== c.type) return "other package type";
  // Forgejo logins are the same in any case; the event has it in lower case.
  if (e.owner !== c.owner.toLowerCase()) return "other owner";
  if (!c.packages.includes(e.name)) return "other package";
  if (!c.versions.includes(e.version)) return "other version";
  return null;
}

/** The `@dmc/forgejo-package` webhook scheme. */
export const webhook = {
  type: "@dmc/forgejo-package",
  name: "Forgejo package",
  description:
    "Forgejo package webhooks: checks X-Forgejo-Signature (HMAC-SHA256 of the raw body) and starts a run only when the configured owner publishes a configured package and version (container tag); every other verified delivery is answered 200 ignored",
  configSchema: PackageWebhookConfig,
  createHandler: (raw: Record<string, unknown>) => {
    const config = PackageWebhookConfig.parse(raw);
    return {
      signatureHeader: SIGNATURE_HEADER,
      requiredHeaders: [SIGNATURE_HEADER, EVENT_HEADER, DELIVERY_HEADER],
      verify: (
        body: Uint8Array,
        headers: Headers,
        secret: string,
      ): Promise<boolean> =>
        verifySignature(body, headers.get(SIGNATURE_HEADER) ?? "", secret),
      transform: (
        body: unknown,
        headers: Record<string, string>,
      ): PackageEvent => toPackageEvent(body, headers),
      respond: (payload: Payload): Answer | undefined => {
        const reason = ignoreReason(payload.body as PackageEvent, config);
        return reason === null ? undefined : {
          status: 200,
          body: { status: "ignored", reason },
          enqueue: false,
        };
      },
    };
  },
};
