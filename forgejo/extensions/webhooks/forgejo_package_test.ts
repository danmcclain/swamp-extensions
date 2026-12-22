import { assert, assertEquals, assertThrows } from "jsr:@std/assert@1";
import { assertWebhookExportConformance } from "jsr:@swamp-club/swamp-testing@0.20261208.85";
import { hexDigest, type PackageEvent, webhook } from "./forgejo_package.ts";

const SECRET = "s".repeat(64);
const DELIVERY = "00000000-0000-4000-8000-000000000001";
const config = {
  owner: "acme",
  packages: ["infra/runner"],
  versions: ["testing"],
};

/** A container package event with Forgejo's payload shape. */
function payload(over: Record<string, unknown> = {}, action = "created") {
  return {
    action,
    repository: { id: 1, full_name: "acme/infra" },
    package: {
      id: 7,
      owner: { id: 1, login: "acme", username: "acme" },
      creator: { id: 2, login: "ci" },
      type: "container",
      name: "infra/runner",
      version: "testing",
      html_url: "https://forgejo.test/acme/-/packages/container/infra%2Frunner",
      created_at: "2026-01-09T03:04:05Z",
      ...over,
    },
    organization: null,
    sender: { id: 2, login: "ci" },
  };
}

/** Sign the way Forgejo does: Go's hmac over the bytes, hex.EncodeToString. */
async function sign(
  body: string | Uint8Array,
  secret = SECRET,
  hash = "SHA-256",
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash },
    false,
    ["sign"],
  );
  const bytes = typeof body === "string"
    ? new TextEncoder().encode(body)
    : new Uint8Array(body);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, bytes));
  return Array.from(mac, (b) => b.toString(16).padStart(2, "0")).join("");
}

function headers(signature?: string, event = "package") {
  return {
    "content-type": "application/json",
    "x-forgejo-event": "",
    "x-forgejo-event-type": event,
    "x-forgejo-delivery": DELIVERY,
    ...(signature === undefined ? {} : { "x-forgejo-signature": signature }),
  };
}

/** What swamp serve does after verify: transform, then respond. */
function handle(body: unknown, event = "package", cfg = config) {
  const h = webhook.createHandler(cfg);
  const seen = headers(undefined, event) as Record<string, string>;
  const out = h.transform(body, seen);
  return {
    body: out,
    answer: h.respond({ body: out, headers: seen, route: "/hooks/p" }),
  };
}

// ------------------------------------------------------------------ verify

Deno.test("conforms: accepts Forgejo's signature and rejects every other", async () => {
  const body = JSON.stringify(payload());
  const good = await sign(body);
  const flipped = (good[0] === "0" ? "1" : "0") + good.slice(1);
  const bad = (h: Record<string, string>, b = body, secret = SECRET) => ({
    body: b,
    headers: h,
    secret,
  });
  const noDelivery: Record<string, string> = headers(good);
  delete noDelivery["x-forgejo-delivery"];
  const noEvent: Record<string, string> = headers(good);
  delete noEvent["x-forgejo-event-type"];
  await assertWebhookExportConformance(webhook, {
    config,
    invalidConfigs: [
      {},
      { ...config, packages: [] },
      { ...config, versions: [] },
      { ...config, versions: ["Testing"] },
      { ...config, versions: ["testing", "Stable"], type: "container" },
      { ...config, owner: "" },
      { ...config, owner: "acme " },
      { ...config, tags: ["testing"] },
    ],
    validRequest: bad(headers(good)),
    invalidRequests: [
      bad(headers(await sign(body, "other secret"))),
      bad(headers(good), body + " "),
      bad(headers(good), JSON.stringify(payload({ version: "stable" }))),
      bad(headers()),
      bad(headers("")),
      bad(headers(flipped)),
      bad(headers(good.slice(0, 63))),
      bad(headers(good + "0")),
      bad(headers(good.slice(0, 62))),
      bad(headers("z".repeat(64))),
      bad(headers(good.toUpperCase())),
      bad(headers(`sha256=${good}`)),
      bad(headers(await sign(body, SECRET, "SHA-1"))),
      bad(noDelivery),
      bad(noEvent),
    ],
  });
});

Deno.test("verify: matches a published HMAC-SHA256 vector (RFC 4231, case 2)", async () => {
  const h = webhook.createHandler(config);
  assertEquals(
    await h.verify(
      new TextEncoder().encode("what do ya want for nothing?"),
      new Headers({
        "x-forgejo-signature":
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
      }),
      "Jefe",
    ),
    true,
  );
});

Deno.test("verify: an empty secret never verifies", async () => {
  // HMAC-SHA256 with an empty key and an empty body, a value anybody can make.
  const empty =
    "b613679a0814d9ec772f95d778c35fc5ff1697c493715653c6c712144292c5ad";
  const h = webhook.createHandler(config);
  assertEquals(
    await h.verify(
      new Uint8Array(),
      new Headers({ "x-forgejo-signature": empty }),
      "",
    ),
    false,
  );
});

Deno.test("verify: signs the raw bytes, also when they are not UTF-8", async () => {
  const bytes = new Uint8Array([0xff, 0x00, 0xfe, 0x7b]);
  const h = webhook.createHandler(config);
  const good = new Headers({ "x-forgejo-signature": await sign(bytes) });
  assertEquals(await h.verify(bytes, good, SECRET), true);
  // Both decode to the same text with replacement characters.
  assertEquals(
    await h.verify(new Uint8Array([0xfe, 0x00, 0xfe, 0x7b]), good, SECRET),
    false,
  );
});

Deno.test("hexDigest: 32 bytes, or null", () => {
  assertEquals(hexDigest("0a".repeat(32)), new Uint8Array(32).fill(10));
  for (const s of ["", "0a", "0A".repeat(32), "0a".repeat(32) + "\n"]) {
    assertEquals(hexDigest(s), null);
  }
});

// ------------------------------------------------------- transform, respond

Deno.test("the wanted event starts a run, with the small body only", () => {
  const { body, answer } = handle(payload());
  assertEquals(answer, undefined, "undefined = swamp's default: queued");
  assertEquals(
    body,
    {
      event: "package",
      action: "created",
      type: "container",
      owner: "acme",
      name: "infra/runner",
      version: "testing",
      deliveryId: DELIVERY,
    } satisfies PackageEvent,
  );
});

Deno.test("every other verified delivery is ignored and starts no run", () => {
  const cases: Array<[string, unknown, string?]> = [
    ["not a package event", payload(), "push"],
    ["not a package event", payload(), ""],
    ["not a created action", payload({}, "deleted")],
    ["other package type", payload({ type: "generic" })],
    ["other owner", payload({ owner: { login: "mallory" } })],
    ["other package", payload({ name: "infra/runner2" })],
    ["other package", payload({ name: "Infra/Runner" })],
    [
      "other version",
      payload({ version: "build-20260109t030405z-0123456789ab" }),
    ],
    ["other version", payload({ version: "stable" })],
    ["other version", payload({ version: "candidate" })],
    ["other version", payload({ version: `sha256:${"a".repeat(64)}` })],
    ["other version", payload({ version: "testing2" })],
  ];
  for (const [reason, body, event] of cases) {
    assertEquals(handle(body, event ?? "package").answer, {
      status: 200,
      body: { status: "ignored", reason },
      enqueue: false,
    }, `${reason}: ${JSON.stringify(body)}`);
  }
});

Deno.test("a payload of another shape is ignored and does not throw", () => {
  for (
    const body of [
      null,
      "text",
      42,
      [],
      {},
      { action: "created" },
      { action: "created", package: null },
      { action: "created", package: "x" },
      payload({ owner: null }),
      payload({ name: ["infra/runner"] }),
      payload({ version: { toString: "testing" } }),
    ]
  ) {
    assertEquals(handle(body).answer?.enqueue, false, JSON.stringify(body));
  }
});

Deno.test("owner: the case of a login does not matter, and the workflow gets it in lower case", () => {
  const acme = payload({ owner: { login: "Acme" } });
  for (const owner of ["acme", "Acme", "ACME"]) {
    for (const p of [payload(), acme]) {
      const { body, answer } = handle(p, "package", { ...config, owner });
      assertEquals(answer, undefined);
      assertEquals(body.owner, "acme");
    }
  }
});

Deno.test("versions: capitals are allowed for a type that keeps them", () => {
  const cfg = {
    ...config,
    type: "maven",
    packages: ["org.acme:app"],
    versions: ["1.0-SNAPSHOT"],
  };
  const of = (version: string) =>
    payload({ type: "maven", name: "org.acme:app", version });
  assertEquals(handle(of("1.0-SNAPSHOT"), "package", cfg).answer, undefined);
  assertEquals(
    handle(of("1.0-snapshot"), "package", cfg).answer?.enqueue,
    false,
  );
});

Deno.test("the ignored answer repeats nothing from the payload", () => {
  const { answer } = handle(payload({ name: "<script>secret</script>" }));
  assert(!JSON.stringify(answer).includes("script"));
});

Deno.test("createHandler refuses a config that the schema refuses", () => {
  assertThrows(() => webhook.createHandler({}));
});
