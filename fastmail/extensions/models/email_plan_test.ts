/**
 * Tests for email_plan, which runs the sieve script on each message. A fake
 * JMAP server answers the session, Mailbox/get, Email/query and Email/get.
 *
 * Run with: deno test extensions/models/email_plan_test.ts
 */

import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1";
import { model } from "./fastmail.ts";

const MAIL_URN = "urn:ietf:params:jmap:mail";

const MAILBOXES = [
  { id: "mb-inbox", role: "inbox", name: "Inbox", parentId: null },
  { id: "mb-junk", role: "junk", name: "Spam", parentId: null },
  { id: "mb-news", role: null, name: "Newsletters", parentId: null },
  { id: "mb-news-ex", role: null, name: "Example", parentId: "mb-news" },
  { id: "mb-shop", role: null, name: "Shopping", parentId: null },
];

interface FakeEmail {
  id: string;
  from: string;
  headers: Record<string, string>;
}

const EMAILS: FakeEmail[] = [
  {
    id: "m-news",
    from: "news@example.com",
    headers: { "List-Id": "<news.example.com>", Subject: "Weekly" },
  },
  {
    id: "m-friend",
    from: "friend@example.org",
    headers: { Subject: "Lunch?" },
  },
  {
    id: "m-spam",
    from: "x@spam.example",
    headers: { Subject: "Win", "X-Spam-score": "9.3" },
  },
  {
    id: "m-trusted",
    from: "a@trusted.example",
    headers: { Subject: "Receipt", "X-Spam-score": "9.3" },
  },
  {
    id: "m-shop",
    from: "deals@shop.example",
    headers: { Subject: "Sale" },
  },
  {
    id: "m-gone",
    from: "bounce@bounce.example",
    headers: { Subject: "Undeliverable" },
  },
];

function fakeFetch(emails: FakeEmail[] = EMAILS): typeof fetch {
  return ((input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    const ok = (body: unknown) =>
      Promise.resolve(
        {
          ok: true,
          status: 200,
          json: () => Promise.resolve(body),
        } as Response,
      );
    if (!init?.method || init.method === "GET") {
      return ok({
        apiUrl: "https://jmap.example.test/api",
        primaryAccounts: { [MAIL_URN]: "acct" },
      });
    }
    assertEquals(url, "https://jmap.example.test/api");
    const body = JSON.parse(String(init.body));
    const [name, args] = body.methodCalls[0];
    if (name === "Mailbox/get") {
      return ok({ methodResponses: [[name, { list: MAILBOXES }, "0"]] });
    }
    if (name === "Email/query") {
      const ids = args.position === 0 ? emails.map((e) => e.id) : [];
      return ok({
        methodResponses: [[name, { ids, total: emails.length }, "0"]],
      });
    }
    if (name === "Email/get") {
      assertEquals(args.properties.includes("headers"), true);
      const list = emails.filter((e) => args.ids.includes(e.id)).map((e) => ({
        id: e.id,
        from: [{ name: "", email: e.from }],
        subject: e.headers.Subject ?? "",
        receivedAt: "2026-01-01T00:00:00Z",
        size: 2048,
        headers: [
          { name: "From", value: ` <${e.from}>` },
          ...Object.entries(e.headers).map(([n, v]) => ({
            name: n,
            value: ` ${v}`,
          })),
        ],
      }));
      return ok({ methodResponses: [[name, { list }, "0"]] });
    }
    throw new Error(`unexpected ${name}`);
  }) as typeof fetch;
}

async function withFetch<T>(
  stub: typeof fetch,
  fn: () => Promise<T>,
): Promise<T> {
  const original = globalThis.fetch;
  globalThis.fetch = stub;
  try {
    return await fn();
  } finally {
    globalThis.fetch = original;
  }
}

const GENERATED = `### BEGIN @dmc/fastmail spam allowlist {{{
#   >>> PASTE IN box 1 <<<
if jmapquery text:
{"from": "trusted.example"}
.
{
  set "spam" "N";
}
### END @dmc/fastmail spam allowlist
### }}}

### BEGIN @dmc/fastmail rules {{{
#   >>> PASTE IN box 2 <<<

# Newsletters/Example -> INBOX.Newsletters.Example
if allof(
  not string :is "\${stop}" "Y",
  jmapquery text:
{"listId": "news.example.com"}
.
) {
  fileinto :mailboxid "mb-news-ex" "INBOX.Newsletters.Example";
  stop;
}

# Shopping (label, keep) -> INBOX.Shopping
if allof(
  not string :is "\${stop}" "Y",
  jmapquery text:
{"from": "shop.example"}
.
) {
  fileinto :copy "INBOX.Shopping";
  fileinto :copy :create "INBOX.Shopping.Deals";
  stop;
}

# Drop bounces
if jmapquery text:
{"from": "bounce.example"}
.
{
  discard;
  stop;
}

### END @dmc/fastmail rules
### }}}
`;

// Fastmail's fixed sections in page order, with its three editable boxes empty.
const BASE =
  `require ["fileinto", "variables", "relational", "comparator-i;ascii-numeric", "special-use", "vnd.cyrus.jmapquery"];

### Sieve generated for save-on-SMTP identities {{{
# You do not have any identities with special filing.
### }}}

### Sieve generated for spam protection {{{
if not string :is "\${spam}" "N" {
  if header :comparator "i;ascii-numeric" :value "ge" "X-Spam-score" "5" {
    set "spam" "Y";
  }
}
### }}}

### Address rules {{{
# You have no address rules
### }}}

### Calculate rule actions {{{
if jmapquery "{\\"someInThreadHaveKeyword\\":\\"$followed\\"}" {
  addflag "$followed";
}
### }}}

### Execute rule actions {{{
if string :is "\${spam}" "Y" {
  fileinto :specialuse "\\\\Junk" "INBOX.Spam";
  stop;
}
### }}}

if string :is "\${stop}" "Y" {
  # For backwards compatibility
}
`;

function context(script: string | null = GENERATED) {
  const written: Array<
    { spec: string; name: string; data: Record<string, unknown> }
  > = [];
  return {
    written,
    ctx: {
      globalArgs: {
        apiToken: "test-token",
        sessionUrl: "https://jmap.example.test/session",
      },
      writeResource: (
        spec: string,
        name: string,
        data: Record<string, unknown>,
      ) => {
        written.push({ spec, name, data });
        return Promise.resolve({ name });
      },
      readResource: (name: string) =>
        Promise.resolve(
          name === "custom" && script !== null ? { script } : null,
        ),
    },
  };
}

type Move = {
  messageId: string;
  category: string;
  mailboxId: string | null;
  keepInbox: boolean;
  alsoMailboxes: string[];
  matchedBy: string;
};

async function plan(
  args: Record<string, unknown>,
  script: string | null = GENERATED,
) {
  const { ctx, written } = context(script);
  const parsed = model.methods.email_plan.arguments.parse({
    mailboxRole: "inbox",
    ...args,
  });
  await withFetch(
    fakeFetch(),
    () => model.methods.email_plan.execute(parsed, ctx),
  );
  assertEquals(written.length, 1);
  assertEquals(written[0].spec, "plan");
  const data = written[0].data;
  const moves = new Map(
    (data.moves as Move[]).map((m) => [m.messageId, m]),
  );
  return { data, moves };
}

Deno.test("email_plan runs the generated blocks alone without baseScript", async () => {
  const { data, moves } = await plan({});
  assertEquals((data.script as { kind: string }).kind, "generated-only");
  assertEquals(moves.get("m-news")?.category, "Newsletters/Example");
  assertEquals(moves.get("m-news")?.mailboxId, "mb-news-ex");
  assertEquals(moves.get("m-news")?.keepInbox, false);
  assertEquals(
    moves.get("m-news")?.matchedBy,
    "Newsletters/Example -> INBOX.Newsletters.Example",
  );
  // No static code: the spam score files nothing.
  assertEquals(moves.has("m-spam"), false);
  assertEquals(moves.has("m-friend"), false);
  assertEquals(data.leftInInbox, 3);
});

Deno.test("email_plan with baseScript runs the full script, spam filing included", async () => {
  const { data, moves } = await plan({ baseScript: BASE });
  const s = data.script as {
    kind: string;
    insertedBlocks: string[];
    sha256: string;
  };
  assertEquals(s.kind, "full");
  assertEquals(s.insertedBlocks, ["spam allowlist", "rules"]);
  assertEquals(s.sha256.length, 64);
  assertEquals(moves.get("m-spam")?.category, "Spam");
  assertEquals(moves.get("m-spam")?.mailboxId, "mb-junk");
  // The allowlist in box 1 sets spam N before spam protection, so it stays.
  assertEquals(moves.has("m-trusted"), false);
  assertEquals(moves.get("m-news")?.category, "Newsletters/Example");
  // The thread test after the rules is an approximation, counted for the three
  // messages that reach it (the others stopped in a box 2 rule).
  assertEquals(
    data.approximations,
    {
      "jmapquery someInThreadHaveKeyword: thread keywords not fetched; false":
        3,
    },
  );
});

Deno.test("email_plan: :copy filing is a label that keeps the Inbox, extra copies are listed", async () => {
  const { moves } = await plan({});
  const m = moves.get("m-shop")!;
  assertEquals(m.category, "Shopping");
  assertEquals(m.mailboxId, "mb-shop");
  assertEquals(m.keepInbox, true);
  assertEquals(m.alsoMailboxes, ["Shopping/Deals"]);
});

Deno.test("email_plan counts discarded mail as not filed", async () => {
  const { data, moves } = await plan({});
  assertEquals(moves.has("m-gone"), false);
  assertEquals(data.notFiled, { discard: 1 });
});

Deno.test("email_plan fails before fetching mail without a sieve resource", async () => {
  const { ctx } = context(null);
  let fetched = false;
  const stub = ((i: string | URL | Request, init?: RequestInit) => {
    if (init?.method === "POST" && String(init.body).includes("Email/")) {
      fetched = true;
    }
    return fakeFetch()(i, init);
  }) as typeof fetch;
  await assertRejects(
    () =>
      withFetch(stub, () =>
        model.methods.email_plan.execute(
          model.methods.email_plan.arguments.parse({ mailboxRole: "inbox" }),
          ctx,
        )),
    Error,
    "run sieve_generate",
  );
  assert(!fetched);
});

Deno.test("email_plan rejects a base script with a syntax error", async () => {
  const { ctx } = context();
  await assertRejects(
    () =>
      withFetch(fakeFetch(), () =>
        model.methods.email_plan.execute(
          model.methods.email_plan.arguments.parse({
            mailboxRole: "inbox",
            // An unclosed block in Fastmail's own sections.
            baseScript: BASE.replace(
              "### Address rules {{{",
              "if true {\n### Address rules {{{",
            ),
          }),
          ctx,
        )),
    Error,
    "sieve line",
  );
});

Deno.test("email_plan still accepts the shared config's setups and scopes", () => {
  const parsed = model.methods.email_plan.arguments.parse({
    setups: [{ name: "x", dialect: "fastmail", action: "rules", rules: [] }],
    scopes: [{ name: "inbox-scan" }],
  });
  assertEquals(parsed.sieveSource, "custom");
});

Deno.test("sieve_generate writes one resource per Fastmail box", async () => {
  const { ctx, written } = context(null);
  const args = model.methods.sieve_generate.arguments.parse({
    setups: [{
      name: "direct",
      dialect: "fastmail",
      action: "rules",
      rules: [{
        match: "list",
        pattern: "news.example.com",
        category: "Newsletters/Example",
      }],
    }],
  });
  await withFetch(
    fakeFetch(),
    () => model.methods.sieve_generate.execute(args, ctx),
  );
  const byName = new Map(
    written.filter((w) => w.spec === "sieve").map((w) => [w.name, w.data]),
  );
  const custom = byName.get("custom")!.script as string;
  assert(custom.includes("PASTE IN box 2: after `### Address rules`"));
  // No allowlist setup: box 1 is written empty, so an old copy never lingers.
  assertEquals(byName.get("custom-box1")!.script, "");
  assertEquals(byName.get("custom-box1")!.box, 1);
  const box2 = byName.get("custom-box2")!;
  assertEquals(box2.box, 2);
  assert(String(box2.where).includes("above `### Calculate rule actions`"));
  const text = box2.script as string;
  assert(text.startsWith("### BEGIN @dmc/fastmail rules {{{"));
  assert(text.includes('"listId": "news.example.com"'));
  assert(text.trimEnd().endsWith("### }}}"));
  assertEquals(byName.has("custom-box3"), false);
});
