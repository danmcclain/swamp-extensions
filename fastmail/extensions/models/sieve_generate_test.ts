/**
 * Tests for sieve_generate: rule names, the `dialect` build target, direct
 * rules in standard Sieve, and the `rules` list. JMAP is a stub; the folder
 * tree has Newsletters/Example only.
 *
 * Run with: deno test extensions/models/sieve_generate_test.ts
 */

import {
  assert,
  assertEquals,
  assertRejects,
  assertThrows,
} from "jsr:@std/assert@1";
import { model } from "./fastmail.ts";
import { parseSieve, runSieve } from "./lib/sieve.ts";

const MAIL_URN = "urn:ietf:params:jmap:mail";

const MAILBOXES = [
  { id: "mb-inbox", role: "inbox", name: "Inbox", parentId: null },
  { id: "mb-news", role: null, name: "Newsletters", parentId: null },
  { id: "mb-news-ex", role: null, name: "Example", parentId: "mb-news" },
];

/** A JMAP stub that counts its calls: a session, then Mailbox/get. */
function fakeFetch(): { stub: typeof fetch; calls: () => number } {
  let calls = 0;
  const stub = ((_input: string | URL | Request, init?: RequestInit) => {
    calls++;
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
    const [name] = JSON.parse(String(init.body)).methodCalls[0];
    assertEquals(name, "Mailbox/get");
    return ok({ methodResponses: [[name, { list: MAILBOXES }, "0"]] });
  }) as typeof fetch;
  return { stub, calls: () => calls };
}

type Written = { spec: string; name: string; data: Record<string, unknown> };

function sender(email: string, count: number, bulkCount: number) {
  return {
    email,
    name: null,
    count,
    bulkCount,
    unreadCount: 0,
    oneClickUnsubscribe: false,
    listIds: [],
    mostRecent: null,
    sampleSubjects: [],
  };
}

const SENDERS = [
  sender("news@shop.example.com", 4, 4),
  sender("digest@lists.example.org", 3, 3),
  sender("team@kept.example.net", 2, 2),
  sender("friend@example.net", 1, 0),
];

async function generate(
  args: Record<string, unknown>,
): Promise<{ written: Written[]; result: unknown; fetches: number }> {
  const written: Written[] = [];
  const ctx = {
    globalArgs: {
      apiToken: "test-token",
      sessionUrl: "https://jmap.example.test/session",
    },
    writeResource: (
      spec: string,
      name: string,
      data: Record<string, unknown>,
    ) => {
      // swamp stores data by name across specs: one run cannot write a
      // name twice.
      if (written.some((w) => w.name === name)) {
        return Promise.reject(new Error(`${name} is already written`));
      }
      written.push({ spec, name, data });
      return Promise.resolve({ name });
    },
    readResource: (name: string) =>
      Promise.resolve(name === "inbox-scan" ? { senders: SENDERS } : null),
  };
  const parsed = model.methods.sieve_generate.arguments.parse(args);
  const { stub, calls } = fakeFetch();
  const original = globalThis.fetch;
  globalThis.fetch = stub;
  try {
    const result = await model.methods.sieve_generate.execute(parsed, ctx);
    return { written, result, fetches: calls() };
  } finally {
    globalThis.fetch = original;
  }
}

function sieve(written: Written[], name: string): string {
  const w = written.find((x) => x.spec === "sieve" && x.name === name);
  assert(w, `no sieve resource ${name}`);
  return w.data.script as string;
}

// deno-lint-ignore no-explicit-any
function listed(written: Written[]): any[] {
  const w = written.find((x) => x.spec === "rules");
  assert(w, "no rules resource");
  assertEquals(w.name, "custom-rules");
  // deno-lint-ignore no-explicit-any
  return (w.data as any).rules;
}

const DIRECT = {
  name: "direct",
  dialect: "fastmail",
  action: "rules",
  rules: [
    {
      name: "Example news",
      match: "list",
      pattern: "news.example.com",
      category: "Newsletters/Example",
    },
    { match: "subject", pattern: "Weekly|Daily", flag: "$notify" },
  ],
};

Deno.test("a rule name labels the rule in the sieve and in the rules list", async () => {
  const { written } = await generate({ setups: [DIRECT] });
  const box2 = sieve(written, "custom-box2");
  assert(
    box2.includes(
      "# Example news — Newsletters/Example -> INBOX.Newsletters.Example (mb-news-ex)\n",
    ),
    box2,
  );
  // A rule with no name keeps its old label.
  assert(box2.includes("# subject: Weekly|Daily\n"), box2);

  const rules = listed(written);
  assertEquals(rules.length, 2);
  assertEquals(rules[0], {
    setup: "direct",
    index: 1,
    name: "Example news",
    label:
      "Example news — Newsletters/Example -> INBOX.Newsletters.Example (mb-news-ex)",
    kind: "rule",
    conditions: [{ match: "list", pattern: "news.example.com" }],
    filter: { listId: "news.example.com" },
    effect: {
      kind: "folder",
      folder: "Newsletters/Example",
      keepInbox: false,
    },
    markRead: false,
    flag: null,
    redirectTo: null,
    stops: true,
  });
  assertEquals(rules[1].name, null);
  assertEquals(rules[1].effect.kind, "other");
  assertEquals(rules[1].stops, false);
  assertEquals(rules[1].flag, "$notify");
  assertEquals(rules[1].filter, {
    conditions: [{ subject: "Weekly" }, { subject: "Daily" }],
    operator: "OR",
  });
});

Deno.test("rule names must be unique across setups", async () => {
  const other = {
    name: "more",
    dialect: "fastmail",
    action: "rules",
    rules: [{ name: "Example news", match: "from", pattern: "a.example.com" }],
  };
  const err = await assertRejects(() => generate({ setups: [DIRECT, other] }));
  assert(
    String(err).includes('"Example news" (direct #1 and more #1)'),
    String(err),
  );
});

Deno.test("a rule name must be one line", () => {
  assertThrows(() =>
    model.methods.sieve_generate.arguments.parse({
      setups: [{
        name: "x",
        action: "rules",
        rules: [{ name: "a\nb", match: "from", pattern: "a.example.com" }],
      }],
    })
  );
});

Deno.test("the method's dialect overrides each setup's dialect", async () => {
  const { written, fetches } = await generate({
    setups: [DIRECT],
    dialect: "simple",
  });
  // Standard Sieve needs no folder ids, so JMAP is not called.
  assertEquals(fetches, 0);
  const script = sieve(written, "custom-simple");
  assertEquals(script.includes("jmapquery"), false);
  assert(
    script.startsWith('require ["fileinto", "mailbox", "imap4flags"];\n'),
    script,
  );
  assert(
    script.includes(
      '# Example news — Newsletters/Example\nif header :contains "list-id" "news.example.com" {\n  fileinto :create "Newsletters/Example";\n  stop;\n}\n',
    ),
    script,
  );
  assert(
    script.includes(
      'if header :contains "subject" ["Weekly", "Daily"] {\n  addflag "$notify";\n}\n',
    ),
    script,
  );
  // Nothing goes in the Fastmail boxes.
  assertEquals(sieve(written, "custom-box2"), "");
  // The rules list does not depend on the dialect.
  assertEquals(listed(written)[0].filter, { listId: "news.example.com" });
});

Deno.test("without the method's dialect, each setup's dialect is used", async () => {
  const { written } = await generate({ setups: [DIRECT] });
  assertEquals(sieve(written, "custom-simple"), "");
  assert(sieve(written, "custom-box2").includes("jmapquery"));
});

Deno.test("standard Sieve direct rules: compound tests and every effect", async () => {
  const { written } = await generate({
    dialect: "simple",
    setups: [{
      name: "direct",
      action: "rules",
      rules: [
        {
          all: [
            { match: "to", pattern: "me@example.com" },
            { match: "header", header: "X-Group", pattern: 'a"b' },
          ],
          category: "Work",
          skipInbox: false,
          markRead: true,
        },
        {
          match: "with",
          pattern: "x@example.org",
          redirectTo: "y@example.org",
        },
        { match: "from", pattern: "spam.example.com", markSpam: true },
        { match: "from", pattern: "keep.example.com", stop: true },
      ],
    }],
  });
  const script = sieve(written, "custom-simple");
  assert(
    script.startsWith(
      'require ["imap4flags", "fileinto", "mailbox", "copy", "special-use"];\n',
    ),
    script,
  );
  assert(
    script.includes(
      'if allof(\n  header :contains ["to", "cc", "bcc", "delivered-to"] "me@example.com",\n  header :contains "x-group" "a\\"b"\n) {\n  addflag "\\\\Seen";\n  fileinto :copy :create "Work";\n  stop;\n}\n',
    ),
    script,
  );
  assert(
    script.includes(
      'if header :contains ["from", "to", "cc", "bcc", "delivered-to"] "x@example.org" {\n  redirect :copy "y@example.org";\n}\n',
    ),
    script,
  );
  assert(
    script.includes('  fileinto :specialuse "\\\\Junk" "Junk";\n  stop;\n'),
    script,
  );
  assert(
    script.includes(
      'if header :contains "from" "keep.example.com" {\n  stop;\n}\n',
    ),
    script,
  );
  const kinds = listed(written).map((r) => r.effect.kind);
  assertEquals(kinds, ["folder", "other", "spam", "keep"]);
  assertEquals(listed(written)[0].effect.keepInbox, true);
});

Deno.test("standard Sieve: a header rule with no header name fails", async () => {
  await assertRejects(
    () =>
      generate({
        dialect: "simple",
        setups: [{
          name: "direct",
          action: "rules",
          rules: [{ match: "header", pattern: "x" }],
        }],
      }),
    Error,
    "`match: header` needs `header:`",
  );
});

Deno.test("standard Sieve skips a spam allowlist", async () => {
  const { written, result } = await generate({
    dialect: "simple",
    setups: [{ name: "allow", source: "inbox-scan", action: "allowlist" }],
  });
  // deno-lint-ignore no-explicit-any
  const setups = (result as any).setups;
  assertEquals(
    setups[0].skipped,
    "a spam allowlist needs the fastmail dialect",
  );
  assertEquals(written.some((w) => w.name === "allow"), false);
  assertEquals(listed(written), []);
});

Deno.test("a fastmail file setup lists its sender, exclude and bulk rules in sieve order", async () => {
  const { written } = await generate({
    setups: [
      DIRECT,
      {
        name: "inbox",
        source: "inbox-scan",
        dialect: "fastmail",
        action: "file",
        bulkFallback: "Newsletters",
        exclude: ["kept.example.net"],
        rules: [{
          name: "Shops",
          category: "Shopping",
          pattern: "shop\\.example\\.com",
        }],
      },
    ],
  });
  const rules = listed(written);
  assertEquals(rules.map((r) => [r.setup, r.kind, r.name]), [
    ["direct", "rule", "Example news"],
    ["direct", "rule", null],
    ["inbox", "scan", "Shops"],
    ["inbox", "exclude", null],
    ["inbox", "bulk", null],
  ]);
  assertEquals(rules[2].conditions, [{
    match: "from",
    pattern: "example.com",
  }]);
  assertEquals(rules[2].effect, {
    kind: "folder",
    folder: "Shopping",
    keepInbox: false,
  });
  assertEquals(rules[3].filter, { from: "kept.example.net" });
  assertEquals(rules[3].effect.kind, "keep");
  assertEquals(rules[4].effect.folder, "Newsletters");
  assertEquals(rules[4].filter, {
    conditions: [{ header: ["List-Unsubscribe"] }, { header: ["List-Id"] }],
    operator: "OR",
  });

  // Each listed rule is a comment in the generated rules, in the same order.
  const box2 = sieve(written, "custom-box2");
  let at = -1;
  for (const r of rules) {
    const next = box2.indexOf(`# ${r.label}\n`);
    assert(next > at, `${r.label} is not in order`);
    at = next;
  }
  assert(box2.includes("# Shops — Shopping -> INBOX.Shopping (NEW)\n"), box2);
});

Deno.test("the standard script runs in a Sieve interpreter as the rules say", async () => {
  const { written } = await generate({ setups: [DIRECT], dialect: "simple" });
  const ast = parseSieve(sieve(written, "custom-simple"));
  const message = (headers: Record<string, string>) => ({
    headers: Object.entries(headers).map(([name, value]) => ({ name, value })),
    size: 1000,
  });
  const news = runSieve(
    ast,
    message({ From: "a@example.com", "List-Id": "<news.example.com>" }),
  );
  assertEquals(news.unsupported, []);
  assertEquals(news.files.map((f) => f.mailbox), ["Newsletters/Example"]);
  const weekly = runSieve(
    ast,
    message({ From: "b@example.org", Subject: "Your Weekly digest" }),
  );
  assertEquals(weekly.files.map((f) => f.mailbox), ["INBOX"]);
  assertEquals(weekly.flags, ["$notify"]);
});
