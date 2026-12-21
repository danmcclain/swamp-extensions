/**
 * Tests for sieve_snapshot and sieve_reconcile. JMAP is a stub with two
 * folders; the script is a small made-up one in Fastmail's layout.
 *
 * Run with: deno test extensions/models/sieve_reconcile_test.ts
 */

import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1";
import { model } from "./fastmail.ts";

const MAIL_URN = "urn:ietf:params:jmap:mail";

function stubFetch(): typeof fetch {
  return ((_input: string | URL | Request, init?: RequestInit) => {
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
    return ok({
      methodResponses: [["Mailbox/get", {
        list: [
          { id: "mb-inbox", role: "inbox", name: "Inbox", parentId: null },
          { id: "mb-work", role: null, name: "Work", parentId: null },
        ],
      }, "0"]],
    });
  }) as typeof fetch;
}

const GENERATED = `### BEGIN @dmc/fastmail rules {{{
#   >>> PASTE IN box 2 <<<

# Work -> INBOX.Work (mb-work)
if allof(
  not string :is "\${stop}" "Y",
  jmapquery text:
{"from": "boss.example.com"}
.
) {
  fileinto :mailboxid "mb-work" "INBOX.Work";
  stop;
}

### END @dmc/fastmail rules
### }}}
`;

const SCRIPT =
  `require ["fileinto", "copy", "variables", "vnd.cyrus.jmapquery"];

### Address rules {{{
### }}}

${GENERATED}
### Calculate rule actions {{{
if jmapquery text:
{"from":"boss.example.com"}
.
{
  set "L1" "Y";
  set "stop" "Y";
}
if jmapquery text:
{"listId":"club.example.org"}
.
{
  set "L2" "Y";
}
### }}}

### Execute rule actions {{{
if string :is "\${L1}" "Y" {
  fileinto :copy :mailboxid "mb-work" "INBOX.Work";
}
if string :is "\${L2}" "Y" {
  fileinto :copy :mailboxid "mb-old" "INBOX.Clubs";
}
### }}}
`;

type Written = { spec: string; name: string; data: Record<string, unknown> };

async function run(
  method: "sieve_snapshot" | "sieve_reconcile",
  args: Record<string, unknown>,
  stored: Record<string, Record<string, unknown>> = {},
): Promise<Written[]> {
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
      written.push({ spec, name, data });
      return Promise.resolve({ name });
    },
    readResource: (name: string) => Promise.resolve(stored[name] ?? null),
  };
  // deno-lint-ignore no-explicit-any
  const m = model.methods[method] as any;
  const original = globalThis.fetch;
  globalThis.fetch = stubFetch();
  try {
    await m.execute(m.arguments.parse(args), ctx);
  } finally {
    globalThis.fetch = original;
  }
  return written;
}

Deno.test("sieve_snapshot stores the script, its hash and its sections", async () => {
  const [w] = await run("sieve_snapshot", {
    script: SCRIPT.replace(/\n/g, " \r\n"),
  });
  assertEquals(w.spec, "snapshot");
  assertEquals(w.name, "fastmail-script");
  assertEquals(w.data.script, SCRIPT, "line ends and trailing spaces cleaned");
  assertEquals(w.data.sections, [
    "Address rules",
    "Calculate rule actions",
    "Execute rule actions",
  ]);
  assertEquals(w.data.generatedBlocks, ["rules"]);
  assertEquals(String(w.data.sha256).length, 64);
});

Deno.test("sieve_snapshot refuses a script that does not parse or is not Fastmail's", async () => {
  await assertRejects(
    () => run("sieve_snapshot", { script: 'if header "x" {' }),
    Error,
    "does not parse",
  );
  await assertRejects(
    () => run("sieve_snapshot", { script: "keep;\n" }),
    Error,
    "no Fastmail sections",
  );
});

Deno.test("sieve_reconcile: blocks, UI rules against the config, and lost folder ids", async () => {
  const rulesList = {
    rules: [{
      setup: "direct",
      index: 1,
      name: "Boss",
      label: "Boss — Work -> INBOX.Work (mb-work)",
      filter: { from: "boss.example.com" },
      effect: { kind: "folder", folder: "Work", keepInbox: false },
    }],
  };
  const [w] = await run("sieve_reconcile", {}, {
    "fastmail-script": { script: SCRIPT, sha256: "abc", takenAt: "t0" },
    "custom": { script: GENERATED, generatedAt: "t1" },
    "custom-rules": rulesList,
  });
  assertEquals(w.spec, "reconcile");
  assertEquals(w.name, "reconcile");
  // deno-lint-ignore no-explicit-any
  const d = w.data as any;
  assertEquals(d.snapshot, {
    name: "fastmail-script",
    sha256: "abc",
    takenAt: "t0",
  });
  assertEquals(d.blocks.map((b: { status: string }) => b.status), ["same"]);
  assertEquals(d.uiRules.length, 2);
  assertEquals(d.uiRules[0].status, "covered");
  assertEquals(d.uiRules[0].configRule.name, "Boss");
  assertEquals(d.uiRules[1].status, "notInConfig");
  assertEquals(d.uiRules[1].conditions, [{
    match: "list",
    pattern: "club.example.org",
  }]);
  assertEquals(d.uiRules[1].folder, "Clubs");
  assertEquals(d.missingFolderIds, [{
    id: "mb-old",
    sievePath: "INBOX.Clubs",
    line: SCRIPT.split("\n").findIndex((l) => l.includes('"mb-old"')) + 1,
  }]);
  assertEquals(d.unmanaged, []);
  assertEquals(d.notes, []);
});

Deno.test("sieve_reconcile says what is missing", async () => {
  await assertRejects(
    () => run("sieve_reconcile", {}),
    Error,
    "run sieve_snapshot",
  );
  await assertRejects(
    () => run("sieve_reconcile", {}, { "fastmail-script": { script: SCRIPT } }),
    Error,
    "run sieve_generate",
  );
  const [w] = await run("sieve_reconcile", {}, {
    "fastmail-script": { script: SCRIPT },
    "custom": { script: GENERATED },
  });
  // deno-lint-ignore no-explicit-any
  const d = w.data as any;
  assert(String(d.notes[0]).includes('No rules list "custom-rules"'));
  assertEquals(d.uiRules[0].status, "notInConfig");
});
