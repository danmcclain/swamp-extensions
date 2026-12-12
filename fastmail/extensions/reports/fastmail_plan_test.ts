/**
 * Tests for the @dmc/fastmail-plan report — covers the success path (destination
 * table sorted by volume + sample messages + json summary), the wrong-method
 * short-circuit (no `plan` handle), and the missing-content path.
 *
 * Run with: deno test extensions/reports/fastmail_plan_test.ts
 */

import { assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { report } from "./fastmail_plan.ts";

type Ctx = Parameters<typeof report.execute>[0];

const PLAN = {
  sourceMailbox: "Inbox",
  scannedMessages: 100,
  moveCount: 3,
  leftInInbox: 97,
  byDestination: { Newsletters: 2, Receipts: 1 },
  moves: [
    {
      messageId: "m1",
      from: "news@example.com",
      subject: "Weekly digest",
      category: "Newsletters",
      sievePath: "INBOX/Newsletters",
      mailboxId: "mb1",
      matchedBy: "rule from:news",
    },
    {
      messageId: "m2",
      from: "news@example.com",
      subject: "",
      category: "Newsletters",
      sievePath: "INBOX/Newsletters",
      mailboxId: "mb1",
      matchedBy: "rule from:news",
    },
    {
      messageId: "m3",
      from: "billing@shop.example",
      subject: "Your receipt",
      category: "Receipts",
      sievePath: "INBOX/Receipts",
      mailboxId: "mb2",
      matchedBy: "rule from:billing",
    },
  ],
};

/** Build a report context that serves `handles` from `content` by name. */
function ctx(
  handles: { specName: string; name: string; version: number }[],
  content: Record<string, unknown | null>,
): Ctx {
  return {
    modelType: "@dmc/fastmail",
    modelId: "m1",
    dataHandles: handles,
    dataRepository: {
      getContent: (_t, _m, name) => {
        const v = content[name];
        return Promise.resolve(
          v == null ? null : new TextEncoder().encode(JSON.stringify(v)),
        );
      },
    },
  } as Ctx;
}

Deno.test("fastmail-plan: renders destinations (by volume) and sample messages", async () => {
  const { markdown, json } = await report.execute(
    ctx([{ specName: "plan", name: "apply-plan", version: 1 }], {
      "apply-plan": PLAN,
    }),
  );
  assertStringIncludes(markdown, "# Apply-Sieve Plan");
  assertStringIncludes(markdown, "**Scanned:** 100 messages");
  // All three moves leave the Inbox (no keepInbox), none are label-only.
  assertStringIncludes(markdown, "**Would move out of Inbox:** 3");
  assertStringIncludes(markdown, "**Would label but keep in Inbox:** 0");
  // Newsletters (2) sorts above Receipts (1); both move out of the Inbox.
  assertStringIncludes(markdown, "| 2 | Newsletters | moves out |");
  assertStringIncludes(markdown, "| 1 | Receipts | moves out |");
  // Empty subject renders the (no subject) placeholder.
  assertStringIncludes(markdown, "(no subject)");
  const j = json as { applicable: boolean; moveCount: number };
  assertEquals(j.applicable, true);
  assertEquals(j.moveCount, 3);
});

Deno.test("fastmail-plan: keepInbox destinations render as label-and-keep", async () => {
  const labelPlan = {
    ...PLAN,
    moveCount: 1,
    byDestination: { Receipts: 1 },
    moves: [
      {
        messageId: "m4",
        from: "billing@shop.example",
        subject: "Your receipt",
        category: "Receipts",
        sievePath: "INBOX/Receipts",
        mailboxId: "mb2",
        matchedBy: "rule from:billing",
        keepInbox: true,
      },
    ],
  };
  const { markdown } = await report.execute(
    ctx([{ specName: "plan", name: "apply-plan", version: 1 }], {
      "apply-plan": labelPlan,
    }),
  );
  assertStringIncludes(markdown, "**Would move out of Inbox:** 0");
  assertStringIncludes(markdown, "**Would label but keep in Inbox:** 1");
  assertStringIncludes(markdown, "| 1 | Receipts | label — stays in Inbox |");
});

Deno.test("fastmail-plan: no plan handle short-circuits (not an email_plan run)", async () => {
  const { markdown, json } = await report.execute(
    ctx([{ specName: "senders", name: "inbox", version: 1 }], {}),
  );
  assertStringIncludes(markdown, "not an email_plan run");
  assertEquals((json as { applicable: boolean }).applicable, false);
});

Deno.test("fastmail-plan: missing plan content reports not-found", async () => {
  const { markdown } = await report.execute(
    ctx([{ specName: "plan", name: "apply-plan", version: 1 }], {
      "apply-plan": null,
    }),
  );
  assertStringIncludes(markdown, "Plan data not found");
});

Deno.test("fastmail-plan: shows the sieve run, unsupported, approximations and not-filed", async () => {
  const plan = {
    ...PLAN,
    moves: [
      { ...PLAN.moves[0], alsoMailboxes: ["Archive/News"] },
      PLAN.moves[1],
      PLAN.moves[2],
    ],
    script: {
      kind: "full",
      sha256: "ab".repeat(32),
      lines: 420,
      replacedBlocks: ["rules"],
      insertedBlocks: [],
    },
    notFiled: { discard: 2 },
    unsupported: { "command frobnicate (line 9)": 5 },
    approximations: {
      "duplicate: no delivery history offline; always false": 7,
    },
  };
  const { markdown, json } = await report.execute(
    ctx([{ specName: "plan", name: "apply-plan", version: 1 }], {
      "apply-plan": plan,
    }),
  );
  assertStringIncludes(markdown, "## Sieve run");
  assertStringIncludes(markdown, "full Fastmail script");
  assertStringIncludes(markdown, "replaced: rules");
  assertStringIncludes(markdown, "sha256 `abababababab`");
  assertStringIncludes(
    markdown,
    "**Not filed** (discard, reject, redirect): 2",
  );
  assertStringIncludes(markdown, "only the first destination): 1");
  assertStringIncludes(markdown, "| 5 | command frobnicate (line 9) |");
  assertStringIncludes(
    markdown,
    "| 7 | duplicate: no delivery history offline; always false |",
  );
  assertStringIncludes(markdown, "| 2 | discard |");
  assertEquals((json as { unsupported: Record<string, number> }).unsupported, {
    "command frobnicate (line 9)": 5,
  });
});

Deno.test("fastmail-plan: an older plan without sieve data has no sieve section", async () => {
  const { markdown } = await report.execute(
    ctx([{ specName: "plan", name: "apply-plan", version: 1 }], {
      "apply-plan": PLAN,
    }),
  );
  assertEquals(markdown.includes("## Sieve run"), false);
});
