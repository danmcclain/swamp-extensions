/**
 * Tests for the @dmc/fastmail-reconcile report: the summary, the tables, and
 * the short-circuit when the run has no reconcile data.
 *
 * Run with: deno test extensions/reports/fastmail_reconcile_test.ts
 */

import { assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { report } from "./fastmail_reconcile.ts";

type Ctx = Parameters<typeof report.execute>[0];

const effect = {
  folders: [],
  spam: false,
  keepInbox: false,
  discard: false,
  markRead: false,
  flags: [],
  redirects: [],
  stops: false,
  notes: [],
};

const DATA = {
  reconciledAt: "2026-12-20T00:00:00Z",
  snapshot: {
    name: "fastmail-script",
    sha256: "0123456789abcdef",
    takenAt: "t0",
  },
  generatedAt: "t1",
  blocks: [
    {
      title: "spam allowlist",
      status: "same",
      added: [],
      removed: [],
      changed: [],
    },
    {
      title: "rules",
      status: "different",
      added: ["A", "B"],
      removed: [],
      changed: ["C"],
    },
  ],
  uiRules: [
    {
      label: "Rule: Work",
      line: 40,
      filter: {},
      conditions: [{ match: "to", pattern: "me@example.com" }],
      folder: "Work",
      effect: { ...effect, stops: true },
      status: "covered",
      configRule: {
        setup: "address-rules",
        index: 2,
        name: "Work mail",
        label: "x",
      },
    },
    {
      label: "",
      line: 50,
      filter: {},
      conditions: [{ match: "list", pattern: "a.example.org|b.example.org" }],
      folder: "Clubs",
      effect: { ...effect, keepInbox: true, markRead: true },
      status: "notInConfig",
      configRule: null,
    },
    {
      label: "",
      line: 60,
      filter: {},
      conditions: null,
      folder: null,
      effect: { ...effect, spam: true },
      status: "notInConfig",
      configRule: null,
    },
  ],
  unmanaged: [{ box: 3, startLine: 90, endLine: 93, text: "x" }],
  missingFolderIds: [{ id: "mb-old", sievePath: "INBOX.Clubs", line: 55 }],
  notes: [],
};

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

Deno.test("fastmail-reconcile: summary, blocks, UI rules and lost ids", async () => {
  const { markdown, json } = await report.execute(
    ctx([{ specName: "reconcile", name: "reconcile", version: 1 }], {
      reconcile: DATA,
    }),
  );
  assertStringIncludes(markdown, "# Sieve Reconcile");
  assertStringIncludes(markdown, "**Boxes to paste again:** 1");
  assertStringIncludes(markdown, "**UI rules not in the config:** 2 of 3");
  assertStringIncludes(
    markdown,
    "| rules | changed: paste it again | 2 added, 1 changed |",
  );
  assertStringIncludes(
    markdown,
    "| 40 | Rule: Work | to ∋ me@example.com | → Work, stop | in the config (Work mail) |",
  );
  assertStringIncludes(
    markdown,
    "| 50 | — | list ∋ a.example.org\\|b.example.org | label Clubs, mark read | not in the config |",
  );
  assertStringIncludes(
    markdown,
    "| 60 | — | _cannot be written in the config_ | spam | not in the config |",
  );
  assertStringIncludes(markdown, "- box 3: lines 90–93");
  assertStringIncludes(markdown, "- `mb-old` (INBOX.Clubs), line 55");
  assertEquals(json, {
    applicable: true,
    boxesToPaste: ["rules"],
    uiRules: 3,
    notInConfig: 2,
    conflicts: 0,
    unmanaged: 1,
    missingFolderIds: ["mb-old"],
  });
});

Deno.test("fastmail-reconcile: no reconcile data in the run", async () => {
  const { json } = await report.execute(ctx([], {}));
  assertEquals(json, { applicable: false });
});
