// Apply-sieve plan review report for @dmc/fastmail email_plan.
//
// Scope: method. Renders the message-id → destination plan grouped by folder so
// you can MANUALLY REVIEW exactly what would move before any token/move runs.
// No-ops on runs with no `plan` data.

interface PlanMove {
  messageId: string;
  from: string;
  subject: string;
  category: string;
  sievePath: string;
  mailboxId: string | null;
  matchedBy: string;
  keepInbox?: boolean; // true = add label, stays in Inbox
  alsoMailboxes?: string[]; // further :copy targets email_move does not file
}
interface PlanData {
  sourceMailbox: string;
  scannedMessages: number;
  moveCount: number;
  leftInInbox: number;
  byDestination: Record<string, number>;
  moves: PlanMove[];
  script?: {
    kind: "full" | "generated-only";
    sha256: string;
    lines: number;
    replacedBlocks: string[];
    insertedBlocks: string[];
  } | null;
  notFiled?: Record<string, number>;
  unsupported?: Record<string, number>;
  approximations?: Record<string, number>;
}

/** A "| count | key |" table, largest first, or "_none_". */
function countTable(
  o: Record<string, number> | undefined,
  head: string,
): string {
  const rows = Object.entries(o ?? {}).sort((a, b) => b[1] - a[1]);
  if (!rows.length) return "_none_";
  return [
    `| Msgs | ${head} |`,
    "| ---: | :-- |",
    ...rows.map(([k, n]) => `| ${n} | ${k.replace(/\|/g, "\\|")} |`),
  ].join("\n");
}

/** The sieve section: which script ran and what the interpreter could not do. */
function sieveSection(d: PlanData): string[] {
  if (!d.script) return [];
  const s = d.script;
  const what = s.kind === "full"
    ? `your full Fastmail script with the generated blocks put in (replaced: ${
      s.replacedBlocks.join(", ") || "none"
    }; inserted: ${s.insertedBlocks.join(", ") || "none"})`
    : "the generated blocks alone — no Fastmail sections, so no spam filing or UI rules (pass baseScript for the full script)";
  const alsoCount =
    (d.moves ?? []).filter((m) => (m.alsoMailboxes ?? []).length)
      .length;
  const out = [
    "## Sieve run",
    "",
    `- **Script:** ${what}; ${s.lines} lines, sha256 \`${
      s.sha256.slice(0, 12)
    }\``,
    `- **Not filed** (discard, reject, redirect): ${
      Object.values(d.notFiled ?? {}).reduce((a, b) => a + b, 0)
    }`,
    `- **Also copied elsewhere** (email_move files only the first destination): ${alsoCount}`,
    "",
  ];
  if (Object.keys(d.unsupported ?? {}).length) {
    out.push(
      "### Unsupported — the plan may be wrong for these messages",
      "",
      countTable(d.unsupported, "Command or test not run"),
      "",
    );
  }
  if (Object.keys(d.approximations ?? {}).length) {
    out.push(
      "### Approximations — results taken from a default",
      "",
      countTable(d.approximations, "Approximation"),
      "",
    );
  }
  if (Object.keys(d.notFiled ?? {}).length) {
    out.push("### Not filed", "", countTable(d.notFiled, "Reason"), "");
  }
  return out;
}

/**
 * `@dmc/fastmail-plan` — method-scoped report that renders the message-id →
 * destination plan from an `email_plan` run, grouped by target folder and
 * marking whether each destination moves out of the Inbox or is a label that
 * stays, so the moves can be reviewed before `email_move` applies them.
 */
export const report = {
  name: "@dmc/fastmail-plan",
  description:
    "Review an apply-sieve plan: destinations, counts, and sample messages that email_move would relocate. Read this before approving/executing a move.",
  scope: "method" as const,
  labels: ["email", "fastmail", "apply-sieve", "review"],
  execute: async (context: {
    dataHandles: Array<{ specName: string; name: string; version: number }>;
    modelType: string;
    modelId: string;
    dataRepository: {
      getContent: (
        modelType: string,
        modelId: string,
        name: string,
        version: number,
      ) => Promise<Uint8Array | null>;
    };
  }) => {
    const handle = (context.dataHandles ?? []).find((h) =>
      h.specName === "plan"
    );
    if (!handle) {
      return {
        markdown: "_No apply-sieve plan in this run (not an email_plan run)._",
        json: { applicable: false },
      };
    }
    const raw = await context.dataRepository.getContent(
      context.modelType,
      context.modelId,
      handle.name,
      handle.version,
    );
    if (!raw) return { markdown: "_Plan data not found._", json: {} };
    const d = JSON.parse(new TextDecoder().decode(raw)) as PlanData;

    // Whether each category is label-and-keep (stays in Inbox) or a move.
    const keepByCat = new Map<string, boolean>();
    for (const m of d.moves ?? []) {
      if (!keepByCat.has(m.category)) keepByCat.set(m.category, !!m.keepInbox);
    }
    let labelCount = 0;
    let moveOutCount = 0;
    for (const m of d.moves ?? []) m.keepInbox ? labelCount++ : moveOutCount++;

    // Destinations by volume.
    const dests = Object.entries(d.byDestination ?? {}).sort((a, b) =>
      b[1] - a[1]
    );
    const destRows = dests
      .map(([cat, n]) =>
        `| ${n} | ${cat} | ${
          keepByCat.get(cat) ? "label — stays in Inbox" : "moves out"
        } |`
      )
      .join("\n");

    // Up to 3 sample subjects per destination.
    const samples = new Map<string, string[]>();
    for (const m of d.moves ?? []) {
      const arr = samples.get(m.category) ?? [];
      if (arr.length < 3) {
        arr.push(`${m.from} — ${(m.subject || "(no subject)").slice(0, 60)}`);
      }
      samples.set(m.category, arr);
    }
    const sampleBlocks = dests
      .map(([cat]) =>
        `**${cat}**\n${
          (samples.get(cat) ?? []).map((s) => `- ${s}`).join("\n")
        }`
      )
      .join("\n\n");

    const markdown = [
      "# Apply-Sieve Plan — review before moving",
      "",
      `- **Scanned:** ${d.scannedMessages} messages in \`${d.sourceMailbox}\``,
      `- **Would move out of Inbox:** ${moveOutCount}`,
      `- **Would label but keep in Inbox:** ${labelCount}`,
      `- **Left untouched in Inbox:** ${d.leftInInbox}`,
      "",
      ...sieveSection(d),
      "## Destinations",
      "",
      "| Msgs | Folder / label | Effect |",
      "| ---: | :-- | :-- |",
      destRows || "| — | (none) | — |",
      "",
      "## Sample messages per destination",
      "",
      sampleBlocks || "_none_",
      "",
      "> Nothing has moved. This is a plan only. `email_move` moves these",
      "> messages only when you run it with a write-scoped token (in a workflow,",
      "> usually after you approve a review step).",
    ].join("\n");

    return {
      markdown,
      json: {
        applicable: true,
        moveCount: d.moveCount,
        leftInInbox: d.leftInInbox,
        byDestination: d.byDestination,
        script: d.script ?? null,
        notFiled: d.notFiled ?? {},
        unsupported: d.unsupported ?? {},
        approximations: d.approximations ?? {},
      },
    };
  },
};
