// Reconcile report for @dmc/fastmail sieve_reconcile.
//
// Scope: method. Renders the comparison of your full Fastmail script with what
// sieve_generate builds: which boxes to paste again, which Fastmail UI rules
// are not in the config yet (the ones to import), code typed by hand, and
// folder ids the account no longer has. No-ops on runs with no `reconcile`
// data.

interface BlockStatus {
  title: string;
  status: "same" | "different" | "missing" | "extra";
  added: string[];
  removed: string[];
  changed: string[];
}

interface UiRule {
  label: string;
  line: number;
  conditions:
    | Array<{ match: string; pattern: string; header?: string }>
    | null;
  folder: string | null;
  effect: {
    spam: boolean;
    keepInbox: boolean;
    discard: boolean;
    markRead: boolean;
    flags: string[];
    redirects: string[];
    stops: boolean;
  };
  status: "covered" | "conflict" | "notInConfig";
  configRule: {
    setup: string;
    index: number | null;
    name: string | null;
    label: string;
  } | null;
}

interface ReconcileData {
  reconciledAt: string;
  snapshot: { name: string; sha256: string; takenAt: string };
  generatedAt: string | null;
  blocks: BlockStatus[];
  uiRules: UiRule[];
  unmanaged: Array<{ box: number | null; startLine: number; endLine: number }>;
  missingFolderIds: Array<
    { id: string; sievePath: string | null; line: number }
  >;
  notes: string[];
}

const BLOCK_TEXT: Record<BlockStatus["status"], string> = {
  same: "same as the build",
  different: "changed: paste it again",
  missing: "not in the script: paste it",
  extra: "no longer built: remove it",
};

/** A short description of what a UI rule does. */
function effectText(r: UiRule): string {
  const e = r.effect;
  const parts: string[] = [];
  if (e.spam) parts.push("spam");
  if (r.folder) parts.push(e.keepInbox ? `label ${r.folder}` : `→ ${r.folder}`);
  if (e.discard && !r.folder) parts.push("discard");
  if (e.markRead) parts.push("mark read");
  for (const f of e.flags) parts.push(`flag ${f}`);
  for (const a of e.redirects) parts.push(`redirect ${a}`);
  if (e.stops) parts.push("stop");
  return parts.join(", ") || "nothing";
}

function conditionText(r: UiRule): string {
  if (!r.conditions) return "_cannot be written in the config_";
  return r.conditions.map((c) =>
    `${c.match === "header" ? `header ${c.header}` : c.match} ∋ ${c.pattern}`
  ).join(" and ");
}

/** A Markdown table cell: no pipes or line breaks. */
const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");

const STATUS_TEXT: Record<UiRule["status"], string> = {
  covered: "in the config",
  conflict: "conflict",
  notInConfig: "not in the config",
};

export const report = {
  name: "@dmc/fastmail-reconcile",
  description:
    "Your full Fastmail script against the config: boxes to paste again, Fastmail UI rules to import, code typed by hand, and folder ids that no longer exist.",
  scope: "method" as const,
  labels: ["email", "fastmail", "sieve", "reconcile"],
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
      h.specName === "reconcile"
    );
    if (!handle) {
      return {
        markdown:
          "_No reconcile data in this run (not a sieve_reconcile run)._",
        json: { applicable: false },
      };
    }
    const raw = await context.dataRepository.getContent(
      context.modelType,
      context.modelId,
      handle.name,
      handle.version,
    );
    if (!raw) return { markdown: "_Reconcile data not found._", json: {} };
    const d = JSON.parse(new TextDecoder().decode(raw)) as ReconcileData;

    const toPaste = d.blocks.filter((b) => b.status !== "same");
    const toImport = d.uiRules.filter((r) => r.status === "notInConfig");
    const conflicts = d.uiRules.filter((r) => r.status === "conflict");

    const blockRows = d.blocks.map((b) => {
      const detail = [
        b.added.length ? `${b.added.length} added` : "",
        b.removed.length ? `${b.removed.length} removed` : "",
        b.changed.length ? `${b.changed.length} changed` : "",
      ].filter(Boolean).join(", ");
      return `| ${cell(b.title)} | ${BLOCK_TEXT[b.status]} | ${
        detail || "—"
      } |`;
    }).join("\n");

    const ruleRows = d.uiRules.map((r) =>
      `| ${r.line} | ${cell(r.label || "—")} | ${cell(conditionText(r))} | ${
        cell(effectText(r))
      } | ${STATUS_TEXT[r.status]}${
        r.configRule
          ? ` (${cell(r.configRule.name ?? r.configRule.label)})`
          : ""
      } |`
    ).join("\n");

    const markdown = [
      "# Sieve Reconcile",
      "",
      `- **Script:** snapshot \`${d.snapshot.name}\` taken ${d.snapshot.takenAt} (sha256 ${
        d.snapshot.sha256.slice(0, 12)
      })`,
      `- **Build:** ${d.generatedAt ?? "unknown"}`,
      `- **Boxes to paste again:** ${toPaste.length}`,
      `- **UI rules not in the config:** ${toImport.length} of ${d.uiRules.length}`,
      `- **UI rules in conflict with the config:** ${conflicts.length}`,
      `- **Code typed by hand:** ${d.unmanaged.length} part(s)`,
      `- **Folder ids that no longer exist:** ${d.missingFolderIds.length}`,
      ...d.notes.map((n) => `- **Note:** ${n}`),
      "",
      "## Our blocks",
      "",
      "| Block | Status | Rules |",
      "| :-- | :-- | :-- |",
      blockRows || "| — | (none) | — |",
      "",
      "## Fastmail UI rules",
      "",
      "| Line | Label | Conditions | Effect | Config |",
      "| ---: | :-- | :-- | :-- | :-- |",
      ruleRows || "| — | (none) | — | — | — |",
      "",
      "## Code typed by hand",
      "",
      d.unmanaged.length
        ? d.unmanaged.map((u) =>
          `- box ${
            u.box ?? "(between sections)"
          }: lines ${u.startLine}–${u.endLine}`
        ).join("\n")
        : "_none_",
      "",
      "## Folder ids that no longer exist",
      "",
      d.missingFolderIds.length
        ? d.missingFolderIds.map((f) =>
          `- \`${f.id}\` (${f.sievePath ?? "no name"}), line ${f.line}`
        ).join("\n")
        : "_none_",
    ].join("\n");

    return {
      markdown,
      json: {
        applicable: true,
        boxesToPaste: toPaste.map((b) => b.title),
        uiRules: d.uiRules.length,
        notInConfig: toImport.length,
        conflicts: conflicts.length,
        unmanaged: d.unmanaged.length,
        missingFolderIds: d.missingFolderIds.map((f) => f.id),
      },
    };
  },
};
