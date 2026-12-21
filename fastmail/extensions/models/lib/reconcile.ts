/**
 * Reconcile a full Fastmail Sieve script (as pasted from Settings → Filters &
 * Rules → Edit custom Sieve code) with what `sieve_generate` builds.
 *
 * The script is split into its parts, by owner:
 *
 * - Fastmail's own sections (`### <title> {{{` … `### }}}`), which Fastmail
 *   writes from its settings and its UI rules. Read only.
 * - The UI rules: each `if` with a `jmapquery` test in Fastmail's "Calculate
 *   rule actions" section. A rule's effect is found by running its actions,
 *   then Fastmail's later sections, in the interpreter, so no Fastmail
 *   variable name is assumed.
 * - Our generated blocks (`### BEGIN @dmc/fastmail <title> {{{`), compared
 *   rule by rule with a new build.
 * - Other text in the editable boxes: code typed by hand, not managed.
 * - Folder ids (`:mailboxid`, `mailboxidexists`), checked against the
 *   account's folders.
 *
 * No I/O: the caller gives the script, the generated script, the rules list
 * and the folders.
 *
 * @module
 */

import {
  type Arg,
  type Command,
  generatedBlocks,
  parseSieve,
  ruleLabel,
  runSieve,
  type Test,
} from "./sieve.ts";

/** A part of the script, by lines (from 1, both ends included). */
export interface Region {
  kind: "fixed" | "generated" | "box";
  /** Fastmail's section title or our block's title; "" for box text. */
  title: string;
  /** The editable box a "box" region is in (null: between two sections). */
  box: 1 | 2 | 3 | null;
  startLine: number;
  endLine: number;
}

const FIXED_OPEN = /^### (.+?) \{\{\{\s*$/;
const BLOCK_OPEN = /^### BEGIN @dmc\/fastmail (.+?) \{\{\{\s*$/;
const CLOSE = /^### \}\}\}\s*$/;

/**
 * A pasted script with plain line ends and no spaces at line ends, which a
 * copy from a web page can add.
 */
export function clean(script: string): string {
  return script.replace(/\r\n?/g, "\n").split("\n").map((l) => l.trimEnd())
    .join("\n");
}

/** The section that box 2 follows and the one it comes before. */
const BOX2_AFTER = "Address rules";
const RULES_SECTION = "Calculate rule actions";

/** Split a full script into Fastmail's sections, our blocks and box text. */
export function regions(script: string): Region[] {
  const lines = clean(script).split("\n");
  const out: Region[] = [];
  let gapStart = 1;
  const gap = (end: number) => {
    if (end >= gapStart) {
      out.push({
        kind: "box",
        title: "",
        box: null,
        startLine: gapStart,
        endLine: end,
      });
    }
  };
  for (let i = 0; i < lines.length; i++) {
    const n = i + 1;
    const block = BLOCK_OPEN.exec(lines[i]);
    const fixed = block ? null : FIXED_OPEN.exec(lines[i]);
    if (!block && !fixed) continue;
    let end = n;
    for (let k = i + 1; k < lines.length; k++) {
      if (CLOSE.test(lines[k])) {
        end = k + 1;
        break;
      }
      end = k + 1;
    }
    gap(n - 1);
    out.push({
      kind: block ? "generated" : "fixed",
      title: (block ?? fixed)![1].trim(),
      box: null,
      startLine: n,
      endLine: end,
    });
    gapStart = end + 1;
    i = end - 1;
  }
  gap(lines.length);

  // Name the boxes: box 1 before the first Fastmail section, box 2 after
  // "Address rules", box 3 after the last section.
  const fixed = out.filter((r) => r.kind === "fixed");
  const first = fixed[0];
  const last = fixed[fixed.length - 1];
  const afterBox2 = fixed.find((r) => r.title === BOX2_AFTER);
  for (const r of out) {
    if (r.kind === "box" || r.kind === "generated") {
      if (!first || r.endLine < first.startLine) r.box = 1;
      else if (last && r.startLine > last.endLine) r.box = 3;
      else if (afterBox2 && r.startLine > afterBox2.endLine) {
        const next = fixed.find((f) => f.startLine > r.endLine);
        if (next?.title === RULES_SECTION) r.box = 2;
      }
    }
  }
  return out;
}

/** The region a line is in. */
function regionOf(rs: Region[], line: number): Region | undefined {
  return rs.find((r) => line >= r.startLine && line <= r.endLine);
}

// ------------------------------------------------------------ our blocks

/** One rule of a generated block: its comment label and its text. */
interface BlockRule {
  key: string;
  text: string;
}

/** Normalize pasted text: line ends, trailing spaces, blank lines at ends. */
function norm(text: string): string {
  return text.replace(/\r\n?/g, "\n").split("\n").map((l) => l.trimEnd())
    .join("\n").trim();
}

/**
 * The rules of a generated block, keyed by the comment above each one. A
 * label used twice gets ` (2)` and so on.
 */
function blockRules(block: string): BlockRule[] {
  const out: BlockRule[] = [];
  const seen = new Map<string, number>();
  let cur: { label: string; lines: string[] } | null = null;
  const flush = () => {
    if (!cur) return;
    const n = (seen.get(cur.label) ?? 0) + 1;
    seen.set(cur.label, n);
    out.push({
      key: n === 1 ? cur.label : `${cur.label} (${n})`,
      text: norm(cur.lines.join("\n")),
    });
  };
  for (const raw of norm(block).split("\n")) {
    if (/^### /.test(raw)) continue; // the block's own markers
    const label = /^# (?!\s*>>>)(.+)$/.exec(raw);
    if (label && (!cur || cur.lines.some((l) => l.trim() !== ""))) {
      flush();
      cur = { label: label[1].trim(), lines: [raw] };
      continue;
    }
    if (/^#\s+>>>/.test(raw)) continue; // the paste hint
    if (cur) cur.lines.push(raw);
  }
  flush();
  return out;
}

export interface BlockStatus {
  title: string;
  /** same: as built; different: changed; missing: built, not pasted;
   * extra: pasted, no longer built. */
  status: "same" | "different" | "missing" | "extra";
  /** In the build, not in the script: rules to paste. */
  added: string[];
  /** In the script, not in the build: rules the build no longer has. */
  removed: string[];
  /** In both, with different text. */
  changed: string[];
}

/** Compare our blocks in the script with a new build of them. */
export function compareBlocks(
  script: string,
  generated: string,
): BlockStatus[] {
  const have = generatedBlocks(clean(script));
  const want = generatedBlocks(generated);
  const out: BlockStatus[] = [];
  for (const title of new Set([...want.keys(), ...have.keys()])) {
    const w = want.get(title);
    const h = have.get(title);
    if (w === undefined) {
      out.push({
        title,
        status: "extra",
        added: [],
        removed: blockRules(h!).map((r) => r.key),
        changed: [],
      });
      continue;
    }
    if (h === undefined) {
      out.push({
        title,
        status: "missing",
        added: blockRules(w).map((r) => r.key),
        removed: [],
        changed: [],
      });
      continue;
    }
    const wr = new Map(blockRules(w).map((r) => [r.key, r.text]));
    const hr = new Map(blockRules(h).map((r) => [r.key, r.text]));
    const added = [...wr.keys()].filter((k) => !hr.has(k));
    const removed = [...hr.keys()].filter((k) => !wr.has(k));
    const changed = [...wr.keys()].filter((k) =>
      hr.has(k) && hr.get(k) !== wr.get(k)
    );
    const same = !added.length && !removed.length && !changed.length &&
      norm(w) === norm(h);
    out.push({
      title,
      status: same ? "same" : "different",
      added,
      removed,
      changed,
    });
  }
  return out;
}

// --------------------------------------------------------------- UI rules

/** One condition, as the rules config writes it. */
export interface Condition {
  match: "from" | "to" | "list" | "with" | "subject" | "header";
  pattern: string;
  header?: string;
}

const LEAF_FIELDS: Record<string, Condition["match"]> = {
  from: "from",
  listId: "list",
  subject: "subject",
};
const TO_KEYS = ["bcc", "cc", "deliveredTo", "to"];
const WITH_KEYS = ["bcc", "cc", "deliveredTo", "from", "to"];

type Filter = Record<string, unknown>;

function isFilter(v: unknown): v is Filter {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** One JMAP filter as one condition, if the rules config can write it. */
function oneCondition(f: unknown): Condition | null {
  if (!isFilter(f)) return null;
  const op = f.operator;
  if (op === undefined) {
    const keys = Object.keys(f);
    if (keys.length !== 1) return null;
    const [k] = keys;
    const v = f[k];
    if (LEAF_FIELDS[k] && typeof v === "string") {
      return { match: LEAF_FIELDS[k], pattern: v };
    }
    if (
      k === "header" && Array.isArray(v) && v.length === 2 &&
      v.every((x) => typeof x === "string")
    ) {
      return { match: "header", header: v[0], pattern: v[1] };
    }
    return null;
  }
  if (op !== "OR" || !Array.isArray(f.conditions)) return null;
  const kids = f.conditions as unknown[];
  // to/cc/bcc/deliveredTo (and from) with one value: the `to`/`with` match.
  const leaves = kids.map((c) =>
    isFilter(c) && c.operator === undefined && Object.keys(c).length === 1
      ? [Object.keys(c)[0], c[Object.keys(c)[0]]] as const
      : null
  );
  if (leaves.every((l) => l && typeof l[1] === "string")) {
    const values = new Set(leaves.map((l) => l![1]));
    const keys = leaves.map((l) => l![0]).sort().join(",");
    if (values.size === 1) {
      const value = [...values][0] as string;
      if (keys === TO_KEYS.join(",")) return { match: "to", pattern: value };
      if (keys === WITH_KEYS.join(",")) {
        return { match: "with", pattern: value };
      }
    }
  }
  // An OR of conditions on one field: `a|b`.
  const parts = kids.map(oneCondition);
  if (parts.some((p) => p === null)) return null;
  const first = parts[0]!;
  if (
    parts.every((p) => p!.match === first.match && p!.header === first.header)
  ) {
    return {
      ...first,
      pattern: parts.map((p) => p!.pattern).join("|"),
    };
  }
  return null;
}

/**
 * A JMAP filter as rules-config conditions (all must match), or null when
 * the config cannot write it (NOT, an OR of different fields, other keys).
 */
export function filterConditions(f: unknown): Condition[] | null {
  if (isFilter(f) && f.operator === "AND" && Array.isArray(f.conditions)) {
    const parts = (f.conditions as unknown[]).map(oneCondition);
    return parts.some((p) => p === null) ? null : parts as Condition[];
  }
  const one = oneCondition(f);
  return one ? [one] : null;
}

/** A filter in one canonical form, for comparing two filters. */
export function canonicalFilter(f: unknown): string {
  const canon = (v: unknown): unknown => {
    if (typeof v === "string") return v.toLowerCase();
    if (Array.isArray(v)) return v.map(canon);
    if (!isFilter(v)) return v;
    if (
      (v.operator === "OR" || v.operator === "AND") &&
      Array.isArray(v.conditions)
    ) {
      const kids = (v.conditions as unknown[]).map(canon);
      if (kids.length === 1) return kids[0];
      return {
        operator: v.operator,
        conditions: kids.map((k) => JSON.stringify(k)).sort().map((s) =>
          JSON.parse(s)
        ),
      };
    }
    return Object.fromEntries(
      Object.keys(v).sort().map((k) => [k, canon(v[k])]),
    );
  };
  return JSON.stringify(canon(f));
}

/** The jmapquery filters in a test tree (AND when more than one). */
function jmapFilters(tests: Test[]): unknown[] {
  const out: unknown[] = [];
  for (const t of tests) {
    if (t.name === "jmapquery") {
      const s = t.args.find((a): a is Extract<Arg, { kind: "strings" }> =>
        a.kind === "strings"
      );
      if (s) {
        try {
          out.push(JSON.parse(s.values[0]));
        } catch {
          out.push(null);
        }
      }
    } else if (t.name === "allof") out.push(...jmapFilters(t.tests));
  }
  return out;
}

/** What a UI rule does, found by running it in the interpreter. */
export interface UiEffect {
  /** Folders it files into: the script's name, the id, and :copy. */
  folders: Array<
    { sievePath: string; mailboxId: string | null; copy: boolean }
  >;
  spam: boolean;
  /** The message also stays in the Inbox. */
  keepInbox: boolean;
  discard: boolean;
  markRead: boolean;
  flags: string[];
  redirects: string[];
  /** Later rules do not run (Fastmail's `stop` variable is Y). */
  stops: boolean;
  /** What the interpreter could not run or had to assume. */
  notes: string[];
}

export interface UiRule {
  /** The comment above the rule, if any. */
  label: string;
  line: number;
  filter: unknown;
  /** The filter as rules-config conditions; null if it cannot be written. */
  conditions: Condition[] | null;
  effect: UiEffect;
}

/**
 * The UI rules: each `if` with a jmapquery test in Fastmail's "Calculate rule
 * actions" section. A rule's effect is the result of running its actions and
 * then every Fastmail section after that one on an empty message.
 */
export function uiRules(script: string): UiRule[] {
  const text = clean(script);
  const rs = regions(text);
  const calc = rs.find((r) => r.kind === "fixed" && r.title === RULES_SECTION);
  if (!calc) return [];
  const cmds = parseSieve(text);
  const require = cmds.filter((c) => c.name === "require");
  const later = cmds.filter((c) => {
    const r = regionOf(rs, c.line);
    return r?.kind === "fixed" && r.startLine > calc.endLine;
  });
  const out: UiRule[] = [];
  for (const c of cmds) {
    if (c.name !== "if" || c.line < calc.startLine || c.line > calc.endLine) {
      continue;
    }
    const filters = jmapFilters(c.tests);
    if (!filters.length) continue;
    const filter = filters.length === 1
      ? filters[0]
      : { operator: "AND", conditions: filters };
    out.push({
      label: ruleLabel(text, c.line),
      line: c.line,
      filter,
      conditions: filters.includes(null) ? null : filterConditions(filter),
      effect: effectOf(c, require, later),
    });
  }
  return out;
}

function effectOf(
  rule: Command,
  require: Command[],
  later: Command[],
): UiEffect {
  const run = runSieve([...require, ...(rule.block ?? []), ...later], {
    headers: [],
    size: 0,
  });
  const folders = run.files.filter((f) =>
    f.kind === "fileinto" && f.specialUse !== "\\Junk"
  ).map((f) => ({
    sievePath: f.mailbox,
    mailboxId: f.mailboxId,
    copy: f.copy,
  }));
  const flags = run.flags.filter((f) => f.toLowerCase() !== "\\seen");
  return {
    folders,
    spam: run.files.some((f) => f.specialUse === "\\Junk"),
    keepInbox: run.files.some((f) => f.kind === "keep"),
    discard: run.discarded,
    markRead: run.flags.some((f) => f.toLowerCase() === "\\seen"),
    flags,
    redirects: run.redirects.map((r) => r.address),
    stops: run.variables.stop === "Y",
    notes: [...run.unsupported, ...run.approximations],
  };
}

// ------------------------------------------------------- other box text

export interface Unmanaged {
  box: 1 | 2 | 3 | null;
  startLine: number;
  endLine: number;
  text: string;
}

/**
 * Code in the editable boxes that is not ours: everything in a box region
 * other than the `require` line, Fastmail's backwards-compatibility `stop`
 * test, blank lines and comments.
 */
export function unmanaged(script: string): Unmanaged[] {
  const text = clean(script);
  const lines = text.split("\n");
  const out: Unmanaged[] = [];
  for (const r of regions(text)) {
    if (r.kind !== "box") continue;
    let body = lines.slice(r.startLine - 1, r.endLine).join("\n");
    body = body.replace(/^require\s[^;]*;[ \t]*$/m, "")
      .replace(
        /^if string :is "\$\{stop\}" "Y" \{\n(?:\s*#[^\n]*\n)*\s*\}[ \t]*$/m,
        "",
      );
    const code = body.split("\n").filter((l) =>
      l.trim() !== "" && !l.trim().startsWith("#")
    );
    if (!code.length) continue;
    out.push({
      box: r.box,
      startLine: r.startLine,
      endLine: r.endLine,
      text: norm(body),
    });
  }
  return out;
}

// ------------------------------------------------------------- folder ids

export interface FolderId {
  id: string;
  /** The folder name the script gives with the id, if any. */
  sievePath: string | null;
  line: number;
}

/** Every mailbox id the script names (fileinto :mailboxid, mailboxidexists). */
export function folderIds(script: string): FolderId[] {
  const out: FolderId[] = [];
  const strs = (a: Arg | undefined) => a?.kind === "strings" ? a.values : [];
  const walkTests = (ts: Test[]) => {
    for (const t of ts) {
      if (t.name === "mailboxidexists") {
        for (const a of t.args) {
          for (const id of strs(a)) {
            out.push({ id, sievePath: null, line: t.line });
          }
        }
      }
      walkTests(t.tests);
    }
  };
  const walk = (cs: Command[]) => {
    for (const c of cs) {
      walkTests(c.tests);
      if (c.name === "fileinto") {
        const at = c.args.findIndex((a) =>
          a.kind === "tag" && a.name === "mailboxid"
        );
        const id = at >= 0 ? strs(c.args[at + 1])[0] : undefined;
        if (id) {
          const last = c.args[c.args.length - 1];
          out.push({
            id,
            sievePath: c.args.length - 1 > at + 1
              ? strs(last)[0] ?? null
              : null,
            line: c.line,
          });
        }
      }
      if (c.block) walk(c.block);
    }
  };
  walk(parseSieve(clean(script)));
  return out;
}

// --------------------------------------------------------------- coverage

/** A rule from the `rules` list that sieve_generate writes. */
export interface ListedRef {
  setup: string;
  index: number | null;
  name: string | null;
  label: string;
  filter: unknown;
  effect: { kind: string; folder: string | null; keepInbox: boolean };
}

export interface Coverage {
  /** covered: a config rule has the same conditions and effect; conflict:
   * the same conditions, another effect; notInConfig: no rule has them. */
  status: "covered" | "conflict" | "notInConfig";
  /** The config rule with the same conditions, if any. */
  rule: ListedRef | null;
  /** The UI rule's folder as a category path (`A/B`), if it files one. */
  folder: string | null;
}

/**
 * A folder of the script as a category path: by its id when the account has
 * it, else from the script's name (`INBOX.A.B` → `A/B`).
 */
export function folderPath(
  f: { sievePath: string; mailboxId: string | null },
  idToPath: Map<string, string>,
): string {
  if (f.mailboxId && idToPath.has(f.mailboxId)) {
    return idToPath.get(f.mailboxId)!;
  }
  return f.sievePath.replace(/^INBOX\./i, "").split(".").join("/");
}

/** Whether the config has a UI rule: the same filter, and the same effect. */
export function coverage(
  rule: UiRule,
  listed: ListedRef[],
  idToPath: Map<string, string>,
): Coverage {
  const first = rule.effect.folders[0];
  const folder = first ? folderPath(first, idToPath) : null;
  const want = canonicalFilter(rule.filter);
  const same = listed.filter((l) => canonicalFilter(l.filter) === want);
  const agrees = (l: ListedRef) => {
    if (rule.effect.spam) return l.effect.kind === "spam";
    if (folder) {
      return l.effect.kind === "folder" &&
        (l.effect.folder ?? "").toLowerCase() === folder.toLowerCase();
    }
    return l.effect.kind === "keep" || l.effect.kind === "other";
  };
  const hit = same.find(agrees);
  if (hit) return { status: "covered", rule: hit, folder };
  if (same.length) return { status: "conflict", rule: same[0], folder };
  return { status: "notInConfig", rule: null, folder };
}
