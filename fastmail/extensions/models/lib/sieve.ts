/**
 * A Sieve (RFC 5228) parser and interpreter for testing a Fastmail script
 * against stored mail, offline.
 *
 * The parser reads the whole RFC 5228 grammar. The interpreter runs the
 * commands and tests a Fastmail script uses, with delivery-time semantics: the
 * message arrives with no flags and no mailbox, and an implicit keep files it
 * in the Inbox. Where a result cannot be known offline (thread keywords, the
 * SMTP envelope, duplicate tracking, calendar processing) the interpreter
 * takes a documented default and records an approximation; a command or test
 * it does not know is recorded as unsupported, never skipped silently.
 *
 * No I/O: the caller gives the script text and the message headers.
 *
 * @module
 */

// ------------------------------------------------------------------ lexer

type TokKind =
  | "ident"
  | "tag"
  | "number"
  | "string"
  | "["
  | "]"
  | "("
  | ")"
  | "{"
  | "}"
  | ","
  | ";"
  | "eof";

interface Token {
  kind: TokKind;
  value: string;
  num?: number;
  line: number;
}

/** A syntax error, with the 1-based line it was found on. */
export class SieveSyntaxError extends Error {
  constructor(message: string, readonly line: number) {
    super(`sieve line ${line}: ${message}`);
    this.name = "SieveSyntaxError";
  }
}

function lex(src: string): Token[] {
  const toks: Token[] = [];
  let i = 0;
  let line = 1;
  const n = src.length;
  const push = (kind: TokKind, value: string, extra: Partial<Token> = {}) =>
    toks.push({ kind, value, line, ...extra });
  while (i < n) {
    const c = src[i];
    if (c === "\n") {
      line++;
      i++;
      continue;
    }
    if (c === " " || c === "\t" || c === "\r") {
      i++;
      continue;
    }
    if (c === "#") {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      const end = src.indexOf("*/", i + 2);
      if (end < 0) throw new SieveSyntaxError("unclosed /* comment", line);
      for (let k = i; k < end; k++) if (src[k] === "\n") line++;
      i = end + 2;
      continue;
    }
    if ("[](){},;".includes(c)) {
      push(c as TokKind, c);
      i++;
      continue;
    }
    if (c === '"') {
      const start = line;
      let out = "";
      i++;
      while (true) {
        if (i >= n) throw new SieveSyntaxError("unclosed string", start);
        const d = src[i];
        if (d === "\\" && i + 1 < n) {
          out += src[i + 1];
          if (src[i + 1] === "\n") line++;
          i += 2;
          continue;
        }
        if (d === '"') {
          i++;
          break;
        }
        if (d === "\n") line++;
        out += d;
        i++;
      }
      toks.push({ kind: "string", value: out, line: start });
      continue;
    }
    if (c === ":") {
      const m = /^:([A-Za-z_][A-Za-z0-9_]*)/.exec(src.slice(i, i + 64));
      if (!m) throw new SieveSyntaxError("bad tag", line);
      push("tag", m[1].toLowerCase());
      i += m[0].length;
      continue;
    }
    if (c >= "0" && c <= "9") {
      const m = /^([0-9]+)([KkMmGg]?)/.exec(src.slice(i, i + 32))!;
      const mult = { "": 1, k: 1024, m: 1024 ** 2, g: 1024 ** 3 }[
        m[2].toLowerCase() as "" | "k" | "m" | "g"
      ];
      push("number", m[0], { num: Number(m[1]) * mult });
      i += m[0].length;
      continue;
    }
    const id = /^[A-Za-z_][A-Za-z0-9_.]*/.exec(src.slice(i, i + 128));
    if (id) {
      const word = id[0];
      // text: multi-line string. The rest of the line may hold only
      // whitespace and a hash comment; the string ends at a line ".".
      if (word.toLowerCase() === "text" && src[i + word.length] === ":") {
        const start = line;
        let j = i + word.length + 1;
        while (j < n && src[j] !== "\n") {
          const d = src[j];
          if (d === "#") {
            while (j < n && src[j] !== "\n") j++;
            break;
          }
          if (d !== " " && d !== "\t" && d !== "\r") {
            throw new SieveSyntaxError("text: must end its line", line);
          }
          j++;
        }
        j++; // the newline after text:
        const lines: string[] = [];
        let closed = false;
        while (j < n) {
          let e = src.indexOf("\n", j);
          if (e < 0) e = n;
          let l = src.slice(j, e);
          if (l.endsWith("\r")) l = l.slice(0, -1);
          j = e + 1;
          if (l === ".") {
            closed = true;
            break;
          }
          lines.push(l.startsWith("..") ? l.slice(1) : l);
        }
        if (!closed) throw new SieveSyntaxError("unclosed text:", start);
        toks.push({
          kind: "string",
          value: lines.map((l) => l + "\r\n").join(""),
          line: start,
        });
        // j is just past the newline after "."; count the lines consumed.
        for (let k = i; k < Math.min(j, n); k++) if (src[k] === "\n") line++;
        i = j;
        continue;
      }
      push("ident", word.toLowerCase());
      i += word.length;
      continue;
    }
    throw new SieveSyntaxError(
      `unexpected character ${JSON.stringify(c)}`,
      line,
    );
  }
  push("eof", "");
  return toks;
}

// ----------------------------------------------------------------- parser

/** A positional or tagged argument of a command or test. */
export type Arg =
  | { kind: "tag"; name: string }
  | { kind: "number"; value: number }
  | { kind: "strings"; values: string[] };

/** A test, e.g. `header :contains "Subject" "x"` or `allof(...)`. */
export interface Test {
  name: string;
  args: Arg[];
  tests: Test[];
  line: number;
}

/** A command, with its tests (for `if`) and its block, if any. */
export interface Command {
  name: string;
  args: Arg[];
  tests: Test[];
  block: Command[] | null;
  line: number;
}

/** Parse a Sieve script into commands. Throws SieveSyntaxError. */
export function parseSieve(src: string): Command[] {
  const toks = lex(src);
  let p = 0;
  const peek = () => toks[p];
  const take = (kind?: TokKind): Token => {
    const t = toks[p];
    if (kind && t.kind !== kind) {
      throw new SieveSyntaxError(
        `expected ${kind}, found ${
          t.kind === "eof" ? "end of script" : JSON.stringify(t.value)
        }`,
        t.line,
      );
    }
    p++;
    return t;
  };

  const parseArgs = (): Arg[] => {
    const args: Arg[] = [];
    while (true) {
      const t = peek();
      if (t.kind === "tag") {
        take();
        args.push({ kind: "tag", name: t.value });
      } else if (t.kind === "number") {
        take();
        args.push({ kind: "number", value: t.num! });
      } else if (t.kind === "string") {
        take();
        args.push({ kind: "strings", values: [t.value] });
      } else if (t.kind === "[") {
        take();
        const values = [take("string").value];
        while (peek().kind === ",") {
          take();
          values.push(take("string").value);
        }
        take("]");
        args.push({ kind: "strings", values });
      } else return args;
    }
  };

  const parseTest = (): Test => {
    const t = take("ident");
    const args = parseArgs();
    const tests: Test[] = [];
    if (peek().kind === "(") {
      take();
      tests.push(parseTest());
      while (peek().kind === ",") {
        take();
        tests.push(parseTest());
      }
      take(")");
    } else if (peek().kind === "ident") {
      tests.push(parseTest());
    }
    return { name: t.value, args, tests, line: t.line };
  };

  const parseCommands = (inBlock: boolean): Command[] => {
    const cmds: Command[] = [];
    while (true) {
      const t = peek();
      if (t.kind === "eof") {
        if (inBlock) throw new SieveSyntaxError("missing }", t.line);
        return cmds;
      }
      if (t.kind === "}") {
        if (!inBlock) throw new SieveSyntaxError("unexpected }", t.line);
        return cmds;
      }
      const id = take("ident");
      const args = parseArgs();
      const tests: Test[] = [];
      if (peek().kind === "(") {
        take();
        tests.push(parseTest());
        while (peek().kind === ",") {
          take();
          tests.push(parseTest());
        }
        take(")");
      } else if (peek().kind === "ident") {
        tests.push(parseTest());
      }
      let block: Command[] | null = null;
      if (peek().kind === "{") {
        take();
        block = parseCommands(true);
        take("}");
      } else take(";");
      cmds.push({ name: id.value, args, tests, block, line: id.line });
    }
  };

  return parseCommands(false);
}

// -------------------------------------------------------------- arguments

/** Tags that take the next argument as their value. */
const VALUE_TAGS = new Set([
  "comparator",
  "value",
  "count",
  "mailboxid",
  "specialuse",
  "flags",
  "outcome",
  "errstr",
  "days",
  "seconds",
  "subject",
  "from",
  "addresses",
  "handle",
  "fcc",
  "index",
  "header",
  "uniqueid",
  "zone",
  "originalzone",
  "addheader",
  "deleteheader",
  "calendarid",
  "reason",
]);

interface ParsedArgs {
  tags: Map<string, Arg | true>;
  positional: Arg[];
}

function splitArgs(args: Arg[]): ParsedArgs {
  const tags = new Map<string, Arg | true>();
  const positional: Arg[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.kind === "tag") {
      if (VALUE_TAGS.has(a.name) && i + 1 < args.length) {
        tags.set(a.name, args[++i]);
      } else tags.set(a.name, true);
    } else positional.push(a);
  }
  return { tags, positional };
}

function argStrings(a: Arg | true | undefined): string[] {
  return a && a !== true && a.kind === "strings" ? a.values : [];
}

function argString(a: Arg | true | undefined): string | null {
  return argStrings(a)[0] ?? null;
}

// ---------------------------------------------------------------- headers

/** Unfold a raw header value and decode RFC 2047 encoded words. */
export function decodeHeaderValue(raw: string): string {
  const unfolded = raw.replace(/\r?\n(?=[ \t])/g, "").trim();
  // Whitespace between two adjacent encoded words is dropped (RFC 2047 6.2).
  const joined = unfolded.replace(
    /(=\?[^?\s]+\?[BbQq]\?[^?\s]*\?=)\s+(?==\?[^?\s]+\?[BbQq]\?[^?\s]*\?=)/g,
    "$1",
  );
  return joined.replace(
    /=\?([^?\s]+)\?([BbQq])\?([^?\s]*)\?=/g,
    (whole, charset: string, enc: string, text: string) => {
      try {
        let bytes: Uint8Array;
        if (enc.toUpperCase() === "B") {
          const bin = atob(text);
          bytes = Uint8Array.from(bin, (ch) => ch.charCodeAt(0));
        } else {
          const s = text.replace(/_/g, " ");
          const out: number[] = [];
          for (let k = 0; k < s.length; k++) {
            if (
              s[k] === "=" && /^[0-9A-Fa-f]{2}$/.test(s.slice(k + 1, k + 3))
            ) {
              out.push(parseInt(s.slice(k + 1, k + 3), 16));
              k += 2;
            } else out.push(s.charCodeAt(k));
          }
          bytes = Uint8Array.from(out);
        }
        const cs = charset.replace(/\*.*$/, "").toLowerCase();
        return new TextDecoder(cs).decode(bytes);
      } catch {
        return whole;
      }
    },
  );
}

/** One parsed mailbox of an address header. */
export interface Address {
  name: string;
  email: string;
}

/** Parse an address-list header value (decoded) into mailboxes. */
export function parseAddresses(value: string): Address[] {
  const out: Address[] = [];
  const parts: string[] = [];
  let cur = "";
  let quoted = false;
  let angle = 0;
  let paren = 0;
  for (let k = 0; k < value.length; k++) {
    const c = value[k];
    if (c === "\\" && quoted) {
      cur += c + (value[k + 1] ?? "");
      k++;
      continue;
    }
    if (c === '"' && !paren) quoted = !quoted;
    else if (!quoted && c === "(") paren++;
    else if (!quoted && c === ")" && paren) paren--;
    else if (!quoted && !paren && c === "<") angle++;
    else if (!quoted && !paren && c === ">" && angle) angle--;
    if ((c === "," || c === ";") && !quoted && !angle && !paren) {
      parts.push(cur);
      cur = "";
      continue;
    }
    cur += c;
  }
  parts.push(cur);
  for (let part of parts) {
    part = part.replace(/^[^:<"]*:(?![^<]*>)/, ""); // group name
    part = part.trim();
    if (!part) continue;
    const m = /<([^>]*)>/.exec(part);
    if (m) {
      const name = part.slice(0, m.index).replace(/\([^)]*\)/g, "").trim()
        .replace(/^"(.*)"$/, "$1").replace(/\\(.)/g, "$1");
      out.push({ name, email: m[1].trim() });
    } else {
      const comment = /\(([^)]*)\)/.exec(part);
      out.push({
        name: comment ? comment[1].trim() : "",
        email: part.replace(/\([^)]*\)/g, "").trim(),
      });
    }
  }
  return out.filter((a) => a.email.includes("@") || a.email.length > 0);
}

// --------------------------------------------------------------- matching

type MatchType = "is" | "contains" | "matches" | "regex" | "value" | "count";

interface Matcher {
  type: MatchType;
  comparator: string;
  relation: string | null;
}

function matcherOf(tags: Map<string, Arg | true>): Matcher {
  let type: MatchType = "is";
  let relation: string | null = null;
  for (const t of ["is", "contains", "matches", "regex"] as const) {
    if (tags.has(t)) type = t;
  }
  if (tags.has("value")) {
    type = "value";
    relation = (argString(tags.get("value")) ?? "eq").toLowerCase();
  }
  if (tags.has("count")) {
    type = "count";
    relation = (argString(tags.get("count")) ?? "eq").toLowerCase();
  }
  const comparator = (argString(tags.get("comparator")) ?? "i;ascii-casemap")
    .toLowerCase();
  return { type, comparator, relation };
}

function fold(s: string, comparator: string): string {
  return comparator === "i;octet"
    ? s
    : s.replace(/[A-Z]/g, (c) => c.toLowerCase());
}

/** RFC 4790 i;ascii-numeric: leading digits, or +infinity when there are none. */
function asciiNumeric(s: string): number {
  const m = /^[0-9]+/.exec(s);
  return m ? Number(m[0]) : Infinity;
}

function compareRel(
  a: string,
  b: string,
  comparator: string,
  rel: string,
): boolean {
  let cmp: number;
  if (comparator === "i;ascii-numeric") {
    const x = asciiNumeric(a);
    const y = asciiNumeric(b);
    cmp = x === y ? 0 : x < y ? -1 : 1;
  } else {
    const x = fold(a, comparator);
    const y = fold(b, comparator);
    cmp = x === y ? 0 : x < y ? -1 : 1;
  }
  switch (rel) {
    case "gt":
      return cmp > 0;
    case "ge":
      return cmp >= 0;
    case "lt":
      return cmp < 0;
    case "le":
      return cmp <= 0;
    case "ne":
      return cmp !== 0;
    default:
      return cmp === 0;
  }
}

/** Sieve :matches pattern to an anchored RegExp; each * and ? is a group. */
function globToRegExp(glob: string, comparator: string): RegExp {
  let re = "";
  for (let k = 0; k < glob.length; k++) {
    const c = glob[k];
    if (c === "\\" && k + 1 < glob.length) {
      re += glob[++k].replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
    } else if (c === "*") re += "([\\s\\S]*?)";
    else if (c === "?") re += "([\\s\\S])";
    else re += c.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  }
  return new RegExp(`^${re}$`, comparator === "i;octet" ? "" : "i");
}

/** Match one value against keys; returns the match variables on success. */
function matchOne(
  value: string,
  keys: string[],
  m: Matcher,
): string[] | null {
  for (const key of keys) {
    switch (m.type) {
      case "is":
        if (
          m.comparator === "i;ascii-numeric"
            ? asciiNumeric(value) === asciiNumeric(key)
            : fold(value, m.comparator) === fold(key, m.comparator)
        ) return [value];
        break;
      case "contains":
        if (fold(value, m.comparator).includes(fold(key, m.comparator))) {
          return [value];
        }
        break;
      case "matches": {
        const r = globToRegExp(key, m.comparator).exec(value);
        if (r) return [...r];
        break;
      }
      case "regex": {
        let r: RegExpExecArray | null = null;
        try {
          r = new RegExp(key, m.comparator === "i;octet" ? "" : "i").exec(
            value,
          );
        } catch {
          r = null;
        }
        if (r) return [...r].map((x) => x ?? "");
        break;
      }
      case "value":
        if (compareRel(value, key, m.comparator, m.relation ?? "eq")) {
          return [value];
        }
        break;
      case "count":
        break;
    }
  }
  return null;
}

// ----------------------------------------------------------- the message

/** The message as the interpreter sees it. */
export interface SieveMessage {
  /** Raw header fields in order, as Email/get `headers` gives them. */
  headers: Array<{ name: string; value: string }>;
  /** Message size in octets. */
  size: number;
  /**
   * Keywords other messages of the thread have (for jmapquery
   * someInThreadHaveKeyword). Unknown when undefined: the test is false and
   * an approximation is recorded.
   */
  threadKeywords?: string[];
}

/** Where the interpreter files the message, one entry per fileinto or keep. */
export interface FileAction {
  /** "fileinto" or "keep" (an explicit or the implicit keep). */
  kind: "fileinto" | "keep";
  /** Mailbox name as the script gives it (keep: the implicit keep target). */
  mailbox: string;
  mailboxId: string | null;
  specialUse: string | null;
  copy: boolean;
  create: boolean;
  flags: string[];
  /** Script line of the command (0 for the implicit keep). */
  line: number;
}

/** What the script does with one message. */
export interface SieveResult {
  /** Every fileinto and keep, in order, including the implicit keep. */
  files: FileAction[];
  implicitKeep: boolean;
  discarded: boolean;
  redirects: Array<{ address: string; copy: boolean; line: number }>;
  rejected: boolean;
  vacation: boolean;
  /** Flags in the internal variable at the end. */
  flags: string[];
  variables: Record<string, string>;
  /** Commands or tests this interpreter does not run, with their lines. */
  unsupported: string[];
  /** Results taken from a documented default, not from the message. */
  approximations: string[];
}

/** Options for one run. */
export interface RunOptions {
  /** Mailbox name of the implicit keep (default "INBOX"). */
  implicitKeepTarget?: string;
  /** Existing mailboxes, for mailboxexists / specialuse_exists. */
  mailboxExists?: (name: string) => boolean;
  specialUseExists?: (use: string) => boolean;
  /** Step limit against runaway scripts (default 100000). */
  maxSteps?: number;
}

const SUPPORTED_CAPS = new Set([
  "fileinto",
  "reject",
  "ereject",
  "vacation",
  "vacation-seconds",
  "envelope",
  "body",
  "relational",
  "regex",
  "subaddress",
  "copy",
  "mailbox",
  "mboxmetadata",
  "servermetadata",
  "date",
  "index",
  "comparator-i;ascii-numeric",
  "comparator-i;octet",
  "comparator-i;ascii-casemap",
  "variables",
  "imap4flags",
  "editheader",
  "duplicate",
  "fcc",
  "vnd.cyrus.jmapquery",
  "vnd.cyrus.log",
  "mailboxid",
  "special-use",
  "vnd.cyrus.snooze",
  "processcalendar",
  "vnd.cyrus.implicit_keep_target",
  "include",
  "ihave",
  "encoded-character",
  "enotify",
  "notify",
]);

class Stop {}

/** Run a parsed script on one message. */
export function runSieve(
  script: Command[],
  msg: SieveMessage,
  opts: RunOptions = {},
): SieveResult {
  const headers = msg.headers.map((h) => ({
    name: h.name,
    value: decodeHeaderValue(h.value),
  }));
  const vars = new Map<string, string>();
  let matchVars: string[] = [];
  let internalFlags: string[] = [];
  const namedFlags = new Map<string, string[]>();
  const files: FileAction[] = [];
  const redirects: SieveResult["redirects"] = [];
  let cancelKeep = false;
  let discarded = false;
  let rejected = false;
  let vacation = false;
  let keepTarget = opts.implicitKeepTarget ?? "INBOX";
  const unsupported = new Set<string>();
  const approx = new Set<string>();
  let steps = 0;
  const maxSteps = opts.maxSteps ?? 100000;

  const expand = (s: string): string =>
    s.replace(/\$\{([A-Za-z0-9_.]+)\}/g, (whole, name: string) => {
      if (/^[0-9]+$/.test(name)) return matchVars[Number(name)] ?? "";
      if (name.includes(".")) return whole.startsWith("${") ? "" : whole;
      return vars.get(name.toLowerCase()) ?? "";
    });
  const strs = (a: Arg | true | undefined) => argStrings(a).map(expand);
  const headerValues = (name: string): string[] =>
    headers.filter((h) => h.name.toLowerCase() === name.toLowerCase()).map((
      h,
    ) => h.value);
  const flagList = (values: string[]): string[] => {
    const out: string[] = [];
    for (const v of values) {
      for (const f of v.split(/\s+/)) if (f) out.push(f);
    }
    return out;
  };
  const sameFlag = (a: string, b: string) =>
    a.toLowerCase() === b.toLowerCase();
  const addFlags = (cur: string[], add: string[]) => {
    const out = [...cur];
    for (const f of add) if (!out.some((x) => sameFlag(x, f))) out.push(f);
    return out;
  };

  const addressParts = (a: Address, tags: Map<string, Arg | true>): string => {
    const email = a.email;
    const at = email.lastIndexOf("@");
    const local = at < 0 ? email : email.slice(0, at);
    const domain = at < 0 ? "" : email.slice(at + 1);
    if (tags.has("localpart")) return local;
    if (tags.has("domain")) return domain;
    if (tags.has("user")) return local.split("+")[0];
    if (tags.has("detail")) {
      const k = local.indexOf("+");
      return k < 0 ? "" : local.slice(k + 1);
    }
    return email;
  };

  /** Test values against keys with the matcher; sets match variables. */
  const testValues = (
    values: string[],
    keys: string[],
    m: Matcher,
  ): boolean => {
    if (m.type === "count") {
      const count = String(values.length);
      return keys.some((k) =>
        compareRel(count, k, "i;ascii-numeric", m.relation ?? "eq")
      );
    }
    for (const v of values) {
      const r = matchOne(v, keys, m);
      if (r) {
        if (m.type === "matches" || m.type === "regex") matchVars = r;
        return true;
      }
    }
    return false;
  };

  const evalTest = (t: Test): boolean => {
    if (++steps > maxSteps) throw new Error("sieve step limit reached");
    const { tags, positional } = splitArgs(t.args);
    const m = matcherOf(tags);
    switch (t.name) {
      case "true":
        return true;
      case "false":
        return false;
      case "not":
        return !evalTest(t.tests[0]);
      case "allof":
        return t.tests.every(evalTest);
      case "anyof":
        return t.tests.some(evalTest);
      case "header": {
        const names = strs(positional[0]);
        const keys = strs(positional[1]);
        let values = names.flatMap(headerValues);
        const ix = tags.get("index");
        if (ix && ix !== true) {
          const idx = ix.kind === "number"
            ? ix.value
            : Number(argString(ix) ?? "1") || 1;
          values = tags.has("last")
            ? values.slice(-idx, values.length - idx + 1)
            : values.slice(idx - 1, idx);
        }
        return testValues(values, keys, m);
      }
      case "address": {
        const names = strs(positional[0]);
        const keys = strs(positional[1]);
        const values = names.flatMap(headerValues).flatMap(parseAddresses)
          .map((a) => addressParts(a, tags));
        return testValues(values, keys, m);
      }
      case "envelope": {
        approx.add(
          "envelope: no SMTP envelope offline; to = Delivered-To, from = Return-Path",
        );
        const parts = strs(positional[0]).map((s) => s.toLowerCase());
        const keys = strs(positional[1]);
        const values: string[] = [];
        for (const part of parts) {
          const src = part === "to"
            ? [
              ...headerValues("Delivered-To"),
              ...headerValues("X-Delivered-To"),
            ]
            : part === "from"
            ? headerValues("Return-Path")
            : [];
          for (const a of src.flatMap(parseAddresses)) {
            values.push(addressParts(a, tags));
          }
        }
        return testValues(values, keys, m);
      }
      case "exists":
        return strs(positional[0]).every((h) => headerValues(h).length > 0);
      case "size": {
        const lim = positional[0]?.kind === "number" ? positional[0].value : 0;
        return tags.has("over") ? msg.size > lim : msg.size < lim;
      }
      case "string": {
        const values = strs(positional[0]);
        const keys = strs(positional[1]);
        if (m.type === "count") {
          return testValues(values.filter((v) => v !== ""), keys, m);
        }
        return testValues(values, keys, m);
      }
      case "hasflag": {
        const keys = strs(positional[positional.length - 1]);
        const cur = positional.length > 1
          ? flagList(
            strs(positional[0]).flatMap((v) =>
              namedFlags.get(v.toLowerCase()) ?? []
            ),
          )
          : internalFlags;
        return testValues(cur, flagList(keys), m);
      }
      case "jmapquery": {
        const text = strs(positional[0]).join("");
        let q: unknown;
        try {
          q = JSON.parse(text);
        } catch {
          unsupported.add(`jmapquery with invalid JSON (line ${t.line})`);
          return false;
        }
        return evalJmapFilter(q, headers, msg, approx, unsupported);
      }
      case "duplicate":
        approx.add("duplicate: no delivery history offline; always false");
        return false;
      case "mailboxexists":
        return strs(positional[0]).every((n) =>
          opts.mailboxExists?.(n) ?? true
        );
      case "specialuse_exists": {
        const uses = strs(positional[positional.length - 1]);
        return uses.every((u) => opts.specialUseExists?.(u) ?? true);
      }
      case "body":
        approx.add(
          "body: message bodies are not fetched; body tests are false",
        );
        return false;
      case "valid_notify_method":
      case "notify_method_capability":
        approx.add(`${t.name}: no notify methods offline; false`);
        return false;
      case "currentdate": {
        const part = argString(positional[0])?.toLowerCase();
        const keys = strs(positional[1]);
        const now = new Date();
        const val = part === "date"
          ? now.toISOString().slice(0, 10)
          : part === "iso8601"
          ? now.toISOString()
          : part === "year"
          ? String(now.getUTCFullYear())
          : null;
        if (val === null) {
          unsupported.add(`currentdate "${part}" (line ${t.line})`);
          return false;
        }
        return testValues([val], keys, m);
      }
      default:
        unsupported.add(`test ${t.name} (line ${t.line})`);
        return false;
    }
  };

  const fileAction = (
    kind: FileAction["kind"],
    mailbox: string,
    tags: Map<string, Arg | true>,
    line: number,
  ): FileAction => ({
    kind,
    mailbox,
    mailboxId: argString(tags.get("mailboxid")) !== null
      ? expand(argString(tags.get("mailboxid"))!)
      : null,
    specialUse: argString(tags.get("specialuse")) !== null
      ? expand(argString(tags.get("specialuse"))!)
      : null,
    copy: tags.has("copy"),
    create: tags.has("create"),
    flags: tags.has("flags")
      ? flagList(strs(tags.get("flags")))
      : [...internalFlags],
    line,
  });

  const run = (cmds: Command[]): void => {
    let prevIfTaken: boolean | null = null; // null: no if/elsif chain open
    for (const c of cmds) {
      if (++steps > maxSteps) throw new Error("sieve step limit reached");
      if (c.name === "elsif" || c.name === "else") {
        if (prevIfTaken === null) {
          unsupported.add(`${c.name} without if (line ${c.line})`);
          continue;
        }
        if (prevIfTaken) continue;
        if (c.name === "else") {
          prevIfTaken = null;
          run(c.block ?? []);
          continue;
        }
        if (evalTest(c.tests[0])) {
          prevIfTaken = true;
          run(c.block ?? []);
        }
        continue;
      }
      prevIfTaken = null;
      if (c.name === "if") {
        prevIfTaken = evalTest(c.tests[0]);
        if (prevIfTaken) run(c.block ?? []);
        continue;
      }
      exec(c);
    }
  };

  const exec = (c: Command): void => {
    const { tags, positional } = splitArgs(c.args);
    switch (c.name) {
      case "require":
        for (const cap of strs(positional[0])) {
          if (!SUPPORTED_CAPS.has(cap.toLowerCase())) {
            unsupported.add(`require "${cap}"`);
          }
        }
        return;
      case "stop":
        throw new Stop();
      case "keep":
        files.push(fileAction("keep", keepTarget, tags, c.line));
        cancelKeep = true;
        return;
      case "discard":
        discarded = true;
        cancelKeep = true;
        return;
      case "fileinto": {
        const box = strs(positional[0])[0] ?? "";
        files.push(fileAction("fileinto", box, tags, c.line));
        if (!tags.has("copy")) cancelKeep = true;
        return;
      }
      case "redirect": {
        for (const a of strs(positional[0])) {
          redirects.push({ address: a, copy: tags.has("copy"), line: c.line });
        }
        if (!tags.has("copy")) cancelKeep = true;
        return;
      }
      case "reject":
      case "ereject":
        rejected = true;
        cancelKeep = true;
        return;
      case "vacation":
        vacation = true;
        return;
      case "set": {
        const name = (strs(positional[0])[0] ?? "").toLowerCase();
        let value = strs(positional[1])[0] ?? "";
        if (tags.has("lower")) value = value.toLowerCase();
        if (tags.has("upper")) value = value.toUpperCase();
        if (tags.has("lowerfirst")) {
          value = value.charAt(0).toLowerCase() + value.slice(1);
        }
        if (tags.has("upperfirst")) {
          value = value.charAt(0).toUpperCase() + value.slice(1);
        }
        if (tags.has("quotewildcard")) value = value.replace(/[*?\\]/g, "\\$&");
        if (tags.has("length")) value = String([...value].length);
        vars.set(name, value);
        return;
      }
      case "addflag":
      case "setflag":
      case "removeflag": {
        const named = positional.length > 1;
        const target = named
          ? (strs(positional[0])[0] ?? "").toLowerCase()
          : "";
        const list = flagList(strs(positional[positional.length - 1]));
        const cur = named ? namedFlags.get(target) ?? [] : internalFlags;
        const next = c.name === "setflag"
          ? addFlags([], list)
          : c.name === "addflag"
          ? addFlags(cur, list)
          : cur.filter((f) => !list.some((x) => sameFlag(x, f)));
        if (named) namedFlags.set(target, next);
        else internalFlags = next;
        return;
      }
      case "addheader": {
        const name = strs(positional[0])[0] ?? "";
        const value = strs(positional[1])[0] ?? "";
        if (tags.has("last")) headers.push({ name, value });
        else headers.unshift({ name, value });
        return;
      }
      case "deleteheader": {
        const name = (strs(positional[0])[0] ?? "").toLowerCase();
        const keys = strs(positional[1]);
        const m = matcherOf(tags);
        for (let k = headers.length - 1; k >= 0; k--) {
          if (headers[k].name.toLowerCase() !== name) continue;
          if (!keys.length || matchOne(headers[k].value, keys, m)) {
            headers.splice(k, 1);
          }
        }
        return;
      }
      case "implicit_keep_target":
        keepTarget = strs(positional[0])[0] ?? keepTarget;
        return;
      case "processcalendar": {
        approx.add(
          "processcalendar: calendar invitations are not processed offline",
        );
        for (const t of ["outcome", "errstr", "reason"]) {
          const v = argString(tags.get(t));
          if (v) vars.set(v.toLowerCase(), t === "outcome" ? "no_action" : "");
        }
        return;
      }
      case "log":
      case "notify":
        return;
      case "snooze":
        unsupported.add(`snooze (line ${c.line})`);
        return;
      default:
        unsupported.add(`command ${c.name} (line ${c.line})`);
    }
  };

  try {
    run(script);
  } catch (e) {
    if (!(e instanceof Stop)) throw e;
  }

  const implicitKeep = !cancelKeep;
  if (implicitKeep) {
    files.push({
      kind: "keep",
      mailbox: keepTarget,
      mailboxId: null,
      specialUse: null,
      copy: false,
      create: false,
      flags: [...internalFlags],
      line: 0,
    });
  }
  return {
    files,
    implicitKeep,
    discarded,
    redirects,
    rejected,
    vacation,
    flags: internalFlags,
    variables: Object.fromEntries(vars),
    unsupported: [...unsupported],
    approximations: [...approx],
  };
}

// ------------------------------------------------------------- jmapquery

const ADDRESS_FILTERS: Record<string, string[]> = {
  from: ["From"],
  to: ["To"],
  cc: ["Cc"],
  bcc: ["Bcc"],
  deliveredTo: ["Delivered-To", "X-Delivered-To"],
};

/**
 * Evaluate a JMAP Email/query FilterCondition (RFC 8621 4.4.1) against the
 * message at delivery. Text conditions match as a case-insensitive substring
 * of the header text (name and address for address fields); Fastmail's own
 * search matches tokens, so a value that is part of a longer word can differ.
 */
export function evalJmapFilter(
  f: unknown,
  headers: Array<{ name: string; value: string }>,
  msg: SieveMessage,
  approx: Set<string>,
  unsupported: Set<string>,
): boolean {
  if (!f || typeof f !== "object") return false;
  const o = f as Record<string, unknown>;
  if (Array.isArray(o.conditions)) {
    const op = String(o.operator ?? "AND").toUpperCase();
    const rs = o.conditions.map((c) =>
      evalJmapFilter(c, headers, msg, approx, unsupported)
    );
    if (op === "OR") return rs.some(Boolean);
    if (op === "NOT") return !rs.some(Boolean);
    return rs.every(Boolean);
  }
  const values = (name: string) =>
    headers.filter((h) => h.name.toLowerCase() === name.toLowerCase()).map((
      h,
    ) => h.value);
  const has = (hay: string, needle: string) =>
    hay.toLowerCase().includes(needle.toLowerCase());
  for (const [key, raw] of Object.entries(o)) {
    const want = typeof raw === "string" ? raw : "";
    let ok: boolean;
    if (key in ADDRESS_FILTERS) {
      ok = ADDRESS_FILTERS[key].flatMap(values).some((v) => has(v, want));
    } else if (key === "subject") {
      ok = values("Subject").some((v) => has(v, want));
    } else if (key === "listId") {
      ok = values("List-Id").some((v) => has(v, want));
    } else if (key === "header" && Array.isArray(raw)) {
      const [name, val] = raw as string[];
      const vs = values(String(name ?? ""));
      ok = val === undefined ? vs.length > 0 : vs.some((v) => has(v, val));
    } else if (key === "hasKeyword" || key === "allInThreadHaveKeyword") {
      ok = false; // a message has no keywords at delivery
    } else if (key === "notKeyword") {
      ok = true;
    } else if (key === "someInThreadHaveKeyword") {
      if (msg.threadKeywords) {
        ok = msg.threadKeywords.some((k) =>
          k.toLowerCase() === want.toLowerCase()
        );
      } else {
        approx.add(
          "jmapquery someInThreadHaveKeyword: thread keywords not fetched; false",
        );
        ok = false;
      }
    } else if (key === "noneInThreadHaveKeyword") {
      ok = msg.threadKeywords
        ? !msg.threadKeywords.some((k) =>
          k.toLowerCase() === want.toLowerCase()
        )
        : true;
    } else if (key === "fromAnyContact" || key === "fromContactGroupId") {
      approx.add(`jmapquery ${key}: contacts are not fetched; false`);
      ok = false;
    } else if (key === "minSize" && typeof raw === "number") {
      ok = msg.size >= raw;
    } else if (key === "maxSize" && typeof raw === "number") {
      ok = msg.size < raw;
    } else if (key === "inMailbox" || key === "inMailboxOtherThan") {
      ok = key === "inMailboxOtherThan"; // not in any mailbox at delivery
    } else if (key === "text" || key === "body") {
      approx.add(`jmapquery ${key}: bodies not fetched; headers only`);
      ok = headers.some((h) => has(h.value, want));
    } else {
      unsupported.add(`jmapquery condition ${key}`);
      ok = false;
    }
    if (!ok) return false;
  }
  return true;
}

// ----------------------------------------------------------- splicing

/** The marker that opens a generated block: `### BEGIN @dmc/fastmail <title> {{{`. */
const BLOCK_RE =
  /### BEGIN @dmc\/fastmail ([^\n{]*?) \{\{\{\n[\s\S]*?### END @dmc\/fastmail \1\n### \}\}\}\n?/g;

/** The generated blocks of a script, by title. */
export function generatedBlocks(script: string): Map<string, string> {
  const out = new Map<string, string>();
  for (const m of script.matchAll(BLOCK_RE)) out.set(m[1].trim(), m[0]);
  return out;
}

/**
 * An editable box on Fastmail's "Edit custom Sieve code" page. The page shows
 * Fastmail's own sections as fixed text, with three boxes you can type in.
 * `before` is the first line of the fixed section that follows the box; the
 * last box runs to the end of the script.
 */
export interface SieveBox {
  box: 1 | 2 | 3;
  where: string;
  before: string | null;
}

export const SIEVE_BOXES: readonly SieveBox[] = [
  {
    box: 1,
    where:
      "box 1: after the require line, above `### Sieve generated for save-on-SMTP identities`",
    before: "### Sieve generated for save-on-SMTP identities",
  },
  {
    box: 2,
    where:
      "box 2: after `### Address rules`, above `### Calculate rule actions`",
    before: "### Calculate rule actions",
  },
  {
    box: 3,
    where: "box 3: at the end, after the backwards-compatibility `stop` test",
    before: null,
  },
];

/**
 * The box a generated block goes in, by its title: the spam allowlist must
 * set `spam` before Fastmail's spam protection reads it, so it goes in box 1;
 * the rules go in box 2, after the blocked senders and spam protection.
 */
export function boxFor(title: string): SieveBox {
  return SIEVE_BOXES[/allowlist/i.test(title) ? 0 : 1];
}

/**
 * Put freshly generated blocks into a full script: each block replaces the
 * block with the same title. A block the full script does not have yet goes
 * at the end of its box (see `boxFor`), just above the fixed section that
 * follows the box; without that section's line, the call fails rather than
 * guess.
 */
export function spliceGenerated(full: string, generated: string): {
  script: string;
  replaced: string[];
  inserted: string[];
} {
  const fresh = generatedBlocks(generated);
  const replaced: string[] = [];
  const inserted: string[] = [];
  let script = full.replace(BLOCK_RE, (whole, title: string) => {
    const t = title.trim();
    const b = fresh.get(t);
    if (b === undefined) return whole;
    replaced.push(t);
    return b.endsWith("\n") ? b : b + "\n";
  });
  for (const [t, b] of fresh) {
    if (replaced.includes(t)) continue;
    const { before } = boxFor(t);
    const block = b.endsWith("\n") ? b : b + "\n";
    if (before === null) {
      script = script + (script.endsWith("\n") ? "" : "\n") + "\n" + block;
    } else {
      const at = lineStart(script, before);
      if (at < 0) {
        throw new Error(
          `the full script has no "${t}" block and no "${before}" line to place it by`,
        );
      }
      script = script.slice(0, at) + block + "\n" + script.slice(at);
    }
    inserted.push(t);
  }
  return { script, replaced, inserted };
}

/** Where a line that starts with `text` begins, or -1. */
function lineStart(script: string, text: string): number {
  let from = 0;
  while (true) {
    const at = script.indexOf(text, from);
    if (at < 0) return -1;
    if (at === 0 || script[at - 1] === "\n") return at;
    from = at + 1;
  }
}

/**
 * The nearest comment line above a script line, for naming the rule that
 * filed a message (`# Newsletters/X -> ...`). Marker lines (`###`) and the
 * implicit keep (line 0) give "".
 */
export function ruleLabel(script: string, line: number): string {
  if (line <= 0) return "";
  const lines = script.split("\n");
  for (let k = Math.min(line, lines.length) - 1; k >= 0; k--) {
    const l = lines[k].trim();
    if (l.startsWith("###")) return "";
    if (l.startsWith("#")) return l.replace(/^#+\s*/, "");
  }
  return "";
}
