import {
  assert,
  assertEquals,
  assertFalse,
  assertThrows,
} from "jsr:@std/assert@1";
import {
  boxFor,
  decodeHeaderValue,
  generatedBlocks,
  parseAddresses,
  parseSieve,
  ruleLabel,
  runSieve,
  type SieveMessage,
  SieveSyntaxError,
  spliceGenerated,
} from "./sieve.ts";

function msg(
  headers: Record<string, string | string[]>,
  extra: Partial<SieveMessage> = {},
): SieveMessage {
  const list: SieveMessage["headers"] = [];
  for (const [name, v] of Object.entries(headers)) {
    for (const value of Array.isArray(v) ? v : [v]) {
      list.push({ name, value: " " + value });
    }
  }
  return { headers: list, size: 1000, ...extra };
}

function run(script: string, m: SieveMessage) {
  return runSieve(parseSieve(script), m);
}

/** The mailboxes a run files into, implicit keep last. */
function boxes(script: string, m: SieveMessage): string[] {
  return run(script, m).files.map((f) => f.mailbox);
}

const news = msg({
  From: "Example News <news@example.com>",
  To: "reader+lists@example.org",
  Subject: "Weekly digest",
  "List-Id": "Example News <news.example.com>",
});

// ----------------------------------------------------------------- parser

Deno.test("parseSieve reads commands, tests, blocks and string lists", () => {
  const ast = parseSieve(`require ["fileinto", "variables"];
# a comment
/* a bracket
   comment */
if anyof (header :contains ["From", "Sender"] "example.com", size :over 10K) {
  fileinto "INBOX.News";
} elsif not exists "List-Id" { keep; } else { stop; }
`);
  assertEquals(ast.map((c) => c.name), ["require", "if", "elsif", "else"]);
  assertEquals(ast[1].tests[0].name, "anyof");
  assertEquals(ast[1].tests[0].tests.map((t) => t.name), ["header", "size"]);
  const size = ast[1].tests[0].tests[1];
  assertEquals(size.args[1], { kind: "number", value: 10240 });
  assertEquals(ast[1].line, 5);
  assertEquals(ast[2].line, 7);
});

Deno.test("parseSieve reads text: blocks with dot-stuffing and keeps line numbers", () => {
  const ast = parseSieve(`if jmapquery text:
{"from": "a@example.com"}
..not a terminator
.
{
  fileinto "X";
}
stop;
`);
  const q = ast[0].tests[0].args[0];
  assert(q.kind === "strings");
  assertEquals(
    q.values[0],
    '{"from": "a@example.com"}\r\n.not a terminator\r\n',
  );
  assertEquals(ast[0].block![0].line, 6);
  assertEquals(ast[1].line, 8);
});

Deno.test("parseSieve unescapes quoted strings", () => {
  const ast = parseSieve(String.raw`addflag "\\Seen"; set "q" "say \"hi\"";`);
  const a = ast[0].args[0];
  const b = ast[1].args[1];
  assert(a.kind === "strings" && b.kind === "strings");
  assertEquals(a.values[0], "\\Seen");
  assertEquals(b.values[0], 'say "hi"');
});

Deno.test("parseSieve reports the line of a syntax error", () => {
  const e = assertThrows(
    () => parseSieve(`keep;\nif true {\n  fileinto "X"\n}\n`),
    SieveSyntaxError,
  );
  assertEquals(e.line, 4);
  assertThrows(() => parseSieve(`if true { keep;`), SieveSyntaxError);
  assertThrows(() => parseSieve(`x text:\nabc\n`), SieveSyntaxError);
});

// -------------------------------------------------------------- actions

Deno.test("runSieve: implicit keep, fileinto cancels it, :copy does not", () => {
  assertEquals(boxes(`keep;`, news), ["INBOX"]);
  assertEquals(boxes(`require "fileinto";`, news), ["INBOX"]);
  assertEquals(boxes(`fileinto "INBOX.A";`, news), ["INBOX.A"]);
  assertEquals(boxes(`fileinto :copy "INBOX.A";`, news), ["INBOX.A", "INBOX"]);
  const r = run(`discard;`, news);
  assert(r.discarded);
  assertEquals(r.files, []);
});

Deno.test("runSieve: stop ends the script and if/elsif/else picks one branch", () => {
  const s = `if header :contains "Subject" "nothing" { fileinto "A"; }
elsif header :contains "Subject" "weekly" { fileinto "B"; stop; }
else { fileinto "C"; }
fileinto "D";`;
  assertEquals(boxes(s, news), ["B"]);
  assertEquals(
    boxes(s, msg({ Subject: "other" })),
    ["C", "D"],
  );
});

Deno.test("runSieve: fileinto records :mailboxid, :specialuse, :create and flags", () => {
  const r = run(
    `addflag "\\\\Seen";
fileinto :mailboxid "M1" :create "INBOX.News";
removeflag "\\\\Seen";
fileinto :specialuse "\\\\Junk" :flags "$junk" "INBOX.Spam";`,
    news,
  );
  assertEquals(r.files[0], {
    kind: "fileinto",
    mailbox: "INBOX.News",
    mailboxId: "M1",
    specialUse: null,
    copy: false,
    create: true,
    flags: ["\\Seen"],
    line: 2,
  });
  assertEquals(r.files[1].specialUse, "\\Junk");
  assertEquals(r.files[1].flags, ["$junk"]);
  assertEquals(r.flags, []);
});

Deno.test("runSieve: redirect :copy keeps, redirect does not", () => {
  const a = run(`redirect :copy "copy@example.net";`, news);
  assertEquals(a.redirects, [{
    address: "copy@example.net",
    copy: true,
    line: 1,
  }]);
  assert(a.implicitKeep);
  assertFalse(run(`redirect "away@example.net";`, news).implicitKeep);
});

// ---------------------------------------------------------------- tests

Deno.test("runSieve: header match types and match variables", () => {
  const s = `require ["variables", "fileinto"];
if header :matches "Subject" "*ly dig*" { fileinto "M-\${1}-\${2}"; }`;
  assertEquals(boxes(s, news), ["M-Week-est"]);
  assertEquals(
    boxes(
      `if header :regex "From" "news@([a-z]+)\\\\.com" { fileinto "R-\${1}"; }`,
      news,
    ),
    ["R-example"],
  );
  assertEquals(
    boxes(`if header :is "subject" "WEEKLY DIGEST" { fileinto "I"; }`, news),
    ["I"],
  );
  assertEquals(
    boxes(
      `if header :comparator "i;octet" :is "Subject" "WEEKLY DIGEST" { fileinto "I"; }`,
      news,
    ),
    ["INBOX"],
  );
});

Deno.test("runSieve: ascii-numeric :value compares the leading digits", () => {
  const s =
    `if header :comparator "i;ascii-numeric" :value "ge" "X-Spam-score" "5" { fileinto "Junk"; }`;
  assertEquals(boxes(s, msg({ "X-Spam-score": "4.9" })), ["INBOX"]);
  assertEquals(boxes(s, msg({ "X-Spam-score": "7.1" })), ["Junk"]);
  // No leading digit is +infinity in i;ascii-numeric.
  assertEquals(boxes(s, msg({ "X-Spam-score": "-2" })), ["Junk"]);
  assertEquals(boxes(s, msg({})), ["INBOX"]);
});

Deno.test("runSieve: :count counts header values", () => {
  const m = msg({ Received: ["a", "b", "c"] });
  const s =
    `if header :count "ge" :comparator "i;ascii-numeric" "Received" "3" { fileinto "Many"; }`;
  assertEquals(boxes(s, m), ["Many"]);
});

Deno.test("runSieve: address parts and subaddress", () => {
  const t = (part: string, key: string) =>
    boxes(`if address ${part} "To" "${key}" { fileinto "Y"; }`, news)[0];
  assertEquals(t(":all", "reader+lists@example.org"), "Y");
  assertEquals(t(":domain", "example.org"), "Y");
  assertEquals(t(":localpart", "reader+lists"), "Y");
  assertEquals(t(":user", "reader"), "Y");
  assertEquals(t(":detail", "lists"), "Y");
  assertEquals(t(":domain", "example.com"), "INBOX");
});

Deno.test("runSieve: exists, size, string and variables", () => {
  assertEquals(boxes(`if exists ["List-Id", "From"] { fileinto "E"; }`, news), [
    "E",
  ]);
  assertEquals(boxes(`if size :under 2K { fileinto "S"; }`, news), ["S"]);
  const s = `require "variables";
set :lower "who" "NEWS";
if string :is "\${who}" "news" { set "stop" "Y"; }
if not string :is "\${stop}" "Y" { fileinto "Never"; }
if string :is "\${unset}" "" { fileinto "Empty"; }`;
  assertEquals(boxes(s, news), ["Empty"]);
  assertEquals(run(s, news).variables, { who: "news", stop: "Y" });
});

Deno.test("runSieve: hasflag sees the internal flags", () => {
  const s = `addflag ["\\\\Seen", "$x"];
removeflag "$x";
if hasflag "\\\\Seen" { fileinto "Read"; }
if hasflag "$x" { fileinto "Never"; }`;
  assertEquals(boxes(s, news), ["Read"]);
});

Deno.test("runSieve: addheader and deleteheader change later header tests", () => {
  const s = `require "editheader";
deleteheader "List-Id";
addheader "X-Tag" "seen-by-script";
if exists "List-Id" { fileinto "Never"; }
if header :is "X-Tag" "seen-by-script" { fileinto "Tagged"; }`;
  assertEquals(boxes(s, news), ["Tagged"]);
});

Deno.test("runSieve: implicit_keep_target moves the implicit keep", () => {
  assertEquals(boxes(`implicit_keep_target "INBOX.Later";`, news), [
    "INBOX.Later",
  ]);
});

// ------------------------------------------------------------ jmapquery

Deno.test("runSieve: jmapquery matches from, listId, header and nested operators", () => {
  const q = (json: string) =>
    boxes(`if jmapquery text:\n${json}\n.\n{ fileinto "Q"; }`, news)[0];
  assertEquals(q(`{"from": "example.com"}`), "Q");
  assertEquals(q(`{"from": "Example News"}`), "Q");
  assertEquals(q(`{"from": "other.example"}`), "INBOX");
  assertEquals(q(`{"listId": "news.example.com"}`), "Q");
  assertEquals(q(`{"to": "reader"}`), "Q");
  assertEquals(q(`{"subject": "digest"}`), "Q");
  assertEquals(q(`{"header": ["List-Id"]}`), "Q");
  assertEquals(q(`{"header": ["List-Id", "nomatch"]}`), "INBOX");
  assertEquals(
    q(`{"conditions": [{"from": "x.example"}, {"subject": "weekly"}], "operator": "OR"}`),
    "Q",
  );
  assertEquals(
    q(`{"conditions": [{"from": "example.com"}, {"subject": "monthly"}], "operator": "AND"}`),
    "INBOX",
  );
  assertEquals(
    q(`{"conditions": [{"from": "x.example"}], "operator": "NOT"}`),
    "Q",
  );
  // Two properties in one condition must both match.
  assertEquals(q(`{"from": "example.com", "subject": "monthly"}`), "INBOX");
});

Deno.test("runSieve: jmapquery also takes a quoted JSON string", () => {
  assertEquals(
    boxes(
      `if jmapquery "{\\"from\\":\\"news@example.com\\"}" { fileinto "Q"; }`,
      news,
    ),
    ["Q"],
  );
});

Deno.test("runSieve: thread keywords are an approximation unless given", () => {
  const s =
    `if jmapquery "{\\"someInThreadHaveKeyword\\":\\"$followed\\"}" { fileinto "F"; }`;
  const r = run(s, news);
  assertEquals(r.files.map((f) => f.mailbox), ["INBOX"]);
  assertEquals(r.approximations.length, 1);
  assertEquals(
    boxes(s, { ...news, threadKeywords: ["$followed"] }),
    ["F"],
  );
});

Deno.test("runSieve: unknown commands and tests are reported, not skipped silently", () => {
  const r = run(
    `require ["fileinto", "x-unknown"];
frobnicate "a";
if mystery "b" { fileinto "Never"; }`,
    news,
  );
  assertEquals(r.unsupported.sort(), [
    "command frobnicate (line 2)",
    'require "x-unknown"',
    "test mystery (line 3)",
  ]);
  assertEquals(r.files.map((f) => f.mailbox), ["INBOX"]);
});

// ------------------------------------------- a Fastmail-shaped full script

// Fastmail's fixed sections, in page order; its three editable boxes are empty
// here: after the require line, after Address rules, and at the end.
const STATIC =
  `require ["fileinto", "variables", "imap4flags", "relational", "comparator-i;ascii-numeric", "copy", "mailbox", "mailboxid", "special-use", "vnd.cyrus.jmapquery"];

### Sieve generated for save-on-SMTP identities {{{
# You do not have any identities with special filing.
### }}}

### Sieve generated for spam protection {{{
if not anyof(
  string :is "\${spam}" "N",
  header :matches "X-Spam-Known-Sender" "yes*"
) {
  if header :comparator "i;ascii-numeric" :value "ge" "X-Spam-score" "5" {
    set "spam" "Y";
  }
}
### }}}

### Address rules {{{
# You have no address rules
### }}}

### Calculate rule actions {{{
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
  fileinto :create "INBOX.Newsletters.Example";
  stop;
}

### END @dmc/fastmail rules
### }}}
`;

Deno.test("spliceGenerated inserts missing blocks at the end of their Fastmail box", () => {
  const { script, replaced, inserted } = spliceGenerated(STATIC, GENERATED);
  assertEquals(replaced, []);
  assertEquals(inserted, ["spam allowlist", "rules"]);
  const at = (s: string) => script.indexOf(s);
  // Box 1: after the require line, above the save-on-SMTP section.
  assert(at("require [") < at("### BEGIN @dmc/fastmail spam allowlist"));
  assert(
    at("### }}}\n\n### Sieve generated for save-on-SMTP identities") >
      at("### END @dmc/fastmail spam allowlist"),
  );
  // Box 2: after Address rules, above Calculate rule actions.
  assert(at("### Address rules") < at("### BEGIN @dmc/fastmail rules"));
  assert(at("### END @dmc/fastmail rules") < at("### Calculate rule actions"));
  const ast = parseSieve(script);
  assertEquals(boxes(script, news), ["INBOX.Newsletters.Example"]);
  // High spam score goes to Junk, unless the allowlist rescues the sender.
  const spammy = msg({ From: "x@spam.example", "X-Spam-score": "9.0" });
  assertEquals(runSieve(ast, spammy).files.map((f) => f.mailbox), [
    "INBOX.Spam",
  ]);
  const trusted = msg({ From: "a@trusted.example", "X-Spam-score": "9.0" });
  assertEquals(runSieve(ast, trusted).files.map((f) => f.mailbox), ["INBOX"]);
});

Deno.test("box 2 rules file before Fastmail files spam", () => {
  // Spam protection only sets ${spam}; Junk filing comes in Execute rule
  // actions, after box 2. A rule that files and stops wins over the score.
  const { script } = spliceGenerated(STATIC, GENERATED);
  const spammyNews = msg({
    From: "Example News <news@example.com>",
    "List-Id": "Example News <news.example.com>",
    "X-Spam-score": "9.0",
  });
  assertEquals(boxes(script, spammyNews), ["INBOX.Newsletters.Example"]);
});

Deno.test("spliceGenerated places a block by the sections around its box", () => {
  assertEquals(boxFor("spam allowlist").box, 1);
  assertEquals(boxFor("rules").box, 2);
  // A "### Calculate rule actions" that is not at the start of a line is not
  // the section line.
  const quoted = STATIC.replace(
    "### Calculate rule actions {{{",
    "# see ### Calculate rule actions\n### Calculate rule actions {{{",
  );
  const { script } = spliceGenerated(quoted, GENERATED);
  assert(
    script.indexOf("### END @dmc/fastmail rules") <
      script.indexOf("\n### Calculate rule actions"),
  );
  assert(
    script.indexOf("# see ### Calculate") <
      script.indexOf("### BEGIN @dmc/fastmail rules"),
  );
});

Deno.test("spliceGenerated replaces existing blocks in place", () => {
  const old = spliceGenerated(STATIC, GENERATED).script.replace(
    "news.example.com",
    "old.example.com",
  );
  assertEquals(old.includes("old.example.com"), true);
  const { script, replaced, inserted } = spliceGenerated(old, GENERATED);
  assertEquals(replaced.sort(), ["rules", "spam allowlist"]);
  assertEquals(inserted, []);
  assertFalse(script.includes("old.example.com"));
  assertEquals(generatedBlocks(script).size, 2);
});

Deno.test("spliceGenerated refuses to guess without Fastmail's sections", () => {
  assertThrows(
    () => spliceGenerated("keep;\n", GENERATED),
    Error,
    "### Sieve generated for save-on-SMTP identities",
  );
});

Deno.test("ruleLabel names the rule from the comment above it", () => {
  const { script } = spliceGenerated(STATIC, GENERATED);
  const r = runSieve(parseSieve(script), news);
  assertEquals(
    ruleLabel(script, r.files[0].line),
    "Newsletters/Example -> INBOX.Newsletters.Example",
  );
  assertEquals(ruleLabel(script, 0), "");
});

// --------------------------------------------------------------- headers

Deno.test("decodeHeaderValue unfolds and decodes RFC 2047 words", () => {
  assertEquals(decodeHeaderValue(" plain\r\n text"), "plain text");
  assertEquals(
    decodeHeaderValue(" =?UTF-8?Q?caf=C3=A9_au_lait?="),
    "café au lait",
  );
  assertEquals(
    decodeHeaderValue(" =?utf-8?B?w6l0w6k=?= =?utf-8?B?IQ==?="),
    "été!",
  );
  assertEquals(decodeHeaderValue(" =?iso-8859-1?Q?na=EFve?="), "naïve");
  assertEquals(decodeHeaderValue(" =?bogus-cs?Q?x?="), "=?bogus-cs?Q?x?=");
});

Deno.test("parseAddresses reads names, quotes, comments and groups", () => {
  assertEquals(
    parseAddresses(
      `"Doe, Jane" <jane@example.com>, bob@example.org (Bob), team: a@example.net;`,
    ),
    [
      { name: "Doe, Jane", email: "jane@example.com" },
      { name: "Bob", email: "bob@example.org" },
      { name: "", email: "a@example.net" },
    ],
  );
});
