/**
 * Tests for the reconcile module, on a made-up script in Fastmail's layout:
 * a require line, three editable boxes between Fastmail's sections, UI rules
 * that set variables in "Calculate rule actions", and "Execute rule actions"
 * plus a finalize section that act on those variables.
 *
 * Run with: deno test extensions/models/lib/reconcile_test.ts
 */

import { assert, assertEquals } from "jsr:@std/assert@1";
import {
  canonicalFilter,
  compareBlocks,
  coverage,
  filterConditions,
  folderIds,
  regions,
  uiRules,
  unmanaged,
} from "./reconcile.ts";

const RULES_BLOCK = (rules: string) =>
  `### BEGIN @dmc/fastmail rules {{{
#   >>> PASTE IN box 2 <<<

${rules}
### END @dmc/fastmail rules
### }}}
`;

const NEWS =
  `# Example news — Newsletters/Example -> INBOX.Newsletters.Example (mb-news-ex)
if allof(
  not string :is "\${stop}" "Y",
  jmapquery text:
{"listId": "news.example.com"}
.
) {
  fileinto :mailboxid "mb-news-ex" "INBOX.Newsletters.Example";
  stop;
}
`;

const SHOP = `# Shopping -> INBOX.Shopping (mb-shop)
if allof(
  not string :is "\${stop}" "Y",
  jmapquery text:
{"from": "shop.example.com"}
.
) {
  fileinto :mailboxid "mb-shop" "INBOX.Shopping";
  stop;
}
`;

const ALLOW = `### BEGIN @dmc/fastmail spam allowlist {{{
#   >>> PASTE IN box 1 <<<
if jmapquery text:
{"from": "trusted.example.com"}
.
{
  set "spam" "N";
}
### END @dmc/fastmail spam allowlist
### }}}
`;

const SCRIPT =
  `require ["fileinto", "copy", "variables", "imap4flags", "mailbox", "mailboxid", "special-use", "vnd.cyrus.jmapquery"];

${ALLOW}
### Sieve generated for save-on-SMTP identities {{{
# You do not have any identities with special filing.
### }}}

### Sieve generated for spam protection {{{
if not string :is "\${spam}" "N" {
  if header :value "ge" :comparator "i;ascii-numeric" "X-Spam-score" "5" {
    set "spam" "Y";
  }
}
### }}}

### Address rules {{{
# You have no address rules
### }}}

${RULES_BLOCK(NEWS)}
# Typed by hand
if header :contains "subject" "[hand]" {
  addflag "hand";
}

### Calculate rule actions {{{
if allof(
  not string :is "\${stop}" "Y",
  jmapquery text:
{"conditions":[{"to":"me@example.com"},{"cc":"me@example.com"},{"bcc":"me@example.com"},{"deliveredTo":"me@example.com"}],"operator":"OR"}
.
) {
  set "L1_Work" "Y";
  set "skipinbox" "Y";
  set "stop" "Y";
}
# Rule: Newsletter
if jmapquery text:
{"conditions":[{"listId":"a.example.org"},{"listId":"b.example.org"}],"operator":"OR"}
.
{
  set "L2_News" "Y";
  set "read" "Y";
}
if jmapquery text:
{"operator":"NOT","conditions":[{"from":"x.example.com"}]}
.
{
  set "spam" "Y";
}
if jmapquery "{\\"someInThreadHaveKeyword\\":\\"$followed\\"}" {
  addflag "$followed";
}
### }}}

### Execute rule actions {{{
if string :is "\${read}" "Y" {
  addflag "\\\\Seen";
}
if string :is "\${L1_Work}" "Y" {
  fileinto :copy :mailboxid "mb-work" "INBOX.Work";
}
if string :is "\${L2_News}" "Y" {
  fileinto :copy :mailboxid "mb-gone" "INBOX.News";
}
if string :is "\${spam}" "Y" {
  fileinto :specialuse "\\\\Junk" "INBOX.Spam";
  stop;
}
### }}}

### Finalize {{{
if string :is "\${skipinbox}" "Y" {
  discard;
}
### }}}

if string :is "\${stop}" "Y" {
  # For backwards compatibility
}

if header :contains "subject" "[box3]" {
  addflag "late";
}
`;

Deno.test("regions: Fastmail sections, our blocks and the boxes", () => {
  const rs = regions(SCRIPT);
  const named = rs.filter((r) => r.kind !== "box").map((r) =>
    `${r.kind}:${r.title}:${r.box ?? "-"}`
  );
  assertEquals(named, [
    "generated:spam allowlist:1",
    "fixed:Sieve generated for save-on-SMTP identities:-",
    "fixed:Sieve generated for spam protection:-",
    "fixed:Address rules:-",
    "generated:rules:2",
    "fixed:Calculate rule actions:-",
    "fixed:Execute rule actions:-",
    "fixed:Finalize:-",
  ]);
  const boxes = rs.filter((r) => r.kind === "box").map((r) => r.box);
  assertEquals(boxes, [1, 1, null, null, 2, 2, null, null, 3]);
});

Deno.test("unmanaged: only code typed by hand into a box", () => {
  const u = unmanaged(SCRIPT);
  assertEquals(u.map((x) => x.box), [2, 3]);
  assert(u[0].text.includes('addflag "hand";'), u[0].text);
  assert(u[1].text.includes('addflag "late";'), u[1].text);
  assertEquals(u[1].text.includes("backwards"), false);
});

Deno.test("compareBlocks: same, different by rule, missing and extra", () => {
  // As built: the same allowlist, rules with one more rule.
  const built = ALLOW + "\n" + RULES_BLOCK(NEWS + "\n" + SHOP);
  const s = compareBlocks(SCRIPT, built);
  assertEquals(s, [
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
      added: ["Shopping -> INBOX.Shopping (mb-shop)"],
      removed: [],
      changed: [],
    },
  ]);

  // A pasted copy with Windows line ends and trailing spaces is the same.
  const pasted = SCRIPT.replace(/\n/g, "  \r\n");
  assertEquals(
    compareBlocks(pasted, ALLOW + "\n" + RULES_BLOCK(NEWS)).map((b) =>
      b.status
    ),
    ["same", "same"],
  );

  const changed = RULES_BLOCK(
    NEWS.replace(':mailboxid "mb-news-ex"', ':mailboxid "mb-other"'),
  );
  const c = compareBlocks(SCRIPT, changed);
  assertEquals(c.map((b) => [b.title, b.status]), [
    ["rules", "different"],
    ["spam allowlist", "extra"],
  ]);
  assertEquals(c[0].changed, [
    "Example news — Newsletters/Example -> INBOX.Newsletters.Example (mb-news-ex)",
  ]);
  assertEquals(
    compareBlocks(SCRIPT.replace(ALLOW, ""), ALLOW)[0].status,
    "missing",
  );
});

Deno.test("uiRules: conditions and the effect, found by running Fastmail's sections", () => {
  const rules = uiRules(SCRIPT);
  assertEquals(rules.length, 4);

  const [work, news, notRule, followed] = rules;
  assertEquals(work.label, "");
  assertEquals(work.conditions, [{ match: "to", pattern: "me@example.com" }]);
  assertEquals(work.effect.folders, [{
    sievePath: "INBOX.Work",
    mailboxId: "mb-work",
    copy: true,
  }]);
  assertEquals(
    work.effect.keepInbox,
    false,
    "skipinbox discards the Inbox copy",
  );
  assertEquals(work.effect.stops, true);
  assertEquals(work.effect.markRead, false);

  assertEquals(news.label, "Rule: Newsletter");
  assertEquals(news.conditions, [{
    match: "list",
    pattern: "a.example.org|b.example.org",
  }]);
  assertEquals(news.effect.folders[0].mailboxId, "mb-gone");
  assertEquals(news.effect.keepInbox, true);
  assertEquals(news.effect.markRead, true);
  assertEquals(news.effect.stops, false);

  // NOT cannot be written in the rules config; the effect is still known.
  assertEquals(notRule.conditions, null);
  assertEquals(notRule.effect.spam, true);
  assertEquals(notRule.effect.folders, []);

  assertEquals(followed.conditions, null);
  assertEquals(followed.effect.flags, ["$followed"]);
});

Deno.test("filterConditions: what the rules config can write", () => {
  assertEquals(filterConditions({ from: "a.example.com" }), [{
    match: "from",
    pattern: "a.example.com",
  }]);
  assertEquals(
    filterConditions({
      operator: "AND",
      conditions: [{ header: ["X-Group", "orders"] }, {
        operator: "OR",
        conditions: [{ subject: "Sale" }, { subject: "Deal" }],
      }],
    }),
    [
      { match: "header", header: "X-Group", pattern: "orders" },
      { match: "subject", pattern: "Sale|Deal" },
    ],
  );
  const withX = ["from", "to", "cc", "bcc", "deliveredTo"].map((k) => ({
    [k]: "x@example.com",
  }));
  assertEquals(
    filterConditions({ operator: "OR", conditions: withX }),
    [{ match: "with", pattern: "x@example.com" }],
  );
  assertEquals(
    filterConditions({
      operator: "OR",
      conditions: [{ from: "a.example.com" }, { subject: "b" }],
    }),
    null,
  );
  assertEquals(filterConditions({ header: ["List-Id"] }), null);
  assertEquals(filterConditions({ hasAttachment: true }), null);
});

Deno.test("canonicalFilter: order and case do not count", () => {
  const a = {
    operator: "OR",
    conditions: [{ listId: "A.example.org" }, { listId: "b.example.org" }],
  };
  const b = {
    conditions: [{ listId: "b.example.org" }, { listId: "a.example.org" }],
    operator: "OR",
  };
  assertEquals(canonicalFilter(a), canonicalFilter(b));
  assertEquals(
    canonicalFilter({ operator: "OR", conditions: [{ from: "x" }] }),
    canonicalFilter({ from: "X" }),
  );
  assert(canonicalFilter({ from: "x" }) !== canonicalFilter({ to: "x" }));
});

Deno.test("folderIds: every :mailboxid and mailboxidexists", () => {
  const ids = folderIds(
    SCRIPT + `if mailboxidexists "mb-check" { keep; }\n`,
  );
  assertEquals(ids.map((i) => [i.id, i.sievePath]), [
    ["mb-news-ex", "INBOX.Newsletters.Example"],
    ["mb-work", "INBOX.Work"],
    ["mb-gone", "INBOX.News"],
    ["mb-check", null],
  ]);
});

Deno.test("coverage: covered, conflict and not in the config", () => {
  const [work, news, notRule] = uiRules(SCRIPT);
  const idToPath = new Map([["mb-work", "Work"]]);
  const listed = (filter: unknown, kind: string, folder: string | null) => ({
    setup: "s",
    index: 1,
    name: null,
    label: "s #1",
    filter,
    effect: { kind, folder, keepInbox: false },
  });
  const toMe = {
    operator: "OR",
    conditions: ["bcc", "cc", "deliveredTo", "to"].map((k) => ({
      [k]: "ME@example.com",
    })),
  };
  assertEquals(coverage(work, [listed(toMe, "folder", "work")], idToPath), {
    status: "covered",
    rule: listed(toMe, "folder", "work"),
    folder: "Work",
  });
  assertEquals(
    coverage(work, [listed(toMe, "folder", "Elsewhere")], idToPath).status,
    "conflict",
  );
  // mb-gone is not in the account: the path comes from the script's name.
  const n = coverage(news, [], idToPath);
  assertEquals(n, { status: "notInConfig", rule: null, folder: "News" });
  assertEquals(
    coverage(notRule, [listed(notRule.filter, "spam", null)], idToPath).status,
    "covered",
  );
});
