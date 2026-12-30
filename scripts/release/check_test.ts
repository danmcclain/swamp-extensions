import assert from "node:assert/strict";
import { check, plain } from "./check.ts";
import type { Release, Review } from "./lib.ts";
import { dryRunProblems } from "./publish.ts";

const release: Release = {
  extension: "a",
  name: "@dmc/a",
  from: "2026.12.01.1",
  to: "2026.12.02.1",
  sourceHash: "h",
  notes: "- new for @dmc",
  problems: [],
};
const review: Review = {
  schema: 1,
  extension: "a",
  version: "2026.12.02.1",
  sourceHash: "h",
  contentHash: "0".repeat(64),
  commit: "c".repeat(40),
  model: "m",
  swampVersion: "s",
  reviewedAt: "2026-12-02T00:00:00Z",
  dimensions: [{ id: "x", verdict: "pass", note: "a | b" }],
  findings: [],
  warnings: ["r x.ts"],
};
const judge = (
  releases: Release[],
  record: Review | null,
  unversioned: string[] = [],
) =>
  check("b", "d".repeat(40), {
    findReleases: () => Promise.resolve({ releases, unversioned }),
    readReview: () => Promise.resolve(record),
  });

Deno.test("check: passes a reviewed release and an empty change", async () => {
  const good = await judge([release], review);
  assert.ok(good.ok);
  assert.match(good.report, /the merge publishes this/);
  assert.match(good.report, /a \\\| b/);
  const none = await judge([], null);
  assert.ok(none.ok);
  assert.match(none.report, /nothing to publish/);
});

Deno.test("check: a stopped review fails until it is accepted", async () => {
  const stopped: Review = {
    ...review,
    dimensions: [{ id: "x", verdict: "issue" }],
    findings: [{
      severity: "critical",
      dimension: "x",
      file: "x.ts",
      summary: "deletes it",
      scenario: "s",
    }],
  };
  const no = await judge([release], stopped);
  assert.equal(no.ok, false);
  assert.match(no.report, /deletes it/);
  const accepted = { reason: "never on our hosts", by: "dmc", at: "now" };
  const yes = await judge([release], { ...stopped, accepted });
  assert.ok(yes.ok);
  assert.match(yes.report, /dmc accepted the findings.*never on our hosts/);
  assert.match(yes.report, /deletes it/);
});

Deno.test("check: fails on every single problem", async () => {
  const cases: Array<[ReturnType<typeof judge>, RegExp]> = [
    [judge([release], null), /No review of this code/],
    [judge([release], { ...review, sourceHash: "x" }), /sourceHash/],
    [judge([{ ...release, problems: ["bad tag"] }], review), /bad tag/],
    [judge([], null, ["a"]), /the version did not/],
    [
      judge([release], { schema: 1 } as unknown as Review),
      /the review has no topics/,
    ],
  ];
  for (const [result, text] of cases) {
    const { ok, report } = await result;
    assert.equal(ok, false);
    assert.match(report, /not ready/);
    assert.match(report, text);
  }
});

Deno.test("plain: no HTML and no notification", () => {
  assert.equal(plain("<b> @dmc/a & x"), "&lt;b> @\u200bdmc/a &amp; x");
});

Deno.test("dryRunProblems: only the reviewed package may publish", () => {
  const good = {
    contentHash: "0".repeat(64),
    registryChecks: [{ name: "version-exists", status: "passed" }],
    warnings: { safety: [{ ruleId: "r", file: "/w/a/x.ts" }] },
  };
  assert.deepEqual(dryRunProblems(good, review, "/w/a"), []);
  const text = (change: Record<string, unknown>) =>
    dryRunProblems({ ...good, ...change }, review, "/w/a").join("; ");
  assert.match(text({ contentHash: "1" }), /package hash/);
  assert.match(text({ registryChecks: [] }), /no registry check/);
  assert.match(
    text({ registryChecks: [{ name: "v", status: "not-run" }] }),
    /registry check v/,
  );
  assert.match(
    text({ warnings: { d: [{ cause: "vulnerable", package: "npm:x@1" }] } }),
    /new warning: vulnerable npm:x@1/,
  );
  assert.match(
    text({
      warnings: { r: [{ ruleId: "adversarial-review-report", message: "no" }] },
    }),
    /adversarial-review-report/,
  );
});

Deno.test("check: shows the comments to change, and they never stop it", async () => {
  const comments: Review["comments"] = [
    {
      verdict: "fix-code",
      file: "a/x.ts",
      line: 7,
      comment: "// wait for `x` | y",
      reason: "a workaround",
      fix: "call ready()",
    },
    { verdict: "keep", file: "a/x.ts", line: 1, comment: "// c", reason: "r" },
  ];
  const result = await judge([release], { ...review, comments });
  assert.ok(result.ok);
  assert.match(result.report, /2 comment\(s\), 1 to change, 1 kept/);
  assert.match(
    result.report,
    /\*\*fix-code\*\* a\/x\.ts:7: `\/\/ wait for 'x' \\\| y` a workaround Fix: call ready\(\)/,
  );
  assert.doesNotMatch(result.report, /x\.ts:1:/);
  const old = await judge([release], review);
  assert.doesNotMatch(old.report, /Comment review/);
});
