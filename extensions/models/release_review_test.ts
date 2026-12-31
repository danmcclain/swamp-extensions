import assert from "node:assert/strict";
import {
  type Finding,
  git,
  readReview,
  type Review,
  sourceHash,
  useRepo,
} from "../../scripts/release/lib.ts";
import type { CommentFinding } from "../../scripts/release/lib.ts";
import {
  auditBatches,
  batchDiff,
  checkComments,
  commentsOfCandidate,
  decide,
  model,
  reviewerEnv,
} from "./release_review.ts";

const pass = (id: string) => ({ id, verdict: "pass" as const, note: "" });
const finding = (severity: Finding["severity"], dimension = "a"): Finding => ({
  severity,
  dimension,
  file: "x.ts",
  summary: "s",
  scenario: "s",
});

Deno.test("decide: a high finding wins over the reviewer's pass", () => {
  const verdict = (severity: Finding["severity"]) =>
    decide(["a", "b"], {
      dimensions: [pass("a"), pass("b")],
      findings: [finding(severity)],
    }).map((d) => d.verdict);
  assert.deepEqual(verdict("critical"), ["issue", "pass"]);
  assert.deepEqual(verdict("high"), ["issue", "pass"]);
  assert.deepEqual(verdict("medium"), ["pass", "pass"]);
});

Deno.test("decide: an issue needs a finding, and medium does not stop", () => {
  const answer = (findings: Finding[]) => ({
    dimensions: [{ id: "a", verdict: "issue" as const, note: "n" }],
    findings,
  });
  assert.throws(() => decide(["a"], answer([])), /issue with no finding/);
  const [medium] = decide(["a"], answer([finding("medium")]));
  assert.equal(medium.verdict, "pass");
  assert.match(medium.note!, /^Medium finding/);
  const both = [finding("medium"), finding("critical")];
  assert.equal(decide(["a"], answer(both))[0].verdict, "issue");
});

Deno.test("decide: refuses missing, double and unknown topics", () => {
  const f: Finding[] = [];
  assert.throws(
    () => decide(["a", "b"], { dimensions: [pass("a")], findings: f }),
    /no verdict for b/,
  );
  assert.throws(
    () => decide(["a"], { dimensions: [pass("a"), pass("a")], findings: f }),
    /twice/,
  );
  assert.throws(
    () =>
      decide(["a"], {
        dimensions: [pass("a")],
        findings: [finding("high", "z")],
      }),
    /names no topic/,
  );
});

/** A repository with one extension `a`, and the model's methods on it. */
async function inRepo(
  test: (t: {
    record: (
      findings: Finding[],
      notes?: { commit?: string; findings?: CommentFinding[] } | null,
    ) => Promise<unknown>;
    accept: () => Promise<unknown>;
    stored: () => Promise<Review | null>;
    change: (text: string) => Promise<void>;
  }) => Promise<void>,
) {
  const repoDir = await Deno.makeTempDir();
  useRepo(repoDir);
  try {
    await git("init", "-q");
    for (
      const [key, value] of [["user.name", "tester"], ["user.email", "t@t"], [
        "commit.gpgsign",
        "false",
      ]]
    ) await git("config", key, value);
    await Deno.mkdir(`${repoDir}/a`);
    const change = async (text: string) => {
      await Deno.writeTextFile(`${repoDir}/a/x.ts`, text);
      await git("add", ".");
      await git("commit", "-qm", "change");
    };
    await change("one");
    const saved: Record<string, unknown> = {};
    // deno-lint-ignore no-explicit-any
    const context: any = {
      repoDir,
      logger: { info: () => {} },
      readResource: (name: string) => Promise.resolve(saved[name] ?? null),
      writeResource: (_: string, name: string) => Promise.resolve({ name }),
    };
    await test({
      change,
      stored: async () =>
        await readReview("a", await sourceHash("HEAD", "a"), "reviews"),
      accept: () =>
        model.methods.accept.execute(
          { extension: "a", reason: "cannot happen here" },
          context,
        ),
      record: async (findings, notes = {}) => {
        const hash = await sourceHash("HEAD", "a");
        saved.comments = notes === null ? null : {
          commit: notes.commit ?? "c",
          sourceHash: hash,
          findings: notes.findings ?? [],
        };
        const record: Review = {
          schema: 1,
          extension: "a",
          version: "2026.12.02.1",
          sourceHash: hash,
          contentHash: "0".repeat(64),
          commit: "c",
          model: "m",
          swampVersion: "s",
          reviewedAt: "now",
          dimensions: decide(["a"], { dimensions: [pass("a")], findings }),
          findings,
          warnings: [],
        };
        saved.review = { record };
        return await model.methods.record.execute({ extension: "a" }, context);
      },
    });
  } finally {
    await Deno.remove(repoDir, { recursive: true });
  }
}

Deno.test("a stopped review stays until the code changes", async () => {
  await inRepo(async ({ record, stored, change }) => {
    await record([]);
    await assert.rejects(record([finding("critical")]), /stopped this code/);
    await assert.rejects(record([]), /stopped this code/);
    assert.equal((await stored())?.findings.length, 1);
    await change("two");
    await record([finding("medium")]);
    assert.equal((await stored())?.findings[0].severity, "medium");
  });
});

Deno.test("accept needs a stopped review, and keeps its findings", async () => {
  await inRepo(async ({ record, stored, accept, change }) => {
    await assert.rejects(accept(), /no stopped review/);
    await record([]);
    await assert.rejects(accept(), /no stopped review/);
    await change("two");
    await assert.rejects(record([finding("high")]), /stopped this code/);
    await accept();
    const review = await stored();
    const author = (await git("log", "-1", "--format=%an", "reviews")).trim();
    assert.equal(review?.accepted?.by, author);
    assert.equal(review?.accepted?.reason, "cannot happen here");
    assert.equal(review?.findings.length, 1);
    await assert.rejects(record([]), /accepted already/);
    await change("three");
    await assert.rejects(accept(), /no stopped review/);
  });
});

Deno.test("two reviews branches with new records are refused", async () => {
  await inRepo(async ({ record, change }) => {
    await record([]);
    await git("update-ref", "refs/remotes/origin/reviews", "reviews");
    await change("two");
    await record([]);
    const tree = (await git("rev-parse", "reviews^{tree}")).trim();
    const other = (await git("commit-tree", tree, "-m", "other")).trim();
    await git("update-ref", "refs/remotes/origin/reviews", other);
    await assert.rejects(record([]), /bring them together/);
  });
});

Deno.test("the reviewer's token goes to its process only, and is sensitive", () => {
  assert.deepEqual(reviewerEnv("tok"), { CLAUDE_CODE_OAUTH_TOKEN: "tok" });
  // Without a token, claude keeps the shell's environment and login.
  assert.equal(reviewerEnv(undefined), undefined);
  assert.equal(reviewerEnv(""), undefined);
  const args = model.methods.review.arguments;
  assert.equal(args.shape.claudeToken.meta()?.sensitive, true);
  assert.deepEqual(args.parse({ extension: "patch" }), { extension: "patch" });
});

const note = (
  verdict: CommentFinding["verdict"],
  extra: Partial<CommentFinding> = {},
): CommentFinding => ({
  verdict,
  file: "a/x.ts",
  line: 3,
  comment: "// c",
  reason: "r",
  fix: verdict === "keep" ? "" : "f",
  ...extra,
});

Deno.test("checkComments: a reason always, a fix unless kept, in the extension only", () => {
  const [keep, fix] = checkComments("a", [
    note("keep", { file: "./a/x.ts", fix: " " }),
    note("fix-code", { comment: "x".repeat(300) }),
  ]);
  assert.deepEqual(keep, {
    verdict: "keep",
    file: "a/x.ts",
    line: 3,
    comment: "// c",
    reason: "r",
  });
  assert.equal(fix.fix, "f");
  assert.equal(fix.comment.length, 200);
  assert.throws(
    () => checkComments("a", [note("remove", { fix: "" })]),
    /remove finding gives no fix/,
  );
  assert.throws(
    () => checkComments("a", [note("encode", { reason: " " })]),
    /gives no reason/,
  );
  for (const file of ["b/x.ts", "a/../b/x.ts", "x.ts"]) {
    assert.throws(
      () => checkComments("a", [note("keep", { file })]),
      /outside a\//,
    );
  }
  assert.throws(
    () =>
      checkComments("a", [
        note("delete" as unknown as CommentFinding["verdict"]),
      ]),
    /no verdict/,
  );
});

Deno.test("record keeps the comment review of the same commit, and needs it", async () => {
  await inRepo(async ({ record, stored, change }) => {
    await assert.rejects(record([], null), /run comments for a/);
    await assert.rejects(
      record([], { commit: "other" }),
      /run comments for a at this commit/,
    );
    await record([], { findings: [note("remove")] });
    assert.deepEqual((await stored())?.comments, [note("remove")]);
    // A comment finding never stops the release.
    await change("two");
    await record([], { findings: [note("fix-code"), note("encode")] });
    assert.equal((await stored())?.comments?.length, 2);
  });
});

Deno.test("the comment reviewer's token is sensitive too", () => {
  const args = model.methods.comments.arguments;
  assert.equal(args.shape.claudeToken.meta()?.sensitive, true);
  assert.deepEqual(args.parse({ extension: "patch" }), { extension: "patch" });
});

Deno.test("commentsAndReview keeps only the comment review of the same prepare", () => {
  const args = model.methods.commentsAndReview.arguments;
  assert.equal(args.shape.claudeToken.meta()?.sensitive, true);
  const c = {
    extension: "a",
    name: "@dmc/a",
    from: null,
    to: "2026.12.31.1",
    commit: "c",
    since: "origin/main",
    base: "origin/main",
    sourceHash: "h",
    contentHash: "0".repeat(64),
    topics: [],
    warnings: [],
    earlier: [],
    swampVersion: "s",
    preparedAt: "t1",
  };
  const saved = {
    extension: "a",
    commit: "c",
    sourceHash: "h",
    model: "m",
    reviewedAt: "t2",
    findings: [],
    preparedAt: "t1",
  };
  assert.equal(commentsOfCandidate(saved, c), true);
  assert.equal(commentsOfCandidate(null, c), false);
  // A new run prepares again: its comments are reviewed again.
  assert.equal(commentsOfCandidate(saved, { ...c, preparedAt: "t3" }), false);
  assert.equal(commentsOfCandidate({ ...saved, commit: "d" }, c), false);
  assert.equal(commentsOfCandidate({ ...saved, sourceHash: "g" }, c), false);
  // Data from before this version has no time: it is never kept.
  const { preparedAt: _, ...old } = saved;
  assert.equal(commentsOfCandidate(old, c), false);
  const { preparedAt: __, ...oldCandidate } = c;
  assert.equal(commentsOfCandidate(old, oldCandidate), false);
});

Deno.test("auditComments needs no release, and its token is sensitive", () => {
  const args = model.methods.auditComments.arguments;
  assert.equal(args.shape.claudeToken.meta()?.sensitive, true);
  assert.deepEqual(args.parse({ extension: "patch" }), {
    extension: "patch",
    base: "origin/main",
  });
  assert.throws(() => args.parse({ extension: "../x" }));
  assert.ok(model.resources["comment-audit"]);
});

Deno.test("auditBatches: every line once, large files cut, at most `size` lines a batch", () => {
  const lines = (n: number, tag: string) =>
    Array.from({ length: n }, (_, i) => `${tag}${i + 1}`).join("\n") + "\n";
  const batches = auditBatches([
    { path: "a/big.ts", text: lines(7, "b") },
    { path: "a/x.ts", text: lines(2, "x") },
    { path: "a/y.ts", text: lines(1, "y") },
  ], 3);
  assert.deepEqual(
    batches.map((b) => b.map((p) => `${p.path}:${p.start}-${p.end}`)),
    [
      ["a/big.ts:1-3"],
      ["a/big.ts:4-6"],
      ["a/big.ts:7-7", "a/x.ts:1-2"],
      ["a/y.ts:1-1"],
    ],
  );
  const all = batches.flat().flatMap((p) => p.lines);
  assert.equal(all.length, 10);
  assert.equal(new Set(all).size, 10);
  assert.deepEqual(auditBatches([{ path: "a/e.ts", text: "" }], 3), []);
});

Deno.test("batchDiff: the hunk starts at the piece's first line", () => {
  const [[first], [second]] = auditBatches([
    { path: "a/x.ts", text: "one\ntwo\nthree\n" },
  ], 2);
  assert.equal(
    batchDiff([first]),
    "diff --git a/a/x.ts b/a/x.ts\n--- /dev/null\n+++ b/a/x.ts\n" +
      "@@ -0,0 +1,2 @@\n+one\n+two\n",
  );
  assert.match(batchDiff([second]), /@@ -0,0 \+3,1 @@\n\+three\n$/);
});
