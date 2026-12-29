import assert from "node:assert/strict";
import {
  type Finding,
  git,
  readReview,
  type Review,
  sourceHash,
  useRepo,
} from "../../scripts/release/lib.ts";
import { decide, model, reviewerEnv } from "./release_review.ts";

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
    record: (findings: Finding[]) => Promise<unknown>;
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
    let saved: Record<string, unknown> | null = null;
    // deno-lint-ignore no-explicit-any
    const context: any = {
      repoDir,
      logger: { info: () => {} },
      readResource: () => Promise.resolve(saved),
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
      record: async (findings) => {
        const record: Review = {
          schema: 1,
          extension: "a",
          version: "2026.12.02.1",
          sourceHash: await sourceHash("HEAD", "a"),
          contentHash: "0".repeat(64),
          commit: "c",
          model: "m",
          swampVersion: "s",
          reviewedAt: "now",
          dimensions: decide(["a"], { dimensions: [pass("a")], findings }),
          findings,
          warnings: [],
        };
        saved = { record };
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
