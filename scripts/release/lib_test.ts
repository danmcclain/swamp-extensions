import assert from "node:assert/strict";
import {
  changelogProblems,
  compareVersions,
  findReleases,
  git,
  isStopped,
  needsVersion,
  parseManifest,
  type Registry,
  releaseNotes,
  type Review,
  reviewProblems,
  run,
  sourceHash,
  warningKeys,
} from "./lib.ts";

Deno.test("parseManifest reads name and version, and refuses others", () => {
  assert.deepEqual(
    parseManifest(
      'manifestVersion: 1\nname: "@dmc/a"\nversion: "2026.12.01.2"',
    ),
    { name: "@dmc/a", version: "2026.12.01.2" },
  );
  assert.throws(() => parseManifest('name: "@dmc/a"'));
  assert.throws(() => parseManifest('name: "@dmc/a"\nversion: "1.2.3"'));
  assert.throws(() => parseManifest('name: "a;b"\nversion: "2026.12.01.2"'));
});

Deno.test("compareVersions compares numbers, not text", () => {
  assert.ok(compareVersions("2026.12.01.10", "2026.12.01.9") > 0);
  assert.ok(compareVersions("2026.11.30.1", "2026.12.01.1") < 0);
  assert.equal(compareVersions("2026.12.01.1", "2026.12.01.1"), 0);
});

Deno.test("needsVersion: code and manifest yes; tests, docs and locks no", () => {
  for (
    const p of ["manifest.yaml", "deno.json", "extensions/models/lib/x.ts"]
  ) assert.ok(needsVersion("a", `a/${p}`), p);
  for (
    const p of [
      "README.md",
      "CHANGELOG.md",
      "deno.lock",
      "extensions/models/x_test.ts",
      "extensions/models/testdata/f.sh",
    ]
  ) assert.ok(!needsVersion("a", `a/${p}`), p);
  assert.ok(!needsVersion("a", "ab/manifest.yaml"));
});

const LOG = "# Changelog\n\n## 2026.12.02.1 (2026-12-02)\n\n- new\n\n" +
  "## 2026.12.01.1 (2026-12-01)\n\n- old\n";

Deno.test("releaseNotes takes one entry", () => {
  assert.equal(releaseNotes(LOG, "2026.12.02.1"), "- new");
  assert.equal(releaseNotes(LOG, "2026.12.01.1"), "- old");
  assert.equal(releaseNotes(LOG, "2026.12.02"), null);
});

Deno.test("changelogProblems", () => {
  const v = "2026.12.02.1";
  assert.deepEqual(changelogProblems(LOG, v), []);
  assert.match(changelogProblems(null, v)[0], /missing/);
  assert.match(changelogProblems(LOG, "2026.12.03.1")[0], /no entry/);
  assert.match(changelogProblems(LOG, "2026.12.01.1")[0], /not the first/);
  assert.match(
    changelogProblems(`## Unreleased\n\n- x\n\n${LOG}`, v)[0],
    /Unreleased/,
  );
  assert.match(
    changelogProblems(LOG.replace(" (2026-12-02)", ""), v)[0],
    /heading/,
  );
  assert.match(changelogProblems(LOG.replace("- new", ""), v)[0], /no notes/);
  assert.match(
    changelogProblems(LOG.replace("new", "n".repeat(5000)), v)[0],
    /5000/,
  );
});

const REVIEW: Review = {
  schema: 1,
  extension: "a",
  version: "2026.12.02.1",
  sourceHash: "h",
  contentHash: "0".repeat(64),
  commit: "c",
  model: "m",
  swampVersion: "s",
  reviewedAt: "2026-12-02T00:00:00Z",
  dimensions: [{ id: "x", verdict: "pass" }, { id: "y", verdict: "na" }],
  findings: [],
  warnings: [],
};

Deno.test("reviewProblems accepts only a full pass of the same code", () => {
  const want = { extension: "a", version: "2026.12.02.1", sourceHash: "h" };
  assert.deepEqual(reviewProblems(REVIEW, want), []);
  const bad: Array<[Partial<Record<keyof Review, unknown>>, RegExp]> = [
    [{ sourceHash: "other" }, /sourceHash/],
    [{ version: "2026.12.01.1" }, /version/],
    [{ schema: 2 }, /format/],
    [{ dimensions: [] }, /no topics/],
    [{ dimensions: [{ id: "x", verdict: "issue" }] }, /open issue: x/],
    [{ dimensions: [{ id: "x", verdict: "pending" }] }, /no verdict: x/],
    [{ findings: undefined }, /findings/],
    [{ findings: [{ severity: "high" }] }, /critical or high/],
    [{ contentHash: undefined }, /package hash/],
    [{ warnings: undefined }, /warnings/],
  ];
  for (const [change, text] of bad) {
    const problems = reviewProblems({ ...REVIEW, ...change } as Review, want);
    assert.match(problems.join("; "), text);
  }
});

Deno.test("accepted: lets a stopped review through, and nothing else", () => {
  const stopped = {
    ...REVIEW,
    dimensions: [{ id: "x", verdict: "issue" }],
    findings: [{ severity: "critical" }],
  } as unknown as Review;
  assert.ok(isStopped(stopped));
  const accepted = { reason: "cannot happen here", by: "dmc", at: "now" };
  assert.ok(!isStopped({ ...stopped, accepted }));
  assert.ok(isStopped({ ...stopped, accepted: { ...accepted, reason: " " } }));
  assert.ok(isStopped({ ...stopped, accepted: { ...accepted, by: "" } }));
  const want = { extension: "a", version: REVIEW.version, sourceHash: "new" };
  assert.match(
    reviewProblems({ ...stopped, accepted }, want).join(),
    /sourceHash/,
  );
});

Deno.test("warningKeys: same on every machine, without the review rules", () => {
  const dry = {
    warnings: {
      safety: [{ ruleId: "r", file: "/t/one/a/x.ts" }],
      review: [{ ruleId: "adversarial-review-report", file: "/t/one/a/r" }],
      dependencyTrust: [{ cause: "not-audited", package: "npm:x@1" }],
    },
  };
  assert.deepEqual(warningKeys(dry, "/t/one/a"), [
    "not-audited npm:x@1",
    "r x.ts",
  ]);
  assert.deepEqual(warningKeys({}, "/t"), []);
});

/** Runs `test` in a new git repository with one released extension `a`. */
async function inRepo(
  test: (commit: (files: Record<string, string>) => Promise<string>) => //
  Promise<void>,
) {
  const cwd = Deno.cwd();
  const dir = await Deno.makeTempDir();
  try {
    Deno.chdir(dir);
    await run("git", ["init", "-q", "-b", "main"]);
    const commit = async (files: Record<string, string>) => {
      for (const [path, text] of Object.entries(files)) {
        await Deno.mkdir(path.replace(/[^/]+$/, "") || ".", {
          recursive: true,
        });
        await Deno.writeTextFile(path, text);
      }
      await git("add", "-A");
      await git(
        "-c",
        "user.name=t",
        "-c",
        "user.email=t@example.com",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-q",
        "--allow-empty",
        "-m",
        "t",
      );
      return (await git("rev-parse", "HEAD")).trim();
    };
    await test(commit);
  } finally {
    Deno.chdir(cwd);
    await Deno.remove(dir, { recursive: true });
  }
}

const manifest = (v: string) => `name: "@dmc/a"\nversion: "${v}"\n`;
const FIRST = {
  "a/manifest.yaml": manifest("2026.12.01.1"),
  "a/CHANGELOG.md": "## 2026.12.01.1 (2026-12-01)\n\n- old\n",
  "a/README.md": "a",
  "a/extensions/models/a.ts": "1",
};
const SECOND = {
  "a/manifest.yaml": manifest("2026.12.02.1"),
  "a/CHANGELOG.md": LOG,
  "a/extensions/models/a.ts": "2",
};
const published = (...versions: string[]): Registry => ({
  isPublished: (m) => Promise.resolve(versions.includes(m.version)),
  latestPublished: () => Promise.resolve(versions.at(-1) ?? null),
});
const OLD = published("2026.12.01.1");

Deno.test("findReleases: a release with nothing wrong", () =>
  inRepo(async (commit) => {
    const base = await commit(FIRST);
    const head = await commit(SECOND);
    const { releases, unversioned } = await findReleases(base, head, OLD);
    assert.deepEqual(unversioned, []);
    assert.equal(releases.length, 1);
    assert.deepEqual(releases[0].problems, []);
    assert.equal(releases[0].from, "2026.12.01.1");
    assert.equal(releases[0].to, "2026.12.02.1");
    assert.equal(releases[0].notes, "- new");
  }));

Deno.test("findReleases: code with no new version is refused, docs are not", () =>
  inRepo(async (commit) => {
    const base = await commit(FIRST);
    const docs = await commit({ "a/README.md": "b" });
    assert.deepEqual(await findReleases(base, docs, OLD), {
      releases: [],
      unversioned: [],
    });
    const code = await commit({ "a/extensions/models/a.ts": "2" });
    assert.deepEqual(await findReleases(base, code, OLD), {
      releases: [],
      unversioned: ["a"],
    });
  }));

Deno.test("findReleases: published version, tag, lower version", () =>
  inRepo(async (commit) => {
    const base = await commit(FIRST);
    const head = await commit(SECOND);
    const problems = async (reg: Registry, from = base, to = head) =>
      (await findReleases(from, to, reg)).releases[0].problems.join("; ");
    assert.match(await problems(published("2026.12.02.1")), /registry already/);
    assert.match(
      await problems(published("2026.12.04.1")),
      /not higher than the published 2026.12.04.1/,
    );
    assert.match(await problems(OLD, head, base), /not higher than 2026.12.02/);
    await git("update-ref", "refs/tags/a/2026.12.02.1", head);
    assert.match(await problems(OLD), /tag a\/2026.12.02.1 exists/);
  }));

Deno.test("findReleases: a new extension is a release", () =>
  inRepo(async (commit) => {
    const base = await commit({ "README.md": "x" });
    const head = await commit(FIRST);
    const { releases } = await findReleases(base, head, published());
    assert.equal(releases[0].from, null);
    assert.deepEqual(releases[0].problems, []);
  }));

Deno.test("sourceHash: changes with a file, not with the changelog", () =>
  inRepo(async (commit) => {
    const one = await sourceHash(await commit(FIRST), "a");
    assert.equal(
      await sourceHash(await commit({ "a/CHANGELOG.md": "x", b: "x" }), "a"),
      one,
    );
    assert.notEqual(
      await sourceHash(await commit({ "a/README.md": "x" }), "a"),
      one,
    );
    await assert.rejects(sourceHash("HEAD", "none"));
  }));

Deno.test("run: unsetEnv drops a variable and keeps the rest", async () => {
  Deno.env.set("RUN_TEST_DROP", "x");
  Deno.env.set("RUN_TEST_KEEP", "k");
  try {
    const out = await run("sh", [
      "-c",
      'echo "${RUN_TEST_DROP-none} $RUN_TEST_KEEP $RUN_TEST_ADD"',
    ], { env: { RUN_TEST_ADD: "a" }, unsetEnv: ["RUN_TEST_DROP"] });
    assert.equal(out.stdout.trim(), "none k a");
    const plain = await run("sh", ["-c", 'echo "$RUN_TEST_DROP"']);
    assert.equal(plain.stdout.trim(), "x");
  } finally {
    Deno.env.delete("RUN_TEST_DROP");
    Deno.env.delete("RUN_TEST_KEEP");
  }
});
