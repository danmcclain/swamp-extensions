/**
 * `@dmc/release-review`: reviews one extension of this repository before its
 * release. Only for this repository; it is not published. The workflow
 * `review-release` runs three steps in order:
 *
 * - `prepare` checks the release rules and does swamp's dry run.
 * - `commentsAndReview` runs `comments`, then `review`, in one step, so the
 *   workflow reads the reviewer's token once:
 *   - `comments` asks a separate claude process about each comment that the
 *     change adds or changes. It only reports, and never stops a release.
 *   - `review` starts a separate claude process and saves its verdicts.
 * - `record` adds the review to the local `reviews` branch, passed or not, and
 *   fails when it did not pass.
 *
 * A stopped review stays stopped until the code changes: a new run of the same
 * code is refused, and the next review gets its findings to check. Only
 * `accept`, run by hand with a reason, releases it all the same.
 *
 * The reviewer reads a clean worktree of the commit. It has no shell, no web
 * and no write access. The code here, not the reviewer, decides: a critical or
 * high finding, a missing topic or no answer fails. Nothing is pushed.
 *
 * It runs on the laptop, with your own logins. claude's login is a token in
 * the environment, which `@swamp/agent-runner` does not pass on (2026.12.28.1):
 * that is why `review` starts claude itself. The workflow reads that token from
 * the 1Password vault `infra` and gives it to the claude process only, so the
 * review does not depend on the shell that starts it.
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  type CommentFinding,
  compareVersions,
  type Dimension,
  type DryRun,
  type Finding,
  findReleases,
  git,
  isStopped,
  latestPublished,
  readReview,
  refExists,
  type Review,
  reviewProblems,
  reviewWarnings,
  root,
  run,
  show,
  sourceHash,
  useRepo,
  warningKeys,
} from "../../scripts/release/lib.ts";

const MODEL = "claude-opus-5-6";
const TIMEOUT_MS = 30 * 60_000;
/** swamp's review guide, from the swamp skill on this machine. */
const GUIDE =
  ".claude/skills/swamp/references/extension/references/adversarial-review.md";
const PROMPT = "scripts/release/review-prompt.md";
const COMMENT_PROMPT = "scripts/release/comment-prompt.md";

const FindingSchema = z.object({
  severity: z.enum(["critical", "high", "medium"]),
  dimension: z.string(),
  file: z.string(),
  line: z.number().optional(),
  summary: z.string(),
  scenario: z.string(),
});

const COMMENT_VERDICTS = ["remove", "fix-code", "encode", "keep"] as const;

const CommentFindingSchema = z.object({
  verdict: z.enum(COMMENT_VERDICTS),
  file: z.string(),
  line: z.number(),
  comment: z.string(),
  reason: z.string(),
  fix: z.string().optional(),
});

const CommentsSchema = z.object({
  extension: z.string(),
  commit: z.string(),
  sourceHash: z.string(),
  model: z.string(),
  reviewedAt: z.string(),
  findings: z.array(CommentFindingSchema),
  durationMs: z.number().optional(),
  costUsd: z.number().optional().describe("claude's own estimate"),
  turns: z.number().optional(),
  preparedAt: z.string().optional().describe(
    "The candidate it reviewed; a resume of the same run keeps it",
  ),
});
type Comments = z.infer<typeof CommentsSchema>;

const CandidateSchema = z.object({
  extension: z.string(),
  name: z.string(),
  from: z.string().nullable().describe("The newest published version"),
  to: z.string(),
  commit: z.string(),
  since: z.string().describe("The review looks at the changes since this"),
  base: z.string().describe("The branch that the review prompt comes from"),
  sourceHash: z.string(),
  contentHash: z.string().describe("swamp's hash of the package"),
  topics: z.array(z.string()),
  warnings: z.array(z.string()),
  earlier: z.array(FindingSchema).describe(
    "Open findings of stopped reviews of this release, before this code",
  ),
  swampVersion: z.string(),
  preparedAt: z.string().optional(),
});
type Candidate = z.infer<typeof CandidateSchema>;

const RecordSchema = z.object({
  schema: z.literal(1),
  extension: z.string(),
  version: z.string(),
  sourceHash: z.string(),
  contentHash: z.string(),
  commit: z.string(),
  model: z.string(),
  swampVersion: z.string(),
  reviewedAt: z.string(),
  dimensions: z.array(z.object({
    id: z.string(),
    verdict: z.enum(["pass", "issue", "na"]),
    note: z.string().optional(),
  })),
  findings: z.array(FindingSchema),
  warnings: z.array(z.string()),
  accepted: z.object({ reason: z.string(), by: z.string(), at: z.string() })
    .optional(),
  comments: z.array(CommentFindingSchema).optional(),
});

const ReviewSchema = z.object({
  passed: z.boolean(),
  problems: z.array(z.string()).describe("Why it did not pass"),
  record: RecordSchema.describe("What goes to the reviews branch"),
  durationMs: z.number().optional(),
  costUsd: z.number().optional().describe("claude's own estimate"),
  turns: z.number().optional(),
});

const RecordedSchema = z.object({
  extension: z.string(),
  version: z.string(),
  path: z.string(),
  commit: z.string().describe("The commit on the reviews branch"),
});

/** What claude must answer. */
const ANSWER = {
  type: "object",
  additionalProperties: false,
  required: ["dimensions", "findings"],
  properties: {
    dimensions: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["id", "verdict", "note"],
        properties: {
          id: { type: "string" },
          verdict: { enum: ["pass", "issue", "na"] },
          note: { type: "string" },
        },
      },
    },
    findings: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["severity", "dimension", "file", "summary", "scenario"],
        properties: {
          severity: { enum: ["critical", "high", "medium"] },
          dimension: { type: "string" },
          file: { type: "string" },
          line: { type: "integer" },
          summary: { type: "string" },
          scenario: { type: "string" },
        },
      },
    },
  },
};

/** What the comment reviewer must answer. */
const COMMENT_ANSWER = {
  type: "object",
  additionalProperties: false,
  required: ["findings"],
  properties: {
    findings: {
      type: "array",
      items: {
        type: "object",
        additionalProperties: false,
        required: ["verdict", "file", "line", "comment", "reason", "fix"],
        properties: {
          verdict: { enum: [...COMMENT_VERDICTS] },
          file: { type: "string" },
          line: { type: "integer" },
          comment: { type: "string" },
          reason: { type: "string" },
          fix: { type: "string" },
        },
      },
    },
  },
};

/** The comment findings as the record keeps them. Every finding needs a reason,
 *  and every verdict but `keep` a fix; a file outside the extension is refused. */
export function checkComments(
  extension: string,
  findings: CommentFinding[],
): CommentFinding[] {
  return findings.map((f) => {
    const where = `${f.file}:${f.line}`;
    if (!COMMENT_VERDICTS.includes(f.verdict)) {
      throw new Error(`a comment finding has no verdict: ${where}`);
    }
    const file = f.file.replace(/^\.\//, "");
    if (!file.startsWith(`${extension}/`) || file.split("/").includes("..")) {
      throw new Error(`a comment finding is outside ${extension}/: ${where}`);
    }
    if (!f.reason.trim()) {
      throw new Error(`a comment finding gives no reason: ${where}`);
    }
    const fix = f.fix?.trim() ?? "";
    if (f.verdict !== "keep" && !fix) {
      throw new Error(`a ${f.verdict} finding gives no fix: ${where}`);
    }
    const { fix: _, ...rest } = f;
    return {
      ...rest,
      file,
      comment: f.comment.slice(0, 200),
      ...(f.verdict === "keep" ? {} : { fix }),
    };
  });
}

/** Every topic of the form, once. The findings decide, not the reviewer's
 *  verdict: critical and high are an issue, medium is not. */
export function decide(
  topics: string[],
  answer: { dimensions: Dimension[]; findings: Finding[] },
): Dimension[] {
  const ids = answer.dimensions.map((d) => d.id);
  const missing = topics.filter((t) => !ids.includes(t));
  if (missing.length) throw new Error(`no verdict for ${missing.join(", ")}`);
  if (new Set(ids).size !== ids.length) throw new Error("a topic came twice");
  const unknown = answer.findings.filter((f) => !topics.includes(f.dimension));
  if (unknown.length) {
    throw new Error(`a finding names no topic: ${unknown[0].dimension}`);
  }
  return topics.map((id) => {
    const d = answer.dimensions.find((x) => x.id === id)!;
    const mine = answer.findings.filter((f) => f.dimension === id);
    if (mine.some((f) => f.severity !== "medium")) {
      return { ...d, verdict: "issue" };
    }
    if (d.verdict !== "issue") return d;
    if (mine.length === 0) throw new Error(`${id} is an issue with no finding`);
    return {
      ...d,
      verdict: "pass",
      note: `Medium finding, does not stop the release. ${d.note ?? ""}`.trim(),
    };
  });
}

async function dryRun(dir: string, reports: string): Promise<DryRun> {
  const out = await run("swamp", [
    "extension",
    "push",
    "manifest.yaml",
    "--dry-run",
    "--json",
  ], {
    cwd: dir,
    env: { SWAMP_EXTENSION_REVIEW_DIR: reports },
    // The extension's own .swamp.yaml has no datastore. One from the shell
    // (the root's shared store) makes swamp install it first and print those
    // events too, so the output is no longer one JSON document.
    unsetEnv: ["SWAMP_DATASTORE"],
  });
  if (out.code !== 0) {
    throw new Error(`the dry run failed:\n${out.stderr || out.stdout}`);
  }
  return JSON.parse(out.stdout);
}

/** Runs `use` in a clean worktree of a commit, and removes it afterwards. */
async function withTree<T>(
  commit: string,
  use: (tree: string, temp: string) => Promise<T>,
): Promise<T> {
  const temp = await Deno.realPath(await Deno.makeTempDir());
  const tree = `${temp}/tree`;
  try {
    await git("worktree", "add", "-q", "--detach", tree, commit);
    return await use(tree, temp);
  } finally {
    await run("git", ["worktree", "remove", "--force", tree], { cwd: root() });
    await Deno.remove(temp, { recursive: true }).catch(() => {});
  }
}

/** The environment for the reviewer: its login token, when the workflow gives one.
 *  Only this process gets it; without one, claude uses the login of the shell. */
export function reviewerEnv(
  token: string | undefined,
): Record<string, string> | undefined {
  return token ? { CLAUDE_CODE_OAUTH_TOKEN: token } : undefined;
}

async function ask<T>(
  cwd: string,
  prompt: string,
  signal: AbortSignal,
  token: string | undefined,
  schema: Record<string, unknown>,
) {
  const out = await run("claude", [
    "-p",
    "--model",
    MODEL,
    "--restricted",
    "--strict-mcp-config",
    "--tools",
    "Read,Glob,Grep",
    "--allowedTools",
    "Read,Glob,Grep",
    "--no-session-persistence",
    "--output-format",
    "json",
    "--json-schema",
    JSON.stringify(schema),
  ], {
    cwd,
    env: reviewerEnv(token),
    stdin: prompt,
    signal: AbortSignal.any([signal, AbortSignal.timeout(TIMEOUT_MS)]),
  });
  // deno-lint-ignore no-explicit-any
  let result: any = null;
  try {
    result = JSON.parse(out.stdout);
  } catch { /* reported below */ }
  if (out.code !== 0 || result?.is_error || !result?.structured_output) {
    const why = result?.result || out.stderr || out.stdout;
    throw new Error(
      `claude gave no review (exit ${out.code}): ${why.slice(0, 2000)}`,
    );
  }
  return {
    answer: result.structured_output as T,
    durationMs: result.duration_ms as number | undefined,
    costUsd: result.total_cost_usd as number | undefined,
    turns: result.num_turns as number | undefined,
  };
}

const LOCAL = "refs/heads/reviews";
const REMOTE = "refs/remotes/origin/reviews";

/** The newest reviews branch, local or fetched; null when there is none. */
async function reviewsTip(): Promise<string | null> {
  const [local, remote] = [await refExists(LOCAL), await refExists(REMOTE)];
  if (!local || !remote) return local ? LOCAL : remote ? REMOTE : null;
  const contains = async (a: string, b: string) =>
    (await run("git", ["merge-base", "--is-ancestor", b, a], { cwd: root() }))
      .code === 0;
  if (await contains(LOCAL, REMOTE)) return LOCAL;
  if (await contains(REMOTE, LOCAL)) return REMOTE;
  throw new Error(
    "reviews and origin/reviews both have new records: bring them together first",
  );
}

/** The record of exactly this code, or null. */
async function storedReview(extension: string, hash: string) {
  const tip = await reviewsTip();
  return tip === null ? null : await readReview(extension, hash, tip);
}

/** Open critical and high findings of stopped reviews of unpublished code. */
async function openFindings(
  extension: string,
  published: string | null,
): Promise<Finding[]> {
  const tip = await reviewsTip();
  if (tip === null) return [];
  const paths = await git(
    "ls-tree",
    "-r",
    "--full-tree",
    "--name-only",
    tip,
    "--",
    `${extension}/`,
  );
  const out: Finding[] = [];
  for (const path of paths.split("\n").filter(Boolean)) {
    const hash = path.slice(extension.length + 1, -".json".length);
    const old = await readReview(extension, hash, tip);
    if (!old || !isStopped(old)) continue;
    if (published && compareVersions(old.version, published) <= 0) continue;
    out.push(...old.findings.filter((f) => f.severity !== "medium"));
  }
  return out;
}

/** Why a stopped review stops, and what can be done. */
function stoppedText(review: Review): string {
  const open = review.findings.filter((f) => f.severity !== "medium")
    .map((f) => `[${f.severity}] ${f.file}:${f.line ?? "?"} ${f.summary}`);
  return `the review of ${review.extension} ${review.version} from ` +
    `${review.reviewedAt} stopped this code: ${open.join(" ")} ` +
    "Change the code, or accept it with a reason (method accept).";
}

/** Adds the record to the local reviews branch, without a checkout. */
async function addRecord(review: Review, note = "") {
  const parent = await reviewsTip();
  const before = await refExists(LOCAL)
    ? (await git("rev-parse", LOCAL)).trim()
    : "0".repeat(40);
  const index = await Deno.makeTempFile();
  await Deno.remove(index);
  const env = { GIT_INDEX_FILE: index };
  const step = async (args: string[], stdin?: string) => {
    const out = await run("git", args, { env, stdin, cwd: root() });
    if (out.code !== 0) throw new Error(`git ${args[0]}: ${out.stderr}`);
    return out.stdout.trim();
  };
  try {
    const old = parent ? await step(["rev-parse", parent]) : null;
    if (old) await step(["read-tree", old]);
    const blob = await step(
      ["hash-object", "-w", "--stdin"],
      JSON.stringify(review, null, 2) + "\n",
    );
    const path = `${review.extension}/${review.sourceHash}.json`;
    await step([
      "update-index",
      "--add",
      "--cacheinfo",
      `100644,${blob},${path}`,
    ]);
    const tree = await step(["write-tree"]);
    const sign =
      (await run("git", ["config", "--type=bool", "commit.gpgsign"], {
          cwd: root(),
        })).stdout
          .trim() === "true"
        ? ["-S"]
        : [];
    const commit = await step([
      "commit-tree",
      ...sign,
      ...(old ? ["-p", old] : []),
      "-m",
      `review(${review.extension}): ${review.version}${note}`,
      tree,
    ]);
    // Fails when another review moved the branch; then run record again.
    await step(["update-ref", LOCAL, commit, before]);
    return { path, commit };
  } finally {
    await Deno.remove(index).catch(() => {});
  }
}

/** The part of swamp's method context this type uses. */
interface Ctx {
  repoDir: string;
  signal: AbortSignal;
  logger: { info: (message: string, values?: Record<string, unknown>) => void };
  writeResource: (
    spec: string,
    name: string,
    data: Record<string, unknown>,
  ) => Promise<{ name: string }>;
  readResource: (name: string) => Promise<Record<string, unknown> | null>;
}

async function prepare(
  { extension, base: main }: { extension: string; base: string },
  context: Ctx,
) {
  useRepo(context.repoDir);
  const commit = (await git("rev-parse", "HEAD")).trim();
  const base = (await git("merge-base", main, commit)).trim();
  if (await git("status", "--porcelain", "--", `:/${extension}/`)) {
    throw new Error(`commit your changes in ${extension}/ first`);
  }
  const { releases, unversioned } = await findReleases(base, commit);
  if (unversioned.includes(extension)) {
    throw new Error(`${extension} has new code and no new version`);
  }
  const release = releases.find((r) => r.extension === extension);
  if (!release) {
    throw new Error(`${extension} has no new version since ${main}`);
  }
  if (release.problems.length) throw new Error(release.problems.join("; "));
  const stored = await storedReview(extension, release.sourceHash);
  if (stored && isStopped(stored)) throw new Error(stoppedText(stored));
  if (stored?.accepted) {
    throw new Error(
      "this code is reviewed and accepted. Next: git push origin reviews",
    );
  }

  // Since the last published version, when its tag is in this history: main
  // can hold code that was never published, and so never reviewed here.
  const latest = await latestPublished(release.name);
  const tag = `refs/tags/${extension}/${latest}`;
  const tagged = latest !== null && await refExists(tag) &&
    (await run("git", ["merge-base", "--is-ancestor", tag, base], {
        cwd: root(),
      })).code === 0;

  const candidate = await withTree(commit, async (tree, temp) => {
    const dir = `${tree}/${extension}`;
    const dry = await dryRun(dir, `${temp}/reports`);
    const form = reviewWarnings(dry).find((w) => w.skeleton)?.skeleton;
    if (!form || !dry.contentHash) {
      throw new Error("the dry run gave no review form");
    }
    return {
      extension,
      name: release.name,
      from: latest,
      to: release.to,
      commit,
      since: tagged ? tag : base,
      base: main,
      sourceHash: release.sourceHash,
      contentHash: dry.contentHash,
      topics: form.dimensions.map((d) => d.id),
      warnings: warningKeys(dry, dir),
      earlier: await openFindings(extension, latest),
      swampVersion: (await run("swamp", ["--version"])).stdout.trim(),
      preparedAt: new Date().toISOString(),
    } satisfies Candidate;
  });
  context.logger.info("{name} {to}: {count} topics, changes since {since}", {
    name: candidate.name,
    to: candidate.to,
    count: candidate.topics.length,
    since: candidate.since,
  });
  return {
    dataHandles: [
      await context.writeResource("candidate", "candidate", candidate),
    ],
  };
}

/** git's empty tree: a diff from it shows every line of the folder as added. */
const EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/** The change in one extension's folder, as a file for the reviewer. */
async function writeDiff(
  extension: string,
  since: string,
  commit: string,
  path: string,
) {
  const diff = await git(
    "diff",
    "--text",
    "--no-textconv",
    "--no-ext-diff",
    since,
    commit,
    "--",
    `:/${extension}/`,
  );
  await Deno.writeTextFile(path, diff);
}

/** Asks the comment reviewer about the comments in `since..commit`, and logs
 *  what to change. */
async function askComments(
  w: {
    extension: string;
    commit: string;
    since: string;
    base: string;
    what: string;
    /** The diff to review, instead of `since..commit`. */
    diff?: string;
  },
  claudeToken: string | undefined,
  context: Ctx,
) {
  // From main, as the review prompt is: a branch cannot change how it is judged.
  const prompt = await show(w.base, COMMENT_PROMPT) ??
    await show(w.commit, COMMENT_PROMPT);
  if (!prompt) throw new Error(`${COMMENT_PROMPT} is missing`);
  const { answer, ...usage } = await withTree(w.commit, async (tree) => {
    if (w.diff === undefined) {
      await writeDiff(w.extension, w.since, w.commit, `${tree}/COMMENTS.diff`);
    } else {
      await Deno.writeTextFile(`${tree}/COMMENTS.diff`, w.diff);
    }
    return await ask<{ findings: CommentFinding[] }>(
      tree,
      `${prompt}\n\nExtension: ${w.extension}/, ${w.what}\n` +
        `Diff file: COMMENTS.diff\n`,
      context.signal,
      claudeToken,
      COMMENT_ANSWER,
    );
  });
  const findings = checkComments(w.extension, answer.findings);
  for (const f of findings.filter((f) => f.verdict !== "keep")) {
    context.logger.info("[{verdict}] {where} {reason} Fix: {fix}", {
      verdict: f.verdict,
      where: `${f.file}:${f.line}`,
      reason: f.reason,
      fix: f.fix,
    });
  }
  context.logger.info("{count} comment(s), {keep} kept", {
    count: findings.length,
    keep: findings.filter((f) => f.verdict === "keep").length,
  });
  return {
    extension: w.extension,
    commit: w.commit,
    model: MODEL,
    reviewedAt: new Date().toISOString(),
    findings,
    ...usage,
  };
}

async function prepared(extension: string, context: Ctx): Promise<Candidate> {
  const c = await context.readResource("candidate") as Candidate | null;
  if (c?.extension !== extension) {
    throw new Error(`run prepare for ${extension} first`);
  }
  return c;
}

/** True when `saved` is the comment review of this very candidate: a resume of
 *  the run that prepared it. A new run prepares again and so reviews again. */
export function commentsOfCandidate(
  saved: Comments | null,
  c: Candidate,
): boolean {
  return c.preparedAt !== undefined && saved?.preparedAt === c.preparedAt &&
    saved.commit === c.commit && saved.sourceHash === c.sourceHash;
}

async function comments(
  { extension, claudeToken }: { extension: string; claudeToken?: string },
  context: Ctx,
) {
  useRepo(context.repoDir);
  const c = await prepared(extension, context);
  return { dataHandles: [await reviewComments(c, claudeToken, context)] };
}

async function reviewComments(
  c: Candidate,
  claudeToken: string | undefined,
  context: Ctx,
) {
  const extension = c.extension;
  const result = await askComments(
    {
      extension,
      commit: c.commit,
      since: c.since,
      base: c.base,
      what: `${c.name}, version ${c.from ?? "none"} -> ${c.to}`,
    },
    claudeToken,
    context,
  );
  return await context.writeResource(
    "comments",
    "comments",
    {
      ...result,
      sourceHash: c.sourceHash,
      preparedAt: c.preparedAt,
    } satisfies Comments,
  );
}

/** The comment review, then the release review, in one step: the workflow
 *  reads the reviewer's token once. Each review is its own claude process. */
async function commentsAndReview(
  { extension, claudeToken }: { extension: string; claudeToken?: string },
  context: Ctx,
) {
  useRepo(context.repoDir);
  const c = await prepared(extension, context);
  const saved = await context.readResource("comments") as Comments | null;
  const handles = [];
  if (commentsOfCandidate(saved, c)) {
    context.logger.info("The comment review of this run is done already");
  } else {
    handles.push(await reviewComments(c, claudeToken, context));
  }
  handles.push(await reviewRelease(c, claudeToken, context));
  return { dataHandles: handles };
}

/** Every comment in the extension's folder at HEAD, not only the changed ones.
 *  Its own data: a release record never uses it. */
async function auditComments(
  { extension, base, claudeToken }: {
    extension: string;
    base: string;
    claudeToken?: string;
  },
  context: Ctx,
) {
  useRepo(context.repoDir);
  const commit = (await git("rev-parse", "HEAD")).trim();
  const paths = (await git(
    "ls-tree",
    "-r",
    "--name-only",
    commit,
    "--",
    `${extension}/`,
  )).split("\n").filter((p) => p && !NOT_CODE.test(p));
  if (paths.length === 0) {
    throw new Error(`${extension}/ has no code in ${commit.slice(0, 12)}`);
  }
  const files = [];
  for (const path of paths) {
    files.push({ path, text: await show(commit, path) ?? "" });
  }
  // One reviewer run cannot read a large extension to the end, and does not
  // say so when it stops early: give it a part of the code at a time.
  const batches = auditBatches(files, AUDIT_BATCH_LINES);
  const findings: CommentFinding[] = [];
  const usage = { durationMs: 0, costUsd: 0, turns: 0 };
  for (const [i, batch] of batches.entries()) {
    context.logger.info("Part {n} of {all}: {files}", {
      n: i + 1,
      all: batches.length,
      files: batch.map((p) => `${p.path}:${p.start}-${p.end}`).join(" "),
    });
    const part = await askComments(
      {
        extension,
        commit,
        since: EMPTY_TREE,
        base,
        what: "all of its code: every comment counts as added. This diff " +
          "holds one part of the code; the line numbers are those of the files",
        diff: batchDiff(batch),
      },
      claudeToken,
      context,
    );
    findings.push(...part.findings);
    usage.durationMs += part.durationMs ?? 0;
    usage.costUsd += part.costUsd ?? 0;
    usage.turns += part.turns ?? 0;
  }
  return {
    dataHandles: [
      await context.writeResource("comment-audit", "comment-audit", {
        extension,
        commit,
        model: MODEL,
        reviewedAt: new Date().toISOString(),
        findings,
        ...usage,
      }),
    ],
  };
}

/** Files that hold no code comments to review. */
const NOT_CODE = /(\.md|\.json|\.lock|\.ya?ml|LICENSE[^/]*)$/i;
const AUDIT_BATCH_LINES = 3000;

/** A range of lines of one file, counted from 1. */
interface Piece {
  path: string;
  start: number;
  end: number;
  lines: string[];
}

/** The files cut into pieces of at most `size` lines, packed in order into
 *  batches of at most `size` lines. */
export function auditBatches(
  files: { path: string; text: string }[],
  size: number,
): Piece[][] {
  const batches: Piece[][] = [];
  let batch: Piece[] = [];
  let used = 0;
  for (const { path, text } of files) {
    const all = text.split("\n");
    if (all.at(-1) === "") all.pop();
    for (let from = 0; from < all.length; from += size) {
      const lines = all.slice(from, from + size);
      if (used + lines.length > size && batch.length) {
        batches.push(batch);
        batch = [];
        used = 0;
      }
      batch.push({ path, start: from + 1, end: from + lines.length, lines });
      used += lines.length;
    }
  }
  if (batch.length) batches.push(batch);
  return batches;
}

/** A diff that adds the pieces, so each line keeps its number in the file. */
export function batchDiff(batch: Piece[]): string {
  return batch.map((p) =>
    [
      `diff --git a/${p.path} b/${p.path}`,
      "--- /dev/null",
      `+++ b/${p.path}`,
      `@@ -0,0 +${p.start},${p.lines.length} @@`,
      ...p.lines.map((l) => `+${l}`),
    ].join("\n")
  ).join("\n") + "\n";
}

async function review(
  { extension, claudeToken }: { extension: string; claudeToken?: string },
  context: Ctx,
) {
  useRepo(context.repoDir);
  const c = await prepared(extension, context);
  return { dataHandles: [await reviewRelease(c, claudeToken, context)] };
}

async function reviewRelease(
  c: Candidate,
  claudeToken: string | undefined,
  context: Ctx,
) {
  const extension = c.extension;
  // The prompt comes from main: a branch cannot change how it is judged. Only
  // before the first merge of this file is it not there yet.
  const prompt = await show(c.base, PROMPT) ?? await show(c.commit, PROMPT);
  if (!prompt) throw new Error(`${PROMPT} is missing`);
  const guide = await Deno.readTextFile(`${Deno.env.get("HOME")}/${GUIDE}`)
    .catch(() => {
      throw new Error(`the swamp skill is missing: ~/${GUIDE}`);
    });

  const { answer, ...usage } = await withTree(c.commit, async (tree) => {
    await writeDiff(extension, c.since, c.commit, `${tree}/REVIEW.diff`);
    return await ask<{ dimensions: Dimension[]; findings: Finding[] }>(
      tree,
      `${prompt}\n\nExtension: ${extension}/ (${c.name}), version ` +
        `${c.from ?? "none"} -> ${c.to}\nDiff file: REVIEW.diff\n` +
        `Topics: ${c.topics.join(", ")}\n\n<earlier-findings>\n` +
        `${
          JSON.stringify(c.earlier, null, 2)
        }\n</earlier-findings>\n\n<guide>\n${guide}\n</guide>\n`,
      context.signal,
      claudeToken,
      ANSWER,
    );
  });
  const record: Review = {
    schema: 1,
    extension,
    version: c.to,
    sourceHash: c.sourceHash,
    contentHash: c.contentHash,
    commit: c.commit,
    model: MODEL,
    swampVersion: c.swampVersion,
    reviewedAt: new Date().toISOString(),
    dimensions: decide(c.topics, answer),
    findings: answer.findings,
    warnings: c.warnings,
  };
  const problems = reviewProblems(record, record);
  for (const f of record.findings) {
    context.logger.info("[{severity}] {where} {summary} {scenario}", {
      severity: f.severity,
      where: `${f.file}:${f.line ?? "?"}`,
      summary: f.summary,
      scenario: f.scenario,
    });
  }
  return await context.writeResource("review", "review", {
    passed: problems.length === 0,
    problems,
    record,
    ...usage,
  });
}

async function record({ extension }: { extension: string }, context: Ctx) {
  useRepo(context.repoDir);
  const saved = await context.readResource("review") as
    | z.infer<typeof ReviewSchema>
    | null;
  if (saved?.record.extension !== extension) {
    throw new Error(`run review for ${extension} first`);
  }
  // A stopped review of this code stays, whatever this one says.
  const { sourceHash: hash, version } = saved.record;
  const stored = await storedReview(extension, hash);
  if (stored && isStopped(stored)) throw new Error(stoppedText(stored));
  if (stored?.accepted) throw new Error("this code is accepted already");
  const notes = await context.readResource("comments") as Comments | null;
  if (notes?.commit !== saved.record.commit || notes.sourceHash !== hash) {
    throw new Error(`run comments for ${extension} at this commit first`);
  }
  const full = { ...saved.record, comments: notes.findings };
  const stopped = isStopped(full);
  const added = await addRecord(full, stopped ? " stopped" : "");
  if (stopped) throw new Error(stoppedText(full));
  context.logger.info("Recorded. Next: git push origin reviews");
  return {
    dataHandles: [
      await context.writeResource("recorded", "recorded", {
        extension,
        version,
        ...added,
      }),
    ],
  };
}

async function accept(
  { extension, reason }: { extension: string; reason: string },
  context: Ctx,
) {
  useRepo(context.repoDir);
  const stored = await storedReview(
    extension,
    await sourceHash("HEAD", extension),
  );
  if (!stored || !isStopped(stored)) {
    throw new Error(`no stopped review of the committed code in ${extension}/`);
  }
  // The author of the commit, so an agent's own identity shows as such.
  const by = (await git("var", "GIT_AUTHOR_IDENT")).replace(/ <.*/s, "");
  const added = await addRecord({
    ...stored,
    accepted: { reason, by, at: new Date().toISOString() },
  }, " accepted");
  context.logger.info("Accepted by {by}. Next: git push origin reviews", {
    by,
  });
  return {
    dataHandles: [
      await context.writeResource("recorded", "recorded", {
        extension,
        version: stored.version,
        ...added,
      }),
    ],
  };
}

const extensionArg = z.string().regex(/^[a-z0-9][a-z0-9_-]*$/)
  .describe("The extension's folder, for example forgejo");

export const model = {
  type: "@dmc/release-review",
  version: "2026.12.31.1",
  resources: {
    candidate: {
      description: "The release to review: commit, hashes and review topics",
      schema: CandidateSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    comments: {
      description:
        "The comment review: a verdict for each comment the change adds or changes",
      schema: CommentsSchema,
      lifetime: "infinite",
      garbageCollection: 50,
    },
    "comment-audit": {
      description:
        "A comment review of all the code of an extension, not only a release's change",
      schema: CommentsSchema.omit({ sourceHash: true }),
      lifetime: "infinite",
      garbageCollection: 20,
    },
    review: {
      description: "The verdicts and findings, passed or not, with the cost",
      schema: ReviewSchema,
      lifetime: "infinite",
      garbageCollection: 50,
    },
    recorded: {
      description: "Where a passed or accepted review is on the reviews branch",
      schema: RecordedSchema,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  methods: {
    prepare: {
      description:
        "Check version, changelog, tag and registry, then do swamp's dry run",
      arguments: z.object({
        extension: extensionArg,
        base: z.string().regex(/^[A-Za-z0-9]/).default("origin/main")
          .describe("The branch that the release merges into"),
      }),
      execute: prepare,
    },
    comments: {
      description:
        "Review the comments of the prepared release with a separate read-only claude process; it only reports",
      arguments: z.object({
        extension: extensionArg,
        claudeToken: z.string().min(1).optional().meta({ sensitive: true })
          .describe(
            "The reviewer's login (from `claude setup-token`), for this process only. Without it, claude uses the login of the shell",
          ),
      }),
      execute: comments,
    },
    auditComments: {
      description:
        "Review every comment in an extension's folder at HEAD with a separate read-only claude process; it only reports",
      arguments: z.object({
        extension: extensionArg,
        base: z.string().regex(/^[A-Za-z0-9]/).default("origin/main")
          .describe("The branch that the comment prompt comes from"),
        claudeToken: z.string().min(1).optional().meta({ sensitive: true })
          .describe(
            "The reviewer's login (from `claude setup-token`), for this process only. Without it, claude uses the login of the shell",
          ),
      }),
      execute: auditComments,
    },
    review: {
      description:
        "Review the prepared release with a separate read-only claude process",
      arguments: z.object({
        extension: extensionArg,
        claudeToken: z.string().min(1).optional().meta({ sensitive: true })
          .describe(
            "The reviewer's login (from `claude setup-token`), for this process only. Without it, claude uses the login of the shell",
          ),
      }),
      execute: review,
    },
    commentsAndReview: {
      description:
        "Run comments, then review, each a separate claude process, with one read of the token. A resume keeps a finished comment review",
      arguments: z.object({
        extension: extensionArg,
        claudeToken: z.string().min(1).optional().meta({ sensitive: true })
          .describe(
            "The reviewer's login (from `claude setup-token`), for this process only. Without it, claude uses the login of the shell",
          ),
      }),
      execute: commentsAndReview,
    },
    record: {
      description:
        "Add the review to the local reviews branch; fails when it did not pass",
      arguments: z.object({ extension: extensionArg }),
      execute: record,
    },
    accept: {
      description:
        "Release the committed code although its review stopped it. The reason shows in the pull request",
      arguments: z.object({
        extension: extensionArg,
        reason: z.string().trim().min(10)
          .describe("Why the open findings do not stop this release"),
      }),
      execute: accept,
    },
  },
};
