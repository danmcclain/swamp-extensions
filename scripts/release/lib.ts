/**
 * The release rules, shared by the release-review model (laptop), check.ts
 * (pull request) and publish.ts (after the merge). Files are read from git
 * commits, never from the checkout, so check.ts can judge a pull request
 * without running its code.
 */

export const REGISTRY = "https://swamp-club.com";
/** The branch with the review records. It never merges into main. */
export const REVIEWS_REF = "origin/reviews";

export interface Manifest {
  name: string;
  version: string;
}

export type Verdict = "pass" | "issue" | "na";
export type Severity = "critical" | "high" | "medium";

export interface Finding {
  severity: Severity;
  dimension: string;
  file: string;
  line?: number;
  summary: string;
  scenario: string;
}

export interface Dimension {
  id: string;
  verdict: Verdict;
  note?: string;
}

/** What to do with one comment that the change adds or changes. */
export type CommentVerdict = "remove" | "fix-code" | "encode" | "keep";

/** One finding of the comment review. It never stops a release. */
export interface CommentFinding {
  verdict: CommentVerdict;
  file: string;
  line: number;
  comment: string;
  reason: string;
  /** The change to make; empty for `keep`. */
  fix?: string;
}

/** One review record: `<extension>/<sourceHash>.json` on the reviews branch. */
export interface Review {
  schema: 1;
  extension: string;
  version: string;
  /** sourceHash() of the reviewed commit. */
  sourceHash: string;
  /** swamp's hash of the package; publish.ts compares it. */
  contentHash: string;
  commit: string;
  model: string;
  swampVersion: string;
  reviewedAt: string;
  dimensions: Dimension[];
  findings: Finding[];
  /** Dry-run warnings that were there at the review ("ruleId file"). */
  warnings: string[];
  /** The comment review of the same commit, when one ran. */
  comments?: CommentFinding[];
  /** Set by hand when a stopped review may be released all the same. */
  accepted?: { reason: string; by: string; at: string };
}

export interface Command {
  code: number;
  stdout: string;
  stderr: string;
}

export async function run(
  cmd: string,
  args: string[],
  options: {
    cwd?: string;
    env?: Record<string, string>;
    /** Variables of this process's environment that the command must not get. */
    unsetEnv?: string[];
    stdin?: string;
    signal?: AbortSignal;
  } = {},
): Promise<Command> {
  // Deno adds `env` to this process's environment; only clearEnv can drop one.
  const unset = options.unsetEnv ?? [];
  const inherited = unset.length
    ? Object.fromEntries(
      Object.entries(Deno.env.toObject()).filter(([k]) => !unset.includes(k)),
    )
    : {};
  const child = new Deno.Command(cmd, {
    args,
    cwd: options.cwd,
    env: unset.length ? { ...inherited, ...options.env } : options.env,
    clearEnv: unset.length > 0,
    signal: options.signal,
    stdin: options.stdin === undefined ? "null" : "piped",
    stdout: "piped",
    stderr: "piped",
  }).spawn();
  const output = child.output();
  if (options.stdin !== undefined) {
    const writer = child.stdin.getWriter();
    await writer.write(new TextEncoder().encode(options.stdin));
    await writer.close();
  }
  const { code, stdout, stderr } = await output;
  const text = new TextDecoder();
  return { code, stdout: text.decode(stdout), stderr: text.decode(stderr) };
}

/** Where git runs: the current folder, or the one that useRepo() names. */
let repoDir: string | undefined;
export const root = () => repoDir;
export function useRepo(dir: string) {
  repoDir = dir;
}

/** Git output, with no change to it. Throws when git fails. */
export async function git(...args: string[]): Promise<string> {
  const { code, stdout, stderr } = await run("git", args, { cwd: repoDir });
  if (code !== 0) throw new Error(`git ${args.join(" ")}: ${stderr.trim()}`);
  return stdout;
}

export async function refExists(ref: string): Promise<boolean> {
  return (await run("git", ["rev-parse", "-q", "--verify", ref], {
    cwd: repoDir,
  })).code === 0;
}

/** A file at a commit, or null when it is not there. */
export async function show(rev: string, path: string): Promise<string | null> {
  const listed = await git("ls-tree", "--full-tree", rev, "--", path);
  return listed === "" ? null : await git("show", `${rev}:${path}`);
}

export function parseManifest(text: string): Manifest {
  const field = (key: string) =>
    text.match(new RegExp(`^${key}:[ \\t]*["']?([^"'\\s#]+)`, "m"))?.[1];
  const name = field("name");
  const version = field("version");
  if (!name || !/^@[a-z0-9_-]+\/[a-z0-9_-]+$/.test(name)) {
    throw new Error(`manifest.yaml has no usable name: ${name}`);
  }
  if (!version || !/^\d{4}\.\d{2}\.\d{2}\.\d+$/.test(version)) {
    throw new Error(`manifest.yaml has no YYYY.MM.DD.N version: ${version}`);
  }
  return { name, version };
}

export function compareVersions(a: string, b: string): number {
  const [x, y] = [a, b].map((v) => v.split(".").map(Number));
  for (let i = 0; i < 4; i++) if (x[i] !== y[i]) return x[i] - y[i];
  return 0;
}

/** The text below `## <version>` in a changelog, or null with no such entry. */
export function releaseNotes(
  changelog: string,
  version: string,
): string | null {
  const lines = changelog.split("\n");
  const start = lines.findIndex((l) =>
    l === `## ${version}` || l.startsWith(`## ${version} `)
  );
  if (start < 0) return null;
  const rest = lines.slice(start + 1);
  const end = rest.findIndex((l) => l.startsWith("## "));
  return (end < 0 ? rest : rest.slice(0, end)).join("\n").trim();
}

export function changelogProblems(
  changelog: string | null,
  version: string,
): string[] {
  if (changelog === null) return ["CHANGELOG.md is missing"];
  const problems: string[] = [];
  const headings = changelog.split("\n").filter((l) => l.startsWith("## "));
  if (headings.some((h) => /unreleased/i.test(h))) {
    problems.push(
      "CHANGELOG.md has an Unreleased entry: move it to the version",
    );
  }
  const notes = releaseNotes(changelog, version);
  const heading = headings.find((h) =>
    h === `## ${version}` || h.startsWith(`## ${version} `)
  );
  if (notes === null || !heading) {
    problems.push(`CHANGELOG.md has no entry for ${version}`);
    return problems;
  }
  if (!/^## \S+ \(\d{4}-\d{2}-\d{2}\)$/.test(heading)) {
    problems.push(
      `CHANGELOG.md: write the heading as "## ${version} (YYYY-MM-DD)"`,
    );
  }
  if (headings[0] !== heading) {
    problems.push(`CHANGELOG.md: ${version} is not the first entry`);
  }
  if (notes === "") problems.push(`CHANGELOG.md: ${version} has no notes`);
  if (notes.length > 5000) {
    problems.push(
      `CHANGELOG.md: the notes of ${version} are ${notes.length} characters; the registry takes 5000`,
    );
  }
  return problems;
}

/** True for a file whose change needs a new version. Tests, docs and lock
 *  files do not: they change nothing in what a user runs. */
export function needsVersion(extension: string, path: string): boolean {
  if (!path.startsWith(`${extension}/`)) return false;
  const rel = path.slice(extension.length + 1);
  if (rel === "manifest.yaml" || rel === "deno.json") return true;
  return rel.startsWith("extensions/") && !/_test\.ts$/.test(rel) &&
    !rel.split("/").includes("testdata");
}

/** The top-level folders with a manifest.yaml at a commit. */
export async function extensionsAt(rev: string): Promise<string[]> {
  const paths = await git("ls-tree", "-r", "--full-tree", "--name-only", rev);
  return paths.split("\n").flatMap((p) => {
    const m = p.match(/^([a-z0-9][a-z0-9_-]*)\/manifest\.yaml$/);
    return m ? [m[1]] : [];
  });
}

/**
 * A hash of an extension's folder at a commit: names, modes and git's hash of
 * each file. The changelog does not count, because a review does not depend on
 * it. A rebase keeps the hash when the folder stays the same.
 */
export async function sourceHash(
  rev: string,
  extension: string,
): Promise<string> {
  const listing = await git(
    "ls-tree",
    "-r",
    "-z",
    "--full-tree",
    rev,
    "--",
    `${extension}/`,
  );
  const entries = listing.split("\0").filter((e) =>
    e !== "" && !e.endsWith(`\t${extension}/CHANGELOG.md`)
  );
  if (entries.length === 0) throw new Error(`no files in ${extension}/`);
  const data = new TextEncoder().encode(entries.join("\0"));
  const digest = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** True for a review with a critical or high finding that nobody accepted. It
 *  stays so until the code changes: a later pass must not hide it. */
export function isStopped(review: Review): boolean {
  return reviewProblems(review, review).length > 0;
}

/** What is wrong with a review record, for this version and this code. */
export function reviewProblems(
  review: Review,
  expected: { extension: string; version: string; sourceHash: string },
): string[] {
  const problems: string[] = [];
  if (review.schema !== 1) return ["the review has an unknown format"];
  for (const key of ["extension", "version", "sourceHash"] as const) {
    if (review[key] !== expected[key]) {
      problems.push(
        `the review is for ${key} ${review[key]}, not ${expected[key]}`,
      );
    }
  }
  if (!/^[0-9a-f]{64}$/.test(review.contentHash ?? "")) {
    problems.push("the review has no package hash");
  }
  if (!Array.isArray(review.warnings)) {
    problems.push("the review has no list of dry-run warnings");
  }
  const accepted = review.accepted !== undefined;
  if (accepted && !(review.accepted?.reason?.trim() && review.accepted.by)) {
    problems.push("the review was accepted with no reason or no name");
  }
  if (!Array.isArray(review.dimensions) || review.dimensions.length === 0) {
    problems.push("the review has no topics");
  } else {
    for (const d of review.dimensions) {
      if (d.verdict === "issue") {
        if (!accepted) problems.push(`open issue: ${d.id}`);
      } else if (d.verdict !== "pass" && d.verdict !== "na") {
        problems.push(`no verdict: ${d.id}`);
      }
    }
  }
  if (!Array.isArray(review.findings)) {
    problems.push("the review has no list of findings");
  } else if (
    !accepted && review.findings.some((f) => f.severity !== "medium")
  ) {
    problems.push("the review has a critical or high finding");
  }
  return problems;
}

export async function readReview(
  extension: string,
  hash: string,
  ref = REVIEWS_REF,
): Promise<Review | null> {
  if (!await refExists(ref)) return null;
  const text = await show(ref, `${extension}/${hash}.json`);
  return text === null ? null : JSON.parse(text);
}

async function registry(path: string): Promise<Response | null> {
  const res = await fetch(`${REGISTRY}/api/v1/extensions/${path}`, {
    signal: AbortSignal.timeout(30_000),
  });
  if (res.status === 404) {
    await res.body?.cancel();
    return null;
  }
  if (!res.ok) throw new Error(`the registry answers HTTP ${res.status}`);
  return res;
}

export async function isPublished(m: Manifest): Promise<boolean> {
  const res = await registry(`${encodeURIComponent(m.name)}@${m.version}`);
  await res?.body?.cancel();
  return res !== null;
}

/** The newest stable version in the registry, or null for a new extension. */
export async function latestPublished(name: string): Promise<string | null> {
  const res = await registry(`${encodeURIComponent(name)}/latest`);
  return res === null ? null : (await res.json()).latestVersion ?? null;
}

export function tagExists(extension: string, version: string) {
  return refExists(`refs/tags/${extension}/${version}`);
}

/** The registry, replaced in the tests. */
export interface Registry {
  isPublished: (m: Manifest) => Promise<boolean>;
  latestPublished: (name: string) => Promise<string | null>;
}
export const liveRegistry: Registry = { isPublished, latestPublished };

export interface Release {
  extension: string;
  name: string;
  from: string | null;
  to: string;
  sourceHash: string;
  notes: string;
  problems: string[];
}

/** Extensions between two commits: new versions, and code changes with no new
 *  version. Everything but the review is judged here. */
export async function findReleases(
  base: string,
  head: string,
  reg: Registry = liveRegistry,
): Promise<{ releases: Release[]; unversioned: string[] }> {
  const releases: Release[] = [];
  const unversioned: string[] = [];
  const changed = (await git("diff", "--no-renames", "--name-only", base, head))
    .split("\n").filter(Boolean);
  for (const extension of await extensionsAt(head)) {
    const mine = changed.filter((p) => p.startsWith(`${extension}/`));
    if (mine.length === 0) continue;
    const manifest = parseManifest(
      (await show(head, `${extension}/manifest.yaml`))!,
    );
    const before = await show(base, `${extension}/manifest.yaml`);
    const from = before === null ? null : parseManifest(before);
    if (from?.version === manifest.version && from.name === manifest.name) {
      if (mine.some((p) => needsVersion(extension, p))) {
        unversioned.push(extension);
      }
      continue;
    }
    const problems: string[] = [];
    if (from && compareVersions(manifest.version, from.version) <= 0) {
      problems.push(
        `version ${manifest.version} is not higher than ${from.version}`,
      );
    }
    if (await reg.isPublished(manifest)) {
      problems.push(`version ${manifest.version} is in the registry already`);
    } else {
      const latest = await reg.latestPublished(manifest.name);
      if (latest && compareVersions(manifest.version, latest) <= 0) {
        problems.push(
          `version ${manifest.version} is not higher than the published ${latest}`,
        );
      }
    }
    if (await tagExists(extension, manifest.version)) {
      problems.push(`tag ${extension}/${manifest.version} exists already`);
    }
    const changelog = await show(head, `${extension}/CHANGELOG.md`);
    problems.push(...changelogProblems(changelog, manifest.version));
    releases.push({
      extension,
      name: manifest.name,
      from: from?.version ?? null,
      to: manifest.version,
      sourceHash: await sourceHash(head, extension),
      notes: releaseNotes(changelog ?? "", manifest.version) ?? "",
      problems,
    });
  }
  return { releases, unversioned };
}

/** The part of the dry run's JSON that the scripts read. */
export interface DryRun {
  contentHash?: string;
  registryChecks?: Array<
    { check?: string; name?: string; status: string; message?: string }
  >;
  warnings?: Record<string, unknown>;
  error?: string;
}

interface Warning {
  ruleId?: string;
  file?: string;
  cause?: string;
  package?: string;
  message?: string;
  skeleton?: { dimensions: Array<{ id: string }> };
}

export function warningList(dry: DryRun): Warning[] {
  return Object.values(dry.warnings ?? {}).flatMap((v) =>
    Array.isArray(v) ? v as Warning[] : [v as Warning]
  );
}

const isReviewRule = (w: Warning) =>
  w.ruleId?.startsWith("adversarial-review") ?? false;

/** The dry run's warnings as "rule file", without the review ones. `root` is
 *  the extension's folder, so the list is the same on every machine. */
export function warningKeys(dry: DryRun, root: string): string[] {
  const keys = warningList(dry).filter((w) => !isReviewRule(w)).map((w) => {
    const rule = w.ruleId ?? w.cause ?? "unknown";
    const where = w.file ?? w.package ?? w.message ?? "";
    return `${rule} ${where.replaceAll(`${root}/`, "")}`.trim();
  });
  return [...new Set(keys)].sort();
}

export function reviewWarnings(dry: DryRun): Warning[] {
  return warningList(dry).filter(isReviewRule);
}
