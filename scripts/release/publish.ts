/**
 * Publishes the extensions whose version changed on main, then tags them.
 *
 *   publish.ts plan <before> <after>    prints the extensions, as JSON
 *   publish.ts run <extension>...       publishes them from the checkout (HEAD)
 *
 * `run` can be repeated: a published version with no tag only gets its tag, and
 * one with a tag is left alone. Before each publish it checks the same things as
 * the pull request, then swamp's own dry run: the package hash must be the
 * reviewed one, and there may be no warning that the review did not have.
 *
 * Needs SWAMP_API_KEY (scope extensions:push) and FORGEJO_TOKEN (for the tag).
 */
import {
  changelogProblems,
  type DryRun,
  extensionsAt,
  git,
  isPublished,
  parseManifest,
  readReview,
  releaseNotes,
  type Review,
  reviewProblems,
  reviewWarnings,
  run,
  show,
  sourceHash,
  tagExists,
  warningKeys,
} from "./lib.ts";

/** Extensions whose manifest version differs between two commits. */
export async function plan(before: string, after: string): Promise<string[]> {
  const out: string[] = [];
  for (const extension of await extensionsAt(after)) {
    const path = `${extension}/manifest.yaml`;
    const now = parseManifest((await show(after, path))!);
    const old = await show(before, path);
    if (old === null || parseManifest(old).version !== now.version) {
      out.push(extension);
    }
  }
  return out;
}

/** Why the dry run in CI does not allow this publish. */
export function dryRunProblems(
  dry: DryRun,
  review: Review,
  root: string,
): string[] {
  const problems: string[] = [];
  if (dry.contentHash !== review.contentHash) {
    problems.push(
      `the package hash is ${dry.contentHash}, the review has ${review.contentHash}`,
    );
  }
  for (const c of dry.registryChecks ?? []) {
    if (c.status !== "passed") {
      problems.push(`registry check ${c.name}: ${c.message ?? c.status}`);
    }
  }
  if (!dry.registryChecks?.length) problems.push("no registry check ran");
  for (const w of reviewWarnings(dry)) {
    problems.push(`${w.ruleId}: ${w.message}`);
  }
  for (const key of warningKeys(dry, root)) {
    if (!review.warnings.includes(key)) problems.push(`new warning: ${key}`);
  }
  return problems;
}

async function dryRun(dir: string, reports: string): Promise<DryRun> {
  const out = await run("swamp", [
    "extension",
    "push",
    "manifest.yaml",
    "--dry-run",
    "--json",
  ], { cwd: dir, env: { SWAMP_EXTENSION_REVIEW_DIR: reports } });
  if (out.code !== 0) {
    throw new Error(`the dry run failed:\n${out.stderr || out.stdout}`);
  }
  return JSON.parse(out.stdout);
}

async function createTag(extension: string, name: string, version: string) {
  const target = (await git("rev-parse", "HEAD")).trim();
  const res = await fetch(
    `${Deno.env.get("GITHUB_API_URL")}/repos/${
      Deno.env.get("GITHUB_REPOSITORY")
    }/tags`,
    {
      method: "POST",
      headers: {
        authorization: `token ${Deno.env.get("FORGEJO_TOKEN")}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        tag_name: `${extension}/${version}`,
        message: `${name} ${version}`,
        target,
      }),
      signal: AbortSignal.timeout(30_000),
    },
  );
  await res.body?.cancel();
  if (!res.ok) throw new Error(`the tag failed: HTTP ${res.status}`);
  console.log(`tagged ${extension}/${version} at ${target}`);
}

async function publish(extension: string) {
  const path = `${extension}/manifest.yaml`;
  const text = await show("HEAD", path);
  if (text === null) throw new Error(`${path} is missing`);
  const manifest = parseManifest(text);
  const { name, version } = manifest;
  const tagged = await tagExists(extension, version);
  const published = await isPublished(manifest);
  if (published && tagged) {
    console.log(`${name} ${version} is published and tagged already`);
    return;
  }

  const problems: string[] = [];
  const hash = await sourceHash("HEAD", extension);
  const review = await readReview(extension, hash);
  if (!review) problems.push("no review of this code on the reviews branch");
  else {
    problems.push(
      ...reviewProblems(review, { extension, version, sourceHash: hash }),
    );
  }
  if (published) {
    // Only the reviewed code is what was published; main can have moved on.
    if (problems.length) {
      throw new Error(
        `published, but not tagged: ${problems.join("; ")}. Tag it by hand.`,
      );
    }
    await createTag(extension, name, version);
    return;
  }

  const changelog = await show("HEAD", `${extension}/CHANGELOG.md`);
  problems.push(...changelogProblems(changelog, version));
  if (tagged) problems.push(`tag ${extension}/${version} exists already`);
  if (/^visibility:\s*["']?private/m.test(text)) {
    problems.push("the manifest says private; this job publishes public only");
  }
  if (problems.length || !review) throw new Error(problems.join("\n"));

  // The first dry run says where swamp looks for its report, the second one
  // must then have no review warning left.
  const dir = await Deno.realPath(extension);
  const reports = await Deno.realPath(await Deno.makeTempDir());
  const place = reviewWarnings(await dryRun(dir, reports))
    .find((w) => w.skeleton)?.file;
  if (!place?.startsWith(`${reports}/`)) {
    throw new Error("the dry run named no place for the review report");
  }
  await Deno.mkdir(place.replace(/\/[^/]+$/, ""), { recursive: true });
  await Deno.writeTextFile(
    place,
    JSON.stringify({
      extension: name,
      version,
      reviewedAt: review.reviewedAt,
      dimensions: review.dimensions,
    }),
  );
  const last = dryRunProblems(await dryRun(dir, reports), review, dir);
  if (last.length) throw new Error(last.join("\n"));

  // --yes accepts the warnings that are left: only those of the review.
  const out = await run("swamp", [
    "extension",
    "push",
    "manifest.yaml",
    "--json",
    "--yes",
    "--visibility",
    "public",
    "--channel",
    "stable",
    // One argument: notes that start with "-" are not an option then.
    `--release-notes=${releaseNotes(changelog!, version)!}`,
  ], { cwd: dir, env: { SWAMP_EXTENSION_REVIEW_DIR: reports } });
  if (out.code !== 0) {
    throw new Error(`the publish failed:\n${out.stderr || out.stdout}`);
  }
  let there = await isPublished(manifest);
  for (let i = 0; i < 5 && !there; i++) {
    await new Promise((done) => setTimeout(done, 3000));
    there = await isPublished(manifest);
  }
  if (!there) {
    throw new Error("the publish ended well, but the registry has no version");
  }
  console.log(`published ${name} ${version}`);
  await createTag(extension, name, version);
}

async function main() {
  const [command, ...rest] = Deno.args;
  if (command === "plan" && rest.length === 2) {
    console.log(JSON.stringify(await plan(rest[0], rest[1])));
    return;
  }
  if (command !== "run" || rest.length === 0) {
    throw new Error("usage: publish.ts plan <before> <after> | run <ext>...");
  }
  const known = await extensionsAt("HEAD");
  let failed = false;
  for (const extension of rest) {
    try {
      if (!known.includes(extension)) throw new Error("no such extension");
      await publish(extension);
    } catch (e) {
      failed = true;
      console.log(`::error::${extension}: not published`);
      console.log((e as Error).message);
    }
  }
  if (failed) Deno.exit(1);
}

if (import.meta.main) await main();
