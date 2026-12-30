/**
 * Checks the releases of a pull request and reports them in one comment.
 *
 *   check.ts --base <sha> --head <sha> [--comment <pull request number>]
 *
 * It runs from the base commit and reads the head only through git, so a pull
 * request cannot change its own check here, and none of its code runs. It needs
 * no secret; the comment uses the job's own token (FORGEJO_TOKEN). The comment
 * only reports: when it cannot be written, the result stays the same.
 */
import {
  findReleases,
  git,
  readReview,
  type Release,
  type Review,
  reviewProblems,
} from "./lib.ts";

const MARKER = "<!-- release-check -->";

/** Text from a review or changelog: no HTML, and no @name that notifies. */
export function plain(text: string): string {
  return text.replaceAll("&", "&amp;").replaceAll("<", "&lt;")
    .replace(/@(?=[\w-])/g, "@\u200b");
}
const cell = (text: string) =>
  plain(text).replace(/\s*\n\s*/g, " ").replaceAll("|", "\\|");

function fold(title: string, body: string): string[] {
  return [
    "<details>",
    `<summary>${title}</summary>`,
    "",
    body,
    "",
    "</details>",
  ];
}

/** The comment review: what to change. It never stops a release. */
function commentReport(review: Review): string[] {
  if (!Array.isArray(review.comments)) return [];
  const change = review.comments.filter((c) => c.verdict !== "keep");
  const kept = review.comments.length - change.length;
  return [
    `Comment review: ${review.comments.length} comment(s), ${change.length} to change, ${kept} kept. It does not stop the release.`,
    "",
    ...change.map((c) =>
      `- **${cell(c.verdict)}** ${cell(c.file)}:${c.line}: \`${
        cell(c.comment).replaceAll("`", "'")
      }\` ${cell(c.reason)} Fix: ${cell(c.fix ?? "")}`
    ),
    ...(change.length ? [""] : []),
  ];
}

export function releaseReport(
  release: Release,
  review: Review | null,
  problems: string[],
): string {
  const lines = [
    `### ${problems.length ? "❌" : "✅"} \`${release.name}\` ${
      release.from ?? "(new)"
    } → ${release.to}`,
    "",
  ];
  if (problems.length) {
    lines.push(...problems.map((p) => `- ❌ ${plain(p)}`), "");
  } else {
    lines.push("Version, changelog, tag and review are right.", "");
  }
  if (review?.accepted) {
    lines.push(
      `⚠️ **The review stopped this release. ${
        cell(review.accepted.by)
      } accepted the findings** (${cell(review.accepted.at)}): ${
        cell(review.accepted.reason)
      }`,
      "",
    );
  }
  if (review) {
    lines.push(
      `Review by \`${cell(review.model)}\` of \`${
        cell(review.commit.slice(0, 12))
      }\`, ${cell(review.reviewedAt)}, ${review.findings.length} finding(s).`,
      "",
      ...review.findings.map((f) =>
        `- **${f.severity}** (${cell(f.dimension)}) ${cell(f.file)}:${
          f.line ?? "?"
        }: ${cell(f.summary)} ${cell(f.scenario)}`
      ),
      "",
      ...commentReport(review),
      ...fold(
        "Review by topic",
        [
          "| Topic | Verdict | Note |",
          "|---|---|---|",
          ...review.dimensions.map((d) =>
            `| ${cell(d.id)} | ${cell(d.verdict)} | ${cell(d.note ?? "")} |`
          ),
        ].join("\n"),
      ),
      "",
      ...(review.warnings.length
        ? fold(
          "Dry-run warnings that this release accepts",
          review.warnings.map((w) => `- ${cell(w)}`).join("\n"),
        )
        : []),
    );
  }
  lines.push("", ...fold("Release notes", plain(release.notes) || "None"));
  return lines.join("\n");
}

export async function check(
  base: string,
  head: string,
  deps = { findReleases, readReview },
): Promise<{ ok: boolean; report: string }> {
  const { releases, unversioned } = await deps.findReleases(base, head);
  const parts: string[] = [];
  let ok = unversioned.length === 0;
  for (const e of unversioned) {
    parts.push(
      `### ❌ ${e}`,
      "The code changed and the version did not. Raise `version` in " +
        `\`${e}/manifest.yaml\` and add the changelog entry.`,
    );
  }
  for (const release of releases) {
    const problems = [...release.problems];
    const review = await deps.readReview(release.extension, release.sourceHash);
    if (review === null) {
      problems.push(
        "No review of this code. Run `swamp workflow run review-release " +
          `--input extension=${release.extension}\`, push the \`reviews\` branch, then run ` +
          "this job again.",
      );
    } else {
      problems.push(...reviewProblems(review, {
        extension: release.extension,
        version: release.to,
        sourceHash: release.sourceHash,
      }));
    }
    if (problems.length) ok = false;
    // A record that is not whole cannot be shown, only refused.
    const whole = review && Array.isArray(review.dimensions) &&
      Array.isArray(review.findings) && Array.isArray(review.warnings);
    parts.push(releaseReport(release, whole ? review : null, problems));
  }
  if (parts.length === 0) parts.push("No extension release in this change.");
  const title = !ok
    ? "Release check: not ready"
    : releases.length
    ? "Release check: the merge publishes this"
    : "Release check: nothing to publish";
  return {
    ok,
    report: [`## ${title}`, `Commit \`${head.slice(0, 12)}\``, ...parts]
      .join("\n\n"),
  };
}

/** Writes the comment, or changes the one that this job wrote before. */
async function comment(number: string, body: string) {
  const api = Deno.env.get("GITHUB_API_URL");
  const repo = Deno.env.get("GITHUB_REPOSITORY");
  const token = Deno.env.get("FORGEJO_TOKEN");
  if (!/^\d+$/.test(number) || !api || !repo || !token) {
    throw new Error("no pull request number, API address or token");
  }
  const call = async (method: string, path: string, data?: unknown) => {
    const res = await fetch(`${api}/repos/${repo}/issues/${path}`, {
      method,
      headers: {
        authorization: `token ${token}`,
        "content-type": "application/json",
      },
      body: data === undefined ? undefined : JSON.stringify(data),
      signal: AbortSignal.timeout(30_000),
    });
    if (!res.ok) throw new Error(`${method} ${path}: HTTP ${res.status}`);
    return await res.json();
  };
  const data = { body: `${MARKER}\n${body}` };
  // Only the Actions account's own comment: another one can hold the marker.
  // deno-lint-ignore no-explicit-any
  const mine = (await call("GET", `${number}/comments`)).find((c: any) =>
    c.user?.login === "forgejo-actions" && c.body?.startsWith(MARKER)
  );
  if (mine) await call("PATCH", `comments/${mine.id}`, data);
  else await call("POST", `${number}/comments`, data);
}

async function main() {
  const args = new Map<string, string>();
  for (let i = 0; i < Deno.args.length; i += 2) {
    args.set(Deno.args[i], Deno.args[i + 1]);
  }
  const base = args.get("--base");
  const head = args.get("--head");
  if (!base || !head) throw new Error("usage: check.ts --base SHA --head SHA");
  const from = (await git("merge-base", base, head)).trim();
  const { ok, report } = await check(from, head);
  console.log(report);
  const number = args.get("--comment");
  if (number) {
    await comment(number, report).catch((e) =>
      console.log(`::warning::no comment written: ${e.message}`)
    );
  }
  if (!ok) Deno.exit(1);
}

if (import.meta.main) await main();
