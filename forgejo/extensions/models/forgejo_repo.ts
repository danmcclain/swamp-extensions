/**
 * `@dmc/forgejo/repo` — repository work of a normal (non-admin) account
 * through the Forgejo API: open a pull request (openPullRequest), read its
 * state, merge result and commit status (pullRequestStatus), start a Forgejo
 * Actions workflow (dispatchWorkflow) and wait until a run ends (waitRun).
 *
 * The type refuses a site administrator's token. It has no merge method, so a
 * swamp run of this type can never merge a pull request. waitRun and
 * pullRequestStatus only read. openPullRequest and dispatchWorkflow are dry
 * runs by default and read first; when a blocker exists they change nothing,
 * record the blocker and fail.
 *
 * waitRun holds the model lock until the run ends (or the timeout), so give
 * waits their own definition and do not share it with other methods.
 *
 * API shapes follow the Forgejo v16.0.6 source (tag `v16.0.6`, commit 1aa1394).
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  type Fetcher,
  ForgejoClient,
  type ForgejoConnection,
  ForgejoUserConnectionArgs,
  getTokenUser,
  hasUnresolvedConnection,
  redact,
  seg,
  SLUG_RE,
  USERNAME_RE,
  validateConnection,
} from "./lib/forgejo.ts";

/** The part of swamp's method context these methods use. */
interface Ctx {
  globalArgs: ForgejoConnection;
  logger?: unknown;
  writeResource: (
    spec: string,
    name: string,
    data: unknown,
  ) => Promise<{ name: string }>;
}

/** Hidden test hooks. Not method arguments in the schemas, so swamp strips them. */
interface TestHooks {
  _fetch?: Fetcher;
  _sleep?: (ms: number) => Promise<void>;
  _now?: () => number;
}

/** Branch names this type accepts: git's rules, limited to ASCII letters,
 *  digits and `._/-`. No leading `-` or `/`, no `//`, `..`, `/.`, `@{`, no
 *  trailing `/`, `.` or `.lock`. */
export const BRANCH_RE =
  /^(?![-/.])(?!.*\/\/)(?!.*\.\.)(?!.*\/\.)(?!.*@\{)(?!.*\.lock$)(?!.*[/.]$)[A-Za-z0-9._/-]{1,200}$/;

/** Workflow file names: a stem of lowercase letters and digits in groups
 *  joined by single hyphens, then `.yml` or `.yaml`. The data names use the
 *  stem and the extension, so two files never share a name. */
export const WORKFLOW_RE = /^(?=.{1,100}$)([a-z0-9]+(?:-[a-z0-9]+)*)\.(ya?ml)$/;

/** A commit id: SHA-1 (40) or SHA-256 (64) in lowercase hex. */
export const SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;

/** Workflow input names. */
export const INPUT_KEY_RE = /^[A-Za-z_][A-Za-z0-9_-]{0,99}$/;

/** Run states after which a run does not change again. */
export const TERMINAL_STATES = ["success", "failure", "cancelled", "skipped"];

/** Folders where Forgejo looks for workflow files, in its order. */
export const WORKFLOW_DIRS = [".forgejo/workflows", ".gitea/workflows"];

/** Longest line kept from a job log. */
const MAX_LOG_LINE = 300;

/** Pages of open pull requests that openPullRequest reads, 50 each. */
const MAX_PR_PAGES = 20;

const Owner = z.string().regex(
  USERNAME_RE,
  "owner: lowercase letters and digits in groups joined by single hyphens, 2 to 39 characters",
);
const Repo = z.string().regex(
  SLUG_RE,
  "repo: lowercase letters and digits in groups joined by single hyphens, 1 to 64 characters",
);
const Branch = z.string().regex(
  BRANCH_RE,
  "a branch name of ASCII letters, digits and ._/- (git's rules), 1 to 200 characters",
);
const Workflow = z.string().regex(
  WORKFLOW_RE,
  "a workflow file name such as runner-selftest.yml: lowercase letters, digits and single hyphens, then .yml or .yaml",
);
const DryRun = z.boolean().default(true).describe(
  "Only plan and check; write nothing (default true)",
);

const Status = z.enum(["planned", "unchanged", "applied", "blocked"]);

// ---------------------------------------------------------------- arguments

const OpenPullRequestArgs = z.object({
  owner: Owner.describe("Owner of the repository"),
  repo: Repo.describe("Repository name"),
  head: Branch.describe(
    "Branch with the changes, in the same repository (no forks)",
  ),
  base: Branch.default("main").describe("Branch to merge into (default main)"),
  title: z.string().min(1).max(255).regex(
    /^[^\r\n]+$/,
    "title: one line",
  ).describe("Pull request title (one line)"),
  body: z.string().max(65_535).default("").describe(
    "Pull request description (Markdown)",
  ),
  dryRun: DryRun,
});
type OpenPullRequestArgsT = z.infer<typeof OpenPullRequestArgs>;

const PullRequestStatusArgs = z.object({
  owner: Owner.describe("Owner of the repository"),
  repo: Repo.describe("Repository name"),
  number: z.number().int().min(1).describe("Pull request number"),
});
type PullRequestStatusArgsT = z.infer<typeof PullRequestStatusArgs>;

const DispatchWorkflowArgs = z.object({
  owner: Owner.describe("Owner of the repository"),
  repo: Repo.describe("Repository name"),
  workflow: Workflow.describe(
    "Workflow file name in .forgejo/workflows or .gitea/workflows, e.g. runner-selftest.yml. It must have a workflow_dispatch trigger",
  ),
  ref: Branch.default("main").describe(
    "Branch to run the workflow on (default main)",
  ),
  inputs: z.record(
    z.string().regex(
      INPUT_KEY_RE,
      "input name: a letter or _, then letters, digits, _ or -",
    ),
    z.string().max(4096),
  ).default({}).refine((o) => Object.keys(o).length <= 25, {
    message: "at most 25 inputs",
  }).describe(
    "workflow_dispatch inputs as strings. They are stored in data and shown in the Forgejo UI: never pass a secret",
  ),
  dryRun: DryRun,
});
type DispatchWorkflowArgsT = z.infer<typeof DispatchWorkflowArgs>;

const WaitRunArgs = z.object({
  owner: Owner.describe("Owner of the repository"),
  repo: Repo.describe("Repository name"),
  workflow: Workflow.describe(
    "Workflow file name of the run. With runId, the run must belong to it",
  ),
  runId: z.number().int().min(1).optional().describe(
    "Run id, e.g. from dispatchWorkflow data (runId). Without it, give headSha and event",
  ),
  headSha: z.string().regex(
    SHA_RE,
    "headSha: a full commit id in lowercase hex",
  )
    .optional().describe(
      "Commit of the run (with event, in place of runId); the newest matching run is taken",
    ),
  event: z.enum(["push", "pull_request", "schedule"]).optional().describe(
    "Event of the run (with headSha). Runs that dispatchWorkflow starts are found by runId",
  ),
  timeoutSeconds: z.number().int().min(10).max(21_600).default(3600).describe(
    "Longest wait in seconds (default 3600, at most 21600)",
  ),
  pollSeconds: z.number().int().min(5).max(300).default(15).describe(
    "Seconds between reads (default 15)",
  ),
  requireSuccess: z.boolean().default(true).describe(
    "Fail the method unless the run ends with success (default true). A timeout always fails",
  ),
  logTailLines: z.number().int().min(0).max(500).default(50).describe(
    "Last lines of each failed or cancelled job's log to keep in data (0: none)",
  ),
}).refine(
  (a) =>
    a.runId !== undefined || (a.headSha !== undefined && a.event !== undefined),
  { message: "give runId, or headSha and event" },
);
type WaitRunArgsT = z.infer<typeof WaitRunArgs>;

// ---------------------------------------------------------------- records

const Base = {
  owner: z.string(),
  repo: z.string(),
  actor: z.string().describe("The token's user"),
  timestamp: z.string(),
};

const PullRequestRecord = z.object({
  ...Base,
  head: z.string(),
  base: z.string(),
  title: z.string(),
  status: Status,
  blockers: z.array(z.string()),
  number: z.number().nullable(),
  url: z.string().nullable(),
  state: z.string().nullable(),
  headSha: z.string().nullable(),
});

const CheckRow = z.object({
  context: z.string(),
  status: z.string(),
  description: z.string(),
  targetUrl: z.string(),
});

const PullRequestStatusRecord = z.object({
  ...Base,
  number: z.number(),
  title: z.string(),
  url: z.string(),
  state: z.string().describe("open or closed"),
  draft: z.boolean(),
  merged: z.boolean(),
  mergedAt: z.string().nullable(),
  mergedBy: z.string().nullable(),
  mergeCommitSha: z.string().nullable(),
  mergeable: z.boolean(),
  head: z.string(),
  headSha: z.string(),
  base: z.string(),
  checksState: z.string().describe(
    "Combined commit status of the head: success, pending, failure, error, warning or none",
  ),
  checks: z.array(CheckRow),
});

const DispatchRecord = z.object({
  ...Base,
  workflow: z.string(),
  workflowPath: z.string().nullable(),
  ref: z.string(),
  inputs: z.record(z.string(), z.string()),
  status: Status,
  blockers: z.array(z.string()),
  runId: z.number().nullable(),
  runNumber: z.number().nullable(),
  jobs: z.array(z.string()),
  url: z.string().nullable(),
});

const JobRow = z.object({
  id: z.number(),
  name: z.string(),
  status: z.string(),
  attempt: z.number(),
});

const JobLog = z.object({
  jobId: z.number(),
  name: z.string(),
  lines: z.array(z.string()),
});

const RunRecord = z.object({
  ...Base,
  workflow: z.string(),
  selector: z.object({
    runId: z.number().nullable(),
    headSha: z.string().nullable(),
    event: z.string().nullable(),
  }),
  outcome: z.enum(["success", "failed", "timeout"]),
  status: z.string().nullable().describe("Last run state Forgejo gave"),
  lastError: z.string().nullable(),
  matches: z.number().describe(
    "Runs that matched headSha and event on the first page (50 runs)",
  ),
  truncated: z.boolean().describe(
    "More runs matched than one page holds; the newest was still taken",
  ),
  runId: z.number().nullable(),
  runNumber: z.number().nullable(),
  event: z.string().nullable(),
  headSha: z.string().nullable(),
  ref: z.string().nullable(),
  url: z.string().nullable(),
  started: z.string().nullable(),
  stopped: z.string().nullable(),
  waitedSeconds: z.number(),
  jobs: z.array(JobRow),
  failedJobLogs: z.array(JobLog),
});

// ---------------------------------------------------------------- API shapes

const ApiBranchRef = z.object({
  ref: z.string(),
  sha: z.string(),
  repo_id: z.number().optional(),
});

const ApiPull = z.object({
  number: z.number(),
  title: z.string(),
  html_url: z.string(),
  state: z.string(),
  draft: z.boolean().optional().default(false),
  merged: z.boolean().optional().default(false),
  merged_at: z.string().nullable().optional(),
  merged_by: z.object({ login: z.string() }).nullable().optional(),
  merge_commit_sha: z.string().nullable().optional(),
  mergeable: z.boolean().optional().default(false),
  head: ApiBranchRef,
  base: ApiBranchRef,
});
type ApiPullT = z.infer<typeof ApiPull>;

const ApiRepo = z.object({
  id: z.number(),
  archived: z.boolean().optional().default(false),
  has_pull_requests: z.boolean().optional().default(true),
  has_actions: z.boolean().optional().default(true),
});

const ApiCombinedStatus = z.object({
  state: z.string().nullable().optional(),
  statuses: z.array(z.object({
    context: z.string().optional().default(""),
    status: z.string().optional().default(""),
    description: z.string().nullable().optional(),
    target_url: z.string().nullable().optional(),
  })).nullable().optional(),
});

const ApiRun = z.object({
  id: z.number(),
  index_in_repo: z.number().optional(),
  status: z.string(),
  event: z.string().optional().default(""),
  workflow_id: z.string(),
  commit_sha: z.string().optional().default(""),
  prettyref: z.string().optional().default(""),
  html_url: z.string().optional().default(""),
  started: z.string().nullable().optional(),
  stopped: z.string().nullable().optional(),
});
type ApiRunT = z.infer<typeof ApiRun>;

const ApiRunList = z.object({
  total_count: z.number().optional(),
  workflow_runs: z.array(ApiRun).nullable().optional(),
});

const ApiJob = z.object({
  id: z.number(),
  name: z.string(),
  status: z.string(),
  attempt: z.number().optional().default(1),
});

const ApiDispatchRun = z.object({
  id: z.number(),
  run_number: z.number().optional(),
  jobs: z.array(z.string()).nullable().optional(),
});

// ---------------------------------------------------------------- helpers

function log(ctx: Ctx, msg: string, props: Record<string, unknown> = {}) {
  const l = ctx.logger as
    | { info?: (m: string, p: Record<string, unknown>) => void }
    | undefined;
  l?.info?.(msg, props);
}

function client(ctx: Ctx, hooks: TestHooks): ForgejoClient {
  return new ForgejoClient(ctx.globalArgs, hooks._fetch);
}

function now(hooks: TestHooks): number {
  return hooks._now ? hooks._now() : Date.now();
}

function sleep(hooks: TestHooks, ms: number): Promise<void> {
  return hooks._sleep
    ? hooks._sleep(ms)
    : new Promise((r) => setTimeout(r, ms));
}

/** The token's user; refuses a site administrator. */
async function actor(c: ForgejoClient): Promise<string> {
  const me = await getTokenUser(c);
  if (me.is_admin) {
    throw new Error(
      `the token's user ${me.login} is a site administrator; @dmc/forgejo/repo takes only a normal account's token`,
    );
  }
  return me.login;
}

function repoPath(owner: string, repo: string): string {
  return `/repos/${seg(owner)}/${seg(repo)}`;
}

/** Path of a branch, each part encoded. */
function branchPath(branch: string): string {
  return branch.split("/").map(seg).join("/");
}

/** Data name part of a workflow file: stem and extension. */
export function workflowKey(workflow: string): string {
  const m = WORKFLOW_RE.exec(workflow);
  if (!m) throw new Error(`bad workflow file name ${workflow}`);
  return `${m[1]}-${m[2]}`;
}

/** First 8 hex characters of SHA-256 of a text. */
async function hash8(text: string): Promise<string> {
  const d = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return Array.from(
    new Uint8Array(d).slice(0, 4),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
}

/** Data name of an openPullRequest record: owner, repo, a readable form of
 *  the head and a hash of the exact head, so two heads never share a name. */
export async function pullRequestKey(
  owner: string,
  repo: string,
  head: string,
): Promise<string> {
  const readable = head.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(
    /^-|-$/g,
    "",
  ).slice(0, 60);
  return `${owner}--${repo}--pr--${readable}-${await hash8(head)}`;
}

/** Last `n` lines of a log, without control characters, each line shortened. */
export function logTail(text: string, n: number): string[] {
  if (n <= 0) return [];
  const lines = text.replace(/\r\n?/g, "\n").split("\n");
  while (lines.length && lines[lines.length - 1] === "") lines.pop();
  return lines.slice(-n).map((l) => {
    // deno-lint-ignore no-control-regex
    const clean = l.replace(/\x1b\[[0-9;?]*[A-Za-z]/g, "").replace(
      // deno-lint-ignore no-control-regex
      /[\x00-\x08\x0b-\x1f\x7f]/g,
      "",
    );
    return clean.length > MAX_LOG_LINE
      ? clean.slice(0, MAX_LOG_LINE) + "…"
      : clean;
  });
}

async function branchExists(
  c: ForgejoClient,
  owner: string,
  repo: string,
  branch: string,
): Promise<boolean> {
  const a = await c.call({
    method: "GET",
    path: `${repoPath(owner, repo)}/branches/${branchPath(branch)}`,
  });
  if (a.status === 404) return false;
  if (a.status !== 200) {
    throw new Error(`GET branch ${branch}: HTTP ${a.status}`);
  }
  return true;
}

/** Read a repository; null when it does not exist or the token cannot see it. */
async function readRepo(
  c: ForgejoClient,
  owner: string,
  repo: string,
): Promise<z.infer<typeof ApiRepo> | null> {
  const a = await c.call({ method: "GET", path: repoPath(owner, repo) });
  if (a.status === 404) return null;
  if (a.status !== 200) {
    throw new Error(`GET ${repoPath(owner, repo)}: HTTP ${a.status}`);
  }
  return ApiRepo.parse(a.body);
}

/** The open pull request from head to base in the same repository, if any. */
async function findOpenPull(
  c: ForgejoClient,
  owner: string,
  repo: string,
  repoId: number,
  head: string,
  base: string,
): Promise<ApiPullT | null> {
  for (let page = 1; page <= MAX_PR_PAGES; page++) {
    const a = await c.expect({
      method: "GET",
      path: `${repoPath(owner, repo)}/pulls?state=open&limit=50&page=${page}`,
    }, [200]);
    const list = z.array(ApiPull).parse(a.body ?? []);
    const hit = list.find((p) =>
      p.head.ref === head && p.base.ref === base &&
      (p.head.repo_id === undefined || p.head.repo_id === repoId)
    );
    if (hit) return hit;
    if (list.length < 50) return null;
  }
  throw new Error(
    `more than ${
      MAX_PR_PAGES * 50
    } open pull requests in ${owner}/${repo}; refusing to guess`,
  );
}

// ---------------------------------------------------------------- methods

async function openPullRequest(
  args: OpenPullRequestArgsT & TestHooks,
  ctx: Ctx,
): Promise<{ dataHandles: { name: string }[] }> {
  const c = client(ctx, args);
  const { owner, repo, head, base, title } = args;
  log(
    ctx,
    "openPullRequest {owner}/{repo} {head} -> {base} (dryRun {dryRun})",
    {
      owner,
      repo,
      head,
      base,
      dryRun: args.dryRun,
    },
  );
  const who = await actor(c);
  const blockers: string[] = [];
  let existing: ApiPullT | null = null;

  if (head === base) blockers.push("head and base are the same branch");
  const r = await readRepo(c, owner, repo);
  if (!r) {
    blockers.push(
      `${owner}/${repo} does not exist or the token cannot read it`,
    );
  } else {
    if (r.archived) blockers.push(`${owner}/${repo} is archived`);
    if (!r.has_pull_requests) {
      blockers.push(`${owner}/${repo} has pull requests turned off`);
    }
    if (!blockers.length) {
      if (!(await branchExists(c, owner, repo, head))) {
        blockers.push(`branch ${head} does not exist in ${owner}/${repo}`);
      }
      if (!(await branchExists(c, owner, repo, base))) {
        blockers.push(`branch ${base} does not exist in ${owner}/${repo}`);
      }
    }
    if (!blockers.length) {
      existing = await findOpenPull(c, owner, repo, r.id, head, base);
    }
  }

  let status: z.infer<typeof Status>;
  let pr: ApiPullT | null = existing;
  if (blockers.length) status = "blocked";
  else if (existing) status = "unchanged";
  else if (args.dryRun) status = "planned";
  else {
    const a = await c.expect({
      method: "POST",
      path: `${repoPath(owner, repo)}/pulls`,
      body: { base, head, title, body: args.body },
    }, [201]);
    pr = ApiPull.parse(a.body);
    if (pr.head.ref !== head || pr.base.ref !== base) {
      throw new Error(
        `Forgejo opened pull request #${pr.number} from ${pr.head.ref} to ${pr.base.ref}, not ${head} to ${base}`,
      );
    }
    status = "applied";
  }

  const record = PullRequestRecord.parse({
    owner,
    repo,
    head,
    base,
    title,
    status,
    blockers,
    number: pr?.number ?? null,
    url: pr?.html_url ?? null,
    state: pr?.state ?? null,
    headSha: pr?.head.sha ?? null,
    actor: who,
    timestamp: new Date(now(args)).toISOString(),
  });
  const name = await pullRequestKey(owner, repo, head);
  const h = await ctx.writeResource("pullRequest", name, record);
  log(ctx, "openPullRequest {status} {owner}/{repo} {head} -> {base}", {
    status,
    owner,
    repo,
    head,
    base,
    number: record.number,
    data: name,
  });
  if (status === "blocked") {
    throw new Error(`openPullRequest blocked: ${blockers.join("; ")}`);
  }
  return { dataHandles: [h] };
}

async function pullRequestStatus(
  args: PullRequestStatusArgsT & TestHooks,
  ctx: Ctx,
): Promise<{ dataHandles: { name: string }[] }> {
  const c = client(ctx, args);
  const { owner, repo, number } = args;
  log(ctx, "pullRequestStatus reading {owner}/{repo}#{number}", {
    owner,
    repo,
    number,
  });
  const who = await actor(c);
  const a = await c.call({
    method: "GET",
    path: `${repoPath(owner, repo)}/pulls/${number}`,
  });
  if (a.status === 404) {
    throw new Error(`pull request ${owner}/${repo}#${number} does not exist`);
  }
  if (a.status !== 200) {
    throw new Error(`GET pull request #${number}: HTTP ${a.status}`);
  }
  const pr = ApiPull.parse(a.body);
  if (!SHA_RE.test(pr.head.sha)) {
    throw new Error(`pull request #${number} has no valid head commit`);
  }
  const s = ApiCombinedStatus.parse(
    (await c.expect({
      method: "GET",
      path: `${repoPath(owner, repo)}/commits/${pr.head.sha}/status`,
    }, [200])).body,
  );
  const checks = (s.statuses ?? []).map((x) => ({
    context: x.context,
    status: x.status,
    description: x.description ?? "",
    targetUrl: x.target_url ?? "",
  })).sort((x, y) => x.context.localeCompare(y.context));
  const record = PullRequestStatusRecord.parse({
    owner,
    repo,
    number: pr.number,
    title: pr.title,
    url: pr.html_url,
    state: pr.state,
    draft: pr.draft,
    merged: pr.merged,
    mergedAt: pr.merged_at ?? null,
    mergedBy: pr.merged_by?.login ?? null,
    mergeCommitSha: pr.merge_commit_sha ?? null,
    mergeable: pr.mergeable,
    head: pr.head.ref,
    headSha: pr.head.sha,
    base: pr.base.ref,
    checksState: checks.length && s.state ? s.state : "none",
    checks,
    actor: who,
    timestamp: new Date(now(args)).toISOString(),
  });
  const name = `${owner}--${repo}--pr-${number}`;
  const h = await ctx.writeResource("pullRequestStatus", name, record);
  log(
    ctx,
    "pullRequestStatus {owner}/{repo}#{number}: {state}, merged {merged}, checks {checksState}",
    {
      owner,
      repo,
      number,
      state: record.state,
      merged: record.merged,
      checksState: record.checksState,
    },
  );
  return { dataHandles: [h] };
}

/** Path of the workflow file in the repository at a ref, or null. */
async function findWorkflowFile(
  c: ForgejoClient,
  owner: string,
  repo: string,
  workflow: string,
  ref: string,
): Promise<string | null> {
  for (const dir of WORKFLOW_DIRS) {
    const path = `${dir}/${workflow}`;
    const a = await c.call({
      method: "GET",
      path: `${repoPath(owner, repo)}/contents/${
        path.split("/").map(seg).join("/")
      }?ref=${seg(ref)}`,
    });
    if (a.status === 200) return path;
    if (a.status !== 404) {
      throw new Error(`GET contents ${path}: HTTP ${a.status}`);
    }
  }
  return null;
}

async function dispatchWorkflow(
  args: DispatchWorkflowArgsT & TestHooks,
  ctx: Ctx,
): Promise<{ dataHandles: { name: string }[] }> {
  const c = client(ctx, args);
  const { owner, repo, workflow, ref, inputs } = args;
  log(
    ctx,
    "dispatchWorkflow {owner}/{repo} {workflow} on {ref} (dryRun {dryRun})",
    {
      owner,
      repo,
      workflow,
      ref,
      dryRun: args.dryRun,
    },
  );
  const who = await actor(c);
  const blockers: string[] = [];
  let workflowPath: string | null = null;

  const r = await readRepo(c, owner, repo);
  if (!r) {
    blockers.push(
      `${owner}/${repo} does not exist or the token cannot read it`,
    );
  } else {
    if (r.archived) blockers.push(`${owner}/${repo} is archived`);
    if (!r.has_actions) {
      blockers.push(`${owner}/${repo} has Actions turned off`);
    }
    if (!blockers.length && !(await branchExists(c, owner, repo, ref))) {
      blockers.push(`branch ${ref} does not exist in ${owner}/${repo}`);
    }
    if (!blockers.length) {
      workflowPath = await findWorkflowFile(c, owner, repo, workflow, ref);
      if (!workflowPath) {
        blockers.push(
          `${workflow} is not in ${WORKFLOW_DIRS.join(" or ")} on ${ref}`,
        );
      }
    }
  }

  let status: z.infer<typeof Status>;
  let run: z.infer<typeof ApiDispatchRun> | null = null;
  let afterError: string | null = null;
  if (blockers.length) status = "blocked";
  else if (args.dryRun) status = "planned";
  else {
    const a = await c.expect({
      method: "POST",
      path: `${repoPath(owner, repo)}/actions/workflows/${
        seg(workflow)
      }/dispatches`,
      body: { ref, inputs, return_run_info: true },
    }, [201, 204]);
    status = "applied";
    const parsed = ApiDispatchRun.safeParse(a.body);
    if (a.status === 201 && parsed.success) run = parsed.data;
    else {
      afterError =
        `Forgejo started ${workflow} but gave no run id (HTTP ${a.status}); waitRun cannot follow it by runId`;
    }
  }

  const base = new URL(ctx.globalArgs.apiUrl).origin;
  const record = DispatchRecord.parse({
    owner,
    repo,
    workflow,
    workflowPath,
    ref,
    inputs,
    status,
    blockers,
    runId: run?.id ?? null,
    runNumber: run?.run_number ?? null,
    jobs: run?.jobs ?? [],
    url: run?.run_number
      ? `${base}/${owner}/${repo}/actions/runs/${run.run_number}`
      : null,
    actor: who,
    timestamp: new Date(now(args)).toISOString(),
  });
  const name = `${owner}--${repo}--dispatch--${workflowKey(workflow)}`;
  const h = await ctx.writeResource("dispatch", name, record);
  log(ctx, "dispatchWorkflow {status} {owner}/{repo} {workflow} on {ref}", {
    status,
    owner,
    repo,
    workflow,
    ref,
    runId: record.runId,
    url: record.url,
  });
  if (status === "blocked") {
    throw new Error(`dispatchWorkflow blocked: ${blockers.join("; ")}`);
  }
  if (afterError) throw new Error(afterError);
  return { dataHandles: [h] };
}

/** An error worth another read: a network failure or HTTP 5xx. */
class TransientError extends Error {}

/** Read the run that the arguments name; null when none matches yet. */
async function readRun(
  c: ForgejoClient,
  args: WaitRunArgsT,
): Promise<{ run: ApiRunT | null; matches: number; truncated: boolean }> {
  const base = repoPath(args.owner, args.repo);
  const path = args.runId !== undefined
    ? `${base}/actions/runs/${args.runId}`
    : `${base}/actions/runs?${new URLSearchParams({
      workflow_id: args.workflow,
      head_sha: args.headSha!,
      event: args.event!,
      limit: "50",
    })}`;
  let a;
  try {
    a = await c.call({ method: "GET", path });
  } catch (err) {
    throw new TransientError((err as Error).message);
  }
  if (a.status >= 500 || a.status === 429) {
    throw new TransientError(`GET ${path}: HTTP ${a.status}`);
  }
  if (args.runId !== undefined) {
    if (a.status === 404) {
      throw new Error(
        `run ${args.runId} does not exist in ${args.owner}/${args.repo}`,
      );
    }
    if (a.status !== 200) throw new Error(`GET ${path}: HTTP ${a.status}`);
    const run = ApiRun.parse(a.body);
    if (run.workflow_id !== args.workflow) {
      throw new Error(
        `run ${args.runId} belongs to ${run.workflow_id}, not ${args.workflow}`,
      );
    }
    return { run, matches: 1, truncated: false };
  }
  if (a.status !== 200) throw new Error(`GET ${path}: HTTP ${a.status}`);
  const list = ApiRunList.parse(a.body);
  const page = list.workflow_runs ?? [];
  // Forgejo gives the newest runs first, so the newest match is on this page
  // even when more runs match than one page holds.
  const truncated = (list.total_count ?? page.length) > page.length;
  const runs = page.filter((r) =>
    r.workflow_id === args.workflow && r.commit_sha === args.headSha &&
    r.event === args.event
  );
  if (!runs.length) return { run: null, matches: 0, truncated };
  runs.sort((x, y) => y.id - x.id);
  return { run: runs[0], matches: runs.length, truncated };
}

async function waitRun(
  args: WaitRunArgsT & TestHooks,
  ctx: Ctx,
): Promise<{ dataHandles: { name: string }[] }> {
  const c = client(ctx, args);
  log(
    ctx,
    "waitRun {owner}/{repo} {workflow} ({selector}), up to {timeoutSeconds}s",
    {
      owner: args.owner,
      repo: args.repo,
      workflow: args.workflow,
      selector: args.runId !== undefined
        ? `run ${args.runId}`
        : `${args.event} ${args.headSha}`,
      timeoutSeconds: args.timeoutSeconds,
    },
  );
  const who = await actor(c);
  const started = now(args);
  const deadline = started + args.timeoutSeconds * 1000;
  let run: ApiRunT | null = null;
  let matches = 0;
  let truncated = false;
  let lastError: string | null = null;

  for (;;) {
    try {
      const got = await readRun(c, args);
      run = got.run ?? run;
      matches = got.matches;
      truncated = got.truncated;
      lastError = got.run ? null : "no matching run yet";
      if (got.run && TERMINAL_STATES.includes(got.run.status)) break;
    } catch (err) {
      if (!(err instanceof TransientError)) throw err;
      lastError = redact(err.message, [ctx.globalArgs.token]);
    }
    if (now(args) + args.pollSeconds * 1000 > deadline) break;
    await sleep(args, args.pollSeconds * 1000);
  }

  const ended = run !== null && TERMINAL_STATES.includes(run.status);
  const outcome = !ended
    ? "timeout"
    : run!.status === "success"
    ? "success"
    : "failed";

  const jobs: z.infer<typeof JobRow>[] = [];
  const failedJobLogs: z.infer<typeof JobLog>[] = [];
  if (ended) {
    const base = repoPath(args.owner, args.repo);
    const list = z.array(ApiJob).parse(
      (await c.expect({
        method: "GET",
        path: `${base}/actions/runs/${run!.id}/jobs`,
      }, [200])).body ?? [],
    );
    for (const j of list) {
      jobs.push({
        id: j.id,
        name: j.name,
        status: j.status,
        attempt: j.attempt,
      });
      if (
        args.logTailLines > 0 &&
        (j.status === "failure" || j.status === "cancelled")
      ) {
        let lines: string[];
        try {
          const l = await c.expect({
            method: "GET",
            path: `${base}/actions/jobs/${j.id}/logs`,
            accept: "text/plain",
            raw: true,
          }, [200, 206]);
          // The job log should not hold this token; remove it if it does.
          lines = logTail(String(l.body ?? ""), args.logTailLines).map((x) =>
            x.split(ctx.globalArgs.token).join("[REDACTED]")
          );
        } catch (err) {
          lines = [
            `(log not read: ${
              redact((err as Error).message, [ctx.globalArgs.token])
            })`,
          ];
        }
        failedJobLogs.push({ jobId: j.id, name: j.name, lines });
      }
    }
  }

  const record = RunRecord.parse({
    owner: args.owner,
    repo: args.repo,
    workflow: args.workflow,
    selector: {
      runId: args.runId ?? null,
      headSha: args.headSha ?? null,
      event: args.event ?? null,
    },
    outcome,
    status: run?.status ?? null,
    lastError: outcome === "timeout" ? lastError : null,
    matches,
    truncated,
    runId: run?.id ?? null,
    runNumber: run?.index_in_repo ?? null,
    event: run?.event ?? null,
    headSha: run?.commit_sha || null,
    ref: run?.prettyref || null,
    url: run?.html_url || null,
    started: run?.started ?? null,
    stopped: run?.stopped ?? null,
    waitedSeconds: Math.round((now(args) - started) / 1000),
    jobs,
    failedJobLogs,
    actor: who,
    timestamp: new Date(now(args)).toISOString(),
  });
  const name = `${args.owner}--${args.repo}--run--${
    workflowKey(args.workflow)
  }`;
  const h = await ctx.writeResource("run", name, record);
  log(ctx, "waitRun {workflow} run {runId}: {outcome} ({status})", {
    workflow: args.workflow,
    runId: record.runId,
    outcome,
    status: record.status,
    url: record.url,
  });
  if (outcome === "timeout") {
    throw new Error(
      `${args.workflow} run ${
        record.runId ?? "(not found)"
      } did not end within ${args.timeoutSeconds}s${
        lastError ? `: ${lastError}` : ` (state ${record.status})`
      }`,
    );
  }
  if (outcome === "failed" && args.requireSuccess) {
    const bad = jobs.filter((j) =>
      j.status !== "success" && j.status !== "skipped"
    )
      .map((j) => `${j.name}: ${j.status}`);
    throw new Error(
      `${args.workflow} run ${record.runId} ended ${record.status}${
        bad.length ? ` (${bad.join(", ")})` : ""
      }; ${record.url ?? ""}`.trim(),
    );
  }
  return { dataHandles: [h] };
}

// ---------------------------------------------------------------- model

/** The `@dmc/forgejo/repo` model type. */
export const model = {
  type: "@dmc/forgejo/repo",
  version: "2026.12.06.1",
  globalArguments: ForgejoUserConnectionArgs,
  resources: {
    pullRequest: {
      description: "Plan and result of an openPullRequest run",
      schema: PullRequestRecord,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    pullRequestStatus: {
      description:
        "State, merge result and commit status of a pull request, read by pullRequestStatus",
      schema: PullRequestStatusRecord,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    dispatch: {
      description: "Plan and result (run id) of a dispatchWorkflow run",
      schema: DispatchRecord,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    run: {
      description:
        "End state, jobs and failed job log tails of a Forgejo Actions run, read by waitRun",
      schema: RunRecord,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  checks: {
    "valid-connection": {
      description: "apiUrl is an https base URL with no path or credentials",
      labels: ["policy"],
      execute: (context: { globalArgs: ForgejoConnection }) =>
        Promise.resolve(validateConnection(context.globalArgs)),
    },
    "token-is-not-admin": {
      description:
        "The token is accepted and does not belong to a site administrator",
      labels: ["live"],
      execute: async (context: { globalArgs: ForgejoConnection }) => {
        const g = context.globalArgs;
        if (hasUnresolvedConnection(g)) return { pass: true };
        try {
          await actor(new ForgejoClient(g));
          return { pass: true };
        } catch (err) {
          return {
            pass: false,
            errors: [
              `${
                (err as Error).message
              }. Fix the cause, or skip with --skip-check-label live.`,
            ],
          };
        }
      },
    },
  },
  methods: {
    openPullRequest: {
      description:
        "Open a pull request from a branch to another branch of the same repository. An open pull request from the same head to the same base is reported unchanged and not opened again (its title and body are not changed). " +
        "Dry run by default; a blocker fails the run (missing repository or branch, archived repository, pull requests off, head equal to base). The data name is {owner}--{repo}--pr--{head}-{hash}; read later states with pullRequestStatus. There is no merge method. " +
        "Needs: a normal account's token with write:repository and read:user.",
      arguments: OpenPullRequestArgs,
      execute: (args: OpenPullRequestArgsT & TestHooks, context: Ctx) =>
        openPullRequest(args, context),
    },
    pullRequestStatus: {
      description:
        "Read one pull request once: open or closed, draft, merged (when and by whom, merge commit), mergeable, head and base, and the combined commit status of the head with each status context. Changes nothing and never polls. " +
        "Data name {owner}--{repo}--pr-{number}. " +
        "Needs: a normal account's token with read:repository and read:user.",
      arguments: PullRequestStatusArgs,
      execute: (args: PullRequestStatusArgsT & TestHooks, context: Ctx) =>
        pullRequestStatus(args, context),
    },
    dispatchWorkflow: {
      description:
        "Start a Forgejo Actions workflow that has a workflow_dispatch trigger, on a branch, with string inputs, and record the run id, run number and jobs that Forgejo gives back, for waitRun. Every run starts a new run: this method is not idempotent. Inputs are stored in data; never pass a secret. " +
        "Dry run by default; a blocker fails the run (missing repository, branch or workflow file, archived repository, Actions off). Data name {owner}--{repo}--dispatch--{stem}-{ext}. " +
        "Needs: a normal account's token with write:repository and read:user.",
      arguments: DispatchWorkflowArgs,
      execute: (args: DispatchWorkflowArgsT & TestHooks, context: Ctx) =>
        dispatchWorkflow(args, context),
    },
    waitRun: {
      description:
        "Wait until a Forgejo Actions run ends, reading it every pollSeconds up to timeoutSeconds, then record its state, its jobs and the last log lines of each failed or cancelled job. Name the run by runId (from dispatchWorkflow) or by headSha and event (a push, pull request or schedule run; the run may appear after the method starts). The run must belong to the workflow given. " +
        "Fails when the run does not end in time, and, with requireSuccess (default), when it ends with any state but success. Network errors, HTTP 429 and HTTP 5xx are read again; other errors fail at once. Changes nothing in Forgejo. " +
        "It holds the model lock while it waits: give waits their own definition. Data name {owner}--{repo}--run--{stem}-{ext}. " +
        "Needs: a normal account's token with read:repository and read:user.",
      arguments: WaitRunArgs,
      execute: (args: WaitRunArgsT & TestHooks, context: Ctx) =>
        waitRun(args, context),
    },
  },
};
