/**
 * `@dmc/forgejo/ci-guard` — a busy guard for `@dmc/patch`: it says busy while
 * Forgejo Actions jobs run on a runner pool, so patching the machines that CI
 * needs (the Forgejo server, the hypervisor of the runners) waits for them.
 *
 * Busy guard contract (see the `@dmc/patch` README, "Busy guards"):
 *
 * - `busy({ host, drained? })` reads the token owner's waiting and running jobs
 *   (GET /user/actions/runners/jobs) and keeps those that run on one of the
 *   pool's labels. Busy while one
 *   runs. With `drained: true` it also reads the owner's runners (GET
 *   /user/actions/runners) and says busy while a pool runner is idle or
 *   offline, because such a runner could still take a job: a drain takes a
 *   little time to remove them. It writes one `ciBusy` resource with `busy`,
 *   `reason` and `items`. Read-only.
 * - `drain({ host })` and `resume({ host })` do not use the Forgejo token. They
 *   run `exec` with the command `drain` or `resume` on a behavior you name
 *   (`drainModel`, an `@swamp/ssh` definition, on `drainHost`), and require the
 *   last line of its output to be `result: drained` or `result: not-drained`.
 *   The command on that host stops or starts the pool; while drained, new jobs
 *   wait in Forgejo's queue.
 *
 * `host` is the machine that `@dmc/patch` is about to change. The answer does
 * not depend on it (one pool serves every host); it names the data. Every
 * failure throws, and `@dmc/patch` counts a failed guard as busy.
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
  ForgejoReadConnectionArgs,
  getTokenUser,
  hasUnresolvedConnection,
  validateConnection,
} from "./lib/forgejo.ts";

/** What swamp's runModel returns (the fields used). */
interface RunModelResult {
  ok: boolean;
  error?: { message?: string } | null;
  resources?: Array<{ attributes?: Record<string, unknown> }>;
}

/** The part of swamp's method context these methods use. */
interface Ctx {
  globalArgs: ForgejoConnection;
  logger?: unknown;
  writeResource: (
    spec: string,
    name: string,
    data: unknown,
  ) => Promise<{ name: string }>;
  runModel?: (opts: {
    definition: string;
    method: string;
    arguments?: Record<string, unknown>;
  }) => Promise<RunModelResult>;
}

/** Hidden test hooks. Not method arguments in the schemas, so swamp strips them. */
interface TestHooks {
  _fetch?: Fetcher;
}

/** Host names: they name the data, so letters, digits and `._-` only. */
export const HOST_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;

/** runs-on label names. */
export const LABEL_RE = /^[a-z0-9][a-z0-9_.-]{0,62}$/;

/** Pages of runners that busy reads, 50 each. */
const MAX_RUNNER_PAGES = 20;

/** Characters of the drain command's output kept in data. */
const MAX_OUTPUT = 2000;

const Host = z.string().regex(
  HOST_RE,
  "host: letters, digits and ._- , 1 to 63 characters",
).describe("The machine @dmc/patch is about to change (it names the data)");

const BusyArgs = z.object({
  host: Host,
  drained: z.boolean().default(false).describe(
    "Set by @dmc/patch after a drain: also busy while a pool runner is idle or offline (it could still take a job)",
  ),
  labels: z.array(z.string().regex(LABEL_RE)).min(1).default([
    "bootc",
    "bootc-root",
  ]).describe(
    "The runs-on label names of the pool's jobs (without :host); a job with any one of them is a pool job",
  ),
  runnerPrefix: z.string().regex(/^[a-z0-9][a-z0-9_.-]{0,30}$/).default(
    "runner-",
  ).describe(
    "Name prefix of the pool's runners: a runner named <prefix><digits> is a pool runner",
  ),
});
type BusyArgsT = z.infer<typeof BusyArgs>;

/** Global arguments: the read-only Forgejo connection, and where drain and
 *  resume run. @dmc/patch calls drain and resume with `host` only, so the
 *  drain target is part of the definition, not of the call. */
export const CiGuardGlobalArgs = ForgejoReadConnectionArgs.extend({
  drainModel: z.string().min(1).optional().describe(
    "The @swamp/ssh definition whose exec runs the drain command on drainHost. Needed by drain and resume only",
  ),
  drainHost: z.string().min(1).optional().describe(
    "The host name, in that definition, of the machine that runs the pool. Needed by drain and resume only",
  ),
  drainTimeoutSec: z.number().int().min(5).max(300).default(60).describe(
    "Time limit of the drain command",
  ),
});
type CiGuardGlobals = z.infer<typeof CiGuardGlobalArgs>;

const DrainArgs = z.object({ host: Host });
type DrainArgsT = z.infer<typeof DrainArgs>;

const BusyRecord = z.object({
  host: z.string(),
  busy: z.boolean(),
  reason: z.string(),
  items: z.array(z.string()),
  running: z.number().int(),
  waiting: z.number().int(),
  drained: z.boolean(),
  undrainedRunners: z.number().int(),
  timestamp: z.string(),
});

const DrainRecord = z.object({
  host: z.string(),
  action: z.enum(["drain", "resume"]),
  drained: z.boolean(),
  output: z.string(),
  timestamp: z.string(),
});

/** A job of GET /user/actions/runners/jobs (ActionRunJob, the fields used). */
export const ApiJob = z.object({
  id: z.number(),
  name: z.string().optional(),
  runs_on: z.array(z.string()).nullable().optional(),
  status: z.string(),
}).passthrough();
export type ApiJobT = z.infer<typeof ApiJob>;

/** A runner of GET /user/actions/runners (ActionRunner, the fields used). */
export const ApiRunner = z.object({
  id: z.number(),
  name: z.string(),
  status: z.string(),
}).passthrough();
export type ApiRunnerT = z.infer<typeof ApiRunner>;

function log(ctx: Ctx, msg: string, props: Record<string, unknown>): void {
  const l = ctx.logger as
    | { info?: (m: string, p: Record<string, unknown>) => void }
    | undefined;
  l?.info?.(msg, props);
}

/** True when the job runs on one of these labels. */
export function onPool(job: ApiJobT, labels: string[]): boolean {
  return (job.runs_on ?? []).some((l) => labels.includes(l));
}

/** The token owner's waiting and running jobs that run on one of these
 *  labels. The filter is ours: Forgejo's `labels=` keeps only the jobs that
 *  have every label given (`ItRunsOn` is a subset test), so `bootc,bootc-root`
 *  would match no job of a pool whose jobs use one label each. */
export async function listJobs(
  c: ForgejoClient,
  labels: string[],
): Promise<ApiJobT[]> {
  const a = await c.expect({
    method: "GET",
    path: "/user/actions/runners/jobs",
  }, [200]);
  // Forgejo 16 answers null when there is no job.
  if (a.body === null) return [];
  if (!Array.isArray(a.body)) throw new Error("jobs: the answer is not a list");
  return a.body.map((j) => ApiJob.parse(j)).filter((j) => onPool(j, labels));
}

/** The token owner's runners, all pages. */
export async function listRunners(c: ForgejoClient): Promise<ApiRunnerT[]> {
  const out: ApiRunnerT[] = [];
  for (let page = 1; page <= MAX_RUNNER_PAGES; page++) {
    const a = await c.expect({
      method: "GET",
      path: `/user/actions/runners?page=${page}&limit=50`,
    }, [200]);
    const b = a.body as { runners?: unknown; data?: unknown } | unknown[];
    const list = Array.isArray(b) ? b : (b as { runners?: unknown })?.runners ??
      (b as { data?: unknown })?.data;
    if (!Array.isArray(list)) {
      throw new Error("runners: the answer is not a list");
    }
    out.push(...list.map((r) => ApiRunner.parse(r)));
    if (list.length < 50) return out;
  }
  throw new Error(`runners: more than ${MAX_RUNNER_PAGES} pages`);
}

/** True for a pool runner's name: `<prefix><digits>`. */
export function isPoolRunner(name: string, prefix: string): boolean {
  return name.startsWith(prefix) && /^[0-9]+$/.test(name.slice(prefix.length));
}

/** The verdict from the jobs and, after a drain, the pool's runners (null
 *  when they were not read). A runner that is not `active` (running a job, so
 *  already counted as a job) could still take a job. */
export function verdict(
  host: string,
  jobs: ApiJobT[],
  runners: ApiRunnerT[] | null,
  prefix: string,
): z.infer<typeof BusyRecord> {
  const running = jobs.filter((j) => j.status === "running");
  const waiting = jobs.filter((j) => j.status === "waiting").length;
  const items = running.map((j) => `job ${j.id}${j.name ? ` ${j.name}` : ""}`);
  const undrained = (runners ?? []).filter((r) =>
    isPoolRunner(r.name, prefix) && r.status !== "active"
  );
  for (const r of undrained) items.push(`runner ${r.name} ${r.status}`);
  const reasons: string[] = [];
  if (running.length) reasons.push(`${running.length} Actions job(s) running`);
  if (undrained.length) {
    reasons.push(
      `drain not complete: ${undrained.length} pool runner(s) could still take a job`,
    );
  }
  return {
    host,
    busy: reasons.length > 0,
    reason: reasons.join("; "),
    items,
    running: running.length,
    waiting,
    drained: runners !== null,
    undrainedRunners: undrained.length,
    timestamp: new Date().toISOString(),
  };
}

/** The state the drain command printed last: true for `result: drained`,
 *  false for `result: not-drained`, null for anything else. */
export function drainState(stdout: string): boolean | null {
  const last = stdout.trim().split("\n").at(-1)?.trim() ?? "";
  if (last === "result: drained") return true;
  if (last === "result: not-drained") return false;
  return null;
}

async function busy(args: BusyArgsT, ctx: Ctx, fetcher?: Fetcher) {
  log(ctx, "CI guard for {host}: reading jobs on {labels}{runners}", {
    host: args.host,
    labels: args.labels.join(", "),
    runners: args.drained ? " and the pool's runners" : "",
  });
  const c = new ForgejoClient(ctx.globalArgs, fetcher);
  const jobs = await listJobs(c, args.labels);
  const runners = args.drained ? await listRunners(c) : null;
  const v = BusyRecord.parse(
    verdict(args.host, jobs, runners, args.runnerPrefix),
  );
  log(ctx, "CI guard for {host}: {state} ({reason})", {
    host: args.host,
    state: v.busy ? "busy" : "free",
    reason: v.reason || `${v.waiting} waiting, none running`,
  });
  const h = await ctx.writeResource("ciBusy", `ci-busy-${args.host}`, v);
  return { dataHandles: [h] };
}

async function drainRequest(
  action: "drain" | "resume",
  args: DrainArgsT,
  ctx: Ctx,
) {
  const g = ctx.globalArgs as CiGuardGlobals;
  if (!g.drainModel || !g.drainHost) {
    throw new Error(
      `${action}: set drainModel and drainHost in the definition's globalArguments`,
    );
  }
  if (!ctx.runModel) {
    throw new Error(
      `${action}: context.runModel is not available in this execution`,
    );
  }
  log(ctx, "runner pool {action} for {host}: exec on {model}", {
    action,
    host: args.host,
    model: g.drainModel,
  });
  const res = await ctx.runModel({
    definition: g.drainModel,
    method: "exec",
    arguments: {
      hosts: g.drainHost,
      command: action,
      captureOutput: true,
      timeoutSec: g.drainTimeoutSec ?? 60,
    },
  });
  if (!res.ok) {
    throw new Error(
      `${g.drainModel} exec ${action} failed: ${
        res.error?.message ?? "no error text"
      }`,
    );
  }
  const all = (res.resources ?? []).map((r) => r.attributes ?? {});
  const run = all.find((a) => a.host === g.drainHost) ?? {};
  const stdout = typeof run.stdout === "string" ? run.stdout : "";
  const state = drainState(stdout);
  const want = action === "drain";
  if (state !== want) {
    throw new Error(
      `${action}: the drain command did not report ${
        want ? "drained" : "not-drained"
      } (output: ${stdout.trim().slice(-200) || "none"})`,
    );
  }
  log(ctx, "runner pool {action}: {state}", {
    action,
    state: state ? "drained" : "not drained",
  });
  const h = await ctx.writeResource(
    "ciDrain",
    `ci-${action}-${args.host}`,
    DrainRecord.parse({
      host: args.host,
      action,
      drained: state,
      output: stdout.slice(-MAX_OUTPUT),
      timestamp: new Date().toISOString(),
    }),
  );
  return { dataHandles: [h] };
}

// ---------------------------------------------------------------- model

/** The `@dmc/forgejo/ci-guard` model type. */
export const model = {
  type: "@dmc/forgejo/ci-guard",
  version: "2026.12.21.1",
  globalArguments: CiGuardGlobalArgs,
  upgrades: [
    {
      toVersion: "2026.12.21.1",
      description:
        "No schema change: the extension declares @swamp/ssh as a dependency, so drain and resume may call the drainModel",
      upgradeAttributes: (old: Record<string, unknown>) => old,
    },
  ],
  resources: {
    ciBusy: {
      description:
        "The guard's last answer for a host: running jobs and, after a drain, pool runners that could still take a job",
      schema: BusyRecord,
      lifetime: "infinite",
      garbageCollection: 20,
    },
    ciDrain: {
      description: "The last drain or resume of the runner pool for a host",
      schema: DrainRecord,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  checks: {
    "valid-connection": {
      description: "apiUrl is an https base URL with no path or credentials",
      labels: ["policy"],
      appliesTo: ["busy", "drain"],
      execute: (context: { globalArgs: ForgejoConnection }) =>
        Promise.resolve(validateConnection(context.globalArgs)),
    },
    "token-accepted": {
      description: "Forgejo accepts the token (GET /user)",
      labels: ["live"],
      appliesTo: ["busy", "drain"],
      execute: async (context: { globalArgs: ForgejoConnection }) => {
        const g = context.globalArgs;
        if (hasUnresolvedConnection(g)) return { pass: true };
        try {
          await getTokenUser(new ForgejoClient(g));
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
    busy: {
      description:
        "@dmc/patch busy guard: busy while Forgejo Actions jobs with the pool's labels run (GET /user/actions/runners/jobs); with drained: true also while a pool runner is idle or offline (GET /user/actions/runners). Read-only. " +
        "Data name ci-busy-{host}. Needs: a token with read:user of the account that owns the runners.",
      arguments: BusyArgs,
      execute: (args: BusyArgsT & TestHooks, context: Ctx) =>
        busy(BusyArgs.parse(args), context, args._fetch),
    },
    drain: {
      description:
        "@dmc/patch busy guard: stop the runner pool from starting jobs, by running `drain` with exec on drainModel (an @swamp/ssh definition); fails unless the output ends with `result: drained`. New jobs wait in Forgejo's queue. " +
        "Data name ci-drain-{host}. Does not use the Forgejo token.",
      arguments: DrainArgs,
      execute: (args: DrainArgsT, context: Ctx) =>
        drainRequest("drain", DrainArgs.parse(args), context),
    },
    resume: {
      description:
        "@dmc/patch busy guard: end the drain, by running `resume` with exec on drainModel; fails unless the output ends with `result: not-drained`. Waiting jobs start. Safe when not drained. " +
        "Data name ci-resume-{host}. Does not use the Forgejo token.",
      arguments: DrainArgs,
      execute: (args: DrainArgsT, context: Ctx) =>
        drainRequest("resume", DrainArgs.parse(args), context),
    },
  },
};
