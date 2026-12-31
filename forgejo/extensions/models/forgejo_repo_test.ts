import {
  assert,
  assertEquals,
  assertFalse,
  assertMatch,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1";
import { createModelTestContext } from "jsr:@systeminit/swamp-testing@0.20260604.20";
import {
  BRANCH_RE,
  logTail,
  model,
  pullRequestKey,
  WORKFLOW_RE,
  workflowKey,
} from "./forgejo_repo.ts";
import type { Fetcher } from "./lib/forgejo.ts";

const TOKEN = "b".repeat(40);
const globalArgs = { apiUrl: "https://forgejo.test", token: TOKEN };
const SHA = "1".repeat(40);
const SHA2 = "2".repeat(40);

interface Call {
  method: string;
  path: string;
  accept: string;
  body: unknown;
}

type Handler = (
  m: RegExpExecArray,
  body: unknown,
  url: URL,
) => { status: number; body?: unknown; text?: string };

class FakeForgejo {
  calls: Call[] = [];
  routes: [RegExp, Handler][] = [];
  isAdmin = false;

  constructor() {
    this.overrideRoute(
      /^GET \/user$/,
      () => ({
        status: 200,
        body: { id: 7, login: "r00k", is_admin: this.isAdmin },
      }),
    );
    this.overrideRoute(/^GET \/repos\/dmc\/my-app$/, () => ({
      status: 200,
      body: {
        id: 42,
        archived: false,
        has_pull_requests: true,
        has_actions: true,
      },
    }));
    this.overrideRoute(/^GET \/repos\/dmc\/my-app\/branches\/(.+)$/, (m) => ({
      status: ["main", "feat/runs"].includes(decodeURIComponent(m[1]))
        ? 200
        : 404,
      body: {},
    }));
  }

  overrideRoute(re: RegExp, h: Handler) {
    this.routes.unshift([re, h]);
  }

  writes(): Call[] {
    return this.calls.filter((c) => c.method !== "GET");
  }

  fetcher: Fetcher = (input, init) => {
    const url = new URL(input);
    assertEquals(url.origin, "https://forgejo.test");
    assertEquals(
      (init.headers as Record<string, string>)["Authorization"],
      `token ${TOKEN}`,
    );
    const path = url.pathname.replace(/^\/api\/v1/, "");
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    this.calls.push({
      method,
      path: path + url.search,
      accept: (init.headers as Record<string, string>)["Accept"],
      body,
    });
    for (const [re, h] of this.routes) {
      const m = re.exec(`${method} ${path}`);
      if (m) {
        const r = h(m, body, url);
        return Promise.resolve(
          new Response(
            r.text ?? (r.body === undefined ? null : JSON.stringify(r.body)),
            { status: r.status },
          ),
        );
      }
    }
    return Promise.resolve(
      new Response(JSON.stringify({ message: `no route ${method} ${path}` }), {
        status: 404,
      }),
    );
  };
}

type Ctx = Parameters<typeof model.methods.waitRun.execute>[1];

function setup() {
  const fj = new FakeForgejo();
  const t = createModelTestContext({ globalArgs });
  return { fj, ...t, context: t.context as unknown as Ctx };
}

function sleepDrivenClock() {
  let t = Date.UTC(2026, 11, 6, 12, 0, 0);
  const sleeps: number[] = [];
  return {
    sleeps,
    _now: () => t,
    _sleep: (ms: number) => {
      sleeps.push(ms);
      t += ms;
      return Promise.resolve();
    },
  };
}

function pull(n: number, head: string, base = "main", extra = {}) {
  return {
    number: n,
    title: `PR ${n}`,
    html_url: `https://forgejo.test/dmc/my-app/pulls/${n}`,
    state: "open",
    head: { ref: head, sha: SHA, repo_id: 42 },
    base: { ref: base, sha: SHA2, repo_id: 42 },
    ...extra,
  };
}

Deno.test("BRANCH_RE takes git branch names and refuses unsafe ones", () => {
  for (const ok of ["main", "feat/runs", "release-1.2", "a_b/c.d"]) {
    assert(BRANCH_RE.test(ok), ok);
  }
  for (
    const bad of [
      "-x",
      "/x",
      "a//b",
      "a..b",
      "a/.b",
      ".x",
      "x.lock",
      "x/",
      "x.",
      "a@{b",
      "a b",
      "a:b",
      "",
    ]
  ) {
    assertFalse(BRANCH_RE.test(bad), bad);
  }
});

Deno.test("WORKFLOW_RE and workflowKey keep stem and extension apart", () => {
  assertEquals(workflowKey("runner-selftest.yml"), "runner-selftest-yml");
  assertEquals(workflowKey("images.yaml"), "images-yaml");
  for (
    const bad of ["Images.yml", "a_b.yml", "../x.yml", "x.json", "a--b.yml"]
  ) {
    assertFalse(WORKFLOW_RE.test(bad), bad);
  }
});

Deno.test("pullRequestKey gives two similar heads two names", async () => {
  const a = await pullRequestKey("dmc", "my-app", "feat/a-b");
  const b = await pullRequestKey("dmc", "my-app", "feat-a/b");
  assertMatch(a, /^dmc--my-app--pr--feat-a-b-[0-9a-f]{8}$/);
  assertFalse(a === b);
});

Deno.test("logTail keeps the last lines without escapes or control characters", () => {
  const text = "one\n\x1b[31mtwo\x1b[0m\r\nthree\x07\n" + "x".repeat(400) +
    "\n\n";
  const t = logTail(text, 3);
  assertEquals(t.length, 3);
  assertEquals(t[0], "two");
  assertEquals(t[1], "three");
  assertEquals(t[2].length, 301);
  assertEquals(logTail(text, 0), []);
});

/** The shortest secret that redact() removes. */
const MIN_SECRET_CHARS = 8;

function holdsMinLengthPieceOf(text: string, secret: string): boolean {
  for (let i = 0; i + MIN_SECRET_CHARS <= secret.length; i++) {
    if (text.includes(secret.slice(i, i + MIN_SECRET_CHARS))) return true;
  }
  return false;
}

Deno.test("logTail removes a secret that the 300-character cut would split", () => {
  const secret = "0123456789abcdef0123456789abcdef01234567";
  const t = logTail("x".repeat(280) + secret + " end\n", 1, [secret]);
  assertEquals(t.length, 1);
  assertFalse(holdsMinLengthPieceOf(t[0], secret));
  assertStringIncludes(t[0], "[REDACTED]");
});

Deno.test("waitRun arguments need runId, or headSha and event", () => {
  const schema = model.methods.waitRun.arguments;
  const base = { owner: "dmc", repo: "my-app", workflow: "images.yml" };
  assertFalse(schema.safeParse(base).success);
  assertFalse(schema.safeParse({ ...base, headSha: SHA }).success);
  assert(schema.safeParse({ ...base, runId: 3 }).success);
  assert(schema.safeParse({ ...base, headSha: SHA, event: "push" }).success);
  assertFalse(
    schema.safeParse({ ...base, headSha: "abc", event: "push" }).success,
  );
});

Deno.test("hidden test hooks are not method arguments", () => {
  const parsed = model.methods.dispatchWorkflow.arguments.parse({
    owner: "dmc",
    repo: "my-app",
    workflow: "images.yml",
    _fetch: () => {},
  });
  assertFalse("_fetch" in parsed);
  assertEquals(parsed.dryRun, true);
});

Deno.test("the type has no merge method", () => {
  assertEquals(Object.keys(model.methods).sort(), [
    "dispatchWorkflow",
    "openPullRequest",
    "pullRequestStatus",
    "waitRun",
  ]);
});

Deno.test("every method refuses a site administrator's token", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.isAdmin = true;
  const err = await assertRejects(
    () =>
      model.methods.waitRun.execute({
        owner: "dmc",
        repo: "my-app",
        workflow: "images.yml",
        runId: 1,
        timeoutSeconds: 60,
        pollSeconds: 5,
        requireSuccess: true,
        logTailLines: 0,
        _fetch: fj.fetcher,
      }, context),
    Error,
  );
  assertStringIncludes(err.message, "site administrator");
  assertEquals(fj.calls.map((c) => c.path), ["/user"]);
  assertEquals(getWrittenResources().length, 0);
});

const prArgs = {
  owner: "dmc",
  repo: "my-app",
  head: "feat/runs",
  base: "main",
  title: "feat: runs",
  body: "Why.",
};

function withPulls(fj: FakeForgejo, list: unknown[]) {
  fj.overrideRoute(
    /^GET \/repos\/dmc\/my-app\/pulls$/,
    () => ({ status: 200, body: list }),
  );
}

Deno.test("openPullRequest dry run plans and writes nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  withPulls(fj, [pull(3, "other")]);
  await model.methods.openPullRequest.execute(
    { ...prArgs, dryRun: true, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  const d = getWrittenResources()[0];
  assertMatch(d.name, /^dmc--my-app--pr--feat-runs-[0-9a-f]{8}$/);
  assertEquals(d.data.status, "planned");
  assertEquals(d.data.actor, "r00k");
  assertEquals(d.data.number, null);
});

Deno.test("openPullRequest opens the pull request", async () => {
  const { fj, context, getWrittenResources } = setup();
  withPulls(fj, []);
  fj.overrideRoute(/^POST \/repos\/dmc\/my-app\/pulls$/, (_m, body) => {
    const b = body as { head: string; base: string };
    return { status: 201, body: pull(9, b.head, b.base) };
  });
  await model.methods.openPullRequest.execute(
    { ...prArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  const w = fj.writes();
  assertEquals(w.length, 1);
  assertEquals(w[0].body, {
    base: "main",
    head: "feat/runs",
    title: "feat: runs",
    body: "Why.",
  });
  const d = getWrittenResources()[0];
  assertEquals(d.data.status, "applied");
  assertEquals(d.data.number, 9);
  assertEquals(d.data.url, "https://forgejo.test/dmc/my-app/pulls/9");
  assertEquals(d.data.headSha, SHA);
});

Deno.test("openPullRequest reports an open pull request unchanged", async () => {
  const { fj, context, getWrittenResources } = setup();
  withPulls(fj, [pull(5, "feat/runs", "develop"), pull(6, "feat/runs")]);
  await model.methods.openPullRequest.execute(
    { ...prArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  const d = getWrittenResources()[0];
  assertEquals(d.data.status, "unchanged");
  assertEquals(d.data.number, 6);
});

Deno.test("openPullRequest blocks on a missing branch and opens nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  withPulls(fj, []);
  const err = await assertRejects(
    () =>
      model.methods.openPullRequest.execute(
        { ...prArgs, head: "feat/gone", dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
  );
  assertStringIncludes(err.message, "branch feat/gone does not exist");
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "blocked");
});

Deno.test("openPullRequest blocks when head equals base", async () => {
  const { fj, context } = setup();
  await assertRejects(
    () =>
      model.methods.openPullRequest.execute(
        { ...prArgs, head: "main", dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "same branch",
  );
  assertEquals(fj.writes(), []);
});

Deno.test("pullRequestStatus records merge result and each check", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.overrideRoute(/^GET \/repos\/dmc\/my-app\/pulls\/27$/, () => ({
    status: 200,
    body: pull(27, "feat/runs", "main", {
      state: "closed",
      merged: true,
      merged_at: "2026-12-06T18:00:00Z",
      merged_by: { login: "dmc" },
      merge_commit_sha: SHA2,
      mergeable: false,
    }),
  }));
  fj.overrideRoute(
    new RegExp(`^GET /repos/dmc/my-app/commits/${SHA}/status$`),
    () => ({
      status: 200,
      body: {
        state: "success",
        statuses: [
          { context: "z / lint", status: "success", description: "ok" },
          {
            context: "test / test (pull_request)",
            status: "success",
            target_url: "https://forgejo.test/x",
          },
        ],
      },
    }),
  );
  await model.methods.pullRequestStatus.execute(
    { owner: "dmc", repo: "my-app", number: 27, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  const d = getWrittenResources()[0];
  assertEquals(d.name, "dmc--my-app--pr-27");
  assertEquals(d.data.merged, true);
  assertEquals(d.data.mergedBy, "dmc");
  assertEquals(d.data.checksState, "success");
  assertEquals(
    (d.data.checks as { context: string }[]).map((c) => c.context),
    ["test / test (pull_request)", "z / lint"],
  );
});

Deno.test("pullRequestStatus says none when the head has no status", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.overrideRoute(/^GET \/repos\/dmc\/my-app\/pulls\/4$/, () => ({
    status: 200,
    body: pull(4, "feat/runs"),
  }));
  fj.overrideRoute(/\/commits\/.*\/status$/, () => ({
    status: 200,
    body: { state: "", statuses: null },
  }));
  await model.methods.pullRequestStatus.execute(
    { owner: "dmc", repo: "my-app", number: 4, _fetch: fj.fetcher },
    context,
  );
  assertEquals(getWrittenResources()[0].data.checksState, "none");
});

Deno.test("pullRequestStatus fails for a missing pull request", async () => {
  const { fj, context, getWrittenResources } = setup();
  await assertRejects(
    () =>
      model.methods.pullRequestStatus.execute(
        { owner: "dmc", repo: "my-app", number: 999, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "does not exist",
  );
  assertEquals(getWrittenResources().length, 0);
});

const dispatchArgs = {
  owner: "dmc",
  repo: "my-app",
  workflow: "runner-selftest.yml",
  ref: "main",
  inputs: {},
};

function withWorkflowFile(fj: FakeForgejo, dir: string) {
  fj.overrideRoute(
    /^GET \/repos\/dmc\/my-app\/contents\/(.+)$/,
    (m, _b, url) => {
      assertEquals(url.searchParams.get("ref"), "main");
      return {
        status: decodeURIComponent(m[1]) === `${dir}/runner-selftest.yml`
          ? 200
          : 404,
        body: {},
      };
    },
  );
}

Deno.test("dispatchWorkflow dry run finds the file and starts nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  withWorkflowFile(fj, ".gitea/workflows");
  await model.methods.dispatchWorkflow.execute(
    { ...dispatchArgs, dryRun: true, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  const d = getWrittenResources()[0];
  assertEquals(d.name, "dmc--my-app--dispatch--runner-selftest-yml");
  assertEquals(d.data.status, "planned");
  assertEquals(d.data.workflowPath, ".gitea/workflows/runner-selftest.yml");
});

Deno.test("dispatchWorkflow starts the run and records its id", async () => {
  const { fj, context, getWrittenResources } = setup();
  withWorkflowFile(fj, ".forgejo/workflows");
  fj.overrideRoute(
    /^POST \/repos\/dmc\/my-app\/actions\/workflows\/runner-selftest\.yml\/dispatches$/,
    () => ({
      status: 201,
      body: { id: 120, run_number: 66, jobs: ["clone", "root"] },
    }),
  );
  await model.methods.dispatchWorkflow.execute(
    {
      ...dispatchArgs,
      inputs: { reason: "template 9200" },
      dryRun: false,
      _fetch: fj.fetcher,
    },
    context,
  );
  const w = fj.writes();
  assertEquals(w.length, 1);
  assertEquals(w[0].body, {
    ref: "main",
    inputs: { reason: "template 9200" },
    return_run_info: true,
  });
  const d = getWrittenResources()[0];
  assertEquals(d.data.status, "applied");
  assertEquals(d.data.runId, 120);
  assertEquals(d.data.runNumber, 66);
  assertEquals(d.data.jobs, ["clone", "root"]);
  assertEquals(d.data.url, "https://forgejo.test/dmc/my-app/actions/runs/66");
});

Deno.test("dispatchWorkflow fails after a start without run info", async () => {
  const { fj, context, getWrittenResources } = setup();
  withWorkflowFile(fj, ".forgejo/workflows");
  fj.overrideRoute(/\/dispatches$/, () => ({ status: 204 }));
  await assertRejects(
    () =>
      model.methods.dispatchWorkflow.execute(
        { ...dispatchArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "gave no run id",
  );
  const d = getWrittenResources()[0];
  assertEquals(d.data.status, "applied");
  assertEquals(d.data.runId, null);
});

Deno.test("dispatchWorkflow blocks when the workflow file is missing", async () => {
  const { fj, context, getWrittenResources } = setup();
  withWorkflowFile(fj, "nowhere");
  await assertRejects(
    () =>
      model.methods.dispatchWorkflow.execute(
        { ...dispatchArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "is not in .forgejo/workflows or .gitea/workflows",
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "blocked");
});

const waitArgs = {
  owner: "dmc",
  repo: "my-app",
  workflow: "runner-selftest.yml",
  timeoutSeconds: 600,
  pollSeconds: 15,
  requireSuccess: true,
  logTailLines: 2,
};

function run(id: number, status: string, extra = {}) {
  return {
    id,
    index_in_repo: id - 54,
    status,
    event: "",
    workflow_id: "runner-selftest.yml",
    commit_sha: SHA,
    prettyref: "main",
    html_url: `https://forgejo.test/dmc/my-app/actions/runs/${id - 54}`,
    started: "2026-12-06T12:00:00Z",
    stopped: status === "running" ? null : "2026-12-06T12:05:00Z",
    ...extra,
  };
}

function withRunStatesThenLast(fj: FakeForgejo, id: number, states: string[]) {
  let i = 0;
  fj.overrideRoute(
    new RegExp(`^GET /repos/dmc/my-app/actions/runs/${id}$`),
    () => {
      const s = states[Math.min(i++, states.length - 1)];
      return s === "502" || s === "429"
        ? { status: Number(s), text: "busy" }
        : {
          status: 200,
          body: run(id, s),
        };
    },
  );
}

function withJobs(fj: FakeForgejo, id: number, jobs: unknown[]) {
  fj.overrideRoute(
    new RegExp(`^GET /repos/dmc/my-app/actions/runs/${id}/jobs$`),
    () => ({
      status: 200,
      body: jobs,
    }),
  );
}

Deno.test("waitRun waits for a run by id and records its jobs", async () => {
  const { fj, context, getWrittenResources } = setup();
  const c = sleepDrivenClock();
  withRunStatesThenLast(fj, 120, ["waiting", "running", "success"]);
  withJobs(fj, 120, [
    { id: 300, name: "clone", status: "success", attempt: 1 },
    { id: 301, name: "root", status: "success", attempt: 1 },
  ]);
  await model.methods.waitRun.execute(
    { ...waitArgs, runId: 120, _fetch: fj.fetcher, ...c },
    context,
  );
  assertEquals(c.sleeps, [15_000, 15_000]);
  assertEquals(fj.writes(), []);
  const d = getWrittenResources()[0];
  assertEquals(d.name, "dmc--my-app--run--runner-selftest-yml");
  assertEquals(d.data.outcome, "success");
  assertEquals(d.data.runNumber, 66);
  assertEquals(d.data.waitedSeconds, 30);
  assertEquals((d.data.jobs as unknown[]).length, 2);
  assertEquals(d.data.failedJobLogs, []);
});

Deno.test("waitRun fails on a failed run and keeps the failed job's log tail", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRunStatesThenLast(fj, 120, ["failure"]);
  withJobs(fj, 120, [
    { id: 300, name: "clone", status: "success", attempt: 1 },
    { id: 301, name: "root", status: "failure", attempt: 2 },
  ]);
  fj.overrideRoute(
    /^GET \/repos\/dmc\/my-app\/actions\/jobs\/301\/logs$/,
    () => ({
      status: 200,
      text: `a\nb\nsudo -n does not give root\n${TOKEN}\n`,
    }),
  );
  const err = await assertRejects(
    () =>
      model.methods.waitRun.execute(
        { ...waitArgs, runId: 120, _fetch: fj.fetcher, ...sleepDrivenClock() },
        context,
      ),
    Error,
  );
  assertStringIncludes(err.message, "ended failure (root: failure)");
  assertEquals(
    fj.calls.find((c) => c.path.endsWith("/logs"))?.accept,
    "text/plain",
  );
  const d = getWrittenResources()[0];
  assertEquals(d.data.outcome, "failed");
  const logs = d.data.failedJobLogs as { name: string; lines: string[] }[];
  assertEquals(logs.length, 1);
  assertEquals(logs[0].name, "root");
  assertEquals(logs[0].lines[0], "sudo -n does not give root");
  assertEquals(logs[0].lines[1], "[REDACTED]");
});

Deno.test("waitRun keeps no part of the token when the line cut splits it", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRunStatesThenLast(fj, 120, ["failure"]);
  withJobs(fj, 120, [{ id: 301, name: "root", status: "failure" }]);
  fj.overrideRoute(
    /^GET \/repos\/dmc\/my-app\/actions\/jobs\/301\/logs$/,
    () => ({ status: 200, text: `${"x".repeat(280)}${TOKEN} end\n` }),
  );
  await assertRejects(
    () =>
      model.methods.waitRun.execute(
        { ...waitArgs, runId: 120, _fetch: fj.fetcher, ...sleepDrivenClock() },
        context,
      ),
    Error,
  );
  const stored = JSON.stringify(getWrittenResources()[0].data);
  assertFalse(holdsMinLengthPieceOf(stored, TOKEN));
  assertStringIncludes(stored, "[REDACTED]");
});

Deno.test("waitRun with requireSuccess false records a failure without failing", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRunStatesThenLast(fj, 120, ["cancelled"]);
  withJobs(fj, 120, [{ id: 300, name: "clone", status: "cancelled" }]);
  fj.overrideRoute(
    /\/actions\/jobs\/300\/logs$/,
    () => ({ status: 500, text: "x" }),
  );
  await model.methods.waitRun.execute(
    {
      ...waitArgs,
      runId: 120,
      requireSuccess: false,
      _fetch: fj.fetcher,
      ...sleepDrivenClock(),
    },
    context,
  );
  const d = getWrittenResources()[0];
  assertEquals(d.data.outcome, "failed");
  assertEquals(d.data.status, "cancelled");
  const logs = d.data.failedJobLogs as { lines: string[] }[];
  assertStringIncludes(logs[0].lines[0], "log not read");
});

Deno.test("waitRun times out, records it and fails", async () => {
  const { fj, context, getWrittenResources } = setup();
  const c = sleepDrivenClock();
  withRunStatesThenLast(fj, 120, ["running"]);
  const err = await assertRejects(
    () =>
      model.methods.waitRun.execute(
        {
          ...waitArgs,
          runId: 120,
          timeoutSeconds: 60,
          requireSuccess: false,
          _fetch: fj.fetcher,
          ...c,
        },
        context,
      ),
    Error,
  );
  assertStringIncludes(err.message, "did not end within 60s (state running)");
  assertEquals(c.sleeps.length, 4);
  const d = getWrittenResources()[0];
  assertEquals(d.data.outcome, "timeout");
  assertEquals(d.data.jobs, []);
});

Deno.test("waitRun reads again after HTTP 429 and 5xx", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRunStatesThenLast(fj, 120, ["429", "502", "success"]);
  withJobs(fj, 120, []);
  await model.methods.waitRun.execute(
    { ...waitArgs, runId: 120, _fetch: fj.fetcher, ...sleepDrivenClock() },
    context,
  );
  assertEquals(getWrittenResources()[0].data.outcome, "success");
});

Deno.test("waitRun fails at once on a missing run id", async () => {
  const { fj, context, getWrittenResources } = setup();
  const c = sleepDrivenClock();
  await assertRejects(
    () =>
      model.methods.waitRun.execute(
        { ...waitArgs, runId: 999, _fetch: fj.fetcher, ...c },
        context,
      ),
    Error,
    "run 999 does not exist",
  );
  assertEquals(c.sleeps, []);
  assertEquals(getWrittenResources().length, 0);
});

Deno.test("waitRun refuses a run of another workflow", async () => {
  const { fj, context } = setup();
  fj.overrideRoute(/^GET \/repos\/dmc\/my-app\/actions\/runs\/77$/, () => ({
    status: 200,
    body: run(77, "success", { workflow_id: "images.yml" }),
  }));
  await assertRejects(
    () =>
      model.methods.waitRun.execute(
        { ...waitArgs, runId: 77, _fetch: fj.fetcher, ...sleepDrivenClock() },
        context,
      ),
    Error,
    "belongs to images.yml, not runner-selftest.yml",
  );
});

Deno.test("waitRun finds a push run by commit once it appears and takes the newest", async () => {
  const { fj, context, getWrittenResources } = setup();
  const c = sleepDrivenClock();
  let reads = 0;
  fj.overrideRoute(
    /^GET \/repos\/dmc\/my-app\/actions\/runs$/,
    (_m, _b, url) => {
      assertEquals(url.searchParams.get("workflow_id"), "images.yml");
      assertEquals(url.searchParams.get("head_sha"), SHA);
      assertEquals(url.searchParams.get("event"), "push");
      reads++;
      const base = { workflow_id: "images.yml", event: "push" };
      const list = reads === 1 ? [] : [
        run(110, "success", base),
        run(130, reads === 2 ? "running" : "success", base),
        run(140, "success", { ...base, event: "pull_request" }),
        run(150, "success", { ...base, commit_sha: SHA2 }),
      ];
      return {
        status: 200,
        // Forgejo counts runs past the first page in total_count.
        body: {
          total_count: list.length + (reads === 3 ? 60 : 0),
          workflow_runs: list,
        },
      };
    },
  );
  withJobs(fj, 130, [{
    id: 1,
    name: "build (forgejo-runner)",
    status: "success",
  }]);
  await model.methods.waitRun.execute(
    {
      ...waitArgs,
      workflow: "images.yml",
      headSha: SHA,
      event: "push",
      _fetch: fj.fetcher,
      ...c,
    },
    context,
  );
  assertEquals(reads, 3);
  const d = getWrittenResources()[0];
  assertEquals(d.name, "dmc--my-app--run--images-yml");
  assertEquals(d.data.runId, 130);
  assertEquals(d.data.matches, 2);
  assertEquals(d.data.truncated, true);
  assertEquals(d.data.outcome, "success");
});

Deno.test("waitRun times out when no run appears for the commit", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.overrideRoute(/^GET \/repos\/dmc\/my-app\/actions\/runs$/, () => ({
    status: 200,
    body: { total_count: 0, workflow_runs: [] },
  }));
  await assertRejects(
    () =>
      model.methods.waitRun.execute(
        {
          ...waitArgs,
          workflow: "images.yml",
          headSha: SHA,
          event: "push",
          timeoutSeconds: 30,
          _fetch: fj.fetcher,
          ...sleepDrivenClock(),
        },
        context,
      ),
    Error,
    "no matching run yet",
  );
  const d = getWrittenResources()[0];
  assertEquals(d.data.outcome, "timeout");
  assertEquals(d.data.runId, null);
});
