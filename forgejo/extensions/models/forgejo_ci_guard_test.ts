import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
} from "jsr:@std/assert@1";
import { createModelTestContext } from "jsr:@systeminit/swamp-testing@0.20260604.20";
import {
  drainState,
  isPoolRunner,
  model,
  verdict,
} from "./forgejo_ci_guard.ts";
import type { Fetcher } from "./lib/forgejo.ts";

const TOKEN = "c".repeat(40);
const globalArgs = { apiUrl: "https://forgejo.test", token: TOKEN };

type Route = (url: URL) => { status: number; body?: unknown; text?: string };

/** A fake Forgejo for the guard's GET calls; it fails a test on any write. */
function fakeForgejo(routes: Record<string, Route>) {
  const calls: string[] = [];
  const fetcher: Fetcher = (input, init) => {
    const url = new URL(input);
    assertEquals(url.origin, "https://forgejo.test");
    assertEquals(init.method ?? "GET", "GET", "the guard only reads");
    assertEquals(
      (init.headers as Record<string, string>)["Authorization"],
      `token ${TOKEN}`,
    );
    const path = url.pathname.replace(/^\/api\/v1/, "");
    calls.push(path + url.search);
    const r = routes[path];
    if (!r) {
      return Promise.resolve(new Response("{}", { status: 404 }));
    }
    const a = r(url);
    return Promise.resolve(
      new Response(
        a.text ?? (a.body === undefined ? null : JSON.stringify(a.body)),
        { status: a.status },
      ),
    );
  };
  return { fetcher, calls };
}

type Ctx = Parameters<typeof model.methods.busy.execute>[1];

const drainGlobals = { drainModel: "pool-drain", drainHost: "pool-host" };

function setup(
  runModel?: Ctx["runModel"],
  extra: Record<string, unknown> = drainGlobals,
) {
  const t = createModelTestContext({ globalArgs: { ...globalArgs, ...extra } });
  const context = { ...(t.context as unknown as Ctx), runModel };
  return { ...t, context };
}

const JOBS = "/user/actions/runners/jobs";
const DRAIN = { host: "hv1" };
const RUNNERS = "/user/actions/runners";

// ---------------------------------------------------------------- verdict

Deno.test("verdict: busy while a job runs; waiting jobs alone are free", () => {
  const jobs = [
    { id: 1, name: "build", status: "running" },
    { id: 2, status: "waiting" },
  ];
  const v = verdict("hv1", jobs, null, "runner-");
  assertEquals(v.busy, true);
  assertEquals(v.reason, "1 Actions job(s) running");
  assertEquals(v.items, ["job 1 build"]);
  assertEquals(v.waiting, 1);
  assertEquals(v.drained, false);
  const w = verdict("hv1", [{ id: 2, status: "waiting" }], null, "runner-");
  assertEquals(w.busy, false);
  assertEquals(w.reason, "");
});

Deno.test("verdict: after a drain, an idle or offline pool runner is busy; active and other runners are not", () => {
  const runners = [
    { id: 1, name: "runner-9101", status: "active" },
    { id: 2, name: "runner-9102", status: "idle" },
    { id: 3, name: "runner-9103", status: "offline" },
    { id: 4, name: "laptop", status: "idle" },
    { id: 5, name: "runner-x", status: "idle" },
  ];
  const v = verdict("hv1", [], runners, "runner-");
  assertEquals(v.busy, true);
  assertEquals(v.undrainedRunners, 2);
  assertEquals(v.items, [
    "runner runner-9102 idle",
    "runner runner-9103 offline",
  ]);
  assertStringIncludes(v.reason, "drain not complete: 2 pool runner(s)");
  assertEquals(v.drained, true);
  assertEquals(verdict("hv1", [], [], "runner-").busy, false);
});

Deno.test("isPoolRunner: the prefix then digits only", () => {
  assert(isPoolRunner("runner-9101", "runner-"));
  assert(!isPoolRunner("runner-", "runner-"));
  assert(!isPoolRunner("runner-91a", "runner-"));
  assert(!isPoolRunner("myrunner-1", "runner-"));
  assert(isPoolRunner("ci7", "ci"));
});

Deno.test("drainState: reads only the last line", () => {
  assertEquals(drainState("x\nresult: drained\n"), true);
  assertEquals(drainState("result: not-drained"), false);
  assertEquals(drainState("result: drained\nerror"), null);
  assertEquals(drainState(""), null);
});

// ---------------------------------------------------------------- busy

/** Forgejo v16 `ItRunsOn`: a job matches `labels=` only when it has every
 *  label given. The fake applies it, so a test fails if the guard sends it. */
function forgejoLabelFilter(url: URL, jobs: { runs_on?: string[] }[]) {
  const q = url.searchParams.get("labels");
  if (q === null) return jobs;
  const want = q.split(",");
  return jobs.filter((j) => want.every((l) => (j.runs_on ?? []).includes(l)));
}

Deno.test("busy: a job on any one pool label counts; other jobs do not", async () => {
  const jobs = [
    { id: 1, name: "user", runs_on: ["bootc"], status: "running" },
    { id: 2, name: "root", runs_on: ["bootc-root"], status: "running" },
    { id: 3, name: "elsewhere", runs_on: ["docker"], status: "running" },
    { id: 4, name: "none", runs_on: null, status: "running" },
    { id: 5, name: "queued", runs_on: ["bootc"], status: "waiting" },
  ];
  const fj = fakeForgejo({
    [JOBS]: (u) => ({
      status: 200,
      body: forgejoLabelFilter(u, jobs as { runs_on?: string[] }[]),
    }),
  });
  const { context, getWrittenResources } = setup();
  await model.methods.busy.execute(
    { host: "hv1", _fetch: fj.fetcher } as never,
    context,
  );
  const d = getWrittenResources()[0].data as {
    busy: boolean;
    running: number;
    waiting: number;
    items: string[];
  };
  assertEquals(d.busy, true);
  assertEquals(d.running, 2);
  assertEquals(d.waiting, 1);
  assertEquals(d.items, ["job 1 user", "job 2 root"]);
});

Deno.test("busy: reads the jobs, writes ci-busy-{host}, never reads runners undrained", async () => {
  const fj = fakeForgejo({
    [JOBS]: () => ({
      status: 200,
      body: [{ id: 9, name: "test", runs_on: ["bootc"], status: "running" }],
    }),
  });
  const { context, getWrittenResources } = setup();
  await model.methods.busy.execute(
    { host: "hv1", _fetch: fj.fetcher } as never,
    context,
  );
  assertEquals(fj.calls, [JOBS]);
  const [r] = getWrittenResources();
  assertEquals(r.specName, "ciBusy");
  assertEquals(r.name, "ci-busy-hv1");
  assertEquals((r.data as { busy: boolean }).busy, true);
});

Deno.test("busy: a null job list is free", async () => {
  const fj = fakeForgejo({ [JOBS]: () => ({ status: 200, text: "null" }) });
  const { context, getWrittenResources } = setup();
  await model.methods.busy.execute(
    { host: "forgejo", _fetch: fj.fetcher } as never,
    context,
  );
  assertEquals(
    (getWrittenResources()[0].data as { busy: boolean }).busy,
    false,
  );
});

Deno.test("busy: drained reads every runner page", async () => {
  const page1 = Array.from({ length: 50 }, (_, i) => ({
    id: i,
    name: `other-${i}`,
    status: "idle",
  }));
  const fj = fakeForgejo({
    [JOBS]: () => ({ status: 200, body: [] }),
    [RUNNERS]: (u) => ({
      status: 200,
      body: u.searchParams.get("page") === "1"
        ? page1
        : [{ id: 99, name: "runner-9102", status: "idle" }],
    }),
  });
  const { context, getWrittenResources } = setup();
  await model.methods.busy.execute(
    { host: "hv1", drained: true, _fetch: fj.fetcher } as never,
    context,
  );
  assertEquals(fj.calls.filter((c) => c.startsWith(`${RUNNERS}?`)).length, 2);
  const d = getWrittenResources()[0].data as { busy: boolean; items: string[] };
  assertEquals(d.busy, true);
  assertEquals(d.items, ["runner runner-9102 idle"]);
});

Deno.test("busy: an API error throws with the token removed, and writes nothing", async () => {
  const fj = fakeForgejo({
    [JOBS]: () => ({ status: 403, text: `token ${TOKEN} lacks read:user` }),
  });
  const { context, getWrittenResources } = setup();
  const err = await assertRejects(() =>
    model.methods.busy.execute(
      { host: "hv1", _fetch: fj.fetcher } as never,
      context,
    )
  );
  assertStringIncludes((err as Error).message, "HTTP 403");
  assert(!(err as Error).message.includes(TOKEN));
  assertEquals(getWrittenResources().length, 0);
});

Deno.test("busy: an answer that is not a list throws", async () => {
  const fj = fakeForgejo({ [JOBS]: () => ({ status: 200, body: { x: 1 } }) });
  const { context } = setup();
  await assertRejects(
    () =>
      model.methods.busy.execute(
        { host: "hv1", _fetch: fj.fetcher } as never,
        context,
      ),
    Error,
    "not a list",
  );
});

Deno.test("busy: a host that cannot name data is refused", () => {
  const r = model.methods.busy.arguments.safeParse({ host: "a/b" });
  assertEquals(r.success, false);
});

// ---------------------------------------------------------------- drain

function execAnswer(stdout: string, ok = true) {
  return () =>
    Promise.resolve(
      ok
        ? {
          ok: true,
          resources: [{ attributes: { host: "pool-host", stdout } }],
        }
        : { ok: false, error: { message: "ssh: connection refused" } },
    );
}

Deno.test("drain: runs exec drain on the drain model and records the state", async () => {
  const seen: unknown[] = [];
  const run: Ctx["runModel"] = (o) => {
    seen.push(o);
    return execAnswer("draining\nresult: drained\n")();
  };
  const { context, getWrittenResources } = setup(run);
  await model.methods.drain.execute(DRAIN as never, context);
  assertEquals(seen, [{
    definition: "pool-drain",
    method: "exec",
    arguments: {
      hosts: "pool-host",
      command: "drain",
      captureOutput: true,
      timeoutSec: 60,
    },
  }]);
  const [r] = getWrittenResources();
  assertEquals(r.name, "ci-drain-hv1");
  assertEquals((r.data as { drained: boolean }).drained, true);
});

Deno.test("resume: needs result: not-drained", async () => {
  const { context, getWrittenResources } = setup(
    execAnswer("result: not-drained"),
  );
  await model.methods.resume.execute(DRAIN as never, context);
  assertEquals(getWrittenResources()[0].name, "ci-resume-hv1");
  const bad = setup(execAnswer("result: drained"));
  await assertRejects(
    () => model.methods.resume.execute(DRAIN as never, bad.context),
    Error,
    "did not report not-drained",
  );
  assertEquals(bad.getWrittenResources().length, 0);
});

Deno.test("drain: a failed exec, or no runModel, throws", async () => {
  const failed = setup(execAnswer("", false));
  await assertRejects(
    () => model.methods.drain.execute(DRAIN as never, failed.context),
    Error,
    "pool-drain exec drain failed: ssh: connection refused",
  );
  const none = setup(undefined);
  await assertRejects(
    () => model.methods.drain.execute(DRAIN as never, none.context),
    Error,
    "runModel is not available",
  );
});

// ---------------------------------------------------------------- checks

Deno.test("checks: valid-connection refuses http and a path", async () => {
  const check = model.checks["valid-connection"].execute;
  assertEquals((await check({ globalArgs })).pass, true);
  const bad = await check({
    globalArgs: { apiUrl: "http://forgejo.test/api/v1", token: TOKEN },
  });
  assertEquals(bad.pass, false);
});

Deno.test("drain: without drainModel and drainHost in the definition it throws before any call", async () => {
  let called = false;
  const { context } = setup(() => {
    called = true;
    return execAnswer("result: drained")();
  }, {});
  await assertRejects(
    () => model.methods.drain.execute(DRAIN as never, context),
    Error,
    "set drainModel and drainHost",
  );
  assertEquals(called, false);
});

Deno.test("drain: the call takes only host, as @dmc/patch calls it", () => {
  assertEquals(model.methods.drain.arguments.parse({ host: "hv1" }), {
    host: "hv1",
  });
  assertEquals(model.methods.resume.arguments.parse({ host: "hv1" }), {
    host: "hv1",
  });
});

Deno.test("checks: run before busy and drain, never before resume (a bad token must not keep the pool drained)", () => {
  for (const name of ["valid-connection", "token-accepted"] as const) {
    assertEquals(model.checks[name].appliesTo, ["busy", "drain"]);
  }
});

Deno.test("drain: output of another host is not read", async () => {
  const run: Ctx["runModel"] = () =>
    Promise.resolve({
      ok: true,
      resources: [{
        attributes: { host: "other", stdout: "result: drained" },
      }],
    });
  const { context, getWrittenResources } = setup(run);
  await assertRejects(
    () => model.methods.drain.execute(DRAIN as never, context),
    Error,
    "did not report drained",
  );
  assertEquals(getWrittenResources().length, 0);
});

// ------------------------------------------------- swamp's runModel rule

/** The name and dependencies of this extension, from its manifest.yaml. */
async function readManifest(): Promise<Caller> {
  const text = await Deno.readTextFile(
    new URL("../../manifest.yaml", import.meta.url),
  );
  const name = text.match(/^name: "(.+)"$/m)?.[1];
  assert(name, "manifest.yaml has no name");
  const block = text.match(/^dependencies:\n((?: {2}- .*\n)+)/m)?.[1] ?? "";
  const dependencies = [...block.matchAll(/^ {2}- "?([^"\n]+)"?$/gm)].map((m) =>
    m[1]
  );
  return { name, dependencies };
}

type Caller = { name: string; dependencies: string[] };
/** A definition the guard can call: its type, and the extension of the type. */
type Target = { type: string; extension?: string };

const scope = (ext: string) => ext.split("/")[0];

/**
 * swamp's check before an extension's model calls runModel, as in swamp
 * 20261031 (ModelInvocationService#checkAuthorization). The call is allowed
 * when the type has no extension, when caller and type are in the same
 * extension or the same collective (@scope), or when the type's extension is
 * in the caller's dependencies. Otherwise swamp answers ok: false with this
 * message. swamp 20261222 removed the check; the guard must work on both.
 */
function swampRunModel(
  caller: Caller,
  targets: Record<string, Target>,
  answer: NonNullable<Ctx["runModel"]>,
): NonNullable<Ctx["runModel"]> {
  return (o) => {
    const t = targets[o.definition];
    if (!t) {
      return Promise.resolve({
        ok: false,
        error: { message: `Model "${o.definition}" not found` },
      });
    }
    const ext = t.extension;
    const allowed = !ext || ext === caller.name ||
      caller.dependencies.includes(ext) || scope(ext) === scope(caller.name);
    if (!allowed) {
      return Promise.resolve({
        ok: false,
        error: {
          message: `Extension "${caller.name}" cannot invoke behavior type ` +
            `"${t.type}" from extension "${ext}" — add "${ext}" to ` +
            `dependencies in manifest.yaml.`,
        },
      });
    }
    return answer(o);
  };
}

const SSH_DRAIN = {
  "pool-drain": { type: "@swamp/ssh", extension: "@swamp/ssh" },
};

Deno.test("swamp rule: drain and resume through an @swamp/ssh drainModel pass with this manifest", async () => {
  // Without @swamp/ssh in dependencies, swamp 20261031 refuses every drain
  // and resume on a live host, and @dmc/patch records the update as busy.
  const caller = await readManifest();
  const drain = setup(
    swampRunModel(caller, SSH_DRAIN, execAnswer("result: drained")),
  );
  await model.methods.drain.execute(DRAIN as never, drain.context);
  assertEquals(drain.getWrittenResources()[0].name, "ci-drain-hv1");
  const resume = setup(
    swampRunModel(caller, SSH_DRAIN, execAnswer("result: not-drained")),
  );
  await model.methods.resume.execute(DRAIN as never, resume.context);
  assertEquals(resume.getWrittenResources()[0].name, "ci-resume-hv1");
});

Deno.test("swamp rule: without the dependency, drain fails with swamp's message and writes nothing", async () => {
  const caller = { ...(await readManifest()), dependencies: [] };
  const { context, getWrittenResources } = setup(
    swampRunModel(caller, SSH_DRAIN, execAnswer("result: drained")),
  );
  await assertRejects(
    () => model.methods.drain.execute(DRAIN as never, context),
    Error,
    'pool-drain exec drain failed: Extension "@dmc/forgejo" cannot invoke ' +
      'behavior type "@swamp/ssh" from extension "@swamp/ssh"',
  );
  assertEquals(getWrittenResources().length, 0);
});

Deno.test("swamp rule: the fake allows what swamp allows", async () => {
  // The fake must not refuse calls that swamp lets through, or the tests
  // above would prove nothing about the rule.
  const caller = { ...(await readManifest()), dependencies: [] };
  for (
    const t of [
      { type: "command/shell" },
      { type: "@dmc/forgejo/repo", extension: "@dmc/forgejo" },
      { type: "@dmc/other/ssh", extension: "@dmc/other" },
    ]
  ) {
    const { context } = setup(
      swampRunModel(caller, { "pool-drain": t }, execAnswer("result: drained")),
    );
    await model.methods.drain.execute(DRAIN as never, context);
  }
});
