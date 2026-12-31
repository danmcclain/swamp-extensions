import {
  assert,
  assertEquals,
  assertFalse,
  assertMatch,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import { createModelTestContext } from "jsr:@systeminit/swamp-testing@0.20260604.20";
import {
  ALLOWED_TOKEN_SCOPES,
  model,
  parsePublicKey,
} from "./forgejo_admin.ts";
import type { Fetcher } from "./lib/forgejo.ts";

const ADMIN_TOKEN = "a".repeat(40);
const globalArgs = {
  apiUrl: "https://forgejo.test",
  token: ADMIN_TOKEN,
};

interface FakeUser {
  id: number;
  login: string;
  is_admin: boolean;
  restricted: boolean;
  visibility: string;
  prohibit_login: boolean;
  active: boolean;
  max_repo_creation?: number;
  allow_create_organization?: boolean;
}

interface FakeToken {
  id: number;
  name: string;
  scopes: string[];
  sha1: string;
  owner: string;
}

interface Call {
  method: string;
  path: string;
  auth: string;
  body: unknown;
}

class FakeForgejo {
  users = new Map<string, FakeUser>();
  tokens: FakeToken[] = [];
  repos = new Map<
    string,
    {
      id: number;
      private: boolean;
      has_actions: boolean;
      owner: string;
      archived?: boolean;
      mirror?: boolean;
      [field: string]: unknown;
    }
  >();
  collaborators = new Map<string, Map<string, string>>();
  protections = new Map<string, Record<string, unknown>>();
  keys = new Map<
    string,
    {
      id: number;
      key: string;
      title: string;
      fingerprint: string;
      verified: boolean;
    }[]
  >();
  calls: Call[] = [];
  nextId = 100;
  faults = {
    dropMergeAllowlist: false,
    dropApprovalsAllowlist: false,
    clearStatusChecks: false,
    ignoreRestricted: false,
    otherTokensAnswerAs: undefined as string | undefined,
  };
  hasActionsDefault = false;

  constructor() {
    this.addUser("dmc", { is_admin: true });
    this.tokens.push({
      id: 1,
      name: "admin",
      scopes: ["write:admin"],
      sha1: ADMIN_TOKEN,
      owner: "dmc",
    });
  }

  addUser(login: string, extra: Partial<FakeUser> = {}): FakeUser {
    const u: FakeUser = {
      id: this.nextId++,
      login,
      is_admin: false,
      restricted: false,
      visibility: "public",
      prohibit_login: false,
      active: true,
      ...extra,
    };
    this.users.set(login, u);
    return u;
  }

  writes(): Call[] {
    return this.calls.filter((c) => c.method !== "GET");
  }

  fetcher: Fetcher = async (input, init) => {
    const url = new URL(input);
    const method = init.method ?? "GET";
    const auth = new Headers(init.headers).get("Authorization") ?? "";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    const path = url.pathname.replace(/^\/api\/v1/, "");
    this.calls.push({ method, path: path + url.search, auth, body });
    await Promise.resolve();
    const json = (status: number, b?: unknown) =>
      new Response(b === undefined ? null : JSON.stringify(b), { status });
    const token = this.tokens.find((t) => `token ${t.sha1}` === auth);
    if (!token) return json(401, { message: "unauthorized" });
    const caller = this.users.get(token.owner)!;
    let m: RegExpMatchArray | null;

    if (method === "GET" && path === "/user") {
      const other = this.faults.otherTokensAnswerAs;
      if (other && token.sha1 !== ADMIN_TOKEN) {
        return json(200, this.users.get(other)!);
      }
      return json(200, caller);
    }
    if (method === "GET" && (m = path.match(/^\/users\/([^/]+)$/))) {
      const u = this.users.get(decodeURIComponent(m[1]));
      return u ? json(200, u) : json(404, { message: "not found" });
    }
    if (path.startsWith("/admin/") && !caller.is_admin) {
      return json(403, { message: "not admin" });
    }
    if (method === "POST" && path === "/admin/users") {
      const b = body as Record<string, unknown>;
      const u = this.addUser(String(b.username), {
        restricted: !this.faults.ignoreRestricted && Boolean(b.restricted),
        visibility: String(b.visibility),
      });
      return json(201, u);
    }
    if (method === "PATCH" && (m = path.match(/^\/admin\/users\/([^/]+)$/))) {
      const u = this.users.get(m[1]);
      if (!u) return json(404);
      const b = body as Record<string, unknown>;
      if (!this.faults.ignoreRestricted) u.restricted = Boolean(b.restricted);
      u.visibility = String(b.visibility);
      u.max_repo_creation = Number(b.max_repo_creation);
      u.allow_create_organization = Boolean(b.allow_create_organization);
      return json(200, u);
    }
    if (
      method === "GET" && (m = path.match(/^\/admin\/users\/([^/]+)\/tokens$/))
    ) {
      const page = Number(url.searchParams.get("page") ?? 1);
      const list = this.tokens.filter((t) => t.owner === m![1]).map((t) => ({
        id: t.id,
        name: t.name,
        scopes: t.scopes,
        sha1: "",
      }));
      return json(200, page === 1 ? list : []);
    }
    if (
      method === "POST" && (m = path.match(/^\/admin\/users\/([^/]+)\/tokens$/))
    ) {
      const b = body as { name: string; scopes: string[] };
      const t: FakeToken = {
        id: this.nextId++,
        name: b.name,
        scopes: b.scopes,
        sha1: crypto.randomUUID().replaceAll("-", "").padEnd(40, "0"),
        owner: m[1],
      };
      this.tokens.push(t);
      return json(201, {
        id: t.id,
        name: t.name,
        scopes: t.scopes,
        sha1: t.sha1,
      });
    }
    if (
      method === "DELETE" &&
      (m = path.match(/^\/admin\/users\/([^/]+)\/tokens\/(\d+)$/))
    ) {
      this.tokens = this.tokens.filter((t) => t.id !== Number(m![2]));
      return json(204);
    }
    if (
      method === "POST" && (m = path.match(/^\/admin\/users\/([^/]+)\/repos$/))
    ) {
      const b = body as { name: string; private: boolean };
      const r = {
        id: this.nextId++,
        private: b.private,
        has_actions: this.hasActionsDefault,
        owner: m[1],
      };
      this.repos.set(`${m[1]}/${b.name}`, r);
      return json(201, { ...r, owner: { login: m[1] } });
    }
    if ((m = path.match(/^\/repos\/([^/]+)\/([^/]+)$/))) {
      const r = this.repos.get(`${m[1]}/${m[2]}`);
      if (!r) return json(404);
      if (method === "PATCH") Object.assign(r, body as object);
      return json(200, { ...r, name: m[2], owner: { login: r.owner } });
    }
    if (method === "GET" && (m = path.match(/^\/users\/([^/]+)\/repos$/))) {
      const page = Number(url.searchParams.get("page") ?? 1);
      const list = [...this.repos.entries()]
        .filter(([k]) => k.startsWith(`${m![1]}/`))
        .map(([k, r]) => ({
          ...r,
          name: k.split("/")[1],
          owner: { login: r.owner },
        }));
      return json(200, page === 1 ? list : []);
    }
    if (
      method === "GET" &&
      (m = path.match(
        /^\/repos\/([^/]+)\/([^/]+)\/collaborators\/([^/]+)\/permission$/,
      ))
    ) {
      const p = this.collaborators.get(`${m[1]}/${m[2]}`)?.get(m[3]);
      return json(200, { permission: p ?? "none" });
    }
    if (
      method === "GET" &&
      (m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/branches\/([^/]+)$/))
    ) {
      const r = this.repos.get(`${m[1]}/${m[2]}`);
      const branches = (r?.branches ?? []) as string[];
      return branches.includes(decodeURIComponent(m[3]))
        ? json(200, { name: m[3] })
        : json(404, { message: "branch not found" });
    }
    if (
      (m = path.match(
        /^\/repos\/([^/]+)\/([^/]+)\/branch_protections(?:\/([^/]+))?$/,
      ))
    ) {
      const key = `${m[1]}/${m[2]}`;
      if (!this.repos.has(key)) return json(404);
      const b = (body ?? {}) as Record<string, unknown>;
      const fix = (r: Record<string, unknown>) => {
        if (this.faults.dropMergeAllowlist) r.merge_whitelist_usernames = [];
        if (this.faults.dropApprovalsAllowlist) {
          r.approvals_whitelist_username = [];
        }
        if (this.faults.clearStatusChecks) {
          r.enable_status_check = false;
          r.status_check_contexts = [];
        }
        if (r.enable_push === false) r.enable_push_whitelist = false;
        return r;
      };
      if (method === "POST" && !m[3]) {
        const r = fix({
          enable_push: true,
          enable_push_whitelist: false,
          push_whitelist_usernames: [],
          enable_merge_whitelist: false,
          merge_whitelist_usernames: [],
          dismiss_stale_approvals: false,
          enable_status_check: false,
          status_check_contexts: [],
          required_approvals: 0,
          enable_approvals_whitelist: false,
          approvals_whitelist_username: [],
          ...b,
        });
        this.protections.set(`${key}:${b.rule_name}`, r);
        return json(201, r);
      }
      const r = this.protections.get(`${key}:${m[3]}`);
      if (!r) return json(404);
      if (method === "PATCH") {
        Object.assign(r, b);
        fix(r);
      }
      return json(200, r);
    }
    if (method === "GET" && (m = path.match(/^\/users\/([^/]+)\/keys$/))) {
      const page = Number(url.searchParams.get("page") ?? 1);
      return json(200, page === 1 ? this.keys.get(m[1]) ?? [] : []);
    }
    if (
      method === "POST" && (m = path.match(/^\/admin\/users\/([^/]+)\/keys$/))
    ) {
      const b = body as { title: string; key: string };
      const all = [...this.keys.values()].flat();
      if (all.some((k) => k.key.split(" ")[1] === b.key.split(" ")[1])) {
        return json(422, { message: "key already exists" });
      }
      const list = this.keys.get(m[1]) ?? [];
      list.push({
        id: this.nextId++,
        key: b.key,
        title: b.title,
        fingerprint: "SHA256:fake" + list.length,
        verified: false,
      });
      this.keys.set(m[1], list);
      return json(201, list.at(-1));
    }
    if (
      (m = path.match(/^\/repos\/([^/]+)\/([^/]+)\/collaborators\/([^/]+)$/))
    ) {
      const key = `${m[1]}/${m[2]}`;
      if (!this.repos.has(key)) return json(404);
      const cols = this.collaborators.get(key) ?? new Map();
      this.collaborators.set(key, cols);
      if (method === "PUT") {
        cols.set(m[3], (body as { permission: string }).permission);
        return json(204);
      }
      return json(cols.has(m[3]) ? 204 : 404);
    }
    return json(404, { message: `no route ${method} ${path}` });
  };
}

type Ctx = Parameters<typeof model.methods.ensureUser.execute>[1];

function setup() {
  const fj = new FakeForgejo();
  const t = createModelTestContext({ globalArgs });
  return { fj, ...t, context: t.context as unknown as Ctx };
}

const userArgs = {
  username: "runner-pool-testing",
  email: "runner-pool-testing@example.test",
  fullName: "",
  restricted: true,
  visibility: "private" as const,
  maxRepoCreation: 1,
  allowCreateOrganization: false,
};

Deno.test("ensureUser dry run plans the account and writes nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  await model.methods.ensureUser.execute(
    { ...userArgs, dryRun: true, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  const w = getWrittenResources();
  assertEquals(w.length, 1);
  assertEquals(w[0].name, "runner-pool-testing-user");
  assertEquals(w[0].data.status, "planned");
  assertEquals(w[0].data.passwordIssued, false);
});

Deno.test("ensureUser makes the account with a generated password and limits", async () => {
  const { fj, context, getWrittenResources } = setup();
  await model.methods.ensureUser.execute(
    { ...userArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  const post = fj.writes().find((c) => c.path === "/admin/users")!;
  const b = post.body as Record<string, unknown>;
  const password = String(b.password);
  assertEquals(password.length, 40);
  assertMatch(password, /[a-z]/);
  assertMatch(password, /[A-Z]/);
  assertMatch(password, /[0-9]/);
  assertMatch(password, /[-_]/);
  assertEquals(b.must_change_password, false);
  assertEquals(b.send_notify, false);
  const patch = fj.writes().find((c) => c.method === "PATCH")!;
  assertEquals(patch.body, {
    source_id: 0,
    login_name: "runner-pool-testing",
    restricted: true,
    visibility: "private",
    max_repo_creation: 1,
    allow_create_organization: false,
  });
  const u = fj.users.get("runner-pool-testing")!;
  assertEquals(u.max_repo_creation, 1);

  const w = getWrittenResources();
  const rec = w.find((x) => x.specName === "user")!;
  const pw = w.find((x) => x.specName === "password")!;
  assertEquals(rec.data.status, "applied");
  assertEquals(rec.data.created, true);
  assertEquals(rec.data.passwordIssued, true);
  assertEquals(pw.name, "runner-pool-testing-password");
  assertEquals(pw.data.password, password);
  assertFalse(JSON.stringify(rec.data).includes(password));
});

Deno.test("ensureUser password field is marked sensitive", () => {
  const shape = model.resources.password.schema.shape.password;
  assertEquals(
    (shape.meta() as { sensitive?: boolean } | undefined)?.sensitive,
    true,
  );
  const tok = model.resources.token.schema.shape.token;
  assertEquals(
    (tok.meta() as { sensitive?: boolean } | undefined)?.sensitive,
    true,
  );
});

Deno.test("ensureUser on an existing account sets limits only, no password", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("runner-pool-testing");
  await model.methods.ensureUser.execute(
    { ...userArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes().map((c) => c.method), ["PATCH"]);
  const w = getWrittenResources();
  assertEquals(w.map((x) => x.specName), ["user"]);
  assertEquals(w[0].data.created, false);
  assertEquals(fj.users.get("runner-pool-testing")!.restricted, true);
});

Deno.test("ensureUser refuses a site administrator and writes nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("runner-pool-testing", { is_admin: true });
  await assertRejects(
    () =>
      model.methods.ensureUser.execute(
        { ...userArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  const rec = getWrittenResources()[0].data;
  assertEquals(rec.status, "blocked");
  assertStringIncludes(String(rec.blockers), "site administrator");
});

Deno.test("ensureUser refuses prohibit_login (tokens would not work)", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("runner-pool-testing", { prohibit_login: true });
  await assertRejects(
    () =>
      model.methods.ensureUser.execute(
        { ...userArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  assertStringIncludes(
    String(getWrittenResources()[0].data.blockers),
    "prohibit_login",
  );
});

Deno.test("ensureUser blocks when the token is not a site administrator", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.users.get("dmc")!.is_admin = false;
  await assertRejects(
    () =>
      model.methods.ensureUser.execute(
        { ...userArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  assertStringIncludes(
    String(getWrittenResources()[0].data.blockers),
    "not a site administrator",
  );
});

Deno.test("ensureUser blocks when the token's admin is not active or cannot log in", async () => {
  const cases: [Partial<FakeUser>, string][] = [
    [{ active: false }, "dmc is not active"],
    [{ prohibit_login: true }, "dmc has prohibit_login set"],
  ];
  for (const [change, blocker] of cases) {
    const { fj, context, getWrittenResources } = setup();
    Object.assign(fj.users.get("dmc")!, change);
    await assertRejects(
      () =>
        model.methods.ensureUser.execute(
          { ...userArgs, dryRun: false, _fetch: fj.fetcher },
          context,
        ),
      Error,
      "blocked",
    );
    assertEquals(fj.writes(), []);
    assertStringIncludes(
      String(getWrittenResources()[0].data.blockers),
      blocker,
    );
  }
});

Deno.test("check token-is-admin fails for an admin that is not active", async () => {
  const fj = new FakeForgejo();
  fj.users.get("dmc")!.active = false;
  const realFetch = globalThis.fetch;
  globalThis.fetch =
    ((input: string | URL | Request, init?: RequestInit) =>
      fj.fetcher(String(input), init ?? {})) as typeof fetch;
  try {
    const r = await model.checks["token-is-admin"].execute({ globalArgs });
    assertFalse(r.pass);
    assertStringIncludes(String(r.errors), "is not active");
  } finally {
    globalThis.fetch = realFetch;
  }
});

Deno.test("ensureUser fails when the check after the run differs, password kept", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.faults.ignoreRestricted = true;
  await assertRejects(
    () =>
      model.methods.ensureUser.execute(
        { ...userArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "restricted is false",
  );
  assertEquals(getWrittenResources().map((x) => x.specName), ["password"]);
});

Deno.test("ensureUser schema refuses bad usernames", () => {
  const s = model.methods.ensureUser.arguments;
  for (const username of ["Dmc", "a--b", "-a", "a", "a_b", "a/b"]) {
    assertFalse(
      s.safeParse({ ...userArgs, username }).success,
      `${username} should be refused`,
    );
  }
  assert(s.safeParse(userArgs).data?.dryRun, "dry run is the default");
});

const repoArgs = {
  owner: "runner-pool-testing",
  repo: "pool-check",
  private: true,
  actions: true,
  collaborators: [{ username: "dmc", permission: "write" as const }],
};

Deno.test("ensureRepo makes the repo as admin, turns Actions on, adds a collaborator", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("runner-pool-testing");
  await model.methods.ensureRepo.execute(
    { ...repoArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(
    fj.writes().map((c) => `${c.method} ${c.path}`),
    [
      "POST /admin/users/runner-pool-testing/repos",
      "PATCH /repos/runner-pool-testing/pool-check",
      "PUT /repos/runner-pool-testing/pool-check/collaborators/dmc",
    ],
  );
  const r = fj.repos.get("runner-pool-testing/pool-check")!;
  assertEquals(r.private, true);
  assertEquals(r.has_actions, true);
  assertEquals(
    fj.collaborators.get("runner-pool-testing/pool-check")!.get("dmc"),
    "write",
  );
  const w = getWrittenResources()[0];
  assertEquals(w.name, "runner-pool-testing--pool-check-repo");
  assertEquals(w.data.status, "applied");
});

Deno.test("ensureRepo skips the PATCH when private and Actions already match", async () => {
  const { fj, context } = setup();
  fj.addUser("runner-pool-testing");
  fj.hasActionsDefault = true;
  await model.methods.ensureRepo.execute(
    { ...repoArgs, collaborators: [], dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes().map((c) => c.method), ["POST"]);
});

Deno.test("ensureRepo blocks on a missing owner or collaborator", async () => {
  const { fj, context, getWrittenResources } = setup();
  await assertRejects(
    () =>
      model.methods.ensureRepo.execute(
        {
          ...repoArgs,
          collaborators: [{ username: "nobody", permission: "read" }],
          dryRun: false,
          _fetch: fj.fetcher,
        },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  const b = String(getWrittenResources()[0].data.blockers);
  assertStringIncludes(b, "user runner-pool-testing does not exist");
  assertStringIncludes(b, "collaborator nobody does not exist");
});

Deno.test("ensureRepo refuses an admin owner", async () => {
  const { fj, context, getWrittenResources } = setup();
  await assertRejects(
    () =>
      model.methods.ensureRepo.execute(
        {
          ...repoArgs,
          owner: "dmc",
          collaborators: [],
          dryRun: false,
          _fetch: fj.fetcher,
        },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "blocked");
});

const tokenArgs = {
  username: "runner-pool-testing",
  tokenName: "runner-registration",
  scopes: ["write:user" as const],
};

Deno.test("ALLOWED_TOKEN_SCOPES has no admin, all or public-only scope", () => {
  for (const scope of ALLOWED_TOKEN_SCOPES as readonly string[]) {
    assertFalse(scope.includes("admin"), scope);
    assertFalse(scope === "all" || scope === "public-only", scope);
  }
  const s = model.methods.ensureUserToken.arguments;
  for (const scope of ["write:admin", "read:admin", "all", "public-only"]) {
    assertFalse(
      s.safeParse({ ...tokenArgs, scopes: [scope] }).success,
      scope,
    );
  }
});

Deno.test("ensureUserToken makes, checks and stores the token", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("runner-pool-testing");
  await model.methods.ensureUserToken.execute(
    { ...tokenArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  const made = fj.tokens.find((t) => t.owner === "runner-pool-testing")!;
  assertEquals(made.scopes, ["write:user"]);
  const used = fj.calls.filter((c) => c.auth === `token ${made.sha1}`);
  assertEquals(used.map((c) => `${c.method} ${c.path}`), ["GET /user"]);

  const w = getWrittenResources();
  const tok = w.find((x) => x.specName === "token")!;
  const rec = w.find((x) => x.specName === "tokenAccess")!;
  assertEquals(tok.name, "runner-pool-testing--runner-registration-token");
  assertEquals(tok.data.token, made.sha1);
  assertEquals(rec.data.status, "applied");
  assertEquals(rec.data.verifiedLogin, "runner-pool-testing");
  assertEquals(rec.data.tokenId, made.id);
  assertFalse(JSON.stringify(rec.data).includes(made.sha1));
});

Deno.test("ensureUserToken reports an existing token with the same scopes unchanged", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("runner-pool-testing");
  fj.tokens.push({
    id: 7,
    name: "runner-registration",
    scopes: ["write:user"],
    sha1: "b".repeat(40),
    owner: "runner-pool-testing",
  });
  await model.methods.ensureUserToken.execute(
    { ...tokenArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  const w = getWrittenResources();
  assertEquals(w.length, 1);
  assertEquals(w[0].data.status, "unchanged");
  assertEquals(w[0].data.tokenIssued, false);
});

Deno.test("ensureUserToken blocks on an existing token with other scopes", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("runner-pool-testing");
  fj.tokens.push({
    id: 7,
    name: "runner-registration",
    scopes: ["write:repository"],
    sha1: "b".repeat(40),
    owner: "runner-pool-testing",
  });
  await assertRejects(
    () =>
      model.methods.ensureUserToken.execute(
        { ...tokenArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "blocked");
});

Deno.test("ensureUserToken deletes the new token when its check fails", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("runner-pool-testing");
  fj.addUser("someone-else");
  fj.faults.otherTokensAnswerAs = "someone-else";
  await assertRejects(
    () =>
      model.methods.ensureUserToken.execute(
        { ...tokenArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "it was deleted",
  );
  assertEquals(fj.tokens.filter((t) => t.owner === "runner-pool-testing"), []);
  assertEquals(getWrittenResources(), []);
});

Deno.test("ensureUserToken refuses an admin user", async () => {
  const { fj, context, getWrittenResources } = setup();
  await assertRejects(
    () =>
      model.methods.ensureUserToken.execute(
        { ...tokenArgs, username: "dmc", dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "blocked");
});

Deno.test("ensureUserToken schema refuses admin and all scopes", () => {
  const s = model.methods.ensureUserToken.arguments;
  for (const scope of ["write:admin", "read:admin", "all", "public-only"]) {
    assertFalse(
      s.safeParse({ ...tokenArgs, scopes: [scope] }).success,
      `${scope} should be refused`,
    );
  }
  assertFalse(s.safeParse({ ...tokenArgs, scopes: [] }).success);
});

Deno.test("ensureUser stores the password before the create, so a failed create loses nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  const orig = fj.fetcher;
  fj.fetcher = (input, init) =>
    init.method === "POST"
      ? Promise.resolve(new Response('{"message":"boom"}', { status: 500 }))
      : orig(input, init);
  await assertRejects(
    () =>
      model.methods.ensureUser.execute(
        { ...userArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "HTTP 500",
  );
  assertEquals(getWrittenResources().map((x) => x.specName), ["password"]);
  assertFalse(fj.users.has("runner-pool-testing"));
});

Deno.test("ensureUserToken deletes the new token when the vault write fails", async () => {
  const { fj, context } = setup();
  fj.addUser("runner-pool-testing");
  const ctx = {
    ...context,
    writeResource: (spec: string, name: string, data: unknown) =>
      spec === "token"
        ? Promise.reject(new Error("vault unavailable"))
        : context.writeResource(spec, name, data),
  };
  await assertRejects(
    () =>
      model.methods.ensureUserToken.execute(
        { ...tokenArgs, dryRun: false, _fetch: fj.fetcher },
        ctx,
      ),
    Error,
    "could not store the new token (vault unavailable); it was deleted",
  );
  assertEquals(fj.tokens.filter((t) => t.owner === "runner-pool-testing"), []);
});

Deno.test("ensureUserToken says so when the delete of a bad token fails", async () => {
  const { fj, context } = setup();
  fj.addUser("runner-pool-testing");
  const orig = fj.fetcher;
  fj.fetcher = async (input, init) => {
    if (init.method === "DELETE") return new Response(null, { status: 500 });
    const r = await orig(input, init);
    if (init.method === "POST" && new URL(input).pathname.endsWith("/tokens")) {
      const b = await r.json();
      return new Response(JSON.stringify({ ...b, sha1: "short" }), {
        status: 201,
      });
    }
    return r;
  };
  await assertRejects(
    () =>
      model.methods.ensureUserToken.execute(
        { ...tokenArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "its delete failed (HTTP 500)",
  );
});

Deno.test("ensureUserToken dry run plans and writes nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("runner-pool-testing");
  await model.methods.ensureUserToken.execute(
    { ...tokenArgs, dryRun: true, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "planned");
});

function withRepo(
  fj: FakeForgejo,
  owner: string,
  name: string,
  extra: Record<string, unknown> = {},
) {
  fj.repos.set(`${owner}/${name}`, {
    id: fj.nextId++,
    private: true,
    has_actions: true,
    owner,
    has_pull_requests: true,
    allow_merge_commits: true,
    allow_rebase: true,
    allow_rebase_explicit: true,
    allow_squash_merge: true,
    allow_fast_forward_only_merge: true,
    allow_rebase_update: true,
    default_delete_branch_after_merge: false,
    default_merge_style: "merge",
    branches: ["main"],
    ...extra,
  });
}

const collabArgs = {
  owner: "dmc",
  repos: ["ai-infra", "swamp-extensions"],
  exclude: [] as string[],
  collaborator: "r00k",
  permission: "write" as const,
};

Deno.test("ensureCollaborator adds a user to each listed admin-owned repo", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("r00k");
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  await model.methods.ensureCollaborator.execute(
    { ...collabArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(
    fj.writes().map((c) => `${c.method} ${c.path}`),
    [
      "PUT /repos/dmc/ai-infra/collaborators/r00k",
      "PUT /repos/dmc/swamp-extensions/collaborators/r00k",
    ],
  );
  const w = getWrittenResources();
  assertEquals(w.length, 1);
  assertEquals(w[0].name, "dmc--r00k-collaborator");
  assertEquals(w[0].data.status, "applied");
  assertEquals(
    (w[0].data.repos as { repo: string; state: string }[]).map((r) =>
      `${r.repo}:${r.state}`
    ),
    ["ai-infra:applied", "swamp-extensions:applied"],
  );
});

Deno.test("ensureCollaborator with all skips archived repos and mirrors", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("r00k");
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "old", { archived: true });
  withRepo(fj, "dmc", "upstream", { mirror: true });
  withRepo(fj, "dmc", "notes");
  await model.methods.ensureCollaborator.execute(
    {
      ...collabArgs,
      repos: "all",
      exclude: ["notes"],
      dryRun: false,
      _fetch: fj.fetcher,
    },
    context,
  );
  assertEquals(
    fj.writes().map((c) => c.path),
    ["/repos/dmc/ai-infra/collaborators/r00k"],
  );
  assertEquals(getWrittenResources()[0].data.skipped, [
    { repo: "old", reason: "archived" },
    { repo: "upstream", reason: "mirror" },
    { repo: "notes", reason: "excluded" },
  ]);
});

Deno.test("ensureCollaborator with all blocks on a name it cannot use", async () => {
  const { fj, context } = setup();
  fj.addUser("r00k");
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "My.Repo");
  await assertRejects(
    () =>
      model.methods.ensureCollaborator.execute(
        { ...collabArgs, repos: "all", dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "add it to exclude",
  );
  assertEquals(fj.writes(), []);
});

Deno.test("ensureCollaborator reports equal permissions unchanged", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("r00k");
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  fj.collaborators.set("dmc/ai-infra", new Map([["r00k", "write"]]));
  fj.collaborators.set("dmc/swamp-extensions", new Map([["r00k", "write"]]));
  await model.methods.ensureCollaborator.execute(
    { ...collabArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "unchanged");
});

Deno.test("ensureCollaborator changes only the repos that differ", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("r00k");
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  fj.collaborators.set("dmc/ai-infra", new Map([["r00k", "read"]]));
  fj.collaborators.set("dmc/swamp-extensions", new Map([["r00k", "write"]]));
  await model.methods.ensureCollaborator.execute(
    { ...collabArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes().map((c) => c.path), [
    "/repos/dmc/ai-infra/collaborators/r00k",
  ]);
  const rows = getWrittenResources()[0].data.repos as Record<string, unknown>[];
  assertEquals(rows[0].previousPermission, "read");
  assertEquals(rows[1].state, "present");
});

Deno.test("ensureCollaborator dry run plans and writes nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("r00k");
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  await model.methods.ensureCollaborator.execute(
    { ...collabArgs, dryRun: true, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "planned");
});

Deno.test("ensureCollaborator changes nothing when one listed repo is missing", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("r00k");
  withRepo(fj, "dmc", "ai-infra");
  await assertRejects(
    () =>
      model.methods.ensureCollaborator.execute(
        { ...collabArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  assertStringIncludes(
    String(getWrittenResources()[0].data.blockers),
    "repository dmc/swamp-extensions does not exist",
  );
});

Deno.test("ensureCollaborator refuses an admin collaborator", async () => {
  const { fj, context } = setup();
  fj.addUser("r00k", { is_admin: true });
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  await assertRejects(
    () =>
      model.methods.ensureCollaborator.execute(
        { ...collabArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "site administrator",
  );
  assertEquals(fj.writes(), []);
});

const PUB =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyBodyOnly0123456789abcdefABCDEF";

const keyArgs = {
  username: "r00k",
  title: "commit-signing",
  publicKey: `${PUB} r00k@example.com`,
};

Deno.test("ensureUserKey adds the public key and keeps no key in data", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("r00k");
  await model.methods.ensureUserKey.execute(
    { ...keyArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  const post = fj.writes().find((c) => c.method === "POST")!;
  assertEquals(post.path, "/admin/users/r00k/keys");
  assertEquals((post.body as { key: string }).key, PUB);
  assertEquals((post.body as { read_only: boolean }).read_only, false);
  const w = getWrittenResources()[0];
  assertEquals(w.name, "r00k--commit-signing-key");
  assertEquals(w.data.status, "applied");
  assertEquals(w.data.keyType, "ssh-ed25519");
  assertEquals(w.data.verified, false);
  assertFalse(JSON.stringify(w.data).includes("ExampleKeyBody"));
});

Deno.test("ensureUserKey reports a key the account has unchanged", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("r00k");
  fj.keys.set("r00k", [{
    id: 9,
    key: `${PUB} other comment`,
    title: "old-title",
    fingerprint: "SHA256:x",
    verified: true,
  }]);
  await model.methods.ensureUserKey.execute(
    { ...keyArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  const d = getWrittenResources()[0].data;
  assertEquals(d.status, "unchanged");
  assertEquals(d.verified, true);
  assertEquals(d.keyId, 9);
});

Deno.test("ensureUserKey blocks on another key with the same title", async () => {
  const { fj, context } = setup();
  fj.addUser("r00k");
  fj.keys.set("r00k", [{
    id: 9,
    key: "ssh-ed25519 AAAAOtherBody",
    title: "commit-signing",
    fingerprint: "SHA256:y",
    verified: false,
  }]);
  await assertRejects(
    () =>
      model.methods.ensureUserKey.execute(
        { ...keyArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "another key titled",
  );
  assertEquals(fj.writes(), []);
});

Deno.test("ensureUserKey fails when another account has the key", async () => {
  const { fj, context, getWrittenResources } = setup();
  fj.addUser("r00k");
  fj.keys.set("dmc", [{
    id: 3,
    key: PUB,
    title: "laptop",
    fingerprint: "SHA256:z",
    verified: true,
  }]);
  await assertRejects(
    () =>
      model.methods.ensureUserKey.execute(
        { ...keyArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "HTTP 422",
  );
  assertEquals(getWrittenResources(), []);
});

Deno.test("ensureUserKey refuses private keys, RSA and bad text without echoing it", async () => {
  const { fj, context } = setup();
  fj.addUser("r00k");
  const cases: [string, string][] = [
    [
      "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXk\n-----END OPENSSH PRIVATE KEY-----",
      "private key",
    ],
    ["ssh-rsa AAAAB3NzaC1yc2EAAAADAQAB", "not accepted"],
    [`${PUB}\n${PUB}`, "one OpenSSH public key line"],
    ["hello", "one OpenSSH public key line"],
  ];
  for (const [publicKey, msg] of cases) {
    const err = await assertRejects(
      () =>
        model.methods.ensureUserKey.execute(
          { ...keyArgs, publicKey, dryRun: false, _fetch: fj.fetcher },
          context,
        ),
      Error,
      msg,
    );
    assertFalse(err.message.includes("b3BlbnNzaC1rZXk"));
  }
  assertEquals(fj.calls, []);
});

Deno.test("parsePublicKey does not echo a type that it does not accept", () => {
  for (const type of ["ssh-rsa", "my-secret-text.1234", "a".repeat(200)]) {
    const err = assertThrows(
      () => parsePublicKey(`${type} AAAAC3NzaC1lZDI1NTE5 comment`),
      Error,
      "the publicKey type is not accepted",
    );
    assertFalse(err.message.includes(type));
    assertFalse(err.message.includes("AAAAC3NzaC1lZDI1NTE5"));
  }
});

Deno.test("ensureUserKey refuses an admin account", async () => {
  const { fj, context } = setup();
  await assertRejects(
    () =>
      model.methods.ensureUserKey.execute(
        { ...keyArgs, username: "dmc", dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
});

const protArgs = {
  owner: "dmc",
  repos: ["ai-infra", "swamp-extensions"],
  exclude: [] as string[],
  rule: "main",
  directPush: "denied" as const,
  pushAllowlist: [] as string[],
  mergeAllowlist: ["dmc"],
  dismissStaleApprovals: true,
};

function existingRule(fj: FakeForgejo, repo: string, extra = {}) {
  fj.protections.set(`dmc/${repo}:main`, {
    rule_name: "main",
    enable_push: false,
    enable_push_whitelist: false,
    push_whitelist_usernames: [],
    enable_merge_whitelist: false,
    merge_whitelist_usernames: [],
    dismiss_stale_approvals: false,
    enable_status_check: true,
    status_check_contexts: ["test / test (pull_request)"],
    required_approvals: 0,
    enable_approvals_whitelist: false,
    approvals_whitelist_username: [],
    ...extra,
  });
}

Deno.test("ensureBranchProtection makes a missing rule and updates an existing one", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  existingRule(fj, "swamp-extensions");
  await model.methods.ensureBranchProtection.execute(
    { ...protArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  const writes = fj.writes();
  assertEquals(writes.map((c) => `${c.method} ${c.path}`), [
    "POST /repos/dmc/ai-infra/branch_protections",
    "PATCH /repos/dmc/swamp-extensions/branch_protections/main",
  ]);
  assertEquals(writes[0].body, {
    rule_name: "main",
    enable_push: false,
    enable_push_whitelist: false,
    push_whitelist_usernames: [],
    push_whitelist_deploy_keys: false,
    enable_merge_whitelist: true,
    merge_whitelist_usernames: ["dmc"],
    dismiss_stale_approvals: true,
  });
  // Settings that are not given are not sent, so Forgejo keeps them.
  for (
    const k of [
      "status_check_contexts",
      "enable_status_check",
      "required_approvals",
      "enable_approvals_whitelist",
      "approvals_whitelist_username",
    ]
  ) assertFalse(k in (writes[1].body as object), k);
  assertEquals(
    fj.protections.get("dmc/swamp-extensions:main")!.status_check_contexts,
    ["test / test (pull_request)"],
  );
  const w = getWrittenResources();
  assertEquals(w.length, 1);
  assertEquals(w[0].name, "dmc--main-protection");
  const rows = w[0].data.repos as Record<string, unknown>[];
  assertEquals(rows[0].created, true);
  assertEquals(rows[0].changes, ["createRule"]);
  assertEquals(rows[1].created, false);
  assertEquals(rows[1].changes, [
    "mergeAllowlistOn",
    "mergeAllowlist",
    "dismissStaleApprovals",
  ]);
  assertEquals(rows[1].statusCheckContexts, ["test / test (pull_request)"]);
  assertEquals(rows[1].statusChecksSet, false);
  assertEquals(w[0].data.requiredApprovals, null);
  assertEquals(w[0].data.approvalsAllowlist, null);
});

const IMAGE_CHECKS = [
  "images / build (forgejo-runner) (pull_request)",
  "images / build (runner-pool) (pull_request)",
];

Deno.test("ensureBranchProtection sets approvals for all and status checks only for named repos", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  existingRule(fj, "ai-infra", { enable_status_check: false });
  existingRule(fj, "swamp-extensions");
  await model.methods.ensureBranchProtection.execute(
    {
      ...protArgs,
      requiredApprovals: 1,
      approvalsAllowlist: ["dmc"],
      statusChecks: { "ai-infra": IMAGE_CHECKS },
      dryRun: false,
      _fetch: fj.fetcher,
    },
    context,
  );
  const writes = fj.writes();
  assertEquals(writes.map((c) => c.path), [
    "/repos/dmc/ai-infra/branch_protections/main",
    "/repos/dmc/swamp-extensions/branch_protections/main",
  ]);
  const ai = writes[0].body as Record<string, unknown>;
  assertEquals(ai.required_approvals, 1);
  assertEquals(ai.enable_approvals_whitelist, true);
  assertEquals(ai.approvals_whitelist_username, ["dmc"]);
  assertEquals(ai.enable_status_check, true);
  assertEquals(ai.status_check_contexts, IMAGE_CHECKS);
  const se = writes[1].body as Record<string, unknown>;
  assertEquals(se.required_approvals, 1);
  assertFalse("status_check_contexts" in se);
  assertFalse("enable_status_check" in se);
  assertEquals(
    fj.protections.get("dmc/swamp-extensions:main")!.status_check_contexts,
    ["test / test (pull_request)"],
  );
  const w = getWrittenResources()[0].data;
  assertEquals(w.requiredApprovals, 1);
  assertEquals(w.approvalsAllowlist, ["dmc"]);
  const rows = w.repos as Record<string, unknown>[];
  assertEquals(rows[0].changes, [
    "mergeAllowlistOn",
    "mergeAllowlist",
    "dismissStaleApprovals",
    "requiredApprovals",
    "approvalsAllowlistOn",
    "approvalsAllowlist",
    "statusChecksOn",
    "statusChecks",
  ]);
  assertEquals(rows[0].statusChecksSet, true);
  assertEquals(rows[0].statusCheckContexts, IMAGE_CHECKS);
  assertEquals(rows[1].statusChecksSet, false);
  assertEquals(rows[1].statusCheckContexts, ["test / test (pull_request)"]);
});

Deno.test("ensureBranchProtection reports matching approvals and status checks unchanged", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  existingRule(fj, "ai-infra", {
    enable_merge_whitelist: true,
    merge_whitelist_usernames: ["dmc"],
    dismiss_stale_approvals: true,
    required_approvals: 1,
    enable_approvals_whitelist: true,
    approvals_whitelist_username: ["dmc"],
    status_check_contexts: [...IMAGE_CHECKS].reverse(),
  });
  await model.methods.ensureBranchProtection.execute(
    {
      ...protArgs,
      repos: ["ai-infra"],
      requiredApprovals: 1,
      approvalsAllowlist: ["dmc"],
      statusChecks: { "ai-infra": IMAGE_CHECKS },
      dryRun: false,
      _fetch: fj.fetcher,
    },
    context,
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "unchanged");
});

Deno.test("ensureBranchProtection turns status checks off with an empty list, and an empty approvals allowlist off", async () => {
  const { fj, context } = setup();
  withRepo(fj, "dmc", "ai-infra");
  existingRule(fj, "ai-infra", {
    enable_approvals_whitelist: true,
    approvals_whitelist_username: ["dmc"],
  });
  await model.methods.ensureBranchProtection.execute(
    {
      ...protArgs,
      repos: ["ai-infra"],
      approvalsAllowlist: [],
      statusChecks: { "ai-infra": [] },
      dryRun: false,
      _fetch: fj.fetcher,
    },
    context,
  );
  const body = fj.writes()[0].body as Record<string, unknown>;
  assertEquals(body.enable_status_check, false);
  assertEquals(body.status_check_contexts, []);
  assertEquals(body.enable_approvals_whitelist, false);
  const r = fj.protections.get("dmc/ai-infra:main")!;
  assertEquals(r.enable_status_check, false);
  assertEquals(r.enable_approvals_whitelist, false);
});

Deno.test("ensureBranchProtection blocks statusChecks for a repository that is not selected", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "old", { archived: true });
  for (const name of ["ai-infr", "old"]) {
    await assertRejects(
      () =>
        model.methods.ensureBranchProtection.execute(
          {
            ...protArgs,
            repos: "all",
            statusChecks: { [name]: IMAGE_CHECKS },
            dryRun: false,
            _fetch: fj.fetcher,
          },
          context,
        ),
      Error,
      `statusChecks names ${name}, which is not a selected repository`,
    );
  }
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources().length, 2);
});

Deno.test("ensureBranchProtection needs read access for an approvals allowlist user", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  fj.addUser("reviewer");
  fj.collaborators.set("dmc/ai-infra", new Map([["reviewer", "read"]]));
  await assertRejects(
    () =>
      model.methods.ensureBranchProtection.execute(
        {
          ...protArgs,
          approvalsAllowlist: ["reviewer"],
          dryRun: false,
          _fetch: fj.fetcher,
        },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  const blockers = getWrittenResources()[0].data.blockers as string[];
  assertEquals(blockers, [
    "allowlist user reviewer has no read access to dmc/swamp-extensions",
  ]);
  // Read access on every repository is enough for an approvals allowlist.
  fj.collaborators.set("dmc/swamp-extensions", new Map([["reviewer", "read"]]));
  await model.methods.ensureBranchProtection.execute(
    {
      ...protArgs,
      approvalsAllowlist: ["reviewer"],
      dryRun: false,
      _fetch: fj.fetcher,
    },
    context,
  );
  assertEquals(fj.writes().length, 2);
  // The same user in the merge allowlist needs write access.
  await assertRejects(
    () =>
      model.methods.ensureBranchProtection.execute(
        {
          ...protArgs,
          mergeAllowlist: ["dmc", "reviewer"],
          approvalsAllowlist: ["reviewer"],
          dryRun: true,
          _fetch: fj.fetcher,
        },
        context,
      ),
    Error,
    "reviewer has no write access to dmc/ai-infra",
  );
});

Deno.test("ensureBranchProtection fails when Forgejo drops approvals allowlist users", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  fj.faults.dropApprovalsAllowlist = true;
  fj.addUser("reviewer");
  fj.collaborators.set("dmc/ai-infra", new Map([["reviewer", "write"]]));
  await assertRejects(
    () =>
      model.methods.ensureBranchProtection.execute(
        {
          ...protArgs,
          repos: ["ai-infra"],
          approvalsAllowlist: ["reviewer"],
          dryRun: false,
          _fetch: fj.fetcher,
        },
        context,
      ),
    Error,
    "approvalsAllowlist still differ",
  );
  assertEquals(getWrittenResources(), []);
});

Deno.test("ensureBranchProtection fails when a write changes status checks it keeps", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "my-app");
  existingRule(fj, "my-app", { enable_push: true });
  fj.faults.clearStatusChecks = true;
  await assertRejects(
    () =>
      model.methods.ensureBranchProtection.execute(
        { ...protArgs, repos: ["my-app"], dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "the status checks changed",
  );
  assertEquals(getWrittenResources(), []);
});

Deno.test("ensureBranchProtection schema refuses bad approvals and status check names", () => {
  const A = model.methods.ensureBranchProtection.arguments;
  const base = { ...protArgs, dryRun: true };
  assertFalse(A.safeParse({ ...base, requiredApprovals: -1 }).success);
  assertFalse(A.safeParse({ ...base, requiredApprovals: 1.5 }).success);
  assertFalse(
    A.safeParse({ ...base, statusChecks: { "Ai_Infra": ["x"] } }).success,
  );
  assertFalse(
    A.safeParse({ ...base, statusChecks: { "ai-infra": [""] } }).success,
  );
  assertFalse(A.safeParse({ ...base, approvalsAllowlist: ["Not Ok"] }).success);
  for (const bad of ["images [x", "a{b", "a\\b", "a\nb", "a]"]) {
    assertFalse(
      A.safeParse({ ...base, statusChecks: { "ai-infra": [bad] } }).success,
      bad,
    );
  }
  assert(
    A.safeParse({ ...base, statusChecks: { "ai-infra": ["images / *"] } })
      .success,
  );
  assert(
    A.safeParse({ ...base, statusChecks: { "ai-infra": IMAGE_CHECKS } })
      .success,
  );
});

Deno.test("ensureBranchProtection with all covers every owned repo", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "runner-pool");
  withRepo(fj, "dmc", "old", { archived: true });
  await model.methods.ensureBranchProtection.execute(
    { ...protArgs, repos: "all", dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes().map((c) => c.path), [
    "/repos/dmc/ai-infra/branch_protections",
    "/repos/dmc/runner-pool/branch_protections",
  ]);
  assertEquals(getWrittenResources()[0].data.skipped, [
    { repo: "old", reason: "archived" },
  ]);
});

Deno.test("ensureBranchProtection skips a repo without the branch and makes no rule there", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "app");
  withRepo(fj, "dmc", "fresh", { branches: [] });
  await model.methods.ensureBranchProtection.execute(
    { ...protArgs, repos: "all", dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes().map((c) => c.path), [
    "/repos/dmc/app/branch_protections",
  ]);
  const data = getWrittenResources()[0].data;
  assertEquals(data.status, "applied");
  assertEquals(
    (data.repos as Record<string, unknown>[]).map((r) => r.repo),
    ["app"],
  );
  assertEquals(data.skipped, [{ repo: "fresh", reason: "no main branch" }]);
});

Deno.test("ensureBranchProtection dry run plans no rule for a repo without the branch", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "app", { branches: [] });
  withRepo(fj, "dmc", "tools", { branches: [] });
  await model.methods.ensureBranchProtection.execute(
    { ...protArgs, repos: ["app", "tools"], dryRun: true, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  const data = getWrittenResources()[0].data;
  assertEquals(data.status, "unchanged");
  assertEquals(data.skipped, [
    { repo: "app", reason: "no main branch" },
    { repo: "tools", reason: "no main branch" },
  ]);
});

Deno.test("ensureBranchProtection still manages an existing rule when the branch is missing", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "app");
  withRepo(fj, "dmc", "tools", { branches: [] });
  existingRule(fj, "tools");
  await model.methods.ensureBranchProtection.execute(
    { ...protArgs, repos: ["app", "tools"], dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes().map((c) => `${c.method} ${c.path}`), [
    "POST /repos/dmc/app/branch_protections",
    "PATCH /repos/dmc/tools/branch_protections/main",
  ]);
  assertEquals(getWrittenResources()[0].data.skipped, []);
});

Deno.test("ensureBranchProtection reports matching rules unchanged", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  const same = {
    enable_merge_whitelist: true,
    merge_whitelist_usernames: ["dmc"],
    dismiss_stale_approvals: true,
  };
  existingRule(fj, "ai-infra", same);
  existingRule(fj, "swamp-extensions", same);
  await model.methods.ensureBranchProtection.execute(
    { ...protArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "unchanged");
});

Deno.test("ensureBranchProtection dry run plans and writes nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  await model.methods.ensureBranchProtection.execute(
    { ...protArgs, dryRun: true, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "planned");
});

Deno.test("ensureBranchProtection changes no repo when an allowlist user lacks write on one", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  fj.addUser("r00k");
  fj.collaborators.set("dmc/ai-infra", new Map([["r00k", "write"]]));
  await assertRejects(
    () =>
      model.methods.ensureBranchProtection.execute(
        {
          ...protArgs,
          mergeAllowlist: ["dmc", "r00k"],
          dryRun: false,
          _fetch: fj.fetcher,
        },
        context,
      ),
    Error,
    "blocked",
  );
  assertEquals(fj.writes(), []);
  assertStringIncludes(
    String(getWrittenResources()[0].data.blockers),
    "r00k has no write access to dmc/swamp-extensions",
  );
});

Deno.test("ensureBranchProtection blocks a push allowlist that does not match directPush", async () => {
  const { fj, context } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  await assertRejects(
    () =>
      model.methods.ensureBranchProtection.execute(
        {
          ...protArgs,
          directPush: "allowlist",
          dryRun: false,
          _fetch: fj.fetcher,
        },
        context,
      ),
    Error,
    "needs at least one user",
  );
  await assertRejects(
    () =>
      model.methods.ensureBranchProtection.execute(
        {
          ...protArgs,
          pushAllowlist: ["dmc"],
          dryRun: false,
          _fetch: fj.fetcher,
        },
        context,
      ),
    Error,
    "directPush is not allowlist",
  );
  assertEquals(fj.writes(), []);
});

Deno.test("ensureBranchProtection fails when Forgejo drops allowlist users", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "swamp-extensions");
  fj.faults.dropMergeAllowlist = true;
  await assertRejects(
    () =>
      model.methods.ensureBranchProtection.execute(
        { ...protArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "mergeAllowlist still differ",
  );
  assertEquals(getWrittenResources(), []);
});

const mergeArgs = {
  owner: "dmc",
  repos: "all" as const,
  exclude: [] as string[],
  styles: ["fast-forward-only" as const],
  defaultStyle: "fast-forward-only" as const,
  allowRebaseUpdate: false,
  deleteBranchAfterMerge: true,
};

const FF_ONLY = {
  allow_merge_commits: false,
  allow_rebase: false,
  allow_rebase_explicit: false,
  allow_squash_merge: false,
  allow_fast_forward_only_merge: true,
  allow_rebase_update: false,
  default_delete_branch_after_merge: true,
  default_merge_style: "fast-forward-only",
};

Deno.test("ensureMergeStyles turns every style but fast-forward off on all repos", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  withRepo(fj, "dmc", "runner-pool", FF_ONLY);
  withRepo(fj, "dmc", "notes", { has_pull_requests: false });
  await model.methods.ensureMergeStyles.execute(
    { ...mergeArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  const w = fj.writes();
  assertEquals(w.map((c) => `${c.method} ${c.path}`), [
    "PATCH /repos/dmc/ai-infra",
  ]);
  assertEquals(w[0].body, FF_ONLY);
  const r = fj.repos.get("dmc/ai-infra")!;
  assertEquals(r.allow_merge_commits, false);
  assertEquals(r.default_merge_style, "fast-forward-only");
  const d = getWrittenResources()[0];
  assertEquals(d.name, "dmc-merge-styles");
  assertEquals(d.data.status, "applied");
  const rows = d.data.repos as Record<string, unknown>[];
  assertEquals(rows.map((x) => `${x.repo}:${x.state}`), [
    "ai-infra:applied",
    "runner-pool:present",
  ]);
  assertEquals(d.data.skipped, [{
    repo: "notes",
    reason: "pull requests off",
  }]);
});

Deno.test("ensureMergeStyles leaves rebase update and branch delete when not given", async () => {
  const { fj, context } = setup();
  withRepo(fj, "dmc", "ai-infra");
  await model.methods.ensureMergeStyles.execute(
    {
      ...mergeArgs,
      allowRebaseUpdate: undefined,
      deleteBranchAfterMerge: undefined,
      dryRun: false,
      _fetch: fj.fetcher,
    },
    context,
  );
  const body = fj.writes()[0].body as Record<string, unknown>;
  assertFalse("allow_rebase_update" in body);
  assertFalse("default_delete_branch_after_merge" in body);
  assertEquals(fj.repos.get("dmc/ai-infra")!.allow_rebase_update, true);
});

Deno.test("ensureMergeStyles reports matching repos unchanged", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra", FF_ONLY);
  await model.methods.ensureMergeStyles.execute(
    { ...mergeArgs, dryRun: false, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  assertEquals(getWrittenResources()[0].data.status, "unchanged");
});

Deno.test("ensureMergeStyles dry run plans and writes nothing", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  await model.methods.ensureMergeStyles.execute(
    { ...mergeArgs, dryRun: true, _fetch: fj.fetcher },
    context,
  );
  assertEquals(fj.writes(), []);
  const d = getWrittenResources()[0].data;
  assertEquals(d.status, "planned");
  const rows = d.repos as Record<string, unknown>[];
  assertEquals(rows[0].changes, [
    "allow_merge_commits",
    "allow_rebase",
    "allow_rebase_explicit",
    "allow_squash_merge",
    "default_merge_style",
    "allow_rebase_update",
    "default_delete_branch_after_merge",
  ]);
});

Deno.test("ensureMergeStyles blocks a default style that is not allowed", async () => {
  const { fj, context } = setup();
  withRepo(fj, "dmc", "ai-infra");
  await assertRejects(
    () =>
      model.methods.ensureMergeStyles.execute(
        {
          ...mergeArgs,
          defaultStyle: "merge",
          dryRun: false,
          _fetch: fj.fetcher,
        },
        context,
      ),
    Error,
    "defaultStyle merge is not in styles",
  );
  assertEquals(fj.writes(), []);
});

Deno.test("ensureMergeStyles fails when a repo does not take the change", async () => {
  const { fj, context, getWrittenResources } = setup();
  withRepo(fj, "dmc", "ai-infra");
  const orig = fj.fetcher;
  fj.fetcher = (input, init) =>
    init.method === "PATCH"
      ? Promise.resolve(new Response("{}", { status: 200 }))
      : orig(input, init);
  await assertRejects(
    () =>
      model.methods.ensureMergeStyles.execute(
        { ...mergeArgs, dryRun: false, _fetch: fj.fetcher },
        context,
      ),
    Error,
    "still differ",
  );
  assertEquals(getWrittenResources(), []);
});
