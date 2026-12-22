import {
  assert,
  assertEquals,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import { createModelTestContext } from "jsr:@systeminit/swamp-testing@0.20260604.20";
import {
  DEFAULT_BUILD_TAG,
  findBuildTag,
  IMAGE_RE,
  model,
  TAG_RE,
} from "./forgejo_registry.ts";
import type { Fetcher } from "./lib/forgejo.ts";

const ORIGIN = "https://forgejo.test";
const IMAGE = "acme/infra/runner";
const ANON = "anonymous-token-value";
const OLD = "build-20260102t030405z-ba9876543210";
const NEW = "build-20260109t030405z-0123456789ab";

type Ctx = Parameters<typeof model.methods.resolveImage.execute>[1];

async function sha(text: string): Promise<string> {
  const h = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return "sha256:" + Array.from(
    new Uint8Array(h),
    (b) => b.toString(16).padStart(2, "0"),
  ).join("");
}

/** A fake registry: tag → manifest text. `over` answers a path first. */
function fakeRegistry(
  tags: Record<string, string>,
  over: (url: URL, method: string) => Response | undefined = () => undefined,
  pageSize = 100,
) {
  const calls: string[] = [];
  const fetcher: Fetcher = async (input, init) => {
    const url = new URL(input);
    const method = init.method ?? "GET";
    assertEquals(url.origin, ORIGIN);
    assert(["GET", "HEAD"].includes(method), "the type only reads");
    assertEquals(init.redirect, "manual");
    calls.push(`${method} ${url.pathname}${url.search}`);
    const o = over(url, method);
    if (o) return o;
    const auth = (init.headers as Record<string, string>)["Authorization"];
    if (url.pathname === "/v2/token") {
      assertEquals(auth, undefined, "no credential for the anonymous token");
      assertEquals(url.searchParams.get("scope"), `repository:${IMAGE}:pull`);
      return Response.json({ token: ANON });
    }
    if (auth !== `Bearer ${ANON}`) return new Response("{}", { status: 401 });
    if (url.pathname === `/v2/${IMAGE}/tags/list`) {
      const all = Object.keys(tags).sort();
      const last = url.searchParams.get("last");
      const rest = last ? all.filter((t) => t > last) : all;
      const page = rest.slice(0, pageSize);
      return Response.json({ name: IMAGE, tags: page }, {
        headers: rest.length > page.length
          ? { link: `</v2/${IMAGE}/tags/list?last=x>; rel="next"` }
          : {},
      });
    }
    const m = url.pathname.match(/\/manifests\/(.+)$/);
    const text = m ? tags[m[1]] : undefined;
    if (text === undefined) {
      return new Response('{"errors":[{"code":"MANIFEST_UNKNOWN"}]}', {
        status: 404,
      });
    }
    return new Response(method === "HEAD" ? null : text, {
      headers: { "docker-content-digest": await sha(text) },
    });
  };
  return { fetcher, calls };
}

async function run(
  fetcher: Fetcher,
  args: Record<string, unknown> = {},
  globalArgs = { apiUrl: ORIGIN },
  waits: number[] = [],
) {
  const _sleep = (ms: number) => {
    waits.push(ms);
    return Promise.resolve();
  };
  const t = createModelTestContext({ globalArgs });
  await model.methods.resolveImage.execute(
    { image: IMAGE, tag: "testing", ...args, _fetch: fetcher, _sleep } as never,
    t.context as unknown as Ctx,
  );
  const w = t.getWrittenResources();
  assertEquals(w.length, 1);
  return { name: w[0].name, data: w[0].data as Record<string, unknown> };
}

// ----------------------------------------------------------- resolveImage

Deno.test("resolveImage: digest, build tag and commit of the moving tag", async () => {
  const f = fakeRegistry({
    [OLD]: "old",
    [NEW]: "new",
    stable: "old",
    testing: "new",
  });
  const r = await run(f.fetcher);
  assertEquals(r.name, "acme--infra--runner--testing");
  const { resolvedAt, ...rest } = r.data;
  assert(typeof resolvedAt === "string");
  const digest = await sha("new");
  assertEquals(rest, {
    image: IMAGE,
    tag: "testing",
    digest,
    reference: `forgejo.test/${IMAGE}@${digest}`,
    buildTag: NEW,
    commit: "0123456789ab",
  });
});

Deno.test("resolveImage: a tag moved back resolves to the older build", async () => {
  const f = fakeRegistry({ [OLD]: "old", [NEW]: "new", testing: "old" });
  assertEquals((await run(f.fetcher)).data.buildTag, OLD);
});

Deno.test("resolveImage: the same image built twice gives the newest build tag", async () => {
  const f = fakeRegistry({ [OLD]: "same", [NEW]: "same", testing: "same" });
  assertEquals((await run(f.fetcher)).data.buildTag, NEW);
});

Deno.test("resolveImage: no build tag with the digest fails and writes nothing", async () => {
  const f = fakeRegistry({ [NEW]: "new", testing: "pushed by hand" });
  const t = createModelTestContext({ globalArgs: { apiUrl: ORIGIN } });
  await assertRejects(
    () =>
      model.methods.resolveImage.execute(
        { image: IMAGE, tag: "testing", _fetch: f.fetcher } as never,
        t.context as unknown as Ctx,
      ),
    Error,
    "not a known build",
  );
  assertEquals(t.getWrittenResources().length, 0);
});

Deno.test("resolveImage: stable or candidate with the digest is no build tag", async () => {
  const f = fakeRegistry({ candidate: "x", stable: "x", testing: "x" });
  await assertRejects(() => run(f.fetcher), Error, "not a known build");
});

Deno.test("resolveImage: requireBuildTag false records null", async () => {
  const f = fakeRegistry({ testing: "x" });
  const r = await run(f.fetcher, { requireBuildTag: false });
  assertEquals([r.data.buildTag, r.data.commit], [null, null]);
});

Deno.test("resolveImage: reads every page of tags", async () => {
  const f = fakeRegistry(
    { a: "1", b: "2", [OLD]: "old", [NEW]: "new", testing: "new" },
    undefined,
    2,
  );
  assertEquals((await run(f.fetcher)).data.buildTag, NEW);
  assertEquals(f.calls.filter((c) => c.includes("/tags/list")).length, 3);
});

Deno.test("resolveImage: a manifest that is not its digest fails", async () => {
  const f = fakeRegistry(
    { [NEW]: "new", testing: "new" },
    (url, method) =>
      method === "GET" && url.pathname.endsWith("/manifests/testing")
        ? new Response("changed on the way", {
          headers: { "docker-content-digest": `sha256:${"a".repeat(64)}` },
        })
        : undefined,
  );
  await assertRejects(() => run(f.fetcher), Error, "but the registry says");
});

Deno.test("resolveImage: a missing digest header fails", async () => {
  const f = fakeRegistry(
    { [NEW]: "new", testing: "new" },
    (url, method) =>
      method === "GET" && url.pathname.endsWith("/manifests/testing")
        ? new Response("new")
        : undefined,
  );
  await assertRejects(() => run(f.fetcher), Error, "the registry says nothing");
});

Deno.test("resolveImage: a tag that does not exist fails with its status", async () => {
  const f = fakeRegistry({ [NEW]: "new" });
  const err = await assertRejects(() => run(f.fetcher), Error, "HTTP 404");
  assertStringIncludes(err.message, "does the tag exist");
});

Deno.test("resolveImage: a build tag deleted while reading is skipped", async () => {
  const f = fakeRegistry(
    { [OLD]: "x", [NEW]: "x", testing: "x" },
    (url, method) =>
      method === "HEAD" && url.pathname.endsWith(NEW)
        ? new Response(null, { status: 404 })
        : undefined,
  );
  assertEquals((await run(f.fetcher)).data.buildTag, OLD);
});

Deno.test("resolveImage: a server error on a build tag fails, not skips", async () => {
  const f = fakeRegistry(
    { [OLD]: "x", [NEW]: "x", testing: "x" },
    (_url, method) =>
      method === "HEAD" ? new Response(null, { status: 502 }) : undefined,
  );
  await assertRejects(() => run(f.fetcher), Error, "HTTP 502");
});

Deno.test("resolveImage: a call that fails for a short time is made again", async () => {
  const failures: Array<() => Response> = [
    () => new Response(null, { status: 429 }),
    () => new Response("starting", { status: 503 }),
    () => {
      throw new TypeError("connection reset");
    },
  ];
  // Each kind of call: token, manifest, tag list, build tag.
  for (
    const part of ["/v2/token", "/manifests/testing", "/tags/list", NEW]
  ) {
    let n = 0;
    const waits: number[] = [];
    const f = fakeRegistry(
      { [NEW]: "new", testing: "new" },
      (url) => url.pathname.endsWith(part) ? failures[n++]?.() : undefined,
    );
    const r = await run(f.fetcher, {}, undefined, waits);
    assertEquals(r.data.buildTag, NEW, part);
    assertEquals(waits, [1_000, 4_000, 10_000], part);
  }
});

Deno.test("resolveImage: a failure that stays fails after four attempts", async () => {
  const cases: Array<[() => Response, string]> = [
    [() => new Response(null, { status: 500 }), "HTTP 500"],
    [() => {
      throw new TypeError("connection reset");
    }, "connection reset"],
  ];
  for (const [answer, message] of cases) {
    const f = fakeRegistry({ testing: "x" }, answer);
    await assertRejects(() => run(f.fetcher), Error, message);
    assertEquals(f.calls.length, 4);
  }
});

Deno.test("resolveImage: an answer that will not change is not asked again", async () => {
  for (const status of [302, 400, 401, 403, 404]) {
    const waits: number[] = [];
    const f = fakeRegistry(
      { testing: "x" },
      () => new Response(null, { status }),
    );
    await assertRejects(
      () => run(f.fetcher, {}, undefined, waits),
      Error,
      `HTTP ${status}`,
    );
    assertEquals([f.calls.length, waits.length], [1, 0]);
  }
});

Deno.test("resolveImage: a redirect is not followed", async () => {
  const f = fakeRegistry(
    { testing: "x" },
    (url) =>
      url.pathname.includes("/manifests/")
        ? new Response(null, {
          status: 302,
          headers: { location: "https://elsewhere.test/" },
        })
        : undefined,
  );
  await assertRejects(() => run(f.fetcher), Error, "HTTP 302");
});

Deno.test("resolveImage: the token never shows in an error", async () => {
  const f = fakeRegistry(
    { testing: "x" },
    (url) =>
      url.pathname.includes("/manifests/")
        ? new Response(`bad token ${ANON}`, { status: 500 })
        : undefined,
  );
  const err = await assertRejects(() => run(f.fetcher), Error);
  assert(!err.message.includes(ANON));
  assertStringIncludes(err.message, "[REDACTED]");
});

Deno.test("resolveImage: a token answer without a token fails", async () => {
  for (const body of ["{}", "[]", "no json", '{"token":""}']) {
    const f = fakeRegistry(
      { testing: "x" },
      (url) => url.pathname === "/v2/token" ? new Response(body) : undefined,
    );
    await assertRejects(() => run(f.fetcher), Error, "the answer");
  }
});

Deno.test("resolveImage: an http address is refused before any call", async () => {
  const f = fakeRegistry({ testing: "x" });
  await assertRejects(
    () => run(f.fetcher, {}, { apiUrl: "http://forgejo.test" }),
    Error,
    "https",
  );
  assertEquals(f.calls, []);
});

// ----------------------------------------------------------- arguments

Deno.test("arguments: image, tag and pattern rules", () => {
  for (
    const ok of ["acme/app", "acme/infra/runner", "a/b.c", "a/b_c", "a/b-c"]
  ) {
    assert(IMAGE_RE.test(ok), ok);
  }
  for (
    const bad of [
      "app",
      "Acme/app",
      "acme/app:testing",
      "acme/app@sha256",
      "acme//app",
      "/acme/app",
      "acme/app/",
      "acme/../app",
      "acme/a--b",
      "acme/app?x=1",
      "acme/app\n",
    ]
  ) assert(!IMAGE_RE.test(bad), bad);
  for (const ok of ["testing", "v1.2", NEW]) assert(TAG_RE.test(ok), ok);
  for (const bad of ["", "Testing", "sha256:aa", "a/b", "a--b", ".a", "a\n"]) {
    assert(!TAG_RE.test(bad), bad);
  }
  const args = model.methods.resolveImage.arguments;
  assertThrows(() =>
    args.parse({ image: IMAGE, tag: "testing", buildTagPattern: "(" })
  );
  assertEquals(
    args.parse({ image: IMAGE, tag: "testing" }).buildTagPattern,
    DEFAULT_BUILD_TAG,
  );
});

Deno.test("findBuildTag: says when older build tags were not compared", async () => {
  const tags = Array.from(
    { length: 201 },
    (_, i) => `build-20260109t${String(i).padStart(6, "0")}z-${"a".repeat(12)}`,
  );
  let heads = 0;
  await assertRejects(
    () =>
      findBuildTag(
        {
          tags: () => Promise.resolve(tags),
          headDigest: () => {
            heads++;
            return Promise.resolve("sha256:other");
          },
        },
        "sha256:x",
        DEFAULT_BUILD_TAG,
      ),
    Error,
    "1 older ones were not compared",
  );
  assertEquals(heads, 200);
});

Deno.test("findBuildTag: a pattern without a group gives no commit", async () => {
  const r = await findBuildTag(
    {
      tags: () => Promise.resolve(["v1", "v2", "latest"]),
      headDigest: (t) => Promise.resolve(t === "v1" ? "d" : "e"),
    },
    "d",
    "^v\\d+$",
  );
  assertEquals(r, { buildTag: "v1", commit: null });
});
