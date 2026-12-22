/**
 * `@dmc/forgejo/registry` — read Forgejo's container registry without an
 * account, so a workflow gets an image's digest as data.
 *
 * `resolveImage` reads which digest a moving tag (`testing`, `stable`) names now,
 * and finds the build tag with the same digest. A CI job that never moves a build
 * tag gives such a tag to each build, so a match says which build (and commit)
 * the moving tag is. With no match the method fails: a tag that somebody pushed
 * by hand is not a build.
 *
 * The method makes GET and HEAD calls only, with the registry's anonymous token,
 * so it reads public images only. It does not follow redirects. A call that gets
 * no answer, HTTP 429 or a server error is made again a few times.
 *
 * @module
 */
import { z } from "npm:zod@4";
import {
  type Fetcher,
  ForgejoConnectionArgs,
  redact,
  validateConnection,
} from "./lib/forgejo.ts";

/** The part of swamp's method context this type uses. */
interface Ctx {
  globalArgs: RegistryGlobals;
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
  _sleep?: Sleep;
}

/** Wait a number of milliseconds. */
type Sleep = (ms: number) => Promise<void>;

/** Global arguments: the server only. There is no token. */
export const RegistryGlobalArgs = z.object({
  apiUrl: ForgejoConnectionArgs.shape.apiUrl,
});
type RegistryGlobals = z.infer<typeof RegistryGlobalArgs>;

/** An image name with its owner, `owner/name` or `owner/repo/name`: lowercase
 *  components of the OCI rule. No `--` in it, so a data name
 *  `{owner}--{name}--{tag}` splits in one way only. */
export const IMAGE_RE =
  /^(?=.{3,200}$)(?!.*--)[a-z0-9]+(?:(?:\.|__?|-)[a-z0-9]+)*(?:\/[a-z0-9]+(?:(?:\.|__?|-)[a-z0-9]+)*)+$/;

/** A tag of the OCI rule, in lower case as Forgejo keeps it, without `--`. */
export const TAG_RE = /^(?!.*--)[a-z0-9_][a-z0-9_.-]{0,127}$/;

/** A sha256 digest. */
export const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

/** A build tag: `build-<UTC time>-<first 12 characters of the commit>`. */
export const DEFAULT_BUILD_TAG = "^build-\\d{8}t\\d{6}z-([0-9a-f]{12})$";

/** Manifest types to accept; without them Forgejo could answer another type. */
const MANIFEST_TYPES = [
  "application/vnd.oci.image.manifest.v1+json",
  "application/vnd.oci.image.index.v1+json",
  "application/vnd.docker.distribution.manifest.v2+json",
  "application/vnd.docker.distribution.manifest.list.v2+json",
];

/** Time limit of one call. */
const CALL_TIMEOUT_MS = 30_000;

/** Waits before each new attempt of a call that failed for a short time. */
const RETRY_WAITS_MS = [1_000, 4_000, 10_000];

/** Tags per page, and the most pages read. */
const TAG_PAGE = 100;
const MAX_TAG_PAGES = 50;

/** The most build tags to compare, newest first. */
const MAX_BUILD_TAGS = 200;

/** True when a string is a regular expression. */
function compiles(source: string): boolean {
  try {
    new RegExp(source);
    return true;
  } catch {
    return false;
  }
}

const ResolveArgs = z.object({
  image: z.string().regex(
    IMAGE_RE,
    "image: owner/name in lower case, without the registry host, tag or --",
  ).describe(
    "Image with its owner, without the registry host: acme/my-repo/my-image",
  ),
  tag: z.string().regex(
    TAG_RE,
    "tag: a lowercase tag without --, not a digest",
  ).describe("The moving tag to resolve, e.g. testing"),
  buildTagPattern: z.string().min(1).max(200).refine(
    compiles,
    "buildTagPattern is not a regular expression",
  ).default(DEFAULT_BUILD_TAG).describe(
    "Regular expression of the build tags; its first group, when it has one, is the commit",
  ),
  requireBuildTag: z.boolean().default(true).describe(
    "Fail when no build tag has the digest. false: record buildTag null",
  ),
});
type ResolveArgsT = z.infer<typeof ResolveArgs>;

const ImageRecord = z.object({
  image: z.string(),
  tag: z.string(),
  digest: z.string(),
  reference: z.string().describe("host/image@digest, to pull this exact image"),
  buildTag: z.string().nullable(),
  commit: z.string().nullable().describe(
    "The commit in the build tag (its first pattern group)",
  ),
  resolvedAt: z.string(),
});

function log(ctx: Ctx, msg: string, props: Record<string, unknown>): void {
  const l = ctx.logger as
    | { info?: (m: string, p: Record<string, unknown>) => void }
    | undefined;
  l?.info?.(msg, props);
}

/** SHA-256 of a text's bytes as an OCI digest. */
async function digestOf(bytes: Uint8Array<ArrayBuffer>): Promise<string> {
  const h = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return "sha256:" +
    Array.from(h, (b) => b.toString(16).padStart(2, "0")).join("");
}

/** An anonymous client for one image of Forgejo's registry. */
export class RegistryClient {
  readonly #base: string;
  readonly #image: string;
  readonly #fetch: Fetcher;
  readonly #sleep: Sleep;
  #token = "";

  /** Make a client; `fetcher` defaults to the global fetch, `sleep` to a timer. */
  constructor(
    g: RegistryGlobals,
    image: string,
    fetcher?: Fetcher,
    sleep?: Sleep,
  ) {
    const check = validateConnection(g);
    if (!check.pass) throw new Error(check.errors!.join("; "));
    this.#base = new URL(g.apiUrl).origin;
    this.#image = image;
    this.#fetch = fetcher ?? ((i, init) => fetch(i, init));
    this.#sleep = sleep ?? ((ms) => new Promise((r) => setTimeout(r, ms)));
  }

  /** The registry's host, as in an image reference. */
  get host(): string {
    return new URL(this.#base).host;
  }

  /** Make a call, and make it again after no answer, HTTP 429 or a server error.
   *  Every call only reads, so a second one changes nothing. Each other answer,
   *  and the last failure, goes to the caller. */
  async #call(
    method: "GET" | "HEAD",
    path: string,
    accept: string,
  ): Promise<{ res: Response; body: Uint8Array<ArrayBuffer> }> {
    for (const wait of RETRY_WAITS_MS) {
      try {
        const a = await this.#once(method, path, accept);
        if (a.res.status !== 429 && a.res.status < 500) return a;
      } catch {
        // No answer, or a part of one: try again.
      }
      await this.#sleep(wait);
    }
    return await this.#once(method, path, accept);
  }

  async #once(
    method: "GET" | "HEAD",
    path: string,
    accept: string,
  ): Promise<{ res: Response; body: Uint8Array<ArrayBuffer> }> {
    const headers: Record<string, string> = { "Accept": accept };
    if (this.#token) headers["Authorization"] = `Bearer ${this.#token}`;
    try {
      const res = await this.#fetch(`${this.#base}${path}`, {
        method,
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(CALL_TIMEOUT_MS),
      });
      return { res, body: new Uint8Array(await res.arrayBuffer()) };
    } catch (err) {
      throw new Error(
        `${method} ${path}: ${
          redact(String((err as Error)?.message ?? err), [this.#token])
        }`,
      );
    }
  }

  #fail(method: string, path: string, status: number, body: Uint8Array): Error {
    const text = redact(new TextDecoder().decode(body), [this.#token]);
    return new Error(
      `${method} ${path}: HTTP ${status}${text ? ` ${text}` : ""}${
        status === 401 || status === 404
          ? " (is the image public, and does the tag exist?)"
          : ""
      }`,
    );
  }

  /** Get the anonymous token. The address is Forgejo's own, not one that an
   *  answer names. */
  async login(): Promise<void> {
    const path = `/v2/token?service=container_registry&scope=${
      encodeURIComponent(`repository:${this.#image}:pull`)
    }`;
    const { res, body } = await this.#call("GET", path, "application/json");
    if (res.status !== 200) throw this.#fail("GET", path, res.status, body);
    const token = json(body, path).token;
    if (typeof token !== "string" || !token) {
      throw new Error(`GET ${path}: the answer has no token`);
    }
    this.#token = token;
  }

  /** The digest a tag names now, checked against the manifest's own bytes. */
  async digest(tag: string): Promise<string> {
    const path = `/v2/${this.#image}/manifests/${tag}`;
    const { res, body } = await this.#call(
      "GET",
      path,
      MANIFEST_TYPES.join(", "),
    );
    if (res.status !== 200) throw this.#fail("GET", path, res.status, body);
    const digest = await digestOf(body);
    const said = res.headers.get("docker-content-digest");
    if (said !== digest) {
      throw new Error(
        `GET ${path}: the manifest is ${digest}, but the registry says ${
          redact(said ?? "nothing", [this.#token])
        }`,
      );
    }
    return digest;
  }

  /** The digest the registry reports for a tag; null when the tag is gone. */
  async headDigest(tag: string): Promise<string | null> {
    const path = `/v2/${this.#image}/manifests/${tag}`;
    const { res, body } = await this.#call(
      "HEAD",
      path,
      MANIFEST_TYPES.join(", "),
    );
    if (res.status === 404) return null;
    if (res.status !== 200) throw this.#fail("HEAD", path, res.status, body);
    const digest = res.headers.get("docker-content-digest") ?? "";
    if (!DIGEST_RE.test(digest)) {
      throw new Error(`HEAD ${path}: the answer has no sha256 digest`);
    }
    return digest;
  }

  /** Every tag of the image. */
  async tags(): Promise<string[]> {
    const out: string[] = [];
    for (let page = 1; page <= MAX_TAG_PAGES; page++) {
      const last = out.at(-1);
      const path = `/v2/${this.#image}/tags/list?n=${TAG_PAGE}${
        last === undefined ? "" : `&last=${encodeURIComponent(last)}`
      }`;
      const { res, body } = await this.#call("GET", path, "application/json");
      if (res.status !== 200) throw this.#fail("GET", path, res.status, body);
      const tags = json(body, path).tags ?? [];
      if (!Array.isArray(tags) || tags.some((t) => typeof t !== "string")) {
        throw new Error(`GET ${path}: the answer has no list of tags`);
      }
      out.push(...tags);
      // The registry says with a Link header that there are more tags.
      if (!/rel="?next"?/.test(res.headers.get("link") ?? "")) return out;
      if (tags.length === 0) {
        throw new Error(`GET ${path}: an empty page that says there are more`);
      }
    }
    throw new Error(
      `${this.#image}: more than ${MAX_TAG_PAGES * TAG_PAGE} tags`,
    );
  }
}

/** Parse a JSON object; an error names the path, not the text. */
function json(body: Uint8Array, path: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder().decode(body));
  } catch {
    throw new Error(`GET ${path}: the answer is not JSON`);
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    throw new Error(`GET ${path}: the answer is not a JSON object`);
  }
  return v as Record<string, unknown>;
}

/** The newest build tag with this digest, and the commit in its name. Build
 *  tags start with their time, so the last in name order is the newest. */
export async function findBuildTag(
  c: Pick<RegistryClient, "tags" | "headDigest">,
  digest: string,
  pattern: string,
): Promise<{ buildTag: string; commit: string | null } | null> {
  const re = new RegExp(pattern);
  const builds = (await c.tags()).filter((t) => TAG_RE.test(t) && re.test(t))
    .sort().reverse();
  for (const t of builds.slice(0, MAX_BUILD_TAGS)) {
    if (await c.headDigest(t) === digest) {
      return { buildTag: t, commit: re.exec(t)?.[1] ?? null };
    }
  }
  if (builds.length > MAX_BUILD_TAGS) {
    throw new Error(
      `none of the newest ${MAX_BUILD_TAGS} build tags is ${digest}; ${
        builds.length - MAX_BUILD_TAGS
      } older ones were not compared`,
    );
  }
  return null;
}

async function resolveImage(args: ResolveArgsT, ctx: Ctx, hooks: TestHooks) {
  const c = new RegistryClient(
    ctx.globalArgs,
    args.image,
    hooks._fetch,
    hooks._sleep,
  );
  log(ctx, "resolving {image}:{tag}", { image: args.image, tag: args.tag });
  await c.login();
  const digest = await c.digest(args.tag);
  const build = await findBuildTag(c, digest, args.buildTagPattern);
  if (!build && args.requireBuildTag) {
    throw new Error(
      `${args.image}:${args.tag} is ${digest}, but no build tag (${args.buildTagPattern}) has that digest, so it is not a known build`,
    );
  }
  log(ctx, "{image}:{tag} is {digest} (build {build})", {
    image: args.image,
    tag: args.tag,
    digest,
    build: build?.buildTag ?? "none",
  });
  const h = await ctx.writeResource(
    "image",
    `${args.image.replaceAll("/", "--")}--${args.tag}`,
    ImageRecord.parse({
      image: args.image,
      tag: args.tag,
      digest,
      reference: `${c.host}/${args.image}@${digest}`,
      buildTag: build?.buildTag ?? null,
      commit: build?.commit ?? null,
      resolvedAt: new Date().toISOString(),
    }),
  );
  return { dataHandles: [h] };
}

// ---------------------------------------------------------------- model

/** The `@dmc/forgejo/registry` model type. */
export const model = {
  type: "@dmc/forgejo/registry",
  version: "2026.12.22.2",
  globalArguments: RegistryGlobalArgs,
  resources: {
    image: {
      description:
        "What a tag named when it was read: the digest, the pull reference, and the build tag and commit with the same digest",
      schema: ImageRecord,
      lifetime: "infinite",
      garbageCollection: 20,
    },
  },
  checks: {
    "valid-connection": {
      description: "apiUrl is an https base URL with no path or credentials",
      labels: ["policy"],
      appliesTo: ["resolveImage"],
      execute: (context: { globalArgs: RegistryGlobals }) =>
        Promise.resolve(validateConnection(context.globalArgs)),
    },
  },
  methods: {
    resolveImage: {
      description:
        "Read which digest a tag of a public container image names now, and the build tag (and commit) with the same digest; fails when no build tag has it, unless requireBuildTag is false. Read-only, anonymous. " +
        "Data name {owner}--{name}--{tag}, each / of the image as --.",
      arguments: ResolveArgs,
      execute: (args: ResolveArgsT & TestHooks, context: Ctx) =>
        resolveImage(ResolveArgs.parse(args), context, args),
    },
  },
};
