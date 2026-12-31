import {
  assert,
  assertEquals,
  assertFalse,
  assertRejects,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import { withMockedCommand } from "jsr:@systeminit/swamp-testing@0.20260604.20";
import { typedTestContext } from "./test_context.ts";
import {
  authHeaders,
  buildHeaderConfig,
  dropRemovedAuthArgs,
  fetchWithCurl,
  getVmIpWithRetry,
  hasUnresolvedAuth,
  HttpError,
  HttpNoAnswerError,
  httpStatus,
  isLoopbackOrLinkLocal,
  NoAnswerError,
  pveCall,
  resolveAuth,
  waitForTask,
} from "./proxmox.ts";
import { model as storageModel } from "../proxmox_storage.ts";

const testContext = typedTestContext<
  Parameters<typeof storageModel.methods.downloadImage.execute>[1]
>();

const TOKEN_ID = "swamp@pve!automation";
const TOKEN_SECRET = "11111111-2222-3333-4444-555555555555";

function httpOutput(status: number, body: unknown) {
  return {
    stdout: `HTTP/1.1 ${status} OK\r\n\r\n${JSON.stringify(body)}`,
    code: 0,
  };
}

/** Read the curl config file a call passed with -K (only exists during the call). */
function readHeaderConfig(args: string[]): string {
  const i = args.indexOf("-K");
  return i === -1 ? "" : Deno.readTextFileSync(args[i + 1]);
}

Deno.test("authHeaders sends only the PVEAPIToken header for token auth", () => {
  assertEquals(
    authHeaders({
      tokenId: TOKEN_ID,
      tokenSecret: TOKEN_SECRET,
    }),
    { "Authorization": `PVEAPIToken=${TOKEN_ID}=${TOKEN_SECRET}` },
  );
});

Deno.test("resolveAuth returns only the API token and makes no API call", async () => {
  const { result, calls } = await withMockedCommand([], () =>
    resolveAuth({
      apiUrl: "https://pve.test:8006",
      tokenId: TOKEN_ID,
      tokenSecret: TOKEN_SECRET,
    }));
  assertEquals(calls.length, 0);
  assertEquals(result, { tokenId: TOKEN_ID, tokenSecret: TOKEN_SECRET });
});

Deno.test("resolveAuth fails closed on password or ticket args alone: no login call", async () => {
  const { calls } = await withMockedCommand([], async () => {
    for (
      const g of [
        { username: "root", password: "pw", realm: "pam" },
        { ticket: "PVE:root@pam:TICKET", csrfToken: "csrf" },
      ]
    ) {
      await assertRejects(
        () => resolveAuth({ apiUrl: "https://pve.test:8006", ...g }),
        Error,
        "Password and ticket login were removed",
      );
    }
  });
  assertEquals(calls.length, 0);
});

Deno.test("resolveAuth rejects a missing or empty global args object", async () => {
  await assertRejects(() => resolveAuth(undefined), Error, "tokenId");
  await assertRejects(() => resolveAuth({}), Error, "tokenId");
});

Deno.test("resolveAuth rejects a token id without a secret", async () => {
  await assertRejects(
    () => resolveAuth({ apiUrl: "https://pve.test:8006", tokenId: TOKEN_ID }),
    Error,
    "tokenId and tokenSecret",
  );
});

Deno.test("hasUnresolvedAuth looks only at the token args", () => {
  assert(hasUnresolvedAuth({ tokenSecret: "${{ vault.get('a', 'b') }}" }));
  assertFalse(hasUnresolvedAuth({ password: "${{ vault.get('a', 'b') }}" }));
  assertFalse(hasUnresolvedAuth({ tokenId: TOKEN_ID, tokenSecret: "x" }));
});

Deno.test("dropRemovedAuthArgs removes the password and ticket args and keeps the rest", () => {
  const old = {
    apiUrl: "https://pve.test:8006",
    node: "node1",
    tokenId: TOKEN_ID,
    tokenSecret: TOKEN_SECRET,
    ticket: "t",
    csrfToken: "c",
    username: "root",
    password: "pw",
    realm: "pam",
  };
  assertEquals(dropRemovedAuthArgs(old), {
    apiUrl: "https://pve.test:8006",
    node: "node1",
    tokenId: TOKEN_ID,
    tokenSecret: TOKEN_SECRET,
  });
  assertEquals(old.password, "pw", "the input is not changed");
});

Deno.test("every API model's last upgrade drops the removed auth args", async () => {
  const { model: node } = await import("../proxmox_node.ts");
  const { model: vm } = await import("../proxmox_vm.ts");
  for (const m of [node, vm, storageModel]) {
    const last = m.upgrades[m.upgrades.length - 1];
    assertEquals(last.toVersion, m.version);
    assertEquals(
      last.upgradeAttributes({ node: "n", password: "pw", ticket: "t" }),
      { node: "n" },
      m.type,
    );
    for (const k of ["ticket", "csrfToken", "username", "password", "realm"]) {
      assertFalse(k in m.globalArguments.shape, `${m.type} still has ${k}`);
    }
  }
});

Deno.test("the @keeb/proxmox/vm shim is gone", async () => {
  const extras = await import("../proxmox_vm_extras.ts");
  assertFalse("extension" in extras);
});

Deno.test("resolveAuth rejects a token id that is not user@realm!name", async () => {
  await assertRejects(
    () =>
      resolveAuth({
        apiUrl: "https://pve.test:8006",
        tokenId: "swamp@pve",
        tokenSecret: TOKEN_SECRET,
      }),
    Error,
    "user@realm!tokenname",
  );
});

Deno.test("fetchWithCurl puts headers in a -K config file, not on the command line", async () => {
  let config = "";
  const { calls } = await withMockedCommand((_cmd, args) => {
    config = readHeaderConfig(args);
    return httpOutput(200, { data: [] });
  }, () =>
    fetchWithCurl("https://pve.test:8006/api2/json/nodes", {
      headers: authHeaders({
        tokenId: TOKEN_ID,
        tokenSecret: TOKEN_SECRET,
      }),
    }));

  const argv = calls[0].args.join(" ");
  assertFalse(argv.includes(TOKEN_SECRET), "secret must not be in argv");
  assertFalse(argv.includes("-H"));
  assertEquals(
    config,
    `header = "Authorization: PVEAPIToken=${TOKEN_ID}=${TOKEN_SECRET}"\n`,
  );
  const path = calls[0].args[calls[0].args.indexOf("-K") + 1];
  assertFalse(
    await Deno.stat(path).then(() => true, () => false),
    "config file is removed after the call",
  );
});

Deno.test("buildHeaderConfig escapes quotes and backslashes", () => {
  assertEquals(
    buildHeaderConfig({ "X-Test": 'a"b\\c' }),
    'header = "X-Test: a\\"b\\\\c"\n',
  );
});

Deno.test("buildHeaderConfig rejects a header value with a line break", () => {
  for (const bad of ["a\nX-Injected: 1", "a\rb"]) {
    assertThrows(
      () => buildHeaderConfig({ "X-Test": bad }),
      Error,
      "line break",
    );
  }
});

Deno.test("fetchWithCurl with a bad header makes no call and leaves no temp file", async () => {
  const before = new Set(
    [...Deno.readDirSync(Deno.env.get("TMPDIR") ?? "/tmp")]
      .filter((e) => e.name.startsWith("pve-curl-")).map((e) => e.name),
  );
  const { calls } = await withMockedCommand([], () =>
    assertRejects(
      () =>
        fetchWithCurl("https://pve.test:8006/api2/json/nodes", {
          headers: { "Authorization": "PVEAPIToken=a@b!c=x\ny" },
        }),
      Error,
      "line break",
    ));
  assertEquals(calls.length, 0);
  const after = [...Deno.readDirSync(Deno.env.get("TMPDIR") ?? "/tmp")]
    .filter((e) => e.name.startsWith("pve-curl-") && !before.has(e.name));
  assertEquals(after.length, 0);
});

Deno.test("resolveAuth rejects a token that is still an unresolved expression", async () => {
  await assertRejects(
    () =>
      resolveAuth({
        apiUrl: "https://pve.test:8006",
        tokenId: TOKEN_ID,
        tokenSecret: "${{ vault.get(infra, PROXMOX_TOKEN_SECRET) }}",
      }),
    Error,
    "unresolved",
  );
});

Deno.test("storage-target-exists passes without a call when auth args are unresolved", async () => {
  const check = storageModel.checks["storage-target-exists"];
  const { result, calls } = await withMockedCommand([], () =>
    check.execute({
      globalArgs: {
        apiUrl: "https://pve.test:8006",
        node: "pve",
        storage: "local",
        tokenId: TOKEN_ID,
        tokenSecret: "${{ vault.get(infra, PROXMOX_TOKEN_SECRET) }}",
      },
    }));
  assertEquals(result, { pass: true });
  assertEquals(calls.length, 0);
});

Deno.test("waitForTask polls with token auth headers", async () => {
  let config = "";
  const { result } = await withMockedCommand((_cmd, args) => {
    config = readHeaderConfig(args);
    return httpOutput(200, { data: { status: "stopped", exitstatus: "OK" } });
  }, () =>
    waitForTask(
      "https://pve.test:8006",
      "pve",
      "UPID:pve:1:",
      { tokenId: TOKEN_ID, tokenSecret: TOKEN_SECRET },
      { skipTlsVerify: true },
    ));
  assert(result.success);
  assertStringIncludes(config, "PVEAPIToken=");
  assertFalse(config.includes("CSRFPreventionToken"));
});

Deno.test("storage downloadImage authenticates every call with the API token", async () => {
  const { context, getWrittenResources } = testContext({
    globalArgs: {
      apiUrl: "https://pve.test:8006",
      node: "pve",
      storage: "local",
      skipTlsVerify: true,
      tokenId: TOKEN_ID,
      tokenSecret: TOKEN_SECRET,
    },
  });
  const outputs = [
    httpOutput(200, { data: [] }),
    httpOutput(200, { data: "UPID:pve:00000001:qmdownload:" }),
    httpOutput(200, { data: { status: "stopped", exitstatus: "OK" } }),
    httpOutput(200, { data: [{ volid: "local:import/new.qcow2" }] }),
  ];
  const configs: string[] = [];
  const { calls } = await withMockedCommand((_cmd, args) => {
    configs.push(readHeaderConfig(args));
    return outputs[configs.length - 1];
  }, () =>
    storageModel.methods.downloadImage.execute(
      { url: "https://example.com/new.qcow2", filename: "new.qcow2" },
      context,
    ));

  assertEquals(calls.length, 4);
  for (const c of configs) {
    assertStringIncludes(
      c,
      `Authorization: PVEAPIToken=${TOKEN_ID}=${TOKEN_SECRET}`,
    );
    assertFalse(c.includes("PVEAuthCookie"));
    assertFalse(c.includes("CSRFPreventionToken"));
  }
  assertFalse(calls.some((c) => c.args.join(" ").includes("/access/ticket")));
  assertEquals(
    getWrittenResources()[0].data.storageRef,
    "local:import/new.qcow2",
  );
});

Deno.test("storage-target-exists reports refused credentials, not a missing storage", async () => {
  const check = storageModel.checks["storage-target-exists"];
  const { result } = await withMockedCommand(
    [{ stdout: "HTTP/1.1 401 Unauthorized\r\n\r\n", code: 0 }],
    () =>
      check.execute({
        globalArgs: {
          apiUrl: "https://pve.test:8006",
          node: "pve",
          storage: "local",
          tokenId: TOKEN_ID,
          tokenSecret: "wrong",
        },
      }),
  );
  assertFalse(result.pass);
  assertStringIncludes(
    result.errors?.[0] ?? "",
    "refused the credentials (401)",
  );
});

Deno.test("resolveAuth does not echo a malformed tokenId, which may be the secret", async () => {
  const err = await assertRejects(
    () => resolveAuth({ tokenId: TOKEN_SECRET, tokenSecret: TOKEN_SECRET }),
    Error,
  );
  assertFalse(err.message.includes(TOKEN_SECRET));
  assertStringIncludes(err.message, "user@realm!tokenname");
});

const AGENT_CONN = { apiUrl: "https://pve.test:8006", node: "pve" };
const AGENT_AUTH = { tokenId: TOKEN_ID, tokenSecret: TOKEN_SECRET };
const AGENT_IP = httpOutput(200, {
  data: {
    result: [{
      name: "eth0",
      "ip-addresses": [{
        "ip-address-type": "ipv4",
        "ip-address": "192.0.2.40",
      }],
    }],
  },
});

Deno.test("getVmIpWithRetry retries no answer and agent errors until it gets an IP", async () => {
  const { result, calls } = await withMockedCommand(
    [
      { stdout: "", stderr: "Connection refused", code: 7 },
      httpOutput(500, { message: "QEMU guest agent is not running" }),
      AGENT_IP,
    ],
    () => getVmIpWithRetry(AGENT_CONN, AGENT_AUTH, 300, 5, 0.01),
  );
  assertEquals(result, "192.0.2.40");
  assertEquals(calls.length, 3);
});

Deno.test("getVmIpWithRetry retries a broken HTTP/2 connection or stream", async () => {
  const { result, calls } = await withMockedCommand(
    [
      {
        stdout: "",
        stderr: "HTTP/2 stream 1 was not closed cleanly",
        code: 92,
      },
      { stdout: "", stderr: "Error in the HTTP2 framing layer", code: 16 },
      AGENT_IP,
    ],
    () => getVmIpWithRetry(AGENT_CONN, AGENT_AUTH, 300, 5, 0.01),
  );
  assertEquals(result, "192.0.2.40");
  assertEquals(calls.length, 3);
});

Deno.test("getVmIpWithRetry returns null when no IP arrives before the deadline", async () => {
  const { result } = await withMockedCommand(
    () => httpOutput(200, { data: { result: [] } }),
    () => getVmIpWithRetry(AGENT_CONN, AGENT_AUTH, 300, 0.05, 0.01),
  );
  assertEquals(result, null);
});

Deno.test("getVmIpWithRetry retries a proxy that asks to wait (HTTP 408, 429)", async () => {
  const causes: string[] = [];
  const { result, calls } = await withMockedCommand(
    [
      httpOutput(429, { message: "Too Many Requests" }),
      httpOutput(408, { message: "Request Timeout" }),
      AGENT_IP,
    ],
    () =>
      getVmIpWithRetry(
        AGENT_CONN,
        AGENT_AUTH,
        300,
        5,
        0.01,
        (c) => causes.push(c),
      ),
  );
  assertEquals(result, "192.0.2.40");
  assertEquals(calls.length, 3);
  assertEquals(causes, []);
});

Deno.test("getVmIpWithRetry returns null at once on an HTTP 4xx and gives the cause", async () => {
  const causes: string[] = [];
  const { result, calls } = await withMockedCommand(
    () => httpOutput(403, { message: "Permission check failed" }),
    () =>
      getVmIpWithRetry(
        AGENT_CONN,
        AGENT_AUTH,
        300,
        1,
        0.01,
        (c) => causes.push(c),
      ),
  );
  assertEquals(result, null);
  assertEquals(calls.length, 1);
  assertEquals(causes.length, 1);
  assertStringIncludes(causes[0], "HTTP 403");
});

Deno.test("getVmIpWithRetry throws at once on a transport error, with the cause", async () => {
  const cases: Array<[() => Promise<unknown>, string, number]> = [
    [
      () =>
        getVmIpWithRetry(
          { ...AGENT_CONN, caCert: "oops" },
          AGENT_AUTH,
          300,
          1,
          0.01,
        ),
      "not a PEM certificate bundle",
      0,
    ],
    [
      () => getVmIpWithRetry(AGENT_CONN, AGENT_AUTH, 300, 1, 0.01),
      "curl failed with code 60",
      1,
    ],
  ];
  const answers = [
    { stdout: "", stderr: "unused", code: 0 },
    { stdout: "", stderr: "SSL certificate problem", code: 60 },
  ];
  for (const [i, [run, text, curlCalls]] of cases.entries()) {
    let calls = 0;
    await assertRejects(
      () =>
        withMockedCommand(() => {
          calls++;
          return answers[i];
        }, run),
      Error,
      text,
    );
    assertEquals(calls, curlCalls, text);
  }
});

async function pveCallError(status: number): Promise<unknown> {
  try {
    await withMockedCommand(
      () => httpOutput(status, { message: "agent says no" }),
      () =>
        pveCall(
          { skipTlsVerify: true },
          { tokenId: TOKEN_ID, tokenSecret: TOKEN_SECRET },
          "GET",
          "https://pve.test:8006/api2/json/version",
          "Reading the version",
        ),
    );
  } catch (e) {
    return e;
  }
  throw new Error(`HTTP ${status} did not throw`);
}

Deno.test("pveCall throws an HttpError with the status for an answer that is not 2xx", async () => {
  for (const status of [400, 403, 408, 500, 501]) {
    const e = await pveCallError(status);
    assert(e instanceof HttpError, `${status}`);
    assertFalse(e instanceof NoAnswerError, `${status}`);
    assertEquals(e.status, status);
    assertEquals(httpStatus(e), status);
    assertStringIncludes(
      e.message,
      `Reading the version failed: HTTP ${status} `,
    );
  }
});

Deno.test("pveCall throws a NoAnswerError with the status for a gateway or pveproxy status", async () => {
  for (const status of [502, 503, 504, 595, 596, 599]) {
    const e = await pveCallError(status);
    assert(e instanceof NoAnswerError, `${status}`);
    assert(e instanceof HttpNoAnswerError, `${status}`);
    assertEquals(e.status, status);
    assertEquals(httpStatus(e), status);
    assertStringIncludes(
      e.message,
      `Reading the version failed: HTTP ${status} `,
    );
  }
});

Deno.test("httpStatus is undefined when no HTTP answer came", async () => {
  assertEquals(httpStatus(new NoAnswerError("curl failed")), undefined);
  assertEquals(httpStatus(new Error("HTTP 500")), undefined);
  assertEquals(httpStatus("HTTP 500"), undefined);
  const { calls } = await withMockedCommand(
    [{ stdout: "", stderr: "Connection refused", code: 7 }],
    async () => {
      const e = await assertRejects(() =>
        fetchWithCurl("https://pve.test:8006/api2/json/version", {})
      );
      assert(e instanceof NoAnswerError);
      assertEquals(httpStatus(e), undefined);
    },
  );
  assertEquals(calls.length, 1);
});

Deno.test("isLoopbackOrLinkLocal: only 127/8 and 169.254/16", () => {
  for (const ip of ["127.0.0.1", "127.1.2.3", "169.254.0.1", "169.254.255.9"]) {
    assertEquals(isLoopbackOrLinkLocal(ip), true, ip);
  }
  for (const ip of ["10.0.10.5", "192.168.1.2", "169.25.0.1", "1.127.0.1"]) {
    assertEquals(isLoopbackOrLinkLocal(ip), false, ip);
  }
});
