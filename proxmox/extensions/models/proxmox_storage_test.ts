import { assertEquals, assertRejects } from "jsr:@std/assert@1";
import { withMockedCommand } from "jsr:@systeminit/swamp-testing@0.20260604.20";
import { typedTestContext } from "./lib/test_context.ts";
import {
  FailedAnswer,
  InTurnThenRepeatLast,
  router,
} from "./lib/test_router.ts";
import { model } from "./proxmox_storage.ts";

/** The model's own context type: swamp-testing's context types globalArgs loosely. */
type Ctx = Parameters<typeof model.methods.downloadImage.execute>[1];

const testContext = typedTestContext<Ctx>();

const globalArgs = {
  apiUrl: "https://proxmox.test:8006",
  node: "pve",
  storage: "local",
  skipTlsVerify: true,
  tokenId: "swamp@pve!automation",
  tokenSecret: "11111111-2222-3333-4444-555555555555",
};

const CONTENT = "GET /nodes/pve/storage/local/content";
const DOWNLOAD = "POST /nodes/pve/storage/local/download-url";
const STATUS = "GET /nodes/pve/storage/local/status";

const taskStatus = (upid: string) =>
  `GET /nodes/pve/tasks/${encodeURIComponent(upid)}/status` as const;

Deno.test("downloadImage skips the download when the file already exists", async () => {
  const { context, getWrittenResources } = testContext({
    globalArgs,
  });
  const { seen, handler } = router({
    [CONTENT]: { data: [{ volid: "local:import/rocky10.qcow2" }] },
  });

  await withMockedCommand(
    handler,
    () =>
      model.methods.downloadImage.execute(
        {
          url: "https://example.com/rocky10.qcow2",
          filename: "rocky10.qcow2",
        },
        context,
      ),
  );

  assertEquals(seen.length, 1, "should only check content, never download");
  assertEquals(
    getWrittenResources()[0].data.storageRef,
    "local:import/rocky10.qcow2",
  );
});

Deno.test("downloadImage downloads and records the volid when the file is new", async () => {
  const { context, getWrittenResources } = testContext({
    globalArgs,
  });
  const upid = "UPID:pve:00000001:qmdownload:";
  const { handler } = router({
    [CONTENT]: new InTurnThenRepeatLast(
      { data: [] },
      { data: [{ volid: "local:import/new.qcow2" }] },
    ),
    [DOWNLOAD]: { data: upid },
    [taskStatus(upid)]: { data: { status: "stopped", exitstatus: "OK" } },
  });

  await withMockedCommand(
    handler,
    () =>
      model.methods.downloadImage.execute(
        { url: "https://example.com/new.qcow2", filename: "new.qcow2" },
        context,
      ),
  );

  assertEquals(
    getWrittenResources()[0].data.storageRef,
    "local:import/new.qcow2",
  );
});

Deno.test("downloadImage treats Proxmox's 'refusing to override existing file' after a concurrent download as idempotent success", async () => {
  const { context, getWrittenResources } = testContext({
    globalArgs,
  });
  const upid = "UPID:pve:00000002:qmdownload:";
  const { handler } = router({
    [CONTENT]: new InTurnThenRepeatLast(
      { data: [] },
      { data: [{ volid: "local:import/race.qcow2" }] },
    ),
    [DOWNLOAD]: { data: upid },
    [taskStatus(upid)]: {
      data: {
        status: "stopped",
        exitstatus: "refusing to override existing file",
      },
    },
  });

  await withMockedCommand(
    handler,
    () =>
      model.methods.downloadImage.execute(
        { url: "https://example.com/race.qcow2", filename: "race.qcow2" },
        context,
      ),
  );

  assertEquals(
    getWrittenResources()[0].data.storageRef,
    "local:import/race.qcow2",
  );
});

Deno.test("downloadImage throws on a genuine download task failure", async () => {
  const { context } = testContext({ globalArgs });
  const upid = "UPID:pve:00000003:qmdownload:";
  const { handler } = router({
    [CONTENT]: { data: [] },
    [DOWNLOAD]: { data: upid },
    [taskStatus(upid)]: {
      data: { status: "stopped", exitstatus: "TASK ERROR: disk full" },
    },
  });

  await assertRejects(
    () =>
      withMockedCommand(
        handler,
        () =>
          model.methods.downloadImage.execute(
            { url: "https://example.com/bad.qcow2", filename: "bad.qcow2" },
            context,
          ),
      ),
    Error,
    "Download task failed",
  );
});

Deno.test("storage-target-exists check passes for an active storage", async () => {
  const { context } = testContext({ globalArgs });
  const { handler } = router({ [STATUS]: { data: { active: 1 } } });

  const { result } = await withMockedCommand(
    handler,
    () => model.checks["storage-target-exists"].execute(context),
  );

  assertEquals(result, { pass: true });
});

Deno.test("storage-target-exists check fails when the storage is not found on the node", async () => {
  const { context } = testContext({ globalArgs });
  const { handler } = router({
    [STATUS]: new FailedAnswer({ status: 500, body: { data: null } }),
  });

  const { result } = await withMockedCommand(
    handler,
    () => model.checks["storage-target-exists"].execute(context),
  );

  assertEquals(result.pass, false);
});

Deno.test("storage-target-exists check fails when the storage is inactive", async () => {
  const { context } = testContext({ globalArgs });
  const { handler } = router({ [STATUS]: { data: { active: 0 } } });

  const { result } = await withMockedCommand(
    handler,
    () => model.checks["storage-target-exists"].execute(context),
  );

  assertEquals(result.pass, false);
});

Deno.test("every method is covered by a check", () => {
  for (const method of Object.keys(model.methods)) {
    const covering = Object.values(model.checks).filter((c) =>
      c.appliesTo.includes(method)
    );
    assertEquals(covering.length > 0, true, `${method} has no check`);
  }
});
