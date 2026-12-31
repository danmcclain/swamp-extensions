import { assertEquals, assertThrows } from "jsr:@std/assert@1";
import { FailedAnswer, InTurnThenRepeatLast, router } from "./test_router.ts";

const call = (method: string, url: string) => ["-X", method, url];

function status(out: { stdout: string }): number {
  return Number(out.stdout.split(" ")[1]);
}

Deno.test("router answers by method and path suffix, and 404 for no route", () => {
  const { seen, handler } = router({
    "GET /nodes/pve/qemu": { data: [] },
    "POST /nodes/pve/qemu": new FailedAnswer({ status: 500 }),
  });
  const url = "https://pve.test:8006/api2/json/nodes/pve/qemu";
  assertEquals(status(handler("curl", call("GET", url))), 200);
  assertEquals(status(handler("curl", call("POST", url))), 500);
  assertEquals(status(handler("curl", call("DELETE", url))), 404);
  assertEquals(seen.map((s) => s.method), ["GET", "POST", "DELETE"]);
  assertEquals(seen[0].body, null);
});

Deno.test("router gives InTurnThenRepeatLast answers in turn, then the last one again", () => {
  const { handler } = router({
    "GET /x": new InTurnThenRepeatLast(
      new FailedAnswer({ status: 503 }),
      { data: 1 },
    ),
  });
  const codes = [1, 2, 3].map(() => status(handler("curl", call("GET", "/x"))));
  assertEquals(codes, [503, 200, 200]);
});

Deno.test("router refuses a plain list of answers", () => {
  const { handler } = router({ "GET /x": [{ data: 1 }, { data: 2 }] });
  assertThrows(
    () => handler("curl", call("GET", "/x")),
    Error,
    "wrap a list of answers in InTurnThenRepeatLast",
  );
});
