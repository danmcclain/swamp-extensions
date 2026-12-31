/**
 * A mocked curl for the API models' tests: it answers each call by its
 * "METHOD path-suffix" route, not by call order, so each answer names the
 * call it is for.
 */

export function httpOutput(status: number, body: unknown) {
  return {
    stdout: `HTTP/1.1 ${status} OK\r\n\r\n${JSON.stringify(body)}`,
    code: 0,
  };
}

export interface Seen {
  method: string;
  url: string;
  headers: string;
  body: string | null;
}

export class FailedAnswer {
  constructor(
    readonly at: { status: number; body?: unknown } | { curlExitCode: number },
  ) {}
}

function answer(body: unknown) {
  if (!(body instanceof FailedAnswer)) return httpOutput(200, body);
  return "curlExitCode" in body.at
    ? { stdout: "", stderr: "no connection", code: body.at.curlExitCode }
    : httpOutput(body.at.status, body.at.body ?? {});
}

export class InTurnThenRepeatLast {
  readonly answers: unknown[];
  constructor(...answers: unknown[]) {
    this.answers = answers;
  }
}

export type RouteKey = `${"GET" | "POST" | "PUT" | "DELETE"} /${string}`;

/** The handler for withMockedCommand, and the calls it saw, in order. A call
 *  that no route matches gets HTTP 404. */
export function router(routes: Record<RouteKey, unknown>) {
  const seen: Seen[] = [];
  const queues = new Map<string, unknown[]>();
  const handler = (_cmd: string, args: string[]) => {
    const method = args[args.indexOf("-X") + 1];
    const url = args[args.length - 1];
    const k = args.indexOf("-K");
    const d = args.indexOf("--data-binary");
    // The header and body files are removed when the call returns.
    seen.push({
      method,
      url,
      headers: k === -1 ? "" : Deno.readTextFileSync(args[k + 1]),
      body: d === -1
        ? null
        : Deno.readTextFileSync(args[d + 1].replace(/^@/, "")),
    });
    for (const [key, body] of Object.entries(routes)) {
      const [m, suffix] = key.split(" ");
      if (m !== method || !url.endsWith(suffix)) continue;
      if (Array.isArray(body)) {
        throw new Error(
          `${key}: wrap a list of answers in InTurnThenRepeatLast`,
        );
      }
      if (!(body instanceof InTurnThenRepeatLast)) return answer(body);
      if (!queues.has(key)) queues.set(key, [...body.answers]);
      const q = queues.get(key)!;
      return answer(q.length > 1 ? q.shift() : q[0]);
    }
    return httpOutput(404, {
      errors: { path: `no route for ${method} ${url}` },
    });
  };
  return { seen, handler };
}
