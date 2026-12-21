// Busy guards — the pluggable "is this machine in use now?" gate.
//
// A machine's `busyGuards` names models that know whether work depends on it right now:
// running CI jobs, a backup, a logged-in operator. Before safeOsUpdate, safeUpdate or
// reboot makes any change, the fleet asks each guard. While one says busy, the method
// waits (up to busyWaitSec) and asks again; when the wait ends with a guard still busy,
// the method changes nothing and records outcome `busy`.
//
// A guard with `drain: true` can also stop new work from starting: the fleet asks it
// `busy` once, calls `drain`, asks `busy` until free, and calls `resume` when the method
// ends, whatever its outcome (also on a throw, and when it ends busy). Work that arrives
// meanwhile waits in the guard's own queue (for CI: the jobs wait in Forgejo). A guard
// that cannot answer that first question is not drained: the method ends busy at once.
//
// Busy guard contract — the referenced model MUST expose:
//   • busy({ host })    — write one resource whose attributes hold `busy` (boolean),
//                         optionally `reason` (string) and `items` (string[]).
// and, when the decoration sets drain: true, ALSO:
//   • drain({ host })   — stop new work that would depend on `host` from starting.
//   • resume({ host })  — undo drain. Must be safe to call when not drained.
// After a drain, busy is called as busy({ host, drained: true }): a drain may take
// effect a little later than drain returns, so the guard should then also say busy
// until no new work can start any more (for CI: until no idle runner is left).
// Success = the method run succeeds.
//
// A guard fails closed: a failed `busy` run, or an answer without a boolean `busy`,
// counts as busy, and a failed `drain` stops the method before any change. A guard's
// `busy` should make no nested runModel call: the fleet's call budget counts one call
// for it (and two for drain and for resume). A guard runs
// where swamp runs, not on the machine, so it gets no sudo grants (it is not a
// privileges({ host }) plug-in).

export interface BusyGuardRef {
  model: string;
  drain: boolean;
}

/** One answer from a guard. */
export interface GuardAnswer {
  model: string;
  busy: boolean;
  reason: string;
  items: string[];
  /** The guard did not answer (failed run, or no boolean busy): busy, fail closed. */
  failed?: boolean;
}

/** The run outcome the guards need from swamp (a subset of SwampApi.run's). */
export type GuardRun = (
  model: string,
  method: string,
  args: Record<string, unknown>,
) => Promise<{
  ok: boolean;
  artifacts: Array<Record<string, unknown>>;
  error: string;
}>;

export interface GuardTiming {
  now(): number;
  sleep(ms: number): Promise<void>;
}

export const REAL_TIMING: GuardTiming = {
  now: () => Date.now(),
  sleep: (ms) => new Promise((r) => setTimeout(r, ms)),
};

/** The most runModel calls the busy guards of one method may use. swamp allows 100
 *  runModel calls per top-level run, nested calls included, and every command the
 *  method itself runs on the machine (and its rollback) is one of them: the guards
 *  must leave the rest to it. */
export const GUARD_CALL_BUDGET = 40;

/** The calls one drain or one resume costs: the call, plus the one nested call a guard
 *  makes to reach its system (ci-guard runs an ssh behavior). */
export const RESUME_CALLS = 2;

/** The calls one draining guard costs outside the busy rounds: the busy question before
 *  the drain, then drain and resume (RESUME_CALLS each). */
export const DRAIN_CALLS = 1 + 2 * RESUME_CALLS;

/** Keeps runModel calls back for the resumes: the caller refuses its own calls that
 *  would use them. reserve(0) frees them, just before the resumes run. */
export interface CallReserve {
  reserve(calls: number): void;
}

export const NO_RESERVE: CallReserve = { reserve: () => {} };

/** The most `busy` rounds for one method with a single guard that does not drain. */
export const MAX_BUSY_ROUNDS = GUARD_CALL_BUDGET;

/** The most `busy` rounds these guards may take: every round asks each guard once, so
 *  the rounds share what drain and resume leave of GUARD_CALL_BUDGET. At least 1. */
export function maxBusyRounds(guards: BusyGuardRef[]): number {
  if (!guards.length) return MAX_BUSY_ROUNDS;
  const drains = guards.filter((g) => g.drain).length;
  const left = GUARD_CALL_BUDGET - DRAIN_CALLS * drains;
  return Math.max(1, Math.floor(left / guards.length));
}

export interface BusyOptions {
  ignoreBusy: boolean;
  busyWaitSec: number;
  busyPollSec: number;
}

/** The seconds between two rounds: busyPollSec, made longer when the wait would
 *  otherwise need more than `rounds` rounds (MAX_BUSY_ROUNDS when not given). */
export function pollIntervalSec(
  o: BusyOptions,
  rounds: number = MAX_BUSY_ROUNDS,
): number {
  return Math.max(o.busyPollSec, Math.ceil(o.busyWaitSec / rounds));
}

function shortError(e: string): string {
  const t = e.trim();
  return t.length > 300 ? `…${t.slice(-300)}` : t;
}

/** Ask one guard. A failed run or an unreadable answer is busy (fail closed). A guard
 *  that this run drained is asked with drained: true. */
export async function askGuard(
  g: BusyGuardRef,
  host: string,
  run: GuardRun,
  drained = false,
): Promise<GuardAnswer> {
  const res = await run(
    g.model,
    "busy",
    drained ? { host, drained: true } : { host },
  );
  if (!res.ok) {
    return {
      model: g.model,
      busy: true,
      failed: true,
      reason: `busy guard "${g.model}" failed, so the machine counts as busy: ${
        shortError(res.error) || "no error text"
      }`,
      items: [],
    };
  }
  const a = res.artifacts[0];
  if (!a || typeof a.busy !== "boolean") {
    return {
      model: g.model,
      busy: true,
      failed: true,
      reason:
        `busy guard "${g.model}" gave no boolean "busy" in its first resource, so the machine counts as busy`,
      items: [],
    };
  }
  const items = Array.isArray(a.items)
    ? a.items.filter((i): i is string => typeof i === "string")
    : [];
  const reason = typeof a.reason === "string" && a.reason
    ? a.reason
    : a.busy
    ? `busy guard "${g.model}" says busy`
    : "";
  return { model: g.model, busy: a.busy, reason, items };
}

/** One line for a busy answer, with up to 5 of its items. */
export function describeBusy(a: GuardAnswer): string {
  const shown = a.items.slice(0, 5).join(", ");
  const more = a.items.length > 5 ? ` (+${a.items.length - 5} more)` : "";
  return a.items.length ? `${a.reason}: ${shown}${more}` : a.reason;
}

/** What the gate decided. `busy` answers are the ones that kept the machine busy. */
export interface GateResult {
  proceed: boolean;
  busy: GuardAnswer[];
  /** Guards that were drained and must be resumed. */
  drained: BusyGuardRef[];
  rounds: number;
  logs: string[];
}

/**
 * Ask each drain guard once (a guard that cannot answer stops it, with nothing
 * drained), drain the drain guards, then ask every guard until none is busy or
 * busyWaitSec has passed. With ignoreBusy, or with no guards, it proceeds at once and
 * drains nothing. A failed drain stops it (proceed: false) after resuming the guards
 * drained before.
 * The caller MUST call `resumeGuards(result.drained, …)` when the method ends — when
 * proceed is false it is already done here, and `drained` is empty.
 */
export async function busyGate(
  guards: BusyGuardRef[],
  host: string,
  o: BusyOptions,
  run: GuardRun,
  log: (m: string) => void,
  timing: GuardTiming = REAL_TIMING,
): Promise<GateResult> {
  const logs: string[] = [];
  const say = (m: string) => {
    logs.push(m);
    log(m);
  };
  if (!guards.length) {
    return { proceed: true, busy: [], drained: [], rounds: 0, logs };
  }
  if (o.ignoreBusy) {
    say(
      `ignoreBusy: not asking busy guards (${
        guards.map((g) => g.model).join(", ")
      })`,
    );
    return { proceed: true, busy: [], drained: [], rounds: 0, logs };
  }
  // Ask each draining guard once before any drain. A guard that cannot answer would
  // count as busy in every round, so a drain would stop new work for the whole wait
  // and gain nothing: end busy at once, with nothing drained. A busy answer still
  // drains (the drain lets the running work finish while no new work starts).
  const drains = guards.filter((g) => g.drain);
  for (const g of drains) {
    const pre = await askGuard(g, host, run);
    if (pre.failed) {
      say(`${pre.reason} — not draining`);
      return { proceed: false, busy: [pre], drained: [], rounds: 1, logs };
    }
  }
  const drained: BusyGuardRef[] = [];
  for (const g of drains) {
    const res = await run(g.model, "drain", { host });
    if (!res.ok) {
      const answer: GuardAnswer = {
        model: g.model,
        busy: true,
        reason: `busy guard "${g.model}" could not drain: ${
          shortError(res.error) || "no error text"
        }`,
        items: [],
      };
      say(answer.reason);
      // Leave nothing drained behind on the way out.
      const failed = await resumeGuards(drained, host, run, say);
      if (failed.length) {
        say(`resume failed for ${failed.join(", ")} — resume them by hand`);
      }
      return { proceed: false, busy: [answer], drained: [], rounds: 0, logs };
    }
    drained.push(g);
    say(`drained "${g.model}": no new work starts`);
  }
  const limit = maxBusyRounds(guards);
  const interval = pollIntervalSec(o, limit);
  const deadline = timing.now() + o.busyWaitSec * 1000;
  let rounds = 0;
  let busy: GuardAnswer[] = [];
  while (true) {
    rounds++;
    const answers: GuardAnswer[] = [];
    for (const g of guards) {
      answers.push(await askGuard(g, host, run, drained.includes(g)));
    }
    busy = answers.filter((a) => a.busy);
    if (!busy.length) {
      say(
        `busy guards: free (${guards.map((g) => g.model).join(", ")})${
          rounds > 1 ? ` after ${rounds} rounds` : ""
        }`,
      );
      return { proceed: true, busy: [], drained, rounds, logs };
    }
    const left = deadline - timing.now();
    if (left <= 0 || rounds >= limit) break;
    say(
      `busy: ${
        busy.map(describeBusy).join("; ")
      } — asking again in ${interval} s`,
    );
    await timing.sleep(Math.min(interval * 1000, left));
  }
  for (const b of busy) say(`busy: ${describeBusy(b)}`);
  return { proceed: false, busy, drained, rounds, logs };
}

/** Resume drained guards. Returns the models whose resume failed (empty = all done). */
export async function resumeGuards(
  drained: BusyGuardRef[],
  host: string,
  run: GuardRun,
  log: (m: string) => void,
): Promise<string[]> {
  const failed: string[] = [];
  for (const g of drained) {
    const res = await run(g.model, "resume", { host });
    if (res.ok) {
      log(`resumed "${g.model}"`);
    } else {
      failed.push(g.model);
      log(
        `resume of "${g.model}" failed: ${
          shortError(res.error) || "no error text"
        }`,
      );
    }
  }
  return failed;
}

/** Run `body` behind the gate. When the gate says busy, `onBusy` writes the method's
 *  `busy` records instead and nothing else runs. Drained guards are resumed when it ends,
 *  also on a throw; a failed resume fails the run (new work would stay stopped). */
export async function withBusyGuards<T>(
  guards: BusyGuardRef[],
  host: string,
  o: BusyOptions,
  run: GuardRun,
  log: (m: string) => void,
  onBusy: (gate: GateResult) => Promise<T>,
  body: (gate: GateResult) => Promise<T>,
  timing: GuardTiming = REAL_TIMING,
  budget: CallReserve = NO_RESERVE,
): Promise<T> {
  const gate = await busyGate(guards, host, o, run, log, timing);
  // Keep the resumes' calls back while the method runs, so that a method that uses
  // up swamp's runModel calls cannot leave new work stopped.
  budget.reserve(RESUME_CALLS * gate.drained.length);
  const resume = () => {
    budget.reserve(0);
    return resumeGuards(gate.drained, host, run, log);
  };
  let result: T;
  try {
    result = gate.proceed ? await body(gate) : await onBusy(gate);
  } catch (e) {
    const failed = await resume();
    if (failed.length) {
      throw new Error(
        `${(e as Error).message}; ALSO resume failed for busy guard(s) ${
          failed.join(", ")
        }: new work stays stopped until they are resumed`,
      );
    }
    throw e;
  }
  const failed = await resume();
  if (failed.length) {
    throw new Error(
      `${host}: the method finished, but resume failed for busy guard(s) ${
        failed.join(", ")
      }: new work stays stopped until they are resumed`,
    );
  }
  return result;
}
