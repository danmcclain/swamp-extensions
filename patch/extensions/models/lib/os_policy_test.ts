/**
 * Unit tests for the OS update policy: the effective policy (inheritance, overrides and the
 * osAutoScope consistency rule), the capability matrix that the sudoers generator and the
 * runtime guards read, and the refusal messages. Pure; no host, no swamp.
 */
import {
  assertEquals,
  assertStringIncludes,
  assertThrows,
} from "jsr:@std/assert@1";
import { capabilitiesFor, effectivePolicy, osRefusal } from "./os_policy.ts";
import type { PolicyGlobals, PolicyMachine } from "./os_policy.ts";

const REC = {
  reason: "Legacy CT without sshd, reviewed by ops",
  acceptedBy: "dmc",
  acceptedAt: "2026-10-29",
  reviewBy: "2027-04-29",
};
const PCT_OK = { pctExec: REC };
const DEFAULTS: PolicyGlobals = {
  osUpdatePolicy: "managed",
  osAutoScope: "security",
};

Deno.test("effectivePolicy: no policy anywhere is managed, with no autoScope", () => {
  assertEquals(effectivePolicy({ host: "a" }, {}), {
    policy: "managed",
    autoScope: null,
  });
  assertEquals(effectivePolicy({ host: "a" }, DEFAULTS), {
    policy: "managed",
    autoScope: null,
  });
});

Deno.test("effectivePolicy: a machine inherits the fleet policy, and overrides it", () => {
  const g: PolicyGlobals = {
    osUpdatePolicy: "scan-only",
    osAutoScope: "security",
  };
  assertEquals(effectivePolicy({ host: "a" }, g).policy, "scan-only");
  assertEquals(
    effectivePolicy({ host: "a", osUpdatePolicy: "managed" }, g).policy,
    "managed",
  );
  assertEquals(
    effectivePolicy({ host: "a", osUpdatePolicy: "auto" }, g),
    { policy: "auto", autoScope: "security" },
  );
});

Deno.test("effectivePolicy: autoScope comes from the machine, else the fleet, and only for auto", () => {
  assertEquals(
    effectivePolicy({ host: "a", osUpdatePolicy: "auto" }, DEFAULTS),
    { policy: "auto", autoScope: "security" },
  );
  assertEquals(
    effectivePolicy(
      { host: "a", osUpdatePolicy: "auto", osAutoScope: "all" },
      DEFAULTS,
    ),
    { policy: "auto", autoScope: "all" },
  );
  assertEquals(
    effectivePolicy({ host: "a" }, {
      osUpdatePolicy: "auto",
      osAutoScope: "all",
    }),
    { policy: "auto", autoScope: "all" },
  );
});

Deno.test("effectivePolicy: osAutoScope on a machine whose policy is not auto is a configuration error", () => {
  // Set on the machine itself.
  assertThrows(
    () =>
      effectivePolicy(
        { host: "web1", osUpdatePolicy: "managed", osAutoScope: "all" },
        DEFAULTS,
      ),
    Error,
    "web1: osAutoScope is set, but the effective osUpdatePolicy is managed",
  );
  assertThrows(
    () =>
      effectivePolicy(
        { host: "web1", osUpdatePolicy: "scan-only", osAutoScope: "security" },
        DEFAULTS,
      ),
    Error,
    "osAutoScope applies only when the policy is auto",
  );
  // Set on the machine, with the policy inherited from a non-auto fleet default.
  assertThrows(
    () =>
      effectivePolicy(
        { host: "web1", osAutoScope: "all" },
        { osUpdatePolicy: "scan-only", osAutoScope: "security" },
      ),
    Error,
    "(inherited from the fleet)",
  );
});

Deno.test("effectivePolicy: an unknown policy or scope is refused, never defaulted", () => {
  assertThrows(
    () =>
      effectivePolicy(
        { host: "a", osUpdatePolicy: "yolo" as never },
        DEFAULTS,
      ),
    Error,
    'unknown osUpdatePolicy "yolo"',
  );
  assertThrows(
    () =>
      effectivePolicy(
        { host: "a", osUpdatePolicy: "auto", osAutoScope: "some" as never },
        DEFAULTS,
      ),
    Error,
    'unknown osAutoScope "some"',
  );
  assertThrows(
    () => effectivePolicy({ host: "a" }, { osUpdatePolicy: "nope" as never }),
    Error,
    'unknown osUpdatePolicy "nope"',
  );
});

const POLICIES: PolicyMachine[] = [
  { osUpdatePolicy: "managed" },
  { osUpdatePolicy: "auto", osAutoScope: "security" },
  { osUpdatePolicy: "auto", osAutoScope: "all" },
  { osUpdatePolicy: "scan-only" },
];

const PCT_CASES: Array<{ label: string; extra: PolicyMachine }> = [
  { label: "ssh", extra: {} },
  { label: "pct without the record", extra: { reach: "pct" } },
  { label: "pct with the record", extra: { reach: "pct", unsafe: PCT_OK } },
  { label: "ssh with the record", extra: { unsafe: PCT_OK } },
];

Deno.test("capabilitiesFor: the matrix over policy, os, docker and pct", () => {
  for (const policy of POLICIES) {
    for (const os of [true, false]) {
      for (const docker of [false, true]) {
        for (const pct of PCT_CASES) {
          const m: PolicyMachine = {
            host: "web1",
            os,
            ...policy,
            ...(docker
              ? { docker: { composePath: "/x", service: "app" } }
              : {}),
            ...pct.extra,
          };
          const p = policy.osUpdatePolicy!;
          const on = os;
          const want = {
            scan: true,
            osUpgrade: on && p === "managed",
            // The root update check: os on, and the login has another grant already.
            osCheck: on && (p !== "scan-only" || docker),
            reboot: p !== "scan-only",
            docker,
            autoUpdates: on && p === "auto" ? policy.osAutoScope! : null,
            installUpdater: false,
            pctExec: pct.label.startsWith("pct with the record"),
          };
          assertEquals(
            capabilitiesFor(m, DEFAULTS),
            want,
            `${p} os=${os} docker=${docker} ${pct.label}`,
          );
        }
      }
    }
  }
});

Deno.test("capabilitiesFor: osCheck only where the login has a grant already, and never with os off", () => {
  const caps = (m: Partial<PolicyMachine>) =>
    capabilitiesFor({ host: "a", ...m }, DEFAULTS).osCheck;
  assertEquals(caps({}), true); // managed: the upgrade and the reboot
  assertEquals(caps({ osUpdatePolicy: "auto" }), true); // the reboot
  // scan-only has no grant: the check must not make the host need sudo.
  assertEquals(caps({ osUpdatePolicy: "scan-only" }), false);
  // scan-only with docker has the helper grant, so sudo is there already.
  assertEquals(
    caps({
      osUpdatePolicy: "scan-only",
      docker: { composePath: "/x", service: "app" },
    }),
    true,
  );
  // os off: the scan reads no OS packages, so there is nothing to check.
  assertEquals(caps({ os: false }), false);
  // An osUpdater model scans the OS itself: the collector, which runs the check, never does.
  assertEquals(caps({ osUpdater: { model: "pacman-os" } }), false);
});

Deno.test("capabilitiesFor: managed upgrades and reboots; auto only reboots; scan-only does neither", () => {
  const managed = capabilitiesFor({ host: "a" }, DEFAULTS);
  assertEquals([managed.osUpgrade, managed.reboot, managed.autoUpdates], [
    true,
    true,
    null,
  ]);
  const auto = capabilitiesFor({ host: "a", osUpdatePolicy: "auto" }, DEFAULTS);
  assertEquals([auto.osUpgrade, auto.reboot, auto.autoUpdates], [
    false,
    true,
    "security",
  ]);
  const scan = capabilitiesFor(
    { host: "a", osUpdatePolicy: "scan-only" },
    DEFAULTS,
  );
  assertEquals([scan.osUpgrade, scan.reboot, scan.autoUpdates], [
    false,
    false,
    null,
  ]);
});

Deno.test("capabilitiesFor: a pct machine with no pctExec record never gets pctExec", () => {
  const r = capabilitiesFor({ host: "a", reach: "pct" }, DEFAULTS);
  assertEquals(r.pctExec, false);
});

Deno.test("capabilitiesFor: an inconsistent osAutoScope throws instead of giving capabilities", () => {
  assertThrows(() =>
    capabilitiesFor({ host: "a", osAutoScope: "all" }, {
      osUpdatePolicy: "managed",
    })
  );
});

Deno.test("osRefusal: safeOsUpdate is refused on auto and scan-only, with the host and the policy named", () => {
  const onAuto = osRefusal(
    "safeOsUpdate",
    { host: "web1", osUpdatePolicy: "auto" },
    DEFAULTS,
  );
  assertEquals(
    onAuto,
    "safeOsUpdate refused for web1: osUpdatePolicy is auto (the host installs its own OS updates); use reboot for pending reboots, or set allowSafeOsUpdate: true (osAutoScope security only) to let safeOsUpdate install the rest",
  );
  const onScan = osRefusal(
    "safeOsUpdate",
    { host: "web1" },
    { osUpdatePolicy: "scan-only" },
  );
  assertStringIncludes(
    onScan!,
    "safeOsUpdate refused for web1: osUpdatePolicy is scan-only",
  );
  assertEquals(
    osRefusal("safeOsUpdate", { host: "web1" }, DEFAULTS),
    null,
  );
});

Deno.test("osRefusal: reboot is refused on scan-only, and allowed on managed and auto", () => {
  const scan = osRefusal("reboot", {
    host: "web1",
    osUpdatePolicy: "scan-only",
  }, DEFAULTS);
  assertStringIncludes(scan!, "reboot refused for web1");
  assertStringIncludes(scan!, "even with force");
  assertEquals(
    osRefusal("reboot", { host: "web1", osUpdatePolicy: "auto" }, DEFAULTS),
    null,
  );
  assertEquals(osRefusal("reboot", { host: "web1" }, DEFAULTS), null);
});

Deno.test("osRefusal: os false refuses an OS upgrade, but a reboot follows the policy", () => {
  assertStringIncludes(
    osRefusal("safeOsUpdate", { host: "ct9", os: false }, DEFAULTS)!,
    "safeOsUpdate refused for ct9: os is false",
  );
  assertEquals(osRefusal("reboot", { host: "ct9", os: false }, DEFAULTS), null);
  assertStringIncludes(
    osRefusal("reboot", {
      host: "ct9",
      os: false,
      osUpdatePolicy: "scan-only",
    }, DEFAULTS)!,
    "reboot refused for ct9: osUpdatePolicy is scan-only",
  );
});

Deno.test("capabilitiesFor: installUpdater comes from the machine, else the fleet, else false, and only for auto", () => {
  const auto: PolicyMachine = { host: "a", osUpdatePolicy: "auto" };
  assertEquals(capabilitiesFor(auto, {}).installUpdater, false);
  assertEquals(
    capabilitiesFor(auto, { installUpdater: true }).installUpdater,
    true,
  );
  assertEquals(
    capabilitiesFor({ ...auto, installUpdater: false }, {
      installUpdater: true,
    })
      .installUpdater,
    false,
  );
  assertEquals(
    capabilitiesFor({ ...auto, installUpdater: true }, {}).installUpdater,
    true,
  );
  // A fleet default of true does not reach managed or scan-only machines.
  for (const osUpdatePolicy of ["managed", "scan-only"] as const) {
    assertEquals(
      capabilitiesFor({ host: "m", osUpdatePolicy }, { installUpdater: true })
        .installUpdater,
      false,
    );
  }
  // os: false turns off auto updates, so there is nothing to install.
  assertEquals(
    capabilitiesFor({ ...auto, os: false, installUpdater: true }, {})
      .installUpdater,
    false,
  );
});

Deno.test("effectivePolicy: installUpdater true on a machine whose policy is not auto is a configuration error", () => {
  assertThrows(
    () =>
      effectivePolicy({
        host: "m",
        osUpdatePolicy: "managed",
        installUpdater: true,
      }, {}),
    Error,
    "installUpdater applies only when the policy is auto",
  );
  const inherited = assertThrows(
    () =>
      effectivePolicy({ host: "m", installUpdater: true }, {
        osUpdatePolicy: "scan-only",
      }),
    Error,
  );
  assertStringIncludes(inherited.message, "(inherited from the fleet)");
  // false is never a contradiction.
  assertEquals(
    effectivePolicy({
      host: "m",
      osUpdatePolicy: "managed",
      installUpdater: false,
    }, {})
      .policy,
    "managed",
  );
});

Deno.test("capabilitiesFor: allowSafeOsUpdate lets an auto + security machine upgrade, and nothing else changes", () => {
  const auto: PolicyMachine = { host: "m", osUpdatePolicy: "auto" };
  assertEquals(capabilitiesFor(auto, {}).osUpgrade, false);
  const allowed = capabilitiesFor({ ...auto, allowSafeOsUpdate: true }, {});
  assertEquals(allowed.osUpgrade, true);
  // The host's own updater stays on, with the same scope.
  assertEquals(allowed.autoUpdates, "security");
  assertEquals(allowed.reboot, true);
  assertEquals(
    capabilitiesFor({ ...auto, allowSafeOsUpdate: false }, {}).osUpgrade,
    false,
  );
  // os: false still turns OS upgrades off.
  assertEquals(
    capabilitiesFor({ ...auto, os: false, allowSafeOsUpdate: true }, {})
      .osUpgrade,
    false,
  );
});

Deno.test("osRefusal: safeOsUpdate runs on auto + allowSafeOsUpdate, and the auto refusal names the field", () => {
  assertEquals(
    osRefusal("safeOsUpdate", {
      host: "web1",
      osUpdatePolicy: "auto",
      allowSafeOsUpdate: true,
    }, {}),
    null,
  );
  const refused = osRefusal("safeOsUpdate", {
    host: "web1",
    osUpdatePolicy: "auto",
  }, {});
  assertStringIncludes(refused ?? "", "allowSafeOsUpdate: true");
  // The reboot message does not offer the field: reboot is already allowed on auto.
  const scan = osRefusal("reboot", {
    host: "web1",
    osUpdatePolicy: "scan-only",
  }, {});
  assertEquals((scan ?? "").includes("allowSafeOsUpdate"), false);
});

Deno.test("effectivePolicy: allowSafeOsUpdate true off auto, or with osAutoScope all, is a configuration error", () => {
  assertThrows(
    () =>
      effectivePolicy({
        host: "m",
        osUpdatePolicy: "managed",
        allowSafeOsUpdate: true,
      }, {}),
    Error,
    "allowSafeOsUpdate applies only when the policy is auto",
  );
  const inherited = assertThrows(
    () =>
      effectivePolicy({ host: "m", allowSafeOsUpdate: true }, {
        osUpdatePolicy: "scan-only",
      }),
    Error,
  );
  assertStringIncludes(inherited.message, "(inherited from the fleet)");
  assertThrows(
    () =>
      effectivePolicy({
        host: "m",
        osUpdatePolicy: "auto",
        osAutoScope: "all",
        allowSafeOsUpdate: true,
      }, {}),
    Error,
    "nothing left for safeOsUpdate",
  );
  const scopeInherited = assertThrows(
    () =>
      effectivePolicy({
        host: "m",
        osUpdatePolicy: "auto",
        allowSafeOsUpdate: true,
      }, { osAutoScope: "all" }),
    Error,
  );
  assertStringIncludes(scopeInherited.message, "(inherited from the fleet)");
  assertThrows(
    () =>
      effectivePolicy({
        host: "m",
        osUpdatePolicy: "auto",
        allowSafeOsUpdate: true,
        osUpdater: { model: "my-os" },
      }, {}),
    Error,
    "allowSafeOsUpdate is true, but the machine has an osUpdater model",
  );
  // false is never a contradiction.
  assertEquals(
    effectivePolicy({
      host: "m",
      osUpdatePolicy: "managed",
      allowSafeOsUpdate: false,
    }, {}).policy,
    "managed",
  );
});
