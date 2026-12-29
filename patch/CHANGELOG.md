# Changelog: @dmc/patch

Each release that is published to the swamp registry, newest first. The date is
the publish date (UTC). The tag `patch/<version>` marks the published commit.

The entries up to 2026-12-07 were filled in later, from the registry release
notes and the git history. Their tags are on the last commit with that version
before the publish time, so such a tag can differ a little from the published
archive. A release with no tag has no matching commit in this repository (it was
published before the monorepo, or from a squashed branch).

## 2026.12.29.2 (2026-12-29)

- `allowSafeOsUpdate` (per machine, `auto` with `osAutoScope: security` only)
  lets `safeOsUpdate` install the updates that the host's own updater skips,
  `docker-ce` for example, under a snapshot and a health check. The host keeps
  its daily security updates. `provisionAccess` then grants the upgrade
  commands: re-run it on each machine you set it on. The field on any other
  machine, or with an `osUpdater` model, is a configuration error.
- On such a machine, `safeOsUpdate` refuses before the snapshot, and changes
  nothing, while the host's own updater runs (or when that cannot be read), so a
  snapshot never catches a half-done package transaction. It asks again after
  the snapshot: when an updater started in between, it deletes the snapshot and
  refuses.

## 2026.12.29.1 (2026-12-29)

- Negative enforcement in `auditAccess`: `expectRefused` (`user`, `root`) names
  the logins that must be refused from where the audit runs. A refusal at
  authentication passes (`refused-as-expected`, info); a login that works is
  `refusal-not-enforced` (high for the key, critical for root); any other
  failure stays `probe-failed`. With `userProbeVia: root`, `user` also tries the
  key, so the `from=` limit is tested while the user checks still run
- The dnf cache age now also reads `/var/cache/dnf/last_makecache`. dnf keeps
  the mirror's publish time on `repomd.xml`, so hosts with a working
  `dnf-makecache.timer` showed a cache of days and a false `cache-stale`
  warning in `auditAccess`
- The status report no longer lists the access records (`access-plan-`,
  `access-audit-`, `access-<action>-`) as retired machines

## 2026.12.28.2 (2026-12-28)

- Opt-in snapshot for docker updates: with `docker.snapshot: true` on a machine
  (or `snapshot: true` on the run), `safeUpdate` pulls first and, only when the
  pull brings a new image, snapshots the machine through its `vm`, `ct` or
  `snapshotter` guard before `up -d`. The snapshot is retained like the one of
  `safeOsUpdate`, for `rollback` and `pruneSnapshots`. Off by default
- The `swamp-patch-docker` helper gains `pull` and `up` (re-run
  `provisionAccess` on docker hosts before you turn the snapshot on)

## 2026.12.28.1 (2026-12-28)

- `installUpdater` lets `provisionAccess` install the auto updater: with `true`
  on an `auto` machine (or as the fleet default), a missing
  `unattended-upgrades` or `dnf-automatic` is installed instead of refusing the
  provision; on a machine that is not `auto` it is a configuration error. apt
  waits up to 300 s for a lock that `apt-daily` or cloud-init holds
- Keep stderr in the access run detail, so a refused provision names its cause

## 2026.12.20.1 (2026-12-21)

- Busy guards hold updates and reboots while a host is in use: a machine's
  `busyGuards` name models with `busy`, and optionally `drain` and `resume` (for
  example `@dmc/forgejo/ci-guard` for a CI runner pool)
- Ask a draining guard once before its drain: a guard that cannot answer ends
  the run busy at once, so a broken guard never holds new work for the wait
- Keep the busy guards within swamp's limit of 100 nested model calls: the
  number of busy polls depends on the number of guards and drains, the calls for
  each resume are kept back while the method runs, and a reboot's wait makes at
  most 15 scans
- Read docker health from the State JSON for Docker 29 (re-run `provisionAccess`
  on docker hosts)
- Never accept a container health that cannot be read, and log why the health
  check fails
- Keep the calls a rollback needs: the health re-checks of safeUpdate and
  safeOsUpdate stop early instead of using them, so the update still rolls back

## 2026.11.14.1 (2026-11-14)

- Audit the patch login through the root login
- Report the login's group names in the user probe

## 2026.11.11.3 (2026-11-12)

- Let the docker inventory producer reach the registry

## 2026.11.11.2 (2026-11-11)

- Name a bad pending-update line by number, not by its text
- List pending updates by name in the scan

## 2026.11.11.1 (2026-11-11)

- Count dnf updates through a cache-only root check

## 2026.11.07.1 (2026-11-08)

- **Breaking:** Restricted access login with exact sudo grants

## 2026.10.25.1 (2026-10-25)

- Declare the MIT license; no passthrough in the OS updater example
- Say checkupdates needs fakeroot when it falls back
- Report Arch's osVersion as its BUILD_ID
- Document the osUpdater contract and pacman
- Pacman support and a pluggable osUpdater contract

## 2026.10.16.1 (2026-10-17)

- No fake package diffs; one bad snapshot record no longer stops a prune
- Reach every machine through one Transport; one safeOsUpdate flow
- Make safeOsUpdate decide the same way on every machine kind
- Document the updater and snapshotter contracts; list @dmc/patch in the repo
  README
- Pluggable snapshotter; run the source updater on every machine kind
- Cancel http health-check response bodies (fix connection leak)
- Make the app updater (source) pluggable

## 2026.10.09.1 (2026-10-09)

- Retired machines, clearRetired, in-process runModel, fan-out scan

## 2026.10.01.1 (2026-10-01)

- One snapshot per CT update, post-update health grace

## 2026.09.30.1 (2026-09-30)

First release of @dmc/patch.
