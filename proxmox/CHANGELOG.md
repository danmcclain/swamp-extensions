# Changelog: @dmc/proxmox

Each release that is published to the swamp registry, newest first. The date is
the publish date (UTC). The tag `proxmox/<version>` marks the published commit.

The entries up to 2026-12-07 were filled in later, from the registry release
notes and the git history. Their tags are on the last commit with that version
before the publish time, so such a tag can differ a little from the published
archive. A release with no tag has no matching commit in this repository (it was
published before the monorepo, or from a squashed branch).

## 2026.12.30.1 (2026-12-30)

Bug fixes, and cleaner code comments. No method, argument or data field is
added, removed or renamed.

- The node snapshot methods (`snapshotVm`, `rollbackVm`, `deleteVmSnapshot`,
  `snapshotCt`, `rollbackCt`, `deleteCtSnapshot`) now refuse a snapshot name of
  1 character, and the name `current`, which Proxmox keeps for the live state of
  the guest. Proxmox needs 2 to 40 characters, so it refused such a name only
  after the method had started. The vm `snapshot-name-valid` check uses the same
  rule.
- Node `listGuests` no longer reports a link-local address (`169.254.*`) as the
  IP of a VM or a CT. It now reports the next address, as vm `lookup` does.
- The guest agent IP wait of vm `lookup`, `start` and `sync` now stops at once
  on an error that a retry cannot fix. Before, the method tried again until
  `waitSeconds` were over, and then said only that no IP came.
  - A `caCert` that is not PEM, or a failed certificate check: the method fails
    with the cause.
  - A refused request (HTTP 4xx, for example a token without
    `VM.GuestAgent.Audit`): the method logs the cause as a warning and records
    no IP, as before. `start` with `requireIp: true` fails with the cause.

  No answer from Proxmox and guest agent errors (HTTP 5xx, for example "QEMU
  guest agent is not running") still cause a retry. A broken HTTP/2 connection
  or stream (curl exit code 16 or 92, for example behind a proxy) counts as no
  answer. When the agent gives no IP in time, `start` fails and `lookup` and
  `sync` record no IP, as before.
- When node `ensureSnapshotAccess` or `ensureTokenAccess` is blocked by a role
  that it must not change, its record no longer shows a planned `updateRole`. It
  shows the role as present, and the blockers give the reason. A planned
  `updateRole` now shows only with `updateRoles: true`, for a role that is not
  built in and has no extra privileges.
- When the update of community-script `safeUpdate` fails with `snapshot: false`,
  the log no longer says "will roll back". It says that no snapshot exists to
  roll back. The method did not roll back before either.
- The `sshKeys` argument of vm `createFromImage` and `configureCloudInit` now
  asks for plain SSH public keys. Before, the text said "URL-encoded", but the
  method encodes the keys itself, so an encoded key was encoded twice.
- The update record of community-script `safeUpdate` now describes its
  `snapshot` and `snapshotTaken` fields.
- Comments that only repeated the code are removed. Some types and names now
  show what a comment said before.

## 2026.12.29.1 (2026-12-29)

Fixes for vm `delete` with `waitForClonesSeconds`. Its arguments do not change,
and a delete without a wait works as before.

- The wait never deletes a template that was rebuilt with the same number and
  name. Before each new attempt it compares the creation time and the `vmgenid`,
  which Proxmox sets for each new VM. A template that has neither is not waited
  for: the method fails at the first refusal.
- When someone else deletes the template during the wait, the method succeeds.
  It failed before. It first asks Proxmox if the number is free in the whole
  cluster, so a template that moved to another node, or that the token can no
  longer see, is not reported as deleted.
- A connection that fails for a moment, or a gateway error, no longer ends the
  wait. The method tries again until the time is up. Before it repeats a delete
  that got no answer, it checks the template again.
- The README and the argument now say that the run holds the definition's lock
  while it waits.

## 2026.12.25.1 (2026-12-29)

vm `delete` takes an optional `waitForClonesSeconds`. For a template with a
linked clone, Proxmox refuses the delete before it removes anything; with this
argument the method tries again until the last clone is gone or the time is up.
Before each new attempt it checks that the VM number still belongs to that
template, and fails if not. A cancelled run stops the wait and deletes nothing
more. It never deletes a clone. Existing calls are unchanged.

## 2026.12.23.1 (2026-12-23)

`releaseApiUrl` can name a release list as well as one release. From a list,
`status` and `checkUpdate` take the highest version that matches `versionRegex`,
without drafts and prereleases. Before, a project that publishes several lines
showed the wrong upstream version: Codeberg's `releases/latest` for Forgejo gave
15.0.14 (LTS, published last) and not 17.0.4. No argument changes.

The registry now lists the eleven extra vm methods (createFromImage, snapshot,
migrate and the others) with their descriptions and arguments. Before, it listed
none of them, because they were spread in from another file. They install and
run as before.

## 2026.12.06.1 (2026-12-07)

New vm method readHostKey reads the ed25519 SSH host public key through the
guest agent, checks it, and records it with its SHA256 fingerprint, for a host
key pin. start, shutdown, setConfig, convertToTemplate and the other status
methods keep the pool that clone or createFromImage recorded. No argument
changes.

## 2026.12.05.1 (2026-12-05)

createFromImage takes an optional pool and puts the new VM in it, so rights on
/pool/{pool} reach a VM made again with the same vmid. The vm resource records
the pool. Existing calls are unchanged.

## 2026.11.18.1 (2026-11-18)

Breaking: ensureRunnerPoolAccess and its runnerPoolAccess and runnerPoolToken
resources are removed. New ensureTokenAccess makes a least-privilege Proxmox API
token from a policy the definition gives (user, token, pool role, other grants
and templates, each with exact privileges; data {name}-access and {name}-token).
It keeps every check of the old method and refuses privileges that change access
or reach a node's shell. Migration: give the old roles and privileges with name
runner-pool; a dry run must report unchanged. See the README section 'Upgrading
to 2026.11.18.1'.

## 2026.11.15.1 (2026-11-16)

ensureRunnerPoolAccess: the pool role adds Pool.Audit, so the runner-pool token
can read pool membership (without it /cluster/resources leaves out each guest's
pool). A pool role made by an earlier release blocks the run until it is re-run
with updateRoles: true.

## 2026.11.14.3 (2026-11-15)

- Runner-pool token reads clone addresses

## 2026.11.14.2 (2026-11-15)

- createFromImage bios and machine

## 2026.11.14.1 (2026-11-14)

- Add vm shutdown

## 2026.11.13.1 (2026-11-13)

- Use placeholder storage and bridge names in examples and tests
- Keep runner templates out of the pool the token controls
- Add vm clone and convertToTemplate
- Add ensureRunnerPoolAccess for a CI runner-pool token

## 2026.11.07.1 (2026-11-08)

- **Breaking:** Least-privilege snapshot token, cluster health and token-only
  auth

## 2026.10.26.1 (2026-10-26)

- API-token auth, own node and vm types

## 2026.10.25.1 (2026-10-25)

Part of the squash merge `39a12e6` (API-token auth, own node and vm types). No
tag.

## 2026.10.22.1 (2026-10-22)

- createFromImage hardware inputs, diskSize, cleanup on failure

## 2026.10.01.1 (2026-10-01)

- One snapshot per CT update, post-update health grace

## 2026.09.30.3 (2026-09-30)

- community-script: `serviceActiveCommand` for Alpine/OpenRC.

## 2026.09.30.2 (2026-09-30)

- Pre-flight checks on every method that makes a change (community-script and
  vm).

Part of the squash merge `3d3baa2`. No tag.

## 2026.09.30.1 (2026-09-30)

- community-script: `osManaged` and `packageName`, so an app that the OS package
  manager installs reports the package candidate as `latestVersion` and the
  upstream release as `upstreamVersion`.
- Real infrastructure names removed from the published files; `sshModel` is
  required; structured logs in every method.

Part of the squash merge `3d3baa2`. No tag.

## 2026.09.18.1 (2026-09-18)

Published from a commit that is not in the shared history of this repository. No
tag.

## 2026.09.13.1 (2026-09-14)

The oldest release in this changelog. The monorepo restructure (`2987995`)
brought the extension into this repository.

## 2026.07.18.1 (2026-07-18)

Published from a commit that is not in the shared history of this repository. No
tag.

## 2026.06.30.1 (2026-06-30)

Published from a commit that is not in the shared history of this repository. No
tag.
