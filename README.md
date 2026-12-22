# swamp-extensions

Custom [swamp](https://github.com/swamp-club/swamp) extensions by
[@danmcclain](https://github.com/danmcclain).

This repository is a **monorepo**: each extension lives in its own subdirectory
that is itself a self-contained swamp repo (its own `.swamp.yaml`,
`manifest.yaml`, and `extensions/` tree). Each extension publishes, tests, and
loads independently.

## Extensions

| Name                  | Kind             | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                   |
| --------------------- | ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `@dmc/unifi-networks` | model + reports  | Query UniFi Network sites (VLANs, firewall zones/policies, clients, WiFi) via the official integration API, mapped together, with firewall-summary and zone-matrix reports. See [unifi-networks/README.md](unifi-networks/README.md).                                                                                                                                                                                                                                         |
| `@dmc/proxmox`        | models           | Proxmox VE VM/LXC lifecycle operations, cloud-image storage, and snapshot-guarded updates for community-scripts LXCs, extending the `@keeb/proxmox` family. See [proxmox/README.md](proxmox/README.md).                                                                                                                                                                                                                                                                       |
| `@dmc/fastmail`       | model + reports  | Fastmail email-organization pipeline over JMAP — scan senders (flagging bulk/newsletter mail), generate Sieve scripts sorting senders into folders, and plan/apply moves, with audit, coverage, and plan reports. See [fastmail/README.md](fastmail/README.md).                                                                                                                                                                                                               |
| `@dmc/patch`          | model + reports  | Agentless fleet patch management over `@swamp/ssh` — scan Proxmox VMs/CTs, bare metal and VPSs for pending updates, apply them snapshot-guarded and health-checked with automatic rollback, and keep an auditable history. App updaters, snapshotters and OS updaters are pluggable: bring your own model without upstreaming it. Built-in OS support: apt, dnf, apk and pacman. See [patch/README.md](patch/README.md).                                                      |
| `@dmc/forgejo`        | models + webhook | Forgejo site-administrator work over the API, dry run first: a limited service account with a generated password, its repository with Actions and collaborators, and an access token with exact non-admin scopes. New passwords and tokens are vaulted, never in data. Also pull requests and Actions runs, a CI busy guard for `@dmc/patch`, image digests from the container registry, and a webhook scheme for package events. See [forgejo/README.md](forgejo/README.md). |

## Layout

```
swamp-extensions/            # this repo (umbrella container)
  unifi-networks/            # one extension = one nested swamp repo
    .swamp.yaml
    manifest.yaml            # manifest, README, LICENSE at the extension root
    README.md
    CHANGELOG.md             # one entry per published release
    LICENSE.txt
    extensions/
      models/                # TypeScript model definitions
      reports/               # TypeScript report definitions
  proxmox/                   # another extension (models only, depends on @keeb/proxmox)
    .swamp.yaml
    manifest.yaml
    README.md  LICENSE.md  deno.json
    extensions/
      models/                # proxmox_storage.ts, proxmox_vm_extras.ts, proxmox_community_script.ts, lib/
  fastmail/                  # model + reports (JMAP email organization)
    .swamp.yaml
    manifest.yaml
    README.md  LICENSE.txt
    extensions/
      models/                # fastmail.ts
      reports/               # fastmail_audit.ts, fastmail_coverage.ts, fastmail_plan.ts
  patch/                     # model + reports (fleet patching; depends on @swamp/ssh, @dmc/proxmox, @keeb/proxmox)
    .swamp.yaml
    manifest.yaml
    README.md  LICENSE.md  deno.json
    extensions/
      models/                # patch_fleet.ts (+ testdata/fake_swamp.sh for its tests)
      reports/               # patch_status.ts, patch_history.ts, patch_prune_history.ts
  forgejo/                   # models + webhook (Forgejo admin, repos, CI guard, registry)
    .swamp.yaml
    manifest.yaml
    README.md  LICENSE.md  deno.json
    extensions/
      models/                # forgejo_admin.ts, forgejo_repo.ts, forgejo_ci_guard.ts, forgejo_registry.ts, lib/forgejo.ts
      webhooks/              # forgejo_package.ts
  <next-extension>/          # add more extensions the same way
```

## Adding a new extension

From the repo root, scaffold a nested swamp repo and drop in your source:

```bash
swamp repo init <extension-name> --tool none
# add source under <extension-name>/extensions/models/*.ts and/or extensions/reports/*.ts
# write <extension-name>/manifest.yaml, plus README.md and LICENSE.txt
```

`--tool none` skips AI-tool scaffolding so Claude tooling stays only at the top
level. Then add a row to the Extensions table above.

## Using these locally

Add the whole monorepo as an extension source from another swamp repo — the
trailing `/*` glob loads each extension subdirectory as its own repo-root
source:

```bash
swamp extension source add /path/to/swamp-extensions/*
```

## Publishing

Each extension carries its own `manifest.yaml` and `CHANGELOG.md`. A release
goes like this:

1. In the release PR, bump `version` in `manifest.yaml` and add an entry above
   the newest release in `CHANGELOG.md`: `## <version> (<publish date, UTC>)`,
   then the notes. The notes are what the registry shows, so the PR review
   covers them.
2. After the merge, publish the merged commit from the extension's directory.
   Run the dry run first; the adversarial-review report must match the content
   hash that it prints. The release notes come from the changelog entry:

   ```bash
   cd forgejo
   swamp extension push manifest.yaml --dry-run --json
   v=$(sed -n 's/^version: "\(.*\)"/\1/p' manifest.yaml)
   notes=$(awk -v v="$v" 'index($0, "## " v " ") == 1 {f = 1; next} /^## / && f {exit} f' CHANGELOG.md)
   swamp extension push manifest.yaml --json --visibility public --channel stable --release-notes "$notes"
   ```

3. Tag the published commit `<extension>/<version>` with a signed, annotated
   tag, and push the tag:

   ```bash
   git tag -s -m "@dmc/forgejo $v" "forgejo/$v"
   git push origin "forgejo/$v"
   ```

Tag only a version that is published. A merged version that is not published
stays under `## Unreleased` in its changelog.
