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

Merging a pull request that raises the `version` in an extension's
`manifest.yaml` publishes that version and tags the commit
`<extension>/<version>`. **The merge is the approval**: a published version
number cannot be used again, so do live tests before it.

### In the pull request

1. Raise `version` in `manifest.yaml`. Every change to `extensions/`,
   `manifest.yaml` or `deno.json` needs a new version, so main always holds what
   is published. Tests, the README and the changelog alone need none.
2. Add the first entry in `CHANGELOG.md`: `## <version> (YYYY-MM-DD)`, then the
   notes. They become the release notes in the registry.
3. Commit, then review the commit and push the result. Run it on the laptop, in
   the root of this repository:

   ```bash
   swamp workflow run review-release --input extension=forgejo
   git push origin reviews
   ```

The workflow uses your own `swamp` and `claude` logins, and has three steps:

- `prepare` checks the release rules and does swamp's dry run.
- `review` does the comment review, then the release review. Each one is a
  separate `claude` process with read access only. If the release review fails,
  `swamp workflow resume review-release --run <id>` keeps the comment review of
  that run and does only the release review again.
  - The comment review gives each comment that the change adds or changes a
    verdict: `remove` (it repeats the code or is out of date), `fix-code` (it
    explains code that should change instead), `encode` (a rule that a type,
    test or check can enforce) or `keep` (a fact, a decision or a header that
    the code cannot show). It only reports, and never stops a release; its
    prompt is `scripts/release/comment-prompt.md`.
  - The release review looks at the change since the last published version
    against swamp's review topics. It does not see the comment findings.
- `record` adds the result, with the comment findings, to the local branch
  `reviews`. A critical or high finding fails here; a medium one and the comment
  findings only show in the pull request.

**A stopped review stays stopped until the code changes.** The workflow refuses
to review the same code again, because a second reviewer can miss what the first
one found. After a change, the next reviewer gets the open findings and checks
each one. When a finding is right but does not matter for this release, dmc can
accept it with a reason, which shows in the pull request with the findings:

```bash
swamp model @dmc/release-review method run accept release-review-forgejo --input extension=forgejo --input reason="..."
```

An agent never runs `accept` without dmc's own words for the reason. Push
`reviews` after a stop too: then the pull request shows why it waits.

The reviewer's `claude` login comes from the 1Password vault `infra` (item
`Claude token`, made with `claude setup-token`). The workflow reads it once, in
the `review` step, and only the two `claude` processes of that step get it, as
`CLAUDE_CODE_OAUTH_TOKEN`. So the review works from any shell, an agent's too:
1Password asks you to approve it once a run. The vault needs `@swamp/1password`,
which this repository's lockfile pulls in; run `swamp extension install` once in
a new checkout. When the token expires, make a new one with `claude setup-token`
and replace it in the item.

swamp keeps the last 50 reviews of an extension, passed or not, with their
findings, time and cost. Without more setup, that data stays in the checkout
where the review ran. To share it between checkouts and machines, keep it in an
S3 bucket: set `SWAMP_DATASTORE` in a `mise.local.toml` in the root of the
checkout, which git does not track (add it to `.git/info/exclude`):

```toml
[env]
SWAMP_DATASTORE = '@swamp/s3-datastore:{"bucket":"<bucket>","prefix":"swamp-extensions","region":"us-east-1"}'
```

Run `mise trust` once in each checkout that has the file. A worktree outside the
root needs its own copy. The lockfile pins `@swamp/s3-datastore`, so
`swamp extension install` gets it. One machine writes at a time. Nothing in this
repository names the bucket, and the extension folders have their own
`.swamp.yaml`, with no datastore, so what you publish never names it either.

```bash
swamp data query 'modelName == "release-review-forgejo" && name == "review"' --select content
```

The branch `reviews` never merges into main and is not mirrored to GitHub. A
record belongs to a hash of the extension's folder: a rebase keeps it, a change
to any file but the changelog needs a new review.

`release-check` then checks the version, the changelog, the tag, the registry
and the review, and writes one comment with the review and the release notes. If
you pushed the review after the pull request, start the job again.

### After the merge

`publish` runs the tests, then swamp's dry run. It publishes only when the
package hash is the reviewed one and there is no warning that the review did not
have. If it fails, start it again, or start it by hand with the extension's
folder name: it does only what is missing.

It needs two repository secrets, `SWAMP_API_KEY` and `SWAMP_SIGNIN_TOKEN`, from
a collective token with the scope `extensions:push` only.

Forgejo gives secrets to a job on any branch of this repository, so look closely
at a pull request that changes `.forgejo/` or `scripts/release/`. The review
workflow (`workflows/`, `extensions/`) runs on your laptop with your logins:
read a change to it before you run it.
