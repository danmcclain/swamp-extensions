# @dmc/forgejo

Forgejo work for [swamp](https://github.com/swamp-club/swamp), over the Forgejo
API, in four types and a webhook scheme:

- `@dmc/forgejo/admin`: site-administrator work (accounts, repositories, tokens,
  keys, branch protection, merge styles);
- `@dmc/forgejo/repo`: the work of a normal account on a repository: open a pull
  request, read its state and checks, start a Forgejo Actions workflow and wait
  until a run ends. See [`@dmc/forgejo/repo`](#dmcforgejorepo);
- `@dmc/forgejo/ci-guard`: a busy guard for `@dmc/patch` that holds updates and
  reboots while CI jobs run, and drains a runner pool. See
  [`@dmc/forgejo/ci-guard`](#dmcforgejoci-guard);
- `@dmc/forgejo/registry`: which digest a container tag names now, and which
  build that is. See [`@dmc/forgejo/registry`](#dmcforgejoregistry);
- `@dmc/forgejo-package`: a `swamp serve` webhook scheme for Forgejo package
  webhooks. See [`@dmc/forgejo-package`](#dmcforgejo-package-webhook-scheme).

The type `@dmc/forgejo/admin` makes a limited service account, gives it a
repository, and makes an access token for it. It was written for accounts that
own CI runners. For example, a test runner pool registers its runners with the
token of a separate account, so it never holds the token of the main account.

## Methods of `@dmc/forgejo/admin`

| Method                   | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| ------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ensureUser`             | Makes a local account with a generated password, or sets the limits of an existing account: `restricted`, `visibility`, `maxRepoCreation` and `allowCreateOrganization`. Never changes the password, email or admin flag of an existing account.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| `ensureRepo`             | Makes a repository for a user (as admin, with a README on `main`), sets it private or not, turns the Actions unit on or off, and adds collaborators with a permission. Never deletes a repository and never removes a collaborator.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `ensureUserToken`        | Makes an access token for an account, with exact scopes and no admin scope. It checks the new token with `GET /user`: the token must belong to that account, and the account must not be an admin. If a check fails, or the vault cannot store the token, the method deletes the token. Never changes or deletes an existing token.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| `ensureCollaborator`     | Adds a user as a collaborator with a permission to many repositories of one owner (`repos`: a list, or `all` with `exclude`), or changes its permission. The repositories may belong to a site administrator; the collaborator must not be one. Reads every repository first and changes none while any blocker exists. Never removes a collaborator.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| `ensureUserKey`          | Adds one SSH public key (ed25519 or ECDSA) to an account, for git over SSH and SSH commit signing. Refuses a private key, RSA and multi-line text. A key the account already has is reported unchanged. Data keeps the fingerprint and the `verified` flag, never the key. Never removes a key.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `ensureBranchProtection` | Makes or changes the protection rule of one branch on many repositories of one owner (`repos`: a list, or `all` with `exclude`): direct push `denied` (pull requests only), limited to a push allowlist, or `allowed`; a merge allowlist (an empty list lets any writer merge); and, when given, dismiss stale approvals, `requiredApprovals`, `approvalsAllowlist` (only these users' approvals count; an empty list lets any writer's approval count) and `statusChecks` (required status checks per named repository; an empty list turns them off). Keeps every setting that is not given, and the status checks of repositories that `statusChecks` does not name. Each push or merge allowlist user must be the owner or have write access, and each approvals allowlist user read access, because Forgejo silently drops other users; each rule is read back and must match. Never deletes a rule. |
| `ensureMergeStyles`      | Sets the merge styles of many repositories of one owner (`repos`: a list, or `all` with `exclude`): the allowed styles (every other style is turned off), the default style, and, when given, rebase update and delete-branch-after-merge. Repositories with pull requests off are skipped. Each repository is read back and must match.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

All `@dmc/forgejo/admin` methods:

- are a dry run by default (`dryRun: true`). A dry run reads and plans, and
  writes nothing.
- read first. If there is a blocker, they change nothing in Forgejo, record the
  blocker, and fail (also in a dry run), so a workflow stops there.
- refuse to manage a site administrator, an account with `prohibit_login`
  (Forgejo also refuses API tokens for such an account) and an inactive account.
- need a token whose user is an active site administrator that can log in (the
  `token-is-admin` check).

## Secrets

A new account's password (40 random characters) and a new token are **sensitive
outputs**. swamp stores them in the vault and keeps only a vault reference in
data. Nothing prints them. To read one, use a CEL expression:

```yaml
${{ data.latest("forgejo-admin", "ci-bot--runner-registration-token").attributes.token }}
```

Forgejo shows a token only once. When a token with the same name and the same
scopes already exists, `ensureUserToken` reports it `unchanged` and does not
issue a secret. To get a new one, delete the old token in Forgejo first.

The client sends the token only in the `Authorization` header, does not follow
redirects, accepts only `https` base URLs, and removes the token and the new
password from every error message.

## Data

| Resource       | Data name                              | Content                                                                                                                                                                                     |
| -------------- | -------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `user`         | `{username}-user`                      | Plan, actions, blockers and check of `ensureUser`                                                                                                                                           |
| `password`     | `{username}-password`                  | The generated password (sensitive), only when `ensureUser` made the account                                                                                                                 |
| `repo`         | `{owner}--{repo}-repo`                 | Plan, actions, blockers and check of `ensureRepo`                                                                                                                                           |
| `tokenAccess`  | `{username}--{tokenName}-token-access` | Plan, token ID, scopes and check of `ensureUserToken`                                                                                                                                       |
| `token`        | `{username}--{tokenName}-token`        | The token (sensitive), only when `ensureUserToken` made it                                                                                                                                  |
| `collaborator` | `{owner}--{collaborator}-collaborator` | One row per repository (permission before, state), skipped repositories and blockers of `ensureCollaborator`                                                                                |
| `key`          | `{username}--{title}-key`              | Plan, key type, key ID, fingerprint and `verified` of `ensureUserKey`                                                                                                                       |
| `protection`   | `{owner}--{rule}-protection`           | One row per repository (created, changed settings, whether the run set the status checks, the enforced status checks, state), skipped repositories and blockers of `ensureBranchProtection` |
| `mergeStyles`  | `{owner}-merge-styles`                 | One row per repository (changed settings, state), skipped repositories and blockers of `ensureMergeStyles`                                                                                  |

Usernames, repository names and token names must be lowercase letters and digits
in groups joined by single hyphens. So `--` in a data name separates the owner
from the repository or token in one way only.

## Setup

The admin token needs `write:admin`, `write:repository` and `read:user`. Make a
short-lived token, store it in a vault, and delete it after use.

```bash
swamp model create @dmc/forgejo/admin forgejo-admin \
  --global-arg apiUrl=https://forgejo.example.com \
  --global-arg token='${{ vault.get(infra, "Forgejo admin/credential") }}'

# Dry run first: each method writes nothing until dryRun is false.
swamp model method run forgejo-admin ensureUser \
  --input username=ci-bot \
  --input email=ci-bot@example.com
```

A workflow usually runs the three methods in order: `ensureUser`, then
`ensureRepo` (with the main account as a collaborator), then `ensureUserToken`
with `scopes: ["write:user"]` (the scope that lets the account manage its own
user-level Actions runners).

## Fan-out over repositories

`ensureCollaborator` and `ensureBranchProtection` take `repos`: a list of
repository names, or `all` for every repository the owner owns. With `all`,
archived repositories and mirrors are skipped and listed in the record, and a
name the extension cannot use in data names (uppercase, dots, underscores)
blocks the run until it is added to `exclude`, so no repository is left out
silently. Each run reads every repository first, changes none while any blocker
exists, and writes one record. Forgejo has no protection rule above the
repository (no user, organization or server rules), so a fan-out run is how one
policy covers many repositories; run it again after you make a repository (for
`ensureBranchProtection`, after its first push: see below).

## Branch protection

Forgejo's API calls the allowlists `push_whitelist_*` and `merge_whitelist_*`;
`ensureBranchProtection` uses the words push allowlist and merge allowlist.
Repository admins (and site administrators) can still merge a pull request that
the rule would block, because the method does not set `apply_to_admins`. A
direct push that the rule denies is refused for everyone, the owner too.

So a rule must not come before its branch: on an empty repository it would
refuse the first push of `main`, and with no base branch there can be no pull
request. `ensureBranchProtection` makes no rule on a repository that does not
have the branch yet; it lists the repository in `skipped` (reason
`no <rule> branch`). Push the branch, then run the method again. A rule that is
already there is managed as usual, with or without the branch.

A typical rule for a repository where a service account may only open pull
requests:

```yaml
directPush: denied # every change comes through a merged pull request
mergeAllowlist: [dmc] # only dmc may merge
dismissStaleApprovals: true
```

### Merge when approved

Forgejo's "Merge when checks succeed" schedules a merge as the user who clicks
it; only a merge allowlist user can schedule one. Forgejo checks the pull
request again on each status update and on each approval, and merges when the
rule passes for that user: the required status checks are green and the required
approvals are there. With no required status checks and no required approvals,
it merges on the first event, so set both:

```yaml
requiredApprovals: 1
approvalsAllowlist: [dmc] # else the approval of any writer counts
statusChecks: # per repository; repositories not named keep theirs
  app:
    - "ci / test (pull_request)"
```

A required status check must run on every pull request: a check that never runs
stays pending, and the pull request cannot merge (an admin can still merge
without it). Forgejo does not let the author approve their own pull request, so
a pull request of the only allowlist user needs that admin merge.

## Merge styles and signatures

Only a fast-forward merge keeps the commits of a pull request as they are.
Rebase, rebase-merge and squash make new commits on the server, and a merge
commit is made by the server too, so the signatures of the author are lost. To
keep them:

```yaml
repos: all
styles: [fast-forward-only]
defaultStyle: fast-forward-only
allowRebaseUpdate: false
```

The "Update branch" button of a pull request can still update by merge (Forgejo
has no setting to turn that off), which adds an unsigned merge commit to the
branch. Rebase and sign the branch locally instead. Branch protection with
`require_signed_commits` would refuse such a commit, but it also needs every
author's signing key in Forgejo.

## SSH commit signing

Forgejo shows an SSH-signed commit as verified only when all of these hold
(`models/asymkey/ssh_key_object_verification.go`):

- the key belongs to the committer's account and is **verified**;
- the commit's committer email is an activated email of that account.

Only the account's own user can verify a key, in the web UI (Settings, SSH / GPG
keys, Verify: sign the shown token with the key). There is no API for it
(`routers/web/user/setting/keys.go`), so `ensureUserKey` reports `verified` but
cannot set it.

## `@dmc/forgejo/repo`

Repository work of a normal account. It refuses a site administrator's token
(each method and the `token-is-not-admin` check read `GET /user`), and it has
**no merge method**, so a swamp run of this type cannot merge a pull request.

| Method              | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| ------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `openPullRequest`   | Opens a pull request from `head` to `base` (default `main`) in the same repository. An open pull request from the same head to the same base is reported `unchanged` and is not opened again (its title and body are not changed). Dry run by default. Blocks on a missing repository or branch, an archived repository, pull requests turned off, or head equal to base.                                                                                       |
| `pullRequestStatus` | Reads one pull request once: open or closed, draft, merged (when, by whom, merge commit), mergeable, head and base, and the combined commit status of the head with each status context (`checksState` is `none` when the head has no status). Changes nothing and never polls.                                                                                                                                                                                 |
| `dispatchWorkflow`  | Starts a workflow that has a `workflow_dispatch` trigger, on a branch (default `main`), with string `inputs`, and records the run id, run number and jobs that Forgejo gives back (`return_run_info`). Each live run starts a new run. Dry run by default. Blocks on a missing repository, branch or workflow file (`.forgejo/workflows` or `.gitea/workflows`), an archived repository, or Actions turned off. Inputs are stored in data: never pass a secret. |
| `waitRun`           | Waits until a run ends, reading it every `pollSeconds` (default 15) up to `timeoutSeconds` (default 3600, at most 21600), then records its state, its jobs, and the last `logTailLines` (default 50) log lines of each failed or cancelled job. Changes nothing in Forgejo.                                                                                                                                                                                     |

`waitRun` names the run in one of two ways, and `workflow` is always required:

- `runId`, from the `dispatch` data of `dispatchWorkflow`. The run must belong
  to `workflow`, else the method fails.
- `headSha` and `event` (`push`, `pull_request` or `schedule`): the newest run
  of `workflow` for that commit and event. The run may appear after the method
  starts (a push run starts a few seconds after the push), so "no run yet" is
  read again until the timeout. Forgejo shows an empty event for a
  `workflow_dispatch` run, so find those by `runId`.

It fails when the run does not end in time (always), and, with `requireSuccess`
(default `true`), when it ends with any state but `success` (`failure`,
`cancelled`, `skipped`). A network error, HTTP 429 or HTTP 5xx is read again;
any other error fails at once. With `requireSuccess: false` a failed run is
recorded and the method passes, so a later step can branch on `outcome`.

swamp holds the model lock for the whole method run, so a wait of 30 minutes
blocks every other method of the same definition. Give the waits their own
definition (for example `forgejo-wait`) and run the other methods on another.

```bash
swamp model create @dmc/forgejo/repo forgejo-wait \
  --global-arg apiUrl=https://forgejo.example.com \
  --global-arg token='${{ vault.get(forgejo, "Forgejo bot token/credential") }}'
```

A workflow that starts the runner self-test and goes on only when it passes:

```yaml
- name: start-selftest
  task:
    type: behavior
    behavior: forgejo-repo
    methodName: dispatchWorkflow
    inputs:
      owner: acme
      repo: infra
      workflow: runner-selftest.yml
      dryRun: false
- name: wait-selftest
  dependsOn: [{ step: start-selftest, condition: { type: succeeded } }]
  task:
    type: behavior
    behavior: forgejo-wait
    methodName: waitRun
    inputs:
      owner: acme
      repo: infra
      workflow: runner-selftest.yml
      runId: ${{ data.latest("forgejo-repo", "acme--infra--dispatch--runner-selftest-yml").attributes.runId }}
      timeoutSeconds: 1800
```

### Data of `@dmc/forgejo/repo`

| Resource            | Data name                                 | Content                                                                                       |
| ------------------- | ----------------------------------------- | --------------------------------------------------------------------------------------------- |
| `pullRequest`       | `{owner}--{repo}--pr--{head}-{hash}`      | Plan, blockers, number, URL and head commit of `openPullRequest`                              |
| `pullRequestStatus` | `{owner}--{repo}--pr-{number}`            | State, merge result, mergeable, head commit and each status check of `pullRequestStatus`      |
| `dispatch`          | `{owner}--{repo}--dispatch--{stem}-{ext}` | Plan, blockers, inputs, run id, run number, jobs and URL of `dispatchWorkflow`                |
| `run`               | `{owner}--{repo}--run--{stem}-{ext}`      | `outcome` (`success`, `failed`, `timeout`), state, jobs and failed job log tails of `waitRun` |

`{head}` is the branch in lowercase with each run of other characters as `-`,
and `{hash}` the first 8 hex characters of SHA-256 of the exact branch name, so
two branches never share a name. `{stem}-{ext}` is the workflow file name with
its dot as `-` (`runner-selftest.yml` gives `runner-selftest-yml`); workflow
file names must be lowercase letters and digits in groups joined by single
hyphens, then `.yml` or `.yaml`.

### Token of `@dmc/forgejo/repo`

`write:repository` and `read:user` for every method (`read:repository` is enough
for `pullRequestStatus` and `waitRun`). `ensureUserToken` of
`@dmc/forgejo/admin` can make it for a normal account with exactly these scopes
and store it in the vault.

## `@dmc/forgejo/ci-guard`

A busy guard for
[`@dmc/patch`](https://github.com/danmcclain/swamp-extensions/tree/main/patch)
(its README, "Busy guards"). It says busy while Forgejo Actions jobs run on a
runner pool, so an update or a reboot of a machine that CI needs (the Forgejo
server, the hypervisor of the runners) waits for them. With `drain` it stops the
pool from starting jobs; new jobs wait in Forgejo's queue and run after
`resume`.

| Method   | What it does                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `busy`   | Reads the token owner's waiting and running jobs (`GET /user/actions/runners/jobs`) and keeps those that run on any one of the pool's `labels` (default `bootc`, `bootc-root`). Busy while one runs. With `drained: true` (set by `@dmc/patch` after a drain) it also reads the owner's runners (`GET /user/actions/runners`) and is busy while a pool runner (`runnerPrefix` + digits, default `runner-`) is idle or offline, because it could still take a job. Read-only. |
| `drain`  | Runs `exec` with the command `drain` on `drainModel` (an `@swamp/ssh` definition) on `drainHost`, both from the definition's global arguments (the call takes `host` only, as `@dmc/patch` makes it). Fails unless the output ends with `result: drained`. Does not use the Forgejo token.                                                                                                                                                                                   |
| `resume` | The same with `resume`; fails unless the output ends with `result: not-drained`. Safe when the pool is not drained.                                                                                                                                                                                                                                                                                                                                                          |

`host` is the machine `@dmc/patch` is about to change. It names the data
(`ci-busy-{host}`, `ci-drain-{host}`, `ci-resume-{host}`); the answer is the
same for every host. Every failure throws, and `@dmc/patch` counts a failed
guard as busy.

The label filter is the type's, not Forgejo's: Forgejo's `labels=` query keeps
only the jobs that have every label given, so a pool whose jobs use one label
each would show no job.

The checks (`valid-connection`, `token-accepted`) run before `busy` and `drain`,
not before `resume`. A token that Forgejo refuses stops a drain before it
starts, and does not keep a drained pool from resuming.

`drainModel` must be an `@swamp/ssh` definition: swamp lets the guard call only
the types of the extensions it depends on, and `@swamp/ssh` is the one. The
command behind it is yours: it must stop and start the pool and print
`result: drained` or `result: not-drained` last. A forced command in
`authorized_keys` that accepts only `drain`, `resume` and `status` keeps that
login from doing anything else.

```yaml
# The guard's definition
type: "@dmc/forgejo/ci-guard"
name: ci-guard
globalArguments:
  apiUrl: https://forgejo.example.com
  token: ${{ vault.get(ci, "forgejo-ci-guard-token") }}
  drainModel: pool-drain # an @swamp/ssh definition
  drainHost: pool-host # its host that runs the drain command
  drainTimeoutSec: 60 # default
```

```yaml
# The fleet's machine entries
busyGuards:
  - model: ci-guard
    drain: true
    waitSec: 1800
```

### Token of `@dmc/forgejo/ci-guard`

`read:user` only, of the account that owns the pool's user-level runners (the
`/user/actions/...` endpoints list the token owner's runners and jobs). The type
makes GET calls only, so it accepts a site administrator's token; give it no
other scope. `ensureUserToken` cannot make it when that account is a site
administrator: make it in Forgejo (Settings, Applications) and store it in the
vault that the guard's runs read.

## `@dmc/forgejo/registry`

`resolveImage` reads a public container image in Forgejo's registry with the
registry's anonymous token (there is no token to configure) and records:

| Field                | What it is                                                 |
| -------------------- | ---------------------------------------------------------- |
| `image`, `tag`       | The arguments                                              |
| `digest`             | The digest the tag names now, checked against the manifest |
| `reference`          | `host/image@digest`, to pull exactly this image            |
| `buildTag`, `commit` | The newest build tag with the same digest, and its commit  |
| `resolvedAt`         | When it was read                                           |

The data name is `{owner}--{name}--{tag}`, with each `/` of the image as `--`:
`acme--my-repo--my-image--testing`.

A build tag is a tag that CI gives to each build and never moves. The default
`buildTagPattern` is `build-<UTC time>-<commit>`, for example
`build-20260109t030405z-0123456789ab`. When no build tag has the digest,
somebody moved the tag to something that CI did not build, and the method fails.
With `requireBuildTag: false` it records `null`. The build tags are compared
newest first, at most 200. The check is as strong as the write access to the
registry: an account that can push a tag can also push a build tag.

A call that gets no answer, HTTP 429 or a server error is made again up to three
times, after 1, 4 and 10 seconds. Every other failure ends the method at once.

```yaml
type: "@dmc/forgejo/registry"
name: forgejo-registry
globalArguments:
  apiUrl: https://forgejo.example.com
```

```bash
swamp model method run forgejo-registry resolveImage \
  --input image=acme/my-repo/my-image --input tag=testing
```

## `@dmc/forgejo-package` (webhook scheme)

A scheme for a `swamp serve` webhook route: a push of a container tag to Forgejo
starts a workflow.

```yaml
# webhook-routes/forgejo-package.yaml
route: /hooks/forgejo-package
workflow: deploy-image
secret: "@vault=ci:forgejo-package-webhook"
scheme: "@dmc/forgejo-package"
config:
  owner: acme
  packages: [my-repo/my-image] # without the owner
  versions: [testing] # container tags must be lower case
  type: container # default
```

A delivery must pass each step:

1. It has the headers `X-Forgejo-Signature`, `X-Forgejo-Event-Type` and
   `X-Forgejo-Delivery`, and the signature is the HMAC-SHA256 of the raw body
   with the route's secret. Otherwise the answer is 401. An empty secret never
   passes.
2. It is a `package` event with the action `created`, and the type, owner, name
   and version are the configured ones (exact matches; only the case of the
   owner does not matter). Otherwise the answer is `200 {"status":"ignored"}`
   with the reason, and no run starts. Forgejo shows such a delivery as
   delivered.

The workflow gets a small `webhook.body`, not Forgejo's payload: `event`,
`action`, `type`, `owner` (in lower case, as in an image reference), `name`,
`version` and `deliveryId`. Use `deliveryId` for tracing only: it comes from a
header that the signature does not cover, so it cannot show that a delivery is
new.

```yaml
# In the workflow
trigger:
  inputs:
    image: '${{ webhook.body.owner + "/" + webhook.body.name }}'
    tag: "${{ webhook.body.version }}"
```

Two things the scheme cannot do, so the workflow must:

- **The payload has no digest.** Read it with `resolveImage`, also because the
  tag can move again before the run starts.
- **A signature has no time.** A recorded delivery can be sent again, also with
  another `deliveryId`, and Forgejo also sends an event for each push of the
  same tag. Stop when the digest is already deployed.

In Forgejo, make the webhook on the user or organization that owns the package
(Settings, Webhooks, Forgejo): content type `application/json`, the same secret,
and only the package events. Make the secret yourself, for example 64 random
characters. A Forgejo server that reaches swamp at a private address (a tailnet
address is private too) needs that host in `ALLOWED_HOST_LIST` of the
`[webhook]` section.

## Facts from the Forgejo source

From Forgejo v16.0.6 (tag `v16.0.6`, commit 1aa1394):

- `POST /admin/users` needs a password for a local account. `prohibit_login`
  also refuses API tokens (`routers/api/shared/middleware.go`), so an account
  that only uses tokens still needs a password.
- A restricted user can still own repositories (`CanCreateRepo` does not check
  `IsRestricted`). Restricted only hides other users' public repositories and
  organizations.
- `api.User` does not show `max_repo_creation` or `allow_create_organization`,
  so `ensureUser` sets the limits on each live run (the call is idempotent).
- `PATCH /admin/users/{username}` needs `source_id` and `login_name` together;
  `ensureUser` sends source 0 (local) and the username.

From the `forgejo` branch, read in December 2026:

- `X-Forgejo-Signature` is the HMAC-SHA256 of the body in lowercase hex with no
  prefix (`services/webhook/shared/payloader.go`).
- `X-Forgejo-Event` is empty for a package event, because `Event()` has no case
  for it; `X-Forgejo-Event-Type` is `package` (`modules/webhook/type.go`).
- A push to the container registry sends one event for each manifest and tag, so
  a build that pushes two tags sends two events
  (`services/packages/container/manifest.go`).

## Development

```bash
~/.swamp/deno/deno check extensions/models/forgejo_admin.ts extensions/models/forgejo_repo.ts extensions/models/forgejo_ci_guard.ts extensions/models/forgejo_registry.ts extensions/webhooks/forgejo_package.ts
~/.swamp/deno/deno test -A
```

## License

MIT. See [LICENSE.md](LICENSE.md).
