# Changelog: @dmc/forgejo

Each release that is published to the swamp registry, newest first. The date is
the publish date (UTC). The tag `forgejo/<version>` marks the published commit.

The entries up to 2026-12-07 were filled in later, from the registry release
notes and the git history. Their tags are on the last commit with that version
before the publish time, so such a tag can differ a little from the published
archive. A release with no tag has no matching commit in this repository (it was
published before the monorepo, or from a squashed branch).

## 2026.12.30.1 (2026-12-30)

Three fixes:

- `waitRun` (repo type): the failed-job log lines did not always hide the token.
  The token was removed after each line was cut to 300 characters, so a token
  that the cut split could stay in part in the stored data. Now the token is
  removed before the cut.
- Admin type: the methods and the `token-is-admin` check now also block when the
  token's user is not active or has `prohibit_login` set. Before, only a user
  that is not a site administrator was blocked.
- `ensureUserKey` (admin type): the error for a key type that is not accepted no
  longer repeats the type from the input. It only lists the accepted types.

Clean-up of the code comments. Comments that only said again what the code says
are removed. Where a comment made up for an unclear name, the name is clearer
now and the comment is gone. Comments that did not match the code are correct
now. Two new tests keep two rules: the token scopes of `ensureUserToken` hold no
admin scope, `all` or `public-only`, and the password alphabet has 64 different
characters.

The `waitRun` description and the README now say that `waitRun` also reads again
after HTTP 429. The code did that before.

No method, argument, resource or global argument changes. Only the three fixes
above change the behavior.

## 2026.12.22.2 (2026-12-29)

New webhook scheme @dmc/forgejo-package for `swamp serve`: it checks the
signature of a Forgejo package webhook (HMAC-SHA256 of the raw body) and starts
a run only when the configured owner publishes a configured package under a
configured version (container tag). Every other verified delivery is answered
`ignored` and starts no run.

New type @dmc/forgejo/registry: `resolveImage` reads which digest a tag of a
public container image names now, and the build tag (and commit) with the same
digest. It fails when no build tag has the digest. Read-only, no token.

The other types do not change.

## 2026.12.22.1 (2026-12-22)

ci-guard `drain` and `resume` work on a live swamp: the extension declares
`@swamp/ssh` as a dependency. Without it swamp refused the call to `drainModel`,
so every drain failed, and @dmc/patch recorded the update as `busy` and changed
nothing. The `drainModel` must be an `@swamp/ssh` definition. The other types do
not change.

## 2026.12.20.1 (2026-12-21)

New type @dmc/forgejo/ci-guard, a busy guard for @dmc/patch: `busy` is busy
while Forgejo Actions jobs on any one of the pool's labels run, and after a
drain while a pool runner could still take a job (read-only, a read:user token
of the account that owns the runners). `drain` and `resume` run `exec` on an ssh
behavior you name and check its `result: drained` / `result: not-drained` line.
The other types do not change.

## 2026.12.11.1 (2026-12-12)

ensureBranchProtection makes no rule on a repository that does not have the
branch yet, such as a new, empty repository. Such a rule refused the first push
of the branch, also for the owner, and with no base branch there could be no
pull request. The repository is listed in `skipped` (reason `no <rule> branch`);
run the method again after the push. An existing rule is managed as before. The
README no longer says that repository admins bypass a rule on push: they bypass
it only when they merge a pull request.

## 2026.12.06.1 (2026-12-07)

New type @dmc/forgejo/repo for a normal account's token (it refuses a site
administrator's token and has no merge method): openPullRequest (idempotent for
an open pull request with the same head and base; dry run by default),
pullRequestStatus (state, merge result and each status check, read once),
dispatchWorkflow (workflow_dispatch with inputs; records the run id; dry run by
default) and waitRun (waits for a run by id, or by commit and event, with a
timeout; records jobs and failed job log tails; fails unless the run succeeds).
@dmc/forgejo/admin does not change.

## 2026.11.28.4 (2026-11-29)

ensureBranchProtection: requiredApprovals, approvalsAllowlist and per-repository
required statusChecks. Contexts that would break Forgejo's glob match are
refused.

## 2026.11.28.3 (2026-11-28)

New method ensureMergeStyles: the allowed merge styles (others turned off), the
default style, rebase update and delete-branch-after-merge on many repositories
(a list or "all", with exclude). Fast-forward only keeps commit signatures.
Includes 2026.11.28.2 (not published separately): ensureBranchProtection with
push and merge allowlists, and the breaking ensureCollaborator fan-out (repos in
place of repo).

## 2026.11.28.1 (2026-11-28)

Additive. New methods: ensureCollaborator (add a non-admin user to an existing
repository, also one an admin owns, with a permission; equal permission is
unchanged) and ensureUserKey (add one ed25519 or ECDSA public key to a non-admin
account; refuses private keys, RSA and multi-line text; data keeps no key).
Forgejo verifies SSH commit signatures only for a key its own user verified in
the web UI.

## 2026.11.27.1 (2026-11-28)

First release. @dmc/forgejo/admin: ensureUser (limited local account with a
generated password, vaulted), ensureRepo (repository as admin, Actions on,
collaborators), ensureUserToken (exact non-admin scopes, checked with GET /user,
vaulted). Dry run by default; blockers fail the run; never manages a site
administrator.
