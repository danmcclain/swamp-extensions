# @dmc/fastmail

A Fastmail email-organization pipeline built on **JMAP** (RFC 8620/8621). It
scans your senders, classifies bulk/newsletter mail from the RFC 2369/8058
`List-*` headers, generates ready-to-paste **Sieve** scripts that file senders
into (nested) folders, and plans/applies message moves — with reports that audit
senders, measure rule coverage, and review an apply plan before you run it.

The model is self-contained (a small JMAP transport lives inside it) and depends
only on `zod`. It talks to Fastmail's JMAP session endpoint
(`https://api.fastmail.com/.well-known/jmap`) by default.

## Global arguments

| Arg          | Required | Description                                                                                              |
| ------------ | -------- | -------------------------------------------------------------------------------------------------------- |
| `apiToken`   | no\*     | Read-only Fastmail JMAP token (Bearer). Preferred for all read methods. Optional if `writeToken` is set. |
| `writeToken` | no\*     | Write-scoped token. Required by `email_move`; also used as the read token when `apiToken` is unset.      |
| `sessionUrl` | no       | JMAP session discovery URL. Defaults to Fastmail.                                                        |

\* At least one of `apiToken` / `writeToken` is required. Read methods use
`apiToken` when set and otherwise fall back to `writeToken` (a write token also
has read scope); `email_move` always requires `writeToken`.

Tokens are marked sensitive — supply them from a vault, e.g.
`${{ vault.get(local-secrets, FASTMAIL_TOKEN) }}`.

## Methods

| Method            | What it does                                                                                                                                                                                             |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `email_senders`   | Fan-out scan of **all** senders across one or more scopes, recording bulk-ness (List-Id / List-Unsubscribe) as a per-sender attribute rather than a filter.                                              |
| `sieve_generate`  | Config-driven fan-out that categorizes senders into (nested) folders and writes ready-to-paste Sieve scripts.                                                                                            |
| `sieve_snapshot`  | Stores a pasted copy of your full Fastmail script as data; its versions are the script's history — see [Reconciling with your Fastmail script](#reconciling-with-your-fastmail-script).                  |
| `sieve_reconcile` | Compares the latest snapshot with the build: our blocks, Fastmail UI rules against the config, code typed by hand, lost folder ids. Read-only.                                                           |
| `email_plan`      | Builds a message-id → destination plan (dry run) by **running the Sieve script** on each message — see [Planning with the real script](#planning-with-the-real-script).                                  |
| `email_analyze`   | Read-only: analyzes a mailbox against the **current** rules and reports what would still be left in the inbox — the rule-candidate list that drives tuning. Moves nothing.                               |
| `email_headers`   | Read-only diagnostic: dumps the raw headers of sample messages from a sender so you can find robust rule fields (e.g. `X-Business-Group` for receipts) instead of fuzzy subject matching. Moves nothing. |
| `email_move`      | Applies the plan, moving messages into their target folders. Requires `writeToken` and `execute: true`.                                                                                                  |

Bulk detection uses the RFC 2369 / 8058 `List-*` headers, fetched via JMAP's
`header:{name}` property syntax (RFC 8621 §4.1.1), so newsletters become one
fallback category rather than swallowing the whole mailbox.

## Pasting into Fastmail

Fastmail has no API to change Sieve code, so you paste the generated code on
Settings → Filters & Rules → Edit custom Sieve code. That page shows Fastmail's
own sections as fixed text, with three boxes that you can edit:

| Box | Where it is                                                                       | What `sieve_generate` puts there |
| --- | --------------------------------------------------------------------------------- | -------------------------------- |
| 1   | After the `require` line, above `### Sieve generated for save-on-SMTP identities` | The spam allowlist               |
| 2   | After `### Address rules`, above `### Calculate rule actions`                     | The rules                        |
| 3   | At the end, after the backwards-compatibility `if string :is "${stop}" "Y"` test  | Nothing                          |

The allowlist must be in box 1: it sets `spam` to `N` before Fastmail's spam
protection reads it. The rules go in box 2, after the blocked senders and the
spam protection.

`sieve_generate` writes the whole custom sieve to the `sieve` resource
`output.name` (default `custom`). It also writes one resource for each box,
`custom-box1` and `custom-box2`, which holds only the text for that box. Replace
the text between `### BEGIN @dmc/fastmail <block> {{{` and its `### }}}` with
the new block. A box resource with an empty `script` means that the block is not
in use: remove it from that box.

```bash
swamp data query 'behavior("my-fastmail") && name == "custom-box2"' \
  --select content.script | pbcopy
```

## Rule names, dialects and the rules list

**Rule names.** A rule can have a `name`, which must be unique across all setups
and on one line:

```yaml
- name: Example news
  match: list
  pattern: news.example.com
  category: Newsletters/Example
```

The name goes in front of the comment above the rule in the generated sieve
(`# Example news — Newsletters/Example -> …`). `email_plan` reads that comment,
so the plan report shows the name in `matchedBy`. A rule with no name keeps the
old label. A name on a scan-driven rule (`category` and `pattern`) labels the
category's sender rule.

**Dialect.** `sieve_generate` has a `dialect` argument, which is the build
target for every setup:

| Dialect    | Output                                                                                                                                             |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| `fastmail` | `jmapquery` tests, `:mailboxid` folders and the `${stop}` variable, in the Fastmail boxes (`custom`, `custom-box1`, `custom-box2`)                 |
| `simple`   | Standard RFC 5228 Sieve for any Sieve server: `header :contains` tests, `fileinto :create "A/B"`, `stop`. All simple setups go in `custom-simple`. |

When `dialect` is not set, each setup's own `dialect` is used, as before. Direct
rules (`action: rules`) build in both dialects. In standard Sieve, `from`, `to`,
`with`, `list` and `subject` read the same headers as the `jmapquery` fields
(`to` is To, Cc, Bcc and Delivered-To; `list` is List-Id), and `markSpam` files
into the `\Junk` special-use folder. A spam allowlist sets Fastmail's `spam`
variable, so it has no standard form: the simple dialect skips it and says so in
the method's summary.

**Rules list.** `sieve_generate` also writes a `rules` resource, named
`<output.name>-rules` (default `custom-rules`). It lists every rule that the
generated sieve runs, in the same order: direct rules, each file setup's
per-category sender rules, its exclude rule and its bulk rule, and the
allowlists. Each entry has the setup, the position and name of the rule, its
conditions in a neutral form, the same conditions as a JMAP `Email/query`
filter, its effect (`folder`, `spam`, `keep`, `other` or `notSpam`) and whether
it stops later rules. It does not depend on the dialect. A tool can use it to
check mail against every rule, without parsing a sieve or the config:

```bash
swamp data query 'behavior("my-fastmail") && name == "custom-rules"' \
  --select content.rules
```

## Planning with the real script

`email_plan` does not guess from the rules config. It runs a Sieve interpreter
(`extensions/models/lib/sieve.ts`) on the raw headers of each message, so the
plan shows what Fastmail will do:

- It reads the script that `sieve_generate` wrote (`sieveSource`, default
  `custom`).
- With `baseScript`, it puts the generated blocks into your **full** Fastmail
  script: it replaces each `### BEGIN @dmc/fastmail <block>` … `### END` block,
  or inserts a missing block at the end of its Fastmail box (see
  [Pasting into Fastmail](#pasting-into-fastmail)). Fastmail's own sections
  (blocked senders, spam protection, filing), the rules you made in the Fastmail
  UI, and your own Sieve code then run too. Export the script from Settings →
  Filters & Rules → Edit custom Sieve code and pass it as a file:

  ```bash
  swamp model method run my-fastmail email_plan \
    --input baseScript=@fastmail.sieve --literal-inputs
  ```

  The plan stores the script's SHA-256 and line count, not the script.
- Without `baseScript`, only the generated blocks run, and the plan report says
  so.

Each message's outcome becomes one plan entry: the first mailbox it is filed
into (other than the Inbox) is the destination. When the script also keeps it in
the Inbox (`fileinto :copy`, or an explicit `keep`), the entry is a label that
stays in the Inbox. Further `:copy` targets are listed in `alsoMailboxes`;
`email_move` files only the destination. Mail that is discarded, rejected or
redirected is counted under `notFiled` and is not moved.

The interpreter supports the extensions that Fastmail scripts use: `variables`,
`imap4flags`, `relational` with `i;ascii-numeric`, `editheader`, `mailbox`,
`mailboxid`, `special-use`, `copy`, `envelope`, `subaddress`, `regex`, and
`vnd.cyrus.jmapquery`. Some results cannot be known offline, and the plan counts
each such approximation for each message it affects:

- thread keywords (`someInThreadHaveKeyword`) and contacts (`fromAnyContact`)
  are taken as false;
- `duplicate` and `body` tests are false;
- `envelope` uses `Delivered-To` (to) and `Return-Path` (from);
- calendar invitations (`processcalendar`) are not processed.

A command or test it does not know is listed under `unsupported` in the plan and
the report, and the plan for those messages may be wrong.

## Tokens & trust

The two tokens map to two privilege levels. **Read** methods (`email_senders`,
`sieve_generate`, `email_plan`, `email_analyze`, `email_headers`, and the
`valid-api-token` check) resolve their token as **`apiToken` first, then
`writeToken`**; `email_move` always uses `writeToken` and never falls back to
`apiToken`. That gives three setups:

- **Read-only** — set `apiToken` only. Every read method works; `email_move`
  refuses to run (no write token). The model cannot move a message.
- **Single token** — set `writeToken` only. It drives everything, reads included
  (a write token also has read scope) — the least-config setup.
- **Separate permissions** — set both. Reads run on the least-privilege
  `apiToken`, and only `email_move` uses `writeToken`.

Because reads never require the write token, you don't have to trust the move
workflows to get value: with a read-only `apiToken` you get all the scanning,
Sieve generation, planning, and analysis, and mail can't move until you add a
write-scoped token. A missing write token fails loudly up front in `email_move`
rather than as an opaque JMAP 403 mid-batch.

## Reconciling with your Fastmail script

The rules config is the source of truth, but your Fastmail script also holds
Fastmail's own sections and the rules you made in Fastmail's UI. To compare
them, paste the full script (Settings → Filters & Rules → Edit custom Sieve
code) into a file, then:

```bash
swamp model method run my-fastmail sieve_snapshot \
  --input script=@fastmail.sieve --literal-inputs
swamp model method run my-fastmail sieve_reconcile
```

`sieve_snapshot` checks that the script parses and has Fastmail's sections, and
stores it as the `snapshot` resource `fastmail-script`. Each run is a new
version, so the versions are the history of the script; nothing goes into a
repository. `sieve_reconcile` reads the latest snapshot, the build (`custom` and
`custom-rules`) and the account's folders, and writes the `reconcile` resource
and the `@dmc/fastmail-reconcile` report:

| Part of the script                           | What the result says                                                                                                                              |
| -------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| Our blocks                                   | Same as the build, changed (rules added, removed, changed), not pasted, or no longer built                                                        |
| UI rules (in "Calculate rule actions")       | Conditions in the config's form (or `null` if the config cannot write them), effect, and whether a config rule has the same conditions and effect |
| Code typed by hand into a box                | Its box and lines: not managed                                                                                                                    |
| Folder ids (`:mailboxid`, `mailboxidexists`) | Ids the account no longer has                                                                                                                     |

A UI rule's effect comes from running its actions and then Fastmail's later
sections in the Sieve interpreter, so no Fastmail variable name is assumed. To
move a UI rule into the config, write it as a rule with its conditions and
folder, build, paste, and delete it in Fastmail; the next reconcile shows it as
in the config until you delete it.

## Reports

All five are `scope: method` and render automatically after the run that
produces their data:

- **`@dmc/fastmail-audit`** — reads the `senders` artifacts from a run and
  audits the sender inventory (bulk vs. personal, coverage gaps).
- **`@dmc/fastmail-coverage`** — reads the `sieve` artifacts from a
  `sieve_generate` run and reports rule coverage.
- **`@dmc/fastmail-plan`** — renders the message-id → destination plan grouped
  by folder so you can review it before `email_move`, with the script that ran
  and the interpreter's unsupported items and approximations.
- **`@dmc/fastmail-reconcile`** — renders a `sieve_reconcile` run: boxes to
  paste again, UI rules not in the config, code typed by hand, and lost folder
  ids.
- **`@dmc/fastmail-analyze`** — reads the `analysis` artifact from an
  `email_analyze` run and splits what's left in the inbox into rule candidates
  vs. kept-by-design (exclude list / finance-protect / flag-only).

## Example

```yaml
# model instance globalArguments — a read-only token alone unlocks everything
# below except email_move.
apiToken: ${{ vault.get(local-secrets, FASTMAIL_TOKEN) }}
# Optional: add a write-scoped token ONLY when you want email_move to relocate mail.
writeToken: ${{ vault.get(local-secrets, FASTMAIL_WRITE_TOKEN) }}
```

```bash
# All read-only — need only apiToken:
swamp model method run my-fastmail email_senders    # scan senders
swamp model method run my-fastmail sieve_generate   # build Sieve + coverage report
swamp model method run my-fastmail email_analyze    # what's still left in the inbox
swamp model method run my-fastmail email_plan       # preview moves + plan report

# Write path — needs writeToken:
swamp model method run my-fastmail email_move       # apply (needs writeToken)
```
