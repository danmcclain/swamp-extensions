# Changelog: @dmc/fastmail

Each release that is published to the swamp registry, newest first. The date is
the publish date (UTC). The tag `fastmail/<version>` marks the published commit.

The entries up to 2026-12-07 were filled in later, from the registry release
notes and the git history. Their tags are on the last commit with that version
before the publish time, so such a tag can differ a little from the published
archive. A release with no tag has no matching commit in this repository (it was
published before the monorepo, or from a squashed branch).

## Unreleased

On main as version 2026.12.11.1, not published yet:

- email_plan runs a Sieve interpreter on each message instead of the setups. It
  runs the `sieve_generate` script, and with `baseScript` the full Fastmail
  script with the generated blocks put in. `setups` is now ignored. The plan
  adds `alsoMailboxes` per move, and `script`, `notFiled`, `unsupported` and
  `approximations`, which the plan report shows.
- sieve_generate also writes one `sieve` resource for each Fastmail box it fills
  (`custom-box1`: the spam allowlist, `custom-box2`: the rules), and the paste
  hints name the real boxes. email_plan puts a missing block in with
  `baseScript` at the end of its box. The `# START STATIC CODE` markers are no
  longer used, because Fastmail's script does not have them.
- File setups compile only scan-driven rules

## 2026.09.15.1 (2026-09-15)

- Fire $notify via Fastmail's notify variable

## 2026.09.14.1 (2026-09-15)

- Header/subject matching, email_headers, header freq, analyze report

## 2026.08.29.2 (2026-09-14)

The oldest release in this changelog. The monorepo restructure (`2987995`)
brought the extension into this repository.
