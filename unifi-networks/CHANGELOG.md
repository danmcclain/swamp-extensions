# Changelog: @dmc/unifi-networks

Each release that is published to the swamp registry, newest first. The date is
the publish date (UTC). The tag `unifi-networks/<version>` marks the published
commit.

The entries up to 2026-12-07 were filled in later, from the registry release
notes and the git history. Their tags are on the last commit with that version
before the publish time, so such a tag can differ a little from the published
archive. A release with no tag has no matching commit in this repository (it was
published before the monorepo, or from a squashed branch).

## 2026.12.04.1 (2026-12-04)

- setPolicy creates or updates a firewall policy

Published from branch commit `c52aa04`, which is not on main yet.

## 2026.11.22.1 (2026-11-23)

Adds scanDevices (device state, firmware, offered upgrade, last seen, uplink,
per-port STP; 400 versions of history) with the @dmc/unifi-device-status report
(changes since last scan, groupBy none|model|state|uplink), and scanDns (every
local DNS policy: A, AAAA, CNAME, MX, TXT, SRV, forward domain; 400 versions)
with the @dmc/unifi-dns-records report. README examples now use placeholder host
names.

## 2026.11.09.1 (2026-11-09)

- **Breaking:** Set network domain and local DNS records; replace curl with
  caCert

## 2026.07.07.1 (2026-07-08)

The oldest release in this changelog. The monorepo restructure (`2987995`)
brought the extension into this repository.
