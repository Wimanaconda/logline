# Licensing

Logline is open source under the [Apache License 2.0](../LICENSE) since
1.9.0. Copyright 2026 Carbon Hammer LLC. There is nothing to install,
accept or renew: no license key, no agreement, no check-in and no
limited mode.

## The Apache License 2.0 in plain words

The [LICENSE](../LICENSE) file is the text that applies; this is a
summary of it, not a replacement.

- **Use it for anything**, at home, at work, in an organization of any
  size, on your own hardware or in any cloud, including as a service you
  host for others, for free or for money.
- **Change it, copy it and share it**, changed or not, in source or as
  a binary, and sell what you build with it.
- **Keep the notices.** A copy you pass on carries the LICENSE file and
  the [NOTICE](../NOTICE) file, and a file you changed says so.
- **Patents.** Each contributor grants a license to the patents their
  contribution needs; someone who sues claiming Logline infringes a
  patent loses that grant.
- **No warranty.** Logline is provided as is, without warranty and
  without liability for what it does (sections 7 and 8).

The license covers the code, not the name: section 6 grants no right to
use the Logline name or logo. "Logline" and the Logline logo are
trademarks of Carbon Hammer LLC, and [TRADEMARKS.md](../TRADEMARKS.md)
says how they may be used: saying that something works with or is based
on Logline is fine, while a changed version takes its own name and logo.

[NOTICE](../NOTICE) lists the third-party components compiled into the
binary and served by the web interface, each under its own license, and
the separate programs the installer downloads (ClickHouse and Vector).
`logline license agreement` prints the LICENSE text the binary carries,
and the Debian package installs it as `/usr/share/doc/logline/copyright`.
The software bill of materials (`logline sbom`) declares Logline's own
components as `Apache-2.0`.

## Upgrading from 1.8 and older

Releases from 1.1.0 to 1.8.x ran under a license key and the Logline
Software License Agreement. Upgrading to 1.9.0 needs nothing more than
any other upgrade: `sudo logline upgrade` (or `sudo logline upgrade
--yes` unattended) and no question about an agreement. Search, alerts,
dashboards and everything else that limited mode refused work on every
host, with or without a license file.

**What stays on disk.** 1.9 never reads, writes or deletes what the
license system left behind, so that a rollback to 1.8 finds it where it
was:

- `/etc/logline/logline.license`, the license file. 1.9 reads it for one
  thing only: on a host that ran under an offline license, the update
  check is off by default ("What Logline sends" below).
- `license-acceptance.json` in the engine's data directory, the record
  of accepting the agreement.
- The state documents `license/lease`, `license/clock.json`,
  `license/checkin.json` and `license/cases.json` ([STORE.md](STORE.md)).
- A `LOGLINE_LICENSE` line in `/etc/logline/engine.env`. The engine
  ignores it and the installer no longer writes one; an existing line
  is kept by every rewrite of the file, under the comment "Read only by
  Logline 1.8 and older, after a rollback; this version ignores it", and
  `logline doctor` does not count it as drift.

Once a host will not roll back, these files may be deleted by hand;
nothing else needs them. On a host that ran under an offline license,
set the update check's switch first if it should stay off: without the
file, the check is on by default.

**Deprecated, and removed in 2.0.** The commands, flags and endpoints
of the license system still answer, so scripts written against 1.8 keep
working, but they do nothing ([VERSIONING.md](VERSIONING.md),
"Deprecated in 1.9.0"):

- `logline license ...`, with any subcommand and any flags, prints
  "Logline is open source under the Apache License 2.0 since 1.9.0 and
  needs no license; `logline license` does nothing and goes away in
  2.0." on stderr, changes nothing and exits 0. `logline license
  agreement` prints the LICENSE text first; `logline license show
  --json` prints `{"mode": "licensed", "required": false, "license":
  "Apache-2.0"}`.
- `--accept-license` on `install`, `upgrade` and `cluster join` (and
  `add-shard`) is accepted and ignored. `install --license FILE` says the
  file is not needed and does not copy it. `serve --license` and
  `--license-server` are accepted and ignored.
- `GET` and `POST /api/license/agreement`, `GET /api/license/beacon`,
  `PUT /api/license`, `PUT /api/license/lease` and `POST
  /api/license/check-in` answer 200 with a `Deprecation: true` header
  and a `Link` to this page, change nothing and write no audit line.
- The `license` object in `GET /api/health` and `engine.license` in
  `GET /api/settings` always read `{"mode": "licensed", "required":
  false, "license": "Apache-2.0", "summary": "open source under the
  Apache License 2.0; no license is needed"}`.
- `LOGLINE_LICENSE` in `engine.env` and `license-acceptance.json` are
  ignored.

**Staying on 1.8.** A host on 1.8.x keeps checking in with logline.cloud
until it is upgraded. logline.cloud answers every 1.x license with a
lease that runs to 31 December 2036 and keeps nothing a check-in sends
(the check-in data it had stored was deleted on 9 December 2026), so a
1.8 host can stay on 1.8 safely and never reaches limited mode.

**Rolling back.** `sudo logline upgrade --rollback` from 1.9 to 1.8
works on a host that still has its license file: 1.8 finds the file and
its lease where it left them. On a host with no
`/etc/logline/logline.license` (one installed with 1.9, say), the
rollback check (`logline upgrade --rollback --check`, and the Upgrade
page) warns that 1.8 needs a license and would start in limited mode,
where search, alerts and dashboards are refused while ingestion goes
on. Stay on 1.9.0 or later, or put the host's license file back before
rolling back.

## What Logline sends

A 1.9 engine reaches logline.cloud for three things, and nothing else:

- **The update check.** On start and every 12 hours (on a cluster, the
  leader alone), the engine asks for the newest release with a `GET` of
  the public release manifest, `https://logline.cloud/api/releases/latest`,
  and keeps the answer only when its signature verifies
  ([INSTALL.md](INSTALL.md), "The update check"). The request carries
  the engine's version in its `User-Agent` and nothing else. Fetching a
  release (`logline upgrade fetch`, or the Upgrade page) downloads from
  the same server when someone asks for it, and sends an empty body.
- **Support cases**, only when someone sends one: the **Send** button on
  Settings, About, or `logline support-bundle --send`. A case carries
  what the person wrote and, when they include it, the redacted bundle
  ([SELF-LOGGING.md](SELF-LOGGING.md), "Sending a bundle"); it carries no
  license and no host fingerprint. The service answers a claim code,
  which proves this host opened the case, and while a case with a claim
  code is open the engine asks for its replies every few minutes. A host
  that never sent a case asks nothing.
- **The app library**, only when someone opens it on the Apps page or
  installs from it ([APPS.md](APPS.md)).

There is no beacon and no check-in: no counts, no figures and no
fingerprint leave the host.

**Turning the update check off.** The switch on Settings, Upgrade turns
it off for the whole cluster. `LOGLINE_UPDATE_CHECK=off` in
`/etc/logline/engine.env` turns it off on a host whatever the page says,
for a host that must never call out. On a host that ran under an offline
license before 1.9.0 (one whose license file says `lease_days` 0), the
check is off by default, since such a host was set up not to reach
logline.cloud; the switch turns it on.

Every outbound call the engine makes, to logline.cloud and elsewhere (a
backup target, a webhook, a threat feed), goes through the proxy and
the allow-list of [OUTBOUND.md](OUTBOUND.md), which lists them all.
