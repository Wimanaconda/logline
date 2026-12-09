# Release 1.6.0: the promise check

The release checklist ([TODO.md](../../TODO.md), "Release 1.2.0") run
for 1.6.0: `v1.5.0..main` (at `909b167`, 2026-11-22: pull requests
#375, #376, #407, #408, #418, #419, #421 to #423, #425 to #436, #438,
#439 and #441 to #444; #424 and
#437 are the 1.5.1 and 1.5.2 pull requests on `release-1.5`) read
against [VERSIONING.md](../VERSIONING.md), "What the promise covers".
That is the firewall and proxy round (#400: #401 to #406), the security
pass (#409: #410 to #417, with the lab scan and the checks by hand in
#442, the root boundary fixes they found in #443, and Keeper and
interserver TLS on clusters in #444, which closes #414), the release key
(#435), the Discord security contact (#436), the backups round (#438),
the upgrade compatibility fixes this review's first draft asked for
(#441), and two dependency updates (#375: `golang.org/x/oauth2` 0.37.0
to 0.38.0; #376: the workflows' `actions/checkout` and
`actions/setup-go`, still pinned by commit). The fixes 1.5.1 and 1.5.2
carried are on `main` too (#421, #423, and #433 with #438 for the
backup drop-in), so a host on 1.4 or 1.5.0 gets them with 1.6.0.

There was no rehearsal, as for 1.4.0 and 1.5.0: the owner ships releases
without one (2026-11-18). The draft of the release notes is at the end.

## The result

Nothing the promise covers was removed or renamed: no route, JSON field,
command, flag, `LOGLINE_*` variable, capability, store document, corpus
case or file. The events table, the pinned ClickHouse 26.8.34.13 and
Vector 0.61.0 and the backup format (`FormatVersion` 1) are unchanged.
One capability was split, as the promise allows, with the migration it
asks for, and a list written the 1.5 way is still read as 1.5 meant it
(B10, deprecated). `golang.org/x/oauth2` moved from 0.37.0 to 0.38.0
(#375).

What changes is what a security pass changes: a good deal of behaviour
an existing install can notice, nearly all of it a refusal where 1.5
let something through. Twenty-five items follow, each with who notices
and what to do. Three of them change what a working 1.5 setup does on
the day of the upgrade with nothing done for the operator; they are
marked **breaks the promise, no migration**, and the notes put them at
the top of *Upgrading*:

- **B3** `logline service` without sudo is refused for `logline` group
  members (D414-1);
- **B4** a restore from a target with a passphrase refuses the copies
  made before it, and a restore leaves out ClickHouse configuration the
  installer did not write and refuses configuration that would run
  programs (D414-4, D414-8, D417-15);
- **B5** `foreach` puts a field's name into its body as a name, not as
  search text (D411-9).

Each is a fix of a security finding, decided in its issue. The first
draft of this review counted two more, B1 (destinations on loopback)
and B2 (senders writing any index starting with `_`); #441 gave B1 a
migration that keeps what worked, and narrowed B2 to the four indexes
the engine writes itself (D416-15 to D416-20). B6 to B25 are narrowings
with a way back, new refusals of what no setup should rely on, or new
defaults that keep the old behaviour. One thing is deprecated:
`services.control` without the two new capabilities in a capability
list a client writes (B10, D412-15).

### B1 and B2: changed, with what worked kept

**B1. Webhooks, destinations and connectors on loopback are refused,
but those configured before 1.6.0 are kept** (#416, #441; D416-3,
D416-5, D416-15 to D416-17, D416-20).
- *Changed*: the outbound address policy judges the address every call
  reaches. For a saved search's webhook, a chat or paging destination
  and an app's connector, loopback (`127.0.0.0/8`, `::1`, a name that
  resolves to one) is refused unless the host is an internal service.
  For every feature, the cloud metadata addresses and names,
  link-local, unspecified and multicast addresses and the deployment's
  own ports (the engine's own port, ClickHouse, Keeper, Vector's API)
  are refused with no exception. Private addresses are only counted
  (`monitor`, the default).
- *The migration*: the first start of 1.6.0 judges every webhook,
  destination and connector the configuration names. One refused only
  because it reaches loopback becomes an internal service at its own
  host and port (internal services may now carry a port), noted `kept
  from before 1.6; review: <feature> <name>`, audited as
  `egress.migrate`, listed on the Outbound page with **Mark reviewed**
  and warned about by Health's and doctor's `outbound internal
  services` line until reviewed or removed. It runs once
  (`egress-migrations.json`); a loopback destination added later meets
  the rule. A webhook into one of the engine's own HEC inputs on
  loopback is allowed once its host and port are an internal service
  (D416-16).
- *Who still notices*: a configured destination that a rule with no
  exception refuses (an alert posting to the engine's own UI and API
  port, to ClickHouse or Vector's API, or to a link-local or metadata
  address). It cannot be kept: the first start audits it under
  `egress.migrate` as refused, and Health's `outbound destinations`
  line names every configured webhook, destination or connector the
  policy refuses now, called yet or not. A refused delivery is not
  retried.
- *To do*: after the upgrade, review the kept entries on the Outbound
  page and mark them reviewed; read Health's outbound lines for private
  addresses the monitor mode counted and for destinations refused.

**B2. A sender may not write the platform's four indexes unless allowed
by name** (#416, #441; D-SEC-4, D416-9 to D416-12, D416-18, D416-19).
- *Changed*: the platform's indexes are exactly `_alerts`, `_audit`,
  `_internal` and `_metrics`, the four the engine writes itself; an
  operator's `_staging` is an ordinary index and is written as before.
  An event from a HEC token without an index list, an agent group
  without one, or a TCP, UDP or HTTP input that decodes JSON, that names
  one of the four lands in the token's (or group's, or input's) default
  index with `index_denied` holding the name. An `index` key in a HEC
  JSON body, where it named the index (no metadata index and no token
  default), now meets the token's list too; in 1.5 it passed it.
- *Who notices*: a sender that wrote into the platform's own records
  (`_internal`, `_audit`, `_metrics`, `_alerts`) through a token or group
  without a list. Its events keep arriving, in the default index.
- *To do*: name the index in the token's list (`--indexes
  main,_internal`, or `_*` for every index starting with `_`) or the
  agent group's list (by name; agents do not take `_*`); naming one
  takes `settings.write`. Health and `logline doctor` have a `reserved
  indexes` line naming each sender (refusals of the four only), and
  `_internal` gets one line an hour per sender and index.
- *Why no migration*: writing the platform's own audit and metrics is
  what the finding was about; the owner's rule was that only the
  security fix moves events (D416-10).

### Breaks the promise, no migration

**B3. `logline service` from a non-root account other than the engine's
is refused** (#414, D414-1).
- *Changed*: the root helper answers root and the engine's user alone
  (`SO_PEERCRED`). Before, any member of the `logline` group could
  restart a service or read a journal through it without sudo.
- *Who notices*: an operator or script that runs `logline service
  status|start|stop|restart|logs` as a `logline` group member. It gets
  one line telling it to use sudo.
- *To do*: `sudo logline service ...`. A group membership that exists
  gains nothing now.

**B4. Restores refuse unsealed copies on a passphrase target and
configuration that would run programs** (#414, #442; D414-4, D414-8,
D417-15).
- *Changed*: once the host has a backup passphrase, a restore from the
  target refuses an object stored in the clear (the archive, the
  ClickHouse part, the chain), so a backup copied before the passphrase
  was set no longer restores as it did. Of the archive's
  `etc/clickhouse/`, only the installer's files come back (`config.xml`,
  `users.xml`, `config.d/cluster.xml`, `egress.xml`, `storage.xml`, the
  egress CA, `tls/`); other files are left out with a line saying so,
  and a known file that defines an executable function or dictionary,
  `include_from`, an `incl` or `from_zk` substitution, or does not read
  as XML stops the restore, the dry run included. So does an archive
  whose `engine.env` sets a variable other than `LOGLINE_*`, the proxy
  variables, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `TZ`, `GOMEMLIMIT`, `GOGC`
  and `GOMAXPROCS` (an `LD_PRELOAD` or `PATH`, say), or a
  `LOGLINE_VECTOR_BINARY` other than the installed Vector: every
  command root runs reads that file (B24).
- *Who notices*: a restore of an older copy from an encrypted target, a
  restore on a host whose ClickHouse configuration or `engine.env` an
  operator extended by hand, and the Backups page (which never passes
  the overrides, and since #443 restores no system configuration at
  all, B23).
- *To do*: from the host as root, `sudo logline restore
  --allow-unsealed` for a copy you made before the passphrase, and
  `--allow-executable-config` for configuration you wrote. After setting
  a passphrase, `sudo logline backup seal` copies the newest backup
  again, sealed. Hand-made `config.d` files are put back by hand. The
  promise's "a backup from any 1.x release restores" still holds from
  the command line with these flags.

**B5. `foreach` fills its templates as names** (#411, D411-9).
- *Changed*: the body is parsed once and a field's name is put into it
  as a name. A bare `<<FIELD>>` naming `a-b` is the field `a-b`; in 1.5
  the text substitution read it as `a - b`. A template in `'...'` is one
  field as before, one in `"..."` part of the string; a value that reads
  as a number is that number. A body that does not parse is an error
  when the search is parsed.
- *Who notices*: a saved search or dashboard whose `foreach` relied on a
  field name being read as an expression. COMPATIBILITY.md lists it as a
  known deviation now.
- *Why*: the text substitution let a field name, which a sender
  controls, write search text (F-IN-4).

### Narrowings with a way back, and new refusals

**B6. Search limits: 64 KiB after macros, 128 levels, `timechart`
buckets** (#411, D411-1 to D411-3, D411-8). A search is refused past
64 KiB once its macros are expanded (the expansion was bounded at
1 MiB), past 128 levels of nesting, or when `timechart` would fill in
more buckets than a result may have rows. Saved searches hold 20,000
characters before macros, so only a typed or API search, or one whose
macros grow it, meets the first. `LOGLINE_SEARCH_MAX_QUERY_BYTES` (and
the Search limits page) raises it. The search text a subsearch returns
(`return`, `format`) no longer calls macros, and `nan`, `inf` and an
out-of-range number reach the SQL only as text or null (D411-4).

**B7. Changing what someone else's object runs needs access that covers
the owner's** (#412, D-SEC-2, D412-3 to D412-5, D412-13). A saved
search's query, range, schedule, alert and actions, a dashboard's
searches while it has reports or embed links, a summary's settings, and
an Unusual activity alert's rule, changed by an account other than the
owner, need the editor's indexes to cover the owner's of now: `403
owner_access` otherwise. Admins hold every index and notice nothing; a
delegated admin with `searches.admin` or `dashboards.admin` and a
narrow index list does. A built-in alert's search, range and health
check are read-only for everyone (`403 builtin`; one edited before
stays as edited); Duplicate makes an editable copy. An object whose
owner is deleted, disabled, without `search` or reading no index stops
running as them: a scheduled run or report fails with the reason, an
embed link answers 404, and Health's `run-as owners` check names it.
*To do*: read `run-as owners` on the Health page after the upgrade.

**B8. Reads that follow the indexes** (#412, D412-9 to D412-11). An
Unusual activity alert is seen only by its owner and by accounts whose
indexes reach the ones its search names (else 404, and `baseline
model=` says there is no such alert). The agent tail leaves out events
from indexes the viewer may not search (`hidden`). `outputlookup` says
it copies rows to every searcher and records `written_from`; sharing a
job's results answers a `warning` when some searcher could not read its
indexes. Pointing an input or a HEC token at a platform index takes
`settings.write` besides `inputs.write` (D416-11).

**B9. Budgets on expensive endpoints** (#413, D413-9). Per account and
endpoint, 10 calls a minute with 10 saved up, then `429 busy` with
`Retry-After`: dashboard PDF and SVG export, case export, the alert and
destination previews and tests, the mail and outbound tests, the SSO
test, the intel, allow-list and baseline previews, and agent downloads.
A script exporting many dashboards through one token notices.
`LOGLINE_REQUEST_BUDGET` sets another rate or `off`.

**B10. `services.control` is split, and still read the 1.5 way on
input** (#412, #441; D-SEC-3, D412-6, D412-7, D412-15 to D412-17).
Backups, restore, the target and passphrase, tune and the cluster's
node and shard changes need `operations.run`; upgrades, rollbacks, the
release fetch and stage, the update check and banner need
`upgrades.run`; `services.control` keeps service restarts and logs, the
license, support and `POST /api/egress/clickhouse`. At start, every
custom role and every API token with a capability list that holds
`services.control` without both new ones, and that 1.6 did not write,
is given both, audited as `role.migrate` and `token.migrate`: on the
first upgrade every such list, after a rollback and the upgrade back
only the lists 1.5 wrote meanwhile (`capability-lists.json` records the
lists 1.6 writes, so a role an administrator narrowed stays narrowed).
A capability list a client writes (`POST`/`PATCH /api/roles`, `POST
/api/tokens`, `logline roles add|set --caps`) with `services.control`
and neither new capability is read as 1.5 meant it and gets both (for
a token, or a role made through the API, those the caller holds), with
a `deprecation` note in the answer, the audit line and the log; it
reads back with the new names. `exact_capabilities` (`--exact-caps`,
which the Roles and token pages send) takes a list as written.
*Who notices*: nobody's script breaks; a client that reads back a list
it wrote sees the two names added. **Deprecated**: `services.control`
without the new capabilities in a written list; 2.0 takes every list as
written. *To do*: add `operations.run` and `upgrades.run` to such lists
before 2.0.

**B11. A new `s3` or `sftp` backup target needs the passphrase first**
(#414, #442; D414-5, D417-18, DBK-10). `backup target set` refuses one
while the host has no backup passphrase, from the CLI and the page; a
target set before keeps working and may be set again with new
credentials. A provisioning script that sets a bucket on a fresh host
runs `sudo logline backup passphrase generate` first. A `path` target
under `/tmp`, `/var/tmp`, `/dev`, `/proc` or `/sys` (DBK-1; the nightly
unit's private `/tmp` made such copies vanish), or under `/opt/logline`,
`/var/log/logline`, `/run/logline` or `/var/cache/logline`, which
Logline itself uses (D417-18), is refused.

**B12. Sign-in and sessions** (#413, D413-1 to D413-5, D413-10). A
sign-in, password change, account made or reset waits up to 5 s for a
turn to hash, then `503 busy` with `Retry-After: 5`, counted against
nobody; LDAP binds the same. The account's lockout is a minute plus a
minute a failure up to 15 minutes, and does not hold an address the
account signed in from in the last 30 days; an address locks as before,
an IPv6 client by its `/64` too; failures are forgotten after a day.
`logline users passwd` lifts the account's lock in the running engine.
Every sign-in starts a new session id and ends the one the browser
brought; **a change of an account's role ends its sessions** (its
tokens stay). More than 20 waiting OIDC or SAML sign-ins from one
client, or 10,000 in all, answer `429`. A SAML sign-in started at the
identity provider (`allow_idp_initiated`) must name this engine's
entity id as its audience and its ACS as the recipient (#442,
D417-20); one answering the engine's request may still leave either
out. An identity provider that sends IdP-initiated assertions without
them is refused now.

**B13. Response headers** (#413, D413-8, D413-11). Over TLS (the
engine's or a TLS proxy's with `--secure-cookies`) every answer carries
`Strict-Transport-Security: max-age=31536000`, so a browser keeps to
HTTPS for that host for a year: set `LOGLINE_HSTS=off` before moving an
engine back to plain HTTP. The UI's CSP gains `form-action 'self'` and
`base-uri 'self'`; `Permissions-Policy`, `Cross-Origin-Opener-Policy:
same-origin` and `Cross-Origin-Resource-Policy: same-origin` are new
(not on `/embed/`); every `/api/` answer is `Cache-Control: no-store`
but the vocabulary and the OpenAPI document. Another site that loaded
an engine URL other than `/embed/` in an `<img>` or a script (a
dashboard export as a picture, say) is refused by the browser now.

**B14. HEC: a memory budget and a time to arrive** (#413, D413-6,
D413-7; with 1.5.1's D410-3 and D410-4 for hosts on 1.5.0 or 1.4). The
HEC front holds at most an eighth of the host's memory (128 to
256 MiB) of request bodies at once: past it `503 {"code":9}` with
`Retry-After: 2`, and a single request that would need more than all of
it `413`. A request must arrive whole within 60 s of its first byte;
the main listener's read timeout is 5 minutes (uploads set their own).
The token is checked before a body is read: an expired or unknown token
gets `403` where 1.5.0 accepted and dropped the events, and a `/raw`
body unpacked past 32 MiB `413`. HEC clients retry a 503; a client that
sends very slowly is cut.

**B15. Outbound calls follow one setting; feeds and lookups through the
proxy** (#404, #405, D404-6, D404-7, D404-9). The default, the
environment mode, is what 1.5 did for most calls. New: intel feeds, URL
lookups and Sigma rule URLs go through the environment's proxy too
(before they never did), and ACME always uses the outbound client. A
host with `HTTPS_PROXY` in `engine.env` whose feed or lookup URL is
inside the network adds that host to `NO_PROXY` (or the setting's
`no_proxy` list). The allow-list is off by default.

**B16. Apps whose connectors name an address** (#416, D416-7). An app
already installed keeps loading; installing or upgrading one whose
connector hosts are addresses needs `internal_endpoints` acknowledged
(the page asks; the API answers `400 internal_endpoints` with
`address_hosts`), and an upgrade without it drops the acknowledgement.

**B17. Panel colour options** (#412, D412-12). A dashboard whose panel
option names a colour (a key with `color`, `colour` or `palette`) must
give `#rgb`, `#rrggbb` or a palette name, or the save or import is
refused (`400 invalid`). No option of the UI or the built-in dashboards
has such a key; only a hand-written dashboard JSON can.

**B18. Upgrades: the release key, downgrades and the minimum version**
(#415, D415-2 to D415-8). 1.6.0 is the transition release: its manifest
is signed by logline.cloud with the license key, so 1.4 and 1.5 hosts
take it from the Upgrade page as before. Releases after it are signed
with the offline release key, which only 1.6.0 and later carry, and may
name a `min_version`: a host on 1.5 or older reaches 1.7 through 1.6.0
from the page, or with the newer binary's own `sudo ./logline upgrade`
from a shell (which reads no manifest, so the promise's any-to-any
upgrade still holds there). A downgrade of a staged release is refused
from the Upgrade and Cluster pages and the operations jobs whatever
force says; from a shell as root it runs with `--force`. A release
whose `min_version` is newer than the host is refused everywhere.
`upgrade --rollback` is unchanged; a rollback's ClickHouse and Vector
downloads are checked against the kept binary's sums (D415-12).
`release.pub` may list several keys, one a line, and a build takes what
any of them signed (#443, D417-29); VERSIONING.md, "Rotating the
release key", has the three releases of a rotation and a spare key
against a lost one. This build lists one key. `release sign` also
refuses programs not built as the version, from a modified tree or
from two commits (D417-19).

**B19. Agents check build signatures** (#415, D415-9 to D415-11). A 1.6
agent takes an upgrade only when the release key signed it. Agents of
the 1.6.0 release build are signed; agents before 1.6 take one upgrade
by SHA-256 and check signatures from then on. An operator who builds
agents without the key (`mkagents` without `--release-key`, a lab or a
build of their own) installs them with `--trust-unsigned-builds`
(`"trust_unsigned_builds": true` in `agent.json`); a refused build is
not a failed upgrade and is offered again. An agent with that setting,
or a proxy setting (#406, D406-13), cannot be rolled back to a build
before 1.6 until the setting is removed. Installing (#442, #443): on
Windows, `install` refuses a `Logline Agent` folder under
`%ProgramData%` that exists before it and is owned by anyone but
SYSTEM, Administrators, TrustedInstaller or the installing account, or
is a link or junction (D417-21: remove it from an elevated PowerShell);
on Linux and macOS a re-install makes the agent's folders root's again
and resets their modes (D417-22, D417-28).

**B20. Narrower unit sandboxes** (#414, D414-10). The engine, Vector
and ClickHouse get a system call filter (`@system-service`, failing
with `EPERM`) and four socket families; the engine, Vector and the
helper refuse writable and executable memory; the engine has
`MemoryHigh=30%`, a soft ceiling past which the kernel reclaims its
memory and slows it; the helper's sandbox goes from 7.9 to 2.9. Who
notices: a host whose engine needs more than 30% of RAM, or a program
the engine runs that needs a call outside the set. A drop-in
(`systemctl edit`) undoes any line; installs and upgrades leave it.

**B21. The search account's grants** (#411, D411-5 to D411-7).
`logline_search` loses `REMOTE` on a single host (a cluster node keeps
it) and the system tables and `information_schema` are closed to it.
Only someone who queries ClickHouse directly as that account notices;
the corpus runs under exactly these grants.

**B22. The backup units and new Health lines** (#438, DBK-1 to DBK-8).
An upgrade writes the drop-in for a `path` target (as 1.5.2), orders
the run after the share's mount, and gives a target under a home
directory `ProtectHome=read-only`. The nightly run logs to the journal
only (1.5 logged "cannot open install.log" every night). Health and
doctor gain lines that may warn on a host that was quiet before:
`backup target access`, `backup encryption` for a plain copy at a
passphrase target, `run-as owners`, `summaries`, `reserved indexes`,
`helper log` (for 24 hours after a logged step), the outbound lines,
and `firewall listener` for a UI on a non-loopback address without TLS
and with no allow list; with #441, `outbound internal services` (the
entries B1 kept, until reviewed) and `outbound destinations` (any
configured destination the policy refuses). A new built-in alert,
`backup-target-access`, is seeded once.

**B23. A restore from the Backups page keeps the system configuration**
(#443, F-417-6, D417-25, D417-30, D417-31).
- *Changed*: a restore through the root helper (the Backups page, an
  operations job) always runs with `--keep-system-config`, which the
  helper adds itself: it puts back the events and the engine's own data
  (`/var/lib/logline/engine`) and never writes `/etc/logline` or the
  units, and ClickHouse is not restarted. It refuses, with nothing
  changed, a backup taken under another master key than the host's. Its
  dry run, its output and the page's panel say the system configuration
  was left as it is and print `sudo logline restore [--from-remote]
  --no-clickhouse <name>` for root at the host's shell. In 1.5 the page's
  restore replaced `/etc/logline` (`install.json`, `engine.env`, the TLS
  keys, the master key, ClickHouse's users) from an archive the engine
  could have made.
- `sudo logline restore` from a shell still restores everything, and now
  reads the archive's `install.json` and opens the passwords in it with
  its master key before the swap: a backup whose configuration does not
  read stops with nothing swapped, where 1.5 swapped it in and warned.
  `--keep-system-config` is also a flag of its own there.
- *Who notices*: an operator who restored a host's whole configuration
  from the page (a replacement host, a lost master key). *To do*: run
  the printed command as root after checking the backup with `sudo
  logline restore --dry-run <name>`.

**B24. Commands read only Logline's own variables from `engine.env`**
(#442, F-417-6, D417-15). Every `logline` command, the root helper, the
nightly backup and the operations steps took each line of `engine.env`
into their environment. They now take only `LOGLINE_*`, the proxy
variables, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `TZ`, `GOMEMLIMIT`, `GOGC`
and `GOMAXPROCS` (`--verbose` names what was skipped); the engine's own
service still gets every line, as systemd reads the file. Who notices:
an operator who put another variable there for a command (say
`GODEBUG` for the CLI). A restore refuses an archive with such a line
(B4).

**B25. Keeper and interserver TLS on clusters** (#444, D414-15 to
D414-30). Nothing changes on the upgrade: a cluster stays as it was
(ClickHouse's ports between the nodes TLS, the Keepers' client port
9181 and Raft plain) until an administrator runs the four steps
(`logline cluster tls enable`, or the Cluster page's Encryption
section). What an existing cluster can notice:
- ClickHouse's certificates are issued with the server and client
  purposes from now on (init, join, an address change, the steps), and
  the engine gets a client certificate of its own,
  `/etc/logline/tls/cluster.crt` (D414-20).
- `logline upgrade` is refused while a TLS step is under way, and an
  upgrade to an engine before 1.6.0 (a staged older release) is refused
  on a cluster that uses TLS: `cluster tls disable --all` first
  (D414-27), and so is `upgrade --rollback` to such an engine (#445).
  Every TLS step refuses while any node runs an engine before 1.6.0.
- Once a cluster is `strict`, every ClickHouse server port asks for a
  certificate from the cluster's CA, 8443 included: a tool of the
  operator's own that reads a node's ClickHouse over HTTPS needs one.
  The plain HTTP 8123 and native 9000 ports are not changed (D414-28).
- A join bundle cannot be made while a step is under way or stopped
  part way, and a join takes the cluster's stage (D414-25).
- Doctor and the Health page gain `cluster tls` (a warning while the
  Keepers' traffic is plain or part way, with the next step) and
  `cluster tls certificates` (30 days before expiry), so every existing
  cluster warns `cluster tls` until it runs the steps (D414-24).
- The FIREWALL.md snippet for the host's own firewall adds the Keeper's
  TLS port 9281, which the outbound policy's own-port rule also covers.

### Additions that change nothing until used

- **The firewall** (#401 to #403): `firewall.json`, every scope `off`
  by default, so everyone gets in as before. The Vector configuration a
  host gets is unchanged without rules (D402-7), except for the
  platform-index guard B2 adds to the tagging stage.
- **Outbound and proxy** (#404, #405): the `environment` mode by default,
  the allow-list `off`, the address policy's private mode `monitor`.
- **Agents through a proxy** (#406): `inherit` by default; an agent
  before 1.6 is never sent a group's proxy (D406-1).
- **The release tools** (`logline release key|keygen|sign|verify`) and
  `scripts/release-check.sh`, for the owner.
- **macOS agents as `_logline`** (`--run-as-user`, D415-13): opt in; root
  stays the default.
- **Keeper and interserver TLS** (#444): four steps an administrator
  starts, each with its way back (B25).

## How it was checked

Both revisions were compared mechanically (`git grep` of the Go source
outside the tests and `.semgrep`'s fixtures, at `v1.5.0` and at
`22f387a`, each set sorted and compared), then the removed lines were
read, in the code and in the docs (every `-` line of `git diff
v1.5.0..origin/main -- docs`). The counts are by this round's patterns,
so they differ from 1.5's; what was removed does not depend on them.

| Covered by the promise | Compared | 1.5.0 | main | Removed |
|---|---|---|---|---|
| The events table | `internal/schema` | | identical (no diff) | none |
| `_audit`, `_metrics` and other dotted names | string literals `a.b` in the Go source | 364 | 401 | none. Added audit events: `cluster.tls.<step>`, `auth.forbidden`, `auth.disabled`, `role.migrate`, `token.migrate`, `egress.migrate`, `firewall.update`, `firewall.confirm`, `firewall.revert`, `firewall.disable`, `egress.update`, `egress.test`, `egress.clickhouse_apply`, `backup.seal`, `backup.verify`, `backup.schedule`, `upgrade.manifest`; the `firewall` source in `_metrics` |
| HTTP API: paths and methods | route patterns registered (`HandleFunc` and the route table's `s.public`) | 343 | 354 | none. Added: `GET`, `PUT /api/firewall`, `GET /api/firewall/peers`, `POST /api/firewall/check`, `/confirm`, `/preview`; `GET`, `PUT /api/egress`, `GET /api/egress/destinations`, `POST /api/egress/test`, `/clickhouse`. Guards changed: `services.control` became `operations.run` or `upgrades.run` on `/api/ops`, `/api/ops/{id}`, `/api/upgrade*` and `/api/cluster/upgrades*` (B10); no other registration line changed but the public routes moving to `s.public` with a reason |
| HTTP API: shapes | JSON names in the Go source, and the tag lines with their types | 1331 names, 2212 lines | 1429, 2411 | none: every 1.5 tag line is there as it was. Added, among others: `exact_capabilities`, `expanded_query`, `refused`, `owner_problem`, `written_from`, `messages`, `hidden`, `internal_endpoints`, `address_hosts`, `min_version`, `not_after`, `upgrade_trust`, `trust_unsigned_builds`, `proxy`, `migrations`, `lineage`, `backup_at`, `last_ok`, `last_failure`. New status codes on existing routes: B7 (`403 owner_access`, `403 builtin`), B9 (`429`), B12 (`503 busy`), B14 (HEC `503` code 9, `413`), B16 (`400`), B17 (`400`) |
| Capabilities and roles | `internal/auth/rbac.go` | 33 | 35 | none; `operations.run` and `upgrades.run` added, `services.control` narrowed with the migration, and read the 1.5 way when a client writes it alone (B10, deprecated) |
| Command line | flag names and the subcommands (`case` labels) under `cmd/` | 255 flags, 141 labels | 272, 160 | none. Added: `logline firewall`, `logline egress`, `logline release`, `logline cluster tls`, `backup seal`, `backup verify`, `backup schedule`; flags `--allow-unsealed`, `--allow-executable-config`, `--keep-system-config`, `--exact-caps`, `--trust-unsigned-builds`, `--run-as-user`, `--test`, `--here`, `--enforce`, `--min-version`, `--release-key` and others. Behaviour: B3, B4, B11, B18, B23, B24, B25 (commands take only Logline's own and a few named variables from `engine.env`) |
| `engine.env` variables | `LOGLINE_*` names in the Go source | 56 | 62 | none. Added: `LOGLINE_FIREWALL`, `LOGLINE_HSTS`, `LOGLINE_REQUEST_BUDGET`, `LOGLINE_SEARCH_MAX_QUERY_BYTES`, `LOGLINE_RELEASE_KEY` (the build machine's), `LOGLINE_BACKUP_SANDBOX` (set by the unit). What commands read from the file is narrowed (B24) |
| Files | [STORE.md](../STORE.md), `internal/install/layout.go` | | | none. Added: `firewall.json`, `firewall/peers/<node>.json`, `egress.json`, `egress-migrations.json`, `capability-lists.json` in the store; each membership entry's TLS level and the clients' flag in `cluster.json`, and the engines' version records' `tls_client` (B25); `firewall.cache.json`, `egress-cache.json`, `backup-check.json`, `backup-verify.json` beside it; `/var/log/logline/helper.log`; `logline-backup.service.d/target.conf`; `/etc/logline/tls/cluster.crt` on a cluster node. `roles.json` gains `migrations`, `install.json` `backup_at`, the state table `lineage` (1.5.1). `layout.go` has no diff: the pins are unchanged |
| The units | `internal/install/units.go` | | | nothing taken out; the sandbox lines of B20 added |
| Backup archive | `FormatVersion` | 1 | 1 | none; restore narrowed (B4) |
| The generated Vector configuration | `testdata/vector` | | | no line removed; the golden file gained three inputs with firewall rules and the platform-index guard (the four indexes by name) in each tagging stage (B2). A configuration without firewall rules carries no `# firewall:` line |
| The sourcetype library | `internal/ingest/library` | | | unchanged |
| The SPL dialect | the corpus, and COMPATIBILITY.md's removed lines | 272 cases | 272 | none; no case added or removed, no expected result changed. Three cases' plans changed: `engine_strcat` and `exec_eventstats` print a chain of like operators without a level of parentheses each (D411-1), `rex_max_match` writes unary minus as `(-(1))` (D411-4). COMPATIBILITY.md's `foreach` row is rewritten (B5), the `round(x, n)` deviation says what `n` may be (1.5.1), and new deviations say how `foreach` takes names, the search limits (B6) and non-finite numbers |

One dependency moved, `golang.org/x/oauth2` 0.37.0 to 0.38.0 (#375, a
minor update; govulncheck and the tests passed on it); no vendored UI
library changed; the workflows' `actions/checkout` (v7.0.1) and
`actions/setup-go` (v7.1.0) moved, still pinned by commit (#376). The
toolchain is still Go 1.27.4. `internal/releasekey/release.pub` holds
the release key's public half (#435), one key, so this build carries
the key; since #443 the file may list several (B18).

## Keeper and interserver TLS on the lab

The coordinator ran #444 on the shared lab cluster on 2026-11-22, main
at `909b167` on the two data nodes, the witness, the leader of shard 2
and the ingest node: `logline cluster tls enable` four times, with the
witness's `cluster tls install --bundle` after the first step. The
longest time no node took a write, as each step measured it: 0.6 s for
`certs`, 3.7 s at the Keeper flip (`keeper`), 0.6 s for `clients`, and
5.5 s in `strict` when the Keeper lead moved (0.3 to 1.9 s at each
other restart). The cluster's stage then read "encrypted and
authenticated" and the plain Keeper port 9181 was closed; doctor had no
failure on any data or ingest node; three HEC events sent through the
ingest node arrived, and a search across the cluster returned all four
data hosts. `disable` and `rotate` were not run on the lab; the builder
ran them on a cluster of five throwaway containers (#444).

## A rollback to 1.5, read from the code

Not run. `sudo logline upgrade --rollback` puts the 1.5 binary back and
runs its installer, so:

- The firewall is not enforced and Vector's configuration is rendered
  without its rules; the outbound setting is not read (the environment
  mode, as 1.5 did); the address policy and the platform-index guard
  are gone. A host that relied on the firewall's rules needs the
  network's or the host's own firewall while it runs 1.5.
- Custom roles and tokens keep `operations.run` and `upgrades.run`,
  which 1.5 ignores. 1.5's Roles page shows only the capabilities it
  knows, so saving such a role there drops the two (its API would refuse
  them as unknown). Back on 1.6, the migration widens only the lists 1.5
  wrote meanwhile (a role or token made or changed on 1.5, which 1.5
  meant to run backups and upgrades); a list 1.6 wrote, one an
  administrator narrowed included, is recorded in
  `capability-lists.json`, which 1.5 leaves alone, and stays as it was
  (D412-17).
- The kept internal services (B1) stay in `egress.json`, which 1.5 does
  not read. `egress-migrations.json` stays too, so back on 1.6 a
  loopback destination added on 1.5 meanwhile is not kept: it meets the
  rule, and Health's `outbound destinations` line names it.
- Agents with a proxy setting or `trust_unsigned_builds` refuse a
  rollback to a build before 1.6 until it is removed (D406-13, D415-10).
- The backup drop-in stays and does no harm; 1.5.2 writes the same.
- **A cluster that ran a TLS step runs `sudo logline cluster tls
  disable --all` before any node goes back to 1.5.** 1.5's installer
  would write the plain Keeper and ClickHouse configuration back on
  that node and cut it off from the other Keepers, so both a downgrade
  to a staged older release (D414-27) and `upgrade --rollback` to an
  engine before 1.6.0 are refused while the cluster uses TLS or a step
  is under way, naming that command (#445,
  `TestRollbackRefusesTLSDowngrade`). A cluster that never ran the
  steps rolls back as before.

## Changed behaviours, for the notes

Beyond B1 to B24:

- **Backups**: the Settings, Backups page is rebuilt (#438); `backup
  target test` and `set` check a `path` target inside the nightly
  unit's own sandbox, and the engine asks for that check three minutes
  after it starts and every 12 hours; Back up now shows its phases.
- **Refused requests are audited** (D412-8): `auth.forbidden` and
  `auth.disabled`, one line per account and route a minute.
- **A refusing webhook's or destination's answer** is kept to its first
  64 bytes in the run's error (D416-8).
- **A HEC body with `null` among its events** is sent on as it came
  (D417-8); **`xmlns:p=""` in SAML XML** is refused as malformed
  (D417-9).
- **A config history remote whose host starts with `-`** is refused
  (D414-14); **GeoIP uploads** are capped at 4 GiB unpacked (D414-13).
- **The support bundle** reads only regular files inside their
  directories (1.5.1).
- **Summaries** made before 1.5.1 take their macros' expansion once
  (1.5.1, for hosts on 1.5.0 or 1.4).
- **A cold tier in a bucket on a cluster node** trusts the system's
  roots and the trusted CA bundle besides the cluster CA (#405), so a
  public endpoint verifies; adding a tier may restart ClickHouse once.
- **Doctor as root** reads every engine-owned file as a regular file
  inside the data directory, of bounded size, never through a link, and
  the state documents through a read-only store; `logline storage` and
  the support bundle read the same way (#443, F-417-8, D417-17,
  D417-26).
- **Vector's configuration** is written, renamed and removed inside the
  Vector directory without following links, and install and upgrade
  refuse a link in place of the directory (#443, F-417-11, D417-27).
- **Agent installs** reset the agent's folder modes on Linux and macOS
  (`/etc/logline-agent` 0755, `/var/lib/logline-agent` 0750, the
  program folders 0755; on macOS the home and `bin` 0755, `state` 0700),
  remove a link or file in place of `bin` or `state`, and place the
  program without following links (#442, #443, D417-22, D417-28).
- **A cluster membership read from the store** is refused when an id,
  name or address is not what adding a node allows, and the addresses
  are escaped in `cluster.xml` and the Keeper's configuration (#442,
  F-417-7, D417-16). Every lab node's copy parsed as before.
- **The OpenAPI document** gives an example the engine accepts for every
  value a client makes up (#442, D417-24).

## The build

On the build machine, from a clean checkout of the tag, with the release
key (VERSIONING.md, "Building and signing a release"). 1.6.0 is the
first release built this way and the transition release, so `release
sign` writes `SHA256SUMS.sig` alone: logline.cloud signs 1.6.0's
manifest with the license key, so 1.4 and 1.5 hosts verify it. Nothing
here was run: there is no key for it outside the owner's hands.

```bash
V=1.6.0
git checkout v$V && git status --short   # nothing
export SOURCE_DATE_EPOCH=$(git log -1 --format=%ct v$V) CGO_ENABLED=0 GOFLAGS= GOAMD64=v1 GOARM64=v8.0
export GOTOOLCHAIN=$(sed -n 's/^toolchain //p' go.mod)   # go1.27.4
KEY=/path/to/release.key                                  # the owner's; never in a repository, never exported
LOGLINE_RELEASE_KEY=$KEY go run ./cmd/mkagents --version $V   # signs each agent build; refuses a key release.pub does not list
ls internal/agentbuilds/dist/*.sig                        # one per build: no warning above, no build unsigned
go run ./cmd/mkreach --version $V
for a in amd64 arm64; do
  GOOS=linux GOARCH=$a go build -tags agents,reach -trimpath -buildvcs=true -ldflags "-s -w -X main.version=$V" -o dist/release/logline-linux-$a ./cmd/logline
  go run ./cmd/mkdeb --binary dist/release/logline-linux-$a --arch $a --version $V --out dist/release/
done
dist/release/logline-linux-amd64 sbom -o dist/release/logline-sbom.cdx.json            # on Linux
dist/release/logline-linux-amd64 sbom --format spdx -o dist/release/logline-sbom.spdx.json
(cd dist/release && sha256sum logline_${V}_*.deb logline-linux-* logline-sbom.* > SHA256SUMS)
mkdir -p dist/agent-sigs && cp internal/agentbuilds/dist/*.sig dist/agent-sigs/
LOGLINE_RELEASE_KEY=$KEY go run ./cmd/logline release sign --dir dist/release --version $V --min-version 1.4.0
go run ./cmd/logline release verify --dir dist/release   # names the key that signed
```

The key's path goes on the two commands that sign and nowhere else.
`mkagents` runs first: the engine embeds the agent builds with their
signatures. `release sign` refuses a program not built as 1.6.0, built
from a modified tree or without its commit, or from another commit than
the other architecture's (D417-19), checks every file against
`SHA256SUMS`, and writes `SHA256SUMS.sig`. `--min-version 1.4.0` is
required by the command and written nowhere for 1.6.0 (no manifest);
1.4 is the oldest release with the Upgrade page that takes 1.6.0.
`logline release key` on the built binary should print the one key
`release.pub` lists.

Then, **before anything is uploaded**, on a second machine,
`scripts/release-check.sh 1.6.0 --against dist/release --sigs
dist/agent-sigs` rebuilds the tag in a clean clone and compares the
engine binaries and the packages with `SHA256SUMS`; a difference stops
the release. Its result goes here:

- The build runs from the tag after this review merges, so its results
  (`release-check.sh` in a Linux container against the Windows build,
  `release verify`, and the check of what logline.cloud serves after the
  upload) are recorded in #415 and in TODO.md's State, not here.

Eight files go up: the two packages, the two binaries, the two SBOMs,
`SHA256SUMS` and `SHA256SUMS.sig`, with `NOTES.md` (the notes below,
from *Upgrading* down) beside them for `scripts/upload-release.mjs`,
which takes `SHA256SUMS.sig` as optional up to the transition release
and uploads it when it is there. No `manifest.json` for 1.6.0.
**After the upload**, check what is served: download the files and
`SHA256SUMS.sig` from logline.cloud into an empty directory and run
`logline release verify --dir` there, then on a lab host on 1.5
`sudo logline upgrade fetch --version 1.6.0` (which verifies the
site's manifest, signed with the license key) and `sudo logline
upgrade --staged 1.6.0 --check`; either failing takes the release down.
The version strings in `cmd/logline/main.go` and
`cmd/logline-agent/main.go` stay `1.6.0-dev` until the tag; the build
sets the version.

## The gate

- **CI on `main` at `9c7b2ed` passed** (before #441 to #443): `ci` (`check`: gofmt, both
  vets, the Windows and macOS builds, the unit tests; `integration`: the
  integration tests and the corpus against ClickHouse 26.8.34.13, then
  the tests that restart it) and `security` (govulncheck, gosec with
  G204 and G304 back on, gitleaks), and the nightly bench on 2026-11-21.
  The same passed at each merge of the security pass (`82651b9`), the
  release key (`807be0c`) and the backups round (`be55abe`). Since
  `2e5310b` CI starts its ClickHouse with access management, so the
  search account's refusal test runs there (D411-12). The nightly bench failed
  on 2026-11-19 and 2026-11-20 and passed on `9c7b2ed`.
- **CI after #441 to #443**: every job passed at the merge of #442
  (`b0c72e2`); at #441's merge (`6711941`) and the dependency updates'
  (`91709a9`) `ci` was cancelled by the next push, as the workflow's
  concurrency does. At `22f387a` (#443) every job passed. At `909b167`
  (#444) `security` and `ci`'s `check` passed; `integration` was still
  running when this was written (the coordinator watches it).
- **semgrep and fuzz** (#417), which run weekly or by hand: `semgrep.yml`
  ran by hand on `909b167` and passed, its first run on GitHub;
  `fuzz.yml` was running there when this was written. Both should be
  green on the commit to be tagged; their first local runs are in
  [SECURITY-2026-11.md](SECURITY-2026-11.md).
- **Run here on `909b167`** (Windows 11, Go 1.27.4), on 2026-11-22:
  `gofmt -l .` empty, both vets clean, the integration tests and the
  corpus against `logline-ch268` passed with no golden file rewritten,
  and `go test -count=1 ./...` passed but for `internal/agentd`
  `TestAgentEndToEnd` ("a refused key was tried 0 times": it counts
  enrollments within a 1.5 s window), which passed three times in a row
  run on its own. It is the test that timed out once on `9c7b2ed` too,
  with a 1.5 s wait there as well: both are timing windows on a machine
  shared with other builds, and worth a look before they fail in CI.
- **Run here on `22f387a`** (Windows 11, Go 1.27.4), on 2026-11-22,
  everything passed: `gofmt -l .` empty, `go vet ./...` and `go vet
  -tags integration ./...` clean, `go test -count=1 ./...` (67 packages
  with tests), and `go test -count=1 -tags integration ./...` against
  `logline-ch268` with the corpus, no golden file rewritten.
- **Run here on `9c7b2ed`** (Windows 11, Go 1.27.4), on 2026-11-21:
  `gofmt -l .` empty, `go vet ./...` and `go vet -tags integration
  ./...` clean, `go test -count=1 ./...` passed (67 packages with
  tests). `go test -count=1 -tags integration ./...` with
  `LOGLINE_CH_DSN` at `logline-ch268` (ClickHouse 26.8.34.13), the
  corpus included, passed but for one test: `internal/agentd`
  `TestAgentEndToEnd` timed out waiting for the first events (a 1.5 s
  write the test then waits on, on a machine shared with other builds)
  and passed when run again on its own. No golden file was rewritten.
  `LOGLINE_CH_CONTAINER` was not set, so the tests that restart
  ClickHouse skipped (CI runs them).
- **Keeper and interserver TLS on the lab cluster** (above): all four
  steps on `909b167`, writes paused at most 5.5 s, doctor clean on every
  data and ingest node, ingest and a cluster-wide search through after.
- **Must be green at the merge to be tagged**: `ci` and `security` on
  `main` at the commit to be tagged; semgrep and fuzz
  green; the integration tests and the corpus against `logline-ch268`
  with no golden file rewritten; `release-check.sh` on a second machine
  (above).
- **The dynamic scan of the lab and the checks by hand** (#442,
  D417-12, D417-14; [SECURITY-2026-11.md](SECURITY-2026-11.md)), on
  2026-11-21. `scripts/dast/run.sh` against `logline-ubuntu`, licensed,
  five runs: the first showed the API scans had reached no search (every
  job a 400, F-417-4); with the OpenAPI document's examples and real job
  paths the fifth ran about 1,150 searches per account with ZAP's
  payloads, as `dast-admin` and `dast-power` (tokens) and
  `dast-readonly` (a session): no failure and no warning, no 5xx, no
  engine error, and no payload reached SQL as anything but a quoted
  value. The UI baseline and nuclei list only
  `Cross-Origin-Embedder-Policy` and `X-Permitted-Cross-Domain-Policies`,
  left out on purpose (D417-23). The lab's `/etc/logline` and state were
  compared before and after: only the scans' own accounts, their commits
  and the license clock differ. By hand: SAML against a throwaway
  Keycloak 26.0, 34 cases (signature removal and wrapping XSW1 to XSW8,
  replay, another request's id, destination, recipient, audience, SHA-1,
  expiry, IdP-initiated), each as wanted but one, fixed (F-417-15:
  audience and recipient for IdP-initiated sign-ins); the root helper's
  action list against a compromised engine (F-417-6 High, F-417-7
  Medium, F-417-8, F-417-10, F-417-11 Low); the Windows agent's folder
  permissions, run without elevation (F-417-12, Medium-High); the macOS
  agent by reading (F-417-13, F-417-16); the release recipe (F-417-14,
  F-417-9). F-417-4 to F-417-16 are fixed in #442 and #443.

## Not verified here

From the pull requests' own reports, and this review:

- **No rehearsal** (the owner's standing choice): no upgrade of a 1.4 or
  1.5 package host with data and back, no fresh install from the 1.6.0
  package, no node-by-node upgrade of the lab cluster with the release
  build. The role migration ran on files written as 1.4 and 1.5 write
  them, not on a real 1.5 host (#429); the rollback above is read from
  the code.
- **The first signed release** (D415-17): a release made with the new
  recipe, a 1.4 host through the transition to the release after it,
  and agents on Linux, Windows and macOS taking signed builds. It needs
  the key, so it happens with this release.
- **Real proxies**: no Squid, mitmproxy or TLS-inspecting proxy, for the
  engine (#419), the cold tier on the lab (#426; a throwaway ClickHouse
  26.8 container and a local CONNECT proxy stood in) or the agents
  (#408: a Linux agent behind Squid, `netsh winhttp`, `scutil --proxy`,
  `proxy set` on installed services, the Windows line elevated,
  PowerShell 7, a group with a wrong proxy falling back on the lab).
- **The firewall on the lab**: monitor then enforce on the cluster, a
  trial left to expire, `disable` from a node's shell (#418), several
  nodes' peers behind a reverse proxy (#422), Vector inputs' rules on an
  installed cluster (#425).
- **The Mac**: `--run-as-user` and Full Disk Access (D415-13), the
  macOS fleet run (#315's open part), and the install fixes of #442 and
  #443 (D417-22, D417-28: read, and unit-tested on Linux; no Mac was at
  hand). The Windows `--trust-unsigned-builds` install elevated, and the
  elevated half of the folder-owner fix (D417-21: the test that sets the
  owner needs elevation and was skipped; the refusal of a folder
  another user made ran).
- **From #442's checks by hand, not done**: the Discord server's roles
  (the owner's account), OIDC against Keycloak (SAML was the check
  asked for).
- **The sandbox**: the Keeper drop-in, an ingest node and the witness
  under the new units; `MemoryHigh=30%` under memory pressure (#433).
  The executable-configuration refusal ran in rehearsal only.
- **Backups**: a real NFS or SMB share and a share mounted after the
  run started, the space at an `s3` or `sftp` target, a cluster node's
  Backups page (#438). The page's restore with `--keep-system-config`
  (B23) ran in a throwaway systemd container (#443), not on the lab.
- **The upgrade migrations of #441** (B1's kept destinations, B10's
  reading and the record through a rollback) ran in the tests, not on a
  real 1.5 host upgraded with data.
- **Sign-in**: the session rotation after an OIDC or SAML link against a
  real identity provider, the hashing slots on a real 2-CPU host,
  HTTP/2 read timeouts (#428). The new headers against every UI page in
  a browser.
- **Pages in a browser**: the Outbound page (#426), the new controls of
  the agents' proxy (#408), the owner banners, Duplicate and the other
  #412 UI changes (#429), checked with `node --check` and the DOM tests.
- **The corpus on two shards** (`LOGLINE_CH_CLUSTER`) for #411's
  changes; the cluster form ran on one node through `cluster(view())`.
- **Cluster TLS**: `disable` and `rotate` on the lab (run on the
  builder's five-container cluster only). Doctor on the witness host
  still says "no install found", as before #444: a witness has no
  engine install. During the Keeper flip the leader logged that its copy
  of `cluster.json` in Keeper was not written while Keeper had no
  leader; the step completed, and `cluster tls status` and doctor agree
  afterwards.
- **State writes**: the lineage on the lab's three replicas, and a
  rolling upgrade with old and new engines writing the same document
  (#421).
- Nothing lists before the upgrade the destinations B1 cannot keep (the
  engine's own port, metadata, link-local), nor the senders that write
  a platform index (B2); Health's `outbound destinations` names the
  first at the first start, `reserved indexes` the second once they
  send.

## The release notes (draft)

In the sections of VERSIONING.md (*Added*, *Changed*, *Fixed*,
*Deprecated*), after *Upgrading* and *Security*. The text between the
two rules is the draft; links point at the `v1.6.0` tag, which does not
exist yet. The same text, from *Upgrading* down, is `NOTES.md` for the
upload.

---

Logline 1.6.0 is free to use and closed source. This release adds a
firewall for Logline's own listeners, one setting for the outbound
proxy with an allow-list and an address policy, agents through a proxy,
and a Backups page built around what the nightly backup will do. Most
of it is a security pass over the whole engine: searches held inside
their SQL, authorization checked the same way on every route, sign-in
limits, a narrower root helper and unit sandboxes, safer restores,
reserved platform indexes, and releases and agent builds signed with an
offline key. Several things that worked in 1.5 are now refused:
*Upgrading* says which, and what to do before you upgrade.

## Upgrading

`sudo logline upgrade` with the new binary moves a 1.x host to this
release, with a backup first and `upgrade --rollback` as the way back
([docs/INSTALL.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/INSTALL.md), "Upgrading"); a 1.4 or 1.5 host can also take it from
Settings, Upgrade, and a cluster's nodes from the Cluster page. The
pinned ClickHouse and Vector and the events table are the same as in
1.5, so only the engine moves. The fixes of 1.5.1 and 1.5.2 are in this
release.

**Check these before you upgrade**; each stops something that worked:

- **`logline service` needs sudo.** The root helper now answers root and
  the engine alone, so a member of the `logline` group who ran `logline
  service restart vector` without sudo is told to use it.
- **Restores from an encrypted target refuse the copies made before the
  passphrase.** Once a host has a backup passphrase, a copy at the target
  that is not encrypted is refused; `sudo logline restore
  --allow-unsealed` restores one you made yourself, and `sudo logline
  backup seal` copies the newest backup again, encrypted. A restore also
  brings back only the ClickHouse configuration files the installer
  writes, and stops at configuration that would have ClickHouse run a
  program or read configuration from elsewhere, and at an `engine.env`
  with variables other than Logline's own, the proxy's, the CA bundle's,
  `TZ` and Go's (`--allow-executable-config` if you wrote them). Both
  flags are for root on the host; the Backups page never passes them.
- **A restore from the Backups page keeps the system configuration.** It
  puts back the events and the engine's data and leaves `/etc/logline`
  (`install.json`, `engine.env`, the TLS keys, the master key) and the
  units as they are; it ends with the command, `sudo logline restore
  --no-clickhouse <name>`, that brings the rest back from the host's
  shell. It refuses a backup taken under another master key. To restore
  a whole host, run `sudo logline restore` from its shell.
- **`foreach` takes field names as names.** A bare `<<FIELD>>` naming a
  field such as `a-b` is that field, not `a - b`.

**Then, after the upgrade:**

- **Webhooks, chat and paging destinations and app connectors on
  loopback** are refused from now on unless their host is an internal
  service. Those you had set up on loopback keep working: the first
  start keeps each as an internal service at its own host and port,
  noted "kept from before 1.6; review". Review them under Settings,
  Outbound and proxy, Address policy, and mark them reviewed; the Health
  page warns until you do. The cloud metadata address, link-local
  addresses and the ports of Logline's own services (the engine's own
  UI and API port, ClickHouse, Keeper, Vector's API) are refused for
  every feature with no exception, and the Health page's **outbound
  destinations** line names any configured destination they refuse. A
  webhook into one of the engine's HEC inputs on this host works once
  its host and port are an internal service. Private addresses are only
  counted for now: the Health page lists them, so you can name them as
  internal services before you turn the policy to enforce.
- **Senders may not write the platform's own four indexes**, `_alerts`,
  `_audit`, `_internal` and `_metrics`, unless allowed by name. An event
  that names one from a HEC token or agent group without an index list,
  or from an input that decodes JSON, now lands in the default index
  with the name it asked for in `index_denied`. Name the index in the
  token's or group's list to allow it. Other indexes, yours that start
  with `_` included, are written as before. The Health page's
  **reserved indexes** line names the senders.
- **`services.control` is split.** Backups, restores, the backup target
  and passphrase, tune and the cluster's node changes now need
  `operations.run`; upgrades and rollbacks `upgrades.run`. Every custom
  role and every API token with a capability list that held
  `services.control` is given both on the first start, with a
  `role.migrate` or `token.migrate` line in the audit log, so nobody
  loses anything. A script that writes a role or token with
  `services.control` and neither new capability still gets what 1.5
  gave, with a deprecation note in the answer (see *Deprecated*); send
  `exact_capabilities` to mean `services.control` alone.
- **Objects that run as their owner** (scheduled searches, dashboards
  with reports or embed links, summaries, Unusual activity alerts) can
  be changed by someone else only when that account's indexes cover the
  owner's; an administrator with every index notices nothing. A built-in
  alert's search is read-only for everyone (Duplicate makes a copy you
  can edit). One whose owner is deleted, disabled, cannot search or
  reads no index no longer runs as them: the Health page's **run-as
  owners** check names them.
- **A new `s3` or `sftp` backup target needs the backup passphrase
  first** (`sudo logline backup passphrase generate`). A target set
  before keeps working, with a Health warning until its copies are
  encrypted. A `path` target inside a directory Logline uses
  (`/opt/logline`, `/var/log/logline`, `/run/logline`,
  `/var/cache/logline`) or a private one of the nightly unit (`/tmp`,
  `/var/tmp`) is refused.
- **Sign-in.** A change of an account's role ends its sessions, as a
  disable does, and every sign-in starts a new session. A SAML sign-in
  started at the identity provider must name this engine as its
  audience and its sign-in address as the recipient.
- **HSTS.** Over TLS every answer now tells browsers to use HTTPS for
  this host for a year. Before moving an engine back to plain HTTP, set
  `LOGLINE_HSTS=off` in `/etc/logline/engine.env`.
- **Limits.** A search may be 64 KiB long once its macros are expanded
  (`LOGLINE_SEARCH_MAX_QUERY_BYTES` raises it) and nest 128 levels, and
  `timechart` refuses to fill in more buckets than a result may hold.
  Dashboard exports, case exports, the alert and destination previews,
  the Test buttons and agent downloads allow each account 10 calls a
  minute (`LOGLINE_REQUEST_BUDGET`). HEC answers `503` with `Retry-After`
  when the requests it holds reach its memory budget, and cuts a request
  that takes more than a minute to arrive.
- **`logline` commands read only Logline's own variables from
  `engine.env`** (`LOGLINE_*`, the proxy variables, `SSL_CERT_FILE`,
  `SSL_CERT_DIR`, `TZ`, `GOMEMLIMIT`, `GOGC`, `GOMAXPROCS`); the engine's
  service still gets every line.
- **Feeds, URL lookups and Sigma rule URLs go through the proxy** set in
  `engine.env` (`HTTPS_PROXY`), which they never did. Add an internal
  host they fetch from to `NO_PROXY`, or set the proxy under Settings,
  Outbound and proxy with its own no-proxy list.
- **Agents check that a build is signed** before they upgrade to it.
  The agents this release serves are signed. If you build agents
  yourself without the release key, install them with
  `--trust-unsigned-builds`. An agent with that setting or a proxy
  setting cannot be rolled back to an agent before 1.6 until the setting
  is removed. On Windows, the install refuses a `Logline Agent` folder
  under `%ProgramData%` that someone other than an administrator made
  before it; remove it and install again.
- **Releases after 1.6.0 are signed with a new release key** that 1.6.0
  carries. A host on 1.5 or older upgrades to 1.6.0 first, then to later
  releases from the Upgrade page. A downgrade can no longer be started
  from the Upgrade or Cluster pages; from a shell, as root, it runs with
  `--force`.
- **The Health page may warn where it did not**: the backup target as
  the nightly backup sees it, plain copies on an encrypted target,
  run-as owners, reserved indexes, the root helper's log of destructive
  steps (for a day after one), the outbound setting, the destinations
  kept from before 1.6, and a UI on a public address without TLS or an
  allow list.
- **The engine has a soft memory ceiling** of 30% of the host's RAM, and
  the services a narrower sandbox; `systemctl edit` undoes either for a
  host.
- **Before rolling back to 1.5**, know that 1.5 enforces no firewall
  rules and reads no outbound setting, so cover what the rules did with
  the network's firewall meanwhile. Back on 1.6, roles and tokens you
  narrowed stay narrowed; a loopback destination added on 1.5 meanwhile
  is not kept, and the Health page names it.
- **Clusters** upgrade one node at a time in the order of
  [docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/CLUSTER.md), "Upgrading a cluster": the witness first, the
  data nodes with the leader last, then the ingest nodes. A cluster on
  1.4 goes to 1.5 first. Set firewall rules once every node runs 1.6.0:
  a 1.5 node does not enforce them.
- **Cluster encryption is yours to start.** The upgrade leaves a
  cluster's Keeper traffic as it was (plain); the Health page's
  **cluster tls** line warns until you run the four steps, from a data
  or ingest node (`sudo logline cluster tls enable`) or the Cluster
  page's Encryption section, once every node runs 1.6.0. Each step says
  what it will restart and how long writes may pause (a few seconds at
  most), and undoes itself if it cannot finish. A witness needs its
  certificate file installed after the first step (`cluster tls bundle
  --for WITNESS` on a data node, `cluster tls install --bundle FILE` on
  the witness). Once the cluster asks for certificates, a tool of your
  own that reads a node's ClickHouse over HTTPS (8443) needs a
  certificate from the cluster's CA; ports 8123 and 9000 are unchanged.
  An upgrade is refused while a step is under way. **Before rolling any
  node of a cluster on TLS back to 1.5, run `sudo logline cluster tls
  disable --all`**: 1.5 does not know the steps and would write the
  plain configuration back; the rollback refuses until then.

## Security

1.6.0 is the result of a security pass over the engine and the website
(#409), from a threat model ([docs/SECURITY.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/SECURITY.md)) and a review of the
code. 1.5.1 fixed the four urgent findings; this release carries those
fixes and the rest. None is known to have been used against a host.

- **Searches.** Every value and name a search writes reaches its SQL
  inside quotes or as a checked number, and a check of every compiled
  statement's shape holds it there; the search language's readers are
  fuzzed. A search is bounded in length and nesting before it is
  parsed, and `timechart` in the buckets it fills. `foreach` puts field
  names into its body as names. The account searches run as may read
  the events and nothing else: no system tables, and no remote reads on
  a single host.
- **Authorization.** Every route goes through one table with the
  capability it needs or a reviewed reason to be open, checked by a test
  and listed in [docs/AUTH.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/AUTH.md), "Endpoint matrix". Objects that run as
  their owner can be changed by others only within the owner's access,
  and stop when the owner may no longer run them. Unusual activity
  alerts, the agent tail and shared results follow the reader's indexes.
  `services.control` is split so restarting a service no longer comes
  with restores and upgrades. Refused requests are audited.
- **Sign-in and requests.** Password hashing no longer holds the account
  store, and runs in bounded turns, so a flood of sign-ins does not slow
  signed-in users. The lockout is per address and per account, and an
  attacker cannot keep an account's owner out of the places they sign in
  from. Pending SSO sign-ins are capped, requests must arrive in time,
  HEC holds a bounded amount of memory, and expensive endpoints have a
  budget per account. Every sign-in starts a new session. HSTS and the
  missing security headers are added.
- **The host.** The root helper answers root and the engine alone, and
  records the destructive steps the Settings pages start in a log the
  engine cannot write. The services run in narrower sandboxes. Restores
  refuse unencrypted copies on an encrypted target and ClickHouse
  configuration that would run programs; new remote backup targets need
  a passphrase; a restore started from the Backups page puts back the
  events and the engine's data but never the system configuration, and a
  full restore from the shell checks the archive's configuration before
  it swaps anything in. Commands run as root take only Logline's own
  variables from `engine.env`. Root reads and writes the engine's files,
  Vector's configuration and ClickHouse's backups disk without following
  links, the cluster's membership is checked before it reaches
  ClickHouse's configuration, and the agent installers no longer take
  over folders another account made first. GeoIP uploads are capped
  when unpacked.
- **Clusters.** The Keepers' traffic, plain until now, can be moved to
  TLS, and every node can be made to ask the others for a certificate
  from the cluster's CA, on a running cluster (*Added*).
- **Releases and agents.** Releases after 1.6.0, and the agent builds of
  this one, are signed with an offline release key, apart from the key
  logline.cloud holds. A release can name the oldest version that may
  take it and an expiry; downgrades run only from a shell; builds are
  reproducible from the tag (`scripts/release-check.sh`), and signing
  refuses a program not built from the tag's clean tree. The release key
  can be rotated: a build may carry several. Every CI action is pinned.
- **Ingest and outbound calls.** Senders cannot write the platform's own
  indexes unless allowed by name. Outbound calls made for users
  (webhooks, destinations, connectors) cannot reach the cloud metadata
  service, link-local addresses or Logline's own services, nor loopback
  unless it is named an internal service, and a refusing server's answer
  is cut to 64 bytes in the error. A SAML sign-in started at the
  identity provider must be addressed to this engine.
- **Reporting.** [SECURITY.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/SECURITY.md) says how to report a security problem: a
  private "Report an issue" ticket titled "Security" in the Logline
  Discord server, joined from https://logline.cloud/security, or the
  signed-in contact page without Discord. The latest minor release gets
  security fixes.
- **Checked on the lab.** Before the release, a dynamic scan ran against
  a licensed lab engine (about 1,150 searches per account with the
  scanner's payloads, as an administrator, a power user and a read-only
  user; no failure), and SAML was tried against Keycloak in 34 cases.
  The root helper's actions, the agent installers on Windows and macOS
  and the release recipe were reviewed by hand. What they found is fixed
  in this release; [docs/review/SECURITY-2026-11.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/review/SECURITY-2026-11.md) has the
  record.

## Added

**Firewall** ([docs/FIREWALL.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/FIREWALL.md))

- Rules for who may connect to Logline's own listeners: everything, the
  UI and API, the agent API, and each network input, with allow and deny
  lists of addresses, networks, names and named sets (`@cluster`,
  `@trusted-proxies`), a TLS minimum and a connection limit. Each scope
  is off, monitor (counted and logged, nobody refused) or enforce.
- Enforced in the engine's own listeners (the UI, the agent API, HEC)
  within ten seconds, and in Vector's syslog, tcp, udp and http inputs
  with the next apply, on every node of a cluster.
- **Settings, Firewall**: a row per listener with its mode and last
  hour, a preview of whom a change would refuse among the last day's
  senders, a check of one address, and each input's **Allowed senders**
  on its form. A change that would refuse you is refused; one to the
  UI's rules runs as a three-minute trial that undoes itself unless
  confirmed.
- `logline firewall` from the host, with `logline firewall disable` and
  `LOGLINE_FIREWALL=off` as the way back in. Logline never changes the
  host's own firewall.

**Outbound calls** ([docs/OUTBOUND.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/OUTBOUND.md))

- **Settings, Outbound and proxy** and `logline egress`: one proxy
  setting for every outbound call the engine and its commands make (the
  environment, a manual http, https or socks5 proxy with Basic
  credentials and a no-proxy list, or none), a trusted CA bundle for a
  TLS-inspecting proxy, and a step-by-step test that names a re-signing
  proxy's issuer.
- An **allow-list** of the hosts the engine may reach (off, monitor or
  enforce), with each configured destination and its last outcome.
- The **address policy** for webhooks, destinations and connectors, with
  internal services (a name, an address or a network, with a port if you
  like) and a mode for private addresses.
- A **cold tier in a bucket** reached by ClickHouse through the proxy and
  the trusted CAs, applied per node.

**Agents** ([docs/AGENT.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/AGENT.md))

- **Agents through a proxy**: per group (`manual`, `none`, or each
  agent's own) or per host (`environment`, `system`, a URL;
  `logline-agent proxy set`, `--proxy` on the installers and the
  one-line installs), with the engine's certificate still pinned through
  the tunnel, and a fallback to the last setting that worked when a new
  one cannot reach the engine. The fleet shows who falls back.
- Signed agent builds, and `--trust-unsigned-builds` for builds of your
  own.
- On macOS, `--run-as-user` runs the agent as a hidden `_logline` user
  instead of root (not yet tried on a real Mac; root stays the default).

**Backups** ([docs/BACKUP.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/BACKUP.md))

- **Settings, Backups** rebuilt around what needs attention, each with a
  fix: the last backup and the last failure, the next nightly run, the
  target with its encryption, its check and its space, Back up now with
  progress, Seal, Verify for backups on the host and at the target, the
  schedule and how many are kept, the passphrase, and the exact restore
  commands.
- The target is checked inside the nightly backup's own sandbox (`backup
  target test`, `set`, the page's Test before saving, doctor, and the
  engine twice a day), reported as `backup target access` with a
  built-in alert of the same name.
- New commands: `logline backup schedule HH:MM`, `logline backup verify
  [--remote] NAME`, `logline backup seal`, and `logline restore
  --keep-system-config`, the restore the Backups page runs: the events
  and the engine's data, `/etc/logline` left as it is.

**Operations**

- `LOGLINE_SEARCH_MAX_QUERY_BYTES` on the Search limits page,
  `LOGLINE_REQUEST_BUDGET` and `LOGLINE_HSTS` in `engine.env`.
- The root helper's log of destructive steps, shown by doctor and the
  Health page.
- `logline release key|keygen|sign|verify` and
  `scripts/release-check.sh`, the tools a release is signed and checked
  with. A build may carry several release keys, so the key can be
  rotated over three releases ([docs/VERSIONING.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/VERSIONING.md), "Rotating the
  release key").
- `exact_capabilities` (`logline roles add|set --exact-caps`) to write a
  capability list exactly as given.

**Clusters** ([docs/CLUSTER.md](https://github.com/Wimanaconda/logline/blob/v1.6.0/docs/CLUSTER.md), "Encrypting the cluster's own traffic")

- **Keeper and interserver TLS**: four steps that move a running
  cluster to TLS for all its own traffic, each started by an
  administrator and each with its way back: certificates with the
  server and client purposes, the Keepers on TLS, every Keeper client
  on TLS, and every node asking for a certificate from the cluster's CA
  with the plain Keeper port closed. `logline cluster tls
  status|enable|disable|rotate|bundle|install` and an Encryption section
  on the Cluster page. Every node and Keeper is checked before a step,
  restarts happen at a set time after the Keeper sessions have moved,
  each restart is confirmed through Keeper, and a step that cannot
  finish is undone; a Keeper that finds no quorum 90 s after its
  restart puts itself back. A node that joins later takes the cluster's
  stage. Doctor and the Health page say where the cluster is and warn
  30 days before a certificate expires.

## Changed

- `operations.run` and `upgrades.run` hold what `services.control` held
  for backups, restores, tune, cluster changes and upgrades (see
  *Upgrading*).
- The Backups and Tune pages and the Cluster page's node actions need
  `operations.run`; the Upgrade page and the upgrade banner
  `upgrades.run`.
- Pointing an input or a HEC token at a platform index needs
  `settings.write` as well as `inputs.write`.
- Installing an app whose connectors name an address, not a host name,
  asks you to acknowledge its internal endpoints.
- A dashboard's panel options that name a colour must be `#rgb`,
  `#rrggbb` or a palette name.
- A built-in alert's search, range and health check are read-only;
  Duplicate copies a saved search without its schedule and actions.
- The lockout counts failures per account more slowly and forgets them
  after a day; `logline users passwd` lifts an account's lock at once.
- A sign-in may answer `503` with `Retry-After` when too many passwords
  are being checked at once.
- Every API answer is `Cache-Control: no-store`; the UI's answers carry
  `Cross-Origin-Opener-Policy` and `Cross-Origin-Resource-Policy`.
- `nan`, `inf` and numbers too large for a double compare as text in a
  search, and are null as eval literals.
- The search text a subsearch returns is data: a backtick in it no
  longer calls a macro.
- The nightly backup logs to the journal only, phase by phase.
- A restore from the Backups page puts back the events and the engine's
  data, not `/etc/logline`; `sudo logline restore` from the shell checks
  the archive's `install.json` and passwords before it swaps anything
  in.
- `logline` commands take only Logline's own, the proxy's, the CA
  bundle's, `TZ` and Go's variables from `engine.env`.
- Agent installs reset the agent's folder permissions, and the Windows
  install refuses a folder another account made first.
- A refused webhook or destination keeps the first 64 bytes of the
  answer in its error, and is not retried when the address policy
  refused it.

## Fixed

- The nightly backup to a `path` target failed with "read-only file
  system" (also in 1.5.2); a directory with spaces works, a share
  mounted late is waited for, and a target under a home directory is
  reachable.
- Every nightly backup logged that it could not open `install.log`.
- A cold tier in a bucket on a public endpoint failed its certificate
  check on a cluster node.
- `logline users passwd` did not lift an account's lockout in the
  running engine, which kept a locked-out administrator out for up to an
  hour.
- A HEC body with `null` among its events reached Vector garbled.
- `foreach` with a lone quote in a value, and the regular expression
  explainer with a trailing `\P` or very deep groups, could crash a
  search.
- The `logline summaries` command did not expand macros.
- The OpenAPI document had no examples for the values a client makes up
  (a search job's time zone among them), so a tool that fills requests
  from it sent jobs the engine refused; every such value has one now.
- The four security problems and the state store bug fixed in 1.5.1, for
  hosts that did not take it.

## Deprecated

- `services.control` without `operations.run` or `upgrades.run` in a
  capability list a client writes (a role through `POST` or `PATCH
  /api/roles` or `logline roles add|set --caps`, a token through `POST
  /api/tokens`). 1.6 reads such a list as 1.5 meant it and adds the two
  new capabilities, with a `deprecation` note in the answer; 2.0 will
  take every list as written. Name `operations.run` and `upgrades.run`
  where you mean them, or send `exact_capabilities`.

---
