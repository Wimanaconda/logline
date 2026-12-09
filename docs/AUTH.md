# Local authentication

Local accounts are the break-glass and first-run path; SSO (OIDC for Okta and
Entra, LDAP) sits beside them. Everything here is documents in the
engine's state store ([STORE.md](STORE.md)), which on one host (the
`files` backend) are JSON files in the data directory: `users.json` and `tokens.json` (mode 0600),
`roles.json` (0640), one `sessions/<hash>.json` per login (0600), and the
append-only `audit/audit.jsonl`, which is this host's own. A `sessions.json`
from an earlier release is converted into the per-session documents at
the first start.

## First run

`logline serve` with no accounts creates `admin` with a generated password
and prints it once to stderr. The password is not stored; the account is
flagged *must change password*, so the only thing it can do until then is
pick a new one. The same flag is set when an admin resets someone's password
or creates an account without supplying one.

## Passwords

argon2id with the second RFC 9106 parameter set (64 MiB, 3 passes, 4
lanes), PHC-encoded so the parameters can change later without
invalidating stored hashes. The policy is length only: at least 12
characters, not the username. A login for an unknown user still runs the
hash so timing does not reveal whether the account exists.

Hashing takes 64 MiB and four CPUs' worth of work for a moment, so the
engine hashes only so many passwords at once: one per eight CPUs it may
use, no more than the host's memory holds at 64 MiB each, and at least
two. A sign-in, a password change, an account made or a password reset
waits up to five seconds for a turn; past that it is answered `503`
with `{"kind":"busy"}` and `Retry-After: 5`, and nothing is counted
against the account or the address. An LDAP sign-in waits for a turn
of its own the same way, so a slow directory never holds up local
accounts. The account's lock is never held while a password is hashed:
the requests of the accounts already signed in go on at their usual
pace through a flood of sign-in attempts.

## Lockout

Failed sign-ins are counted against the client address and against the
username typed, so one attacker cannot lock out everyone and one victim
cannot be attacked from many addresses:

- **The address.** Five failures lock it for one minute, doubling with
  each further failure up to an hour. An IPv6 client counts by its
  address and by its `/64` too, which a single client usually holds
  whole, so stepping through a range does not get around it.
- **The account.** Five failures lock the username for one minute, a
  minute more for each further failure, up to a quarter of an hour.
  An address the account signed in from in the last 30 days (up to 16
  of them) is not held by the account's lock, only by its own: an
  attacker spread over many addresses can slow down an account but
  cannot keep its owner out of the places they sign in from.
- A key with no failure for a day starts again from nothing, and a
  successful sign-in clears the account's and the address's counts.

Lockouts are in memory, at most 100,000 keys (past that the entries
whose lock is over go first, oldest first, then the least recently
failed); a restart clears them. **The way back in** for a locked-out
administrator is on the host: `logline users passwd admin` sets a new
password, and a new password lifts the account's lock in the running
engine at once; a lock on the address still runs out on its own, or
sign in from another one. Behind a reverse proxy every client shares
the proxy's address until the proxy is listed under Settings,
Authentication, Trusted proxies (below); then the client's own address
is read from the proxy's headers.

## Behind a reverse proxy

A reverse proxy in front of the engine (nginx, Caddy, HAProxy, a cloud
load balancer) is the peer of every request, so lockouts, sessions and
the audit log would see its address, and the OIDC redirect URL would be
built from the engine's own host. **Trusted proxies** on the
Authentication page (`PUT /api/sso/trusted-proxies`, `settings.write`)
lists the addresses or networks the proxy connects from (`10.0.0.5`,
`192.168.0.0/16`, `fd00::/8`; up to 64). For a request from one of
them the engine believes the forwarding headers:

- `X-Forwarded-For`: the client is the rightmost address that is not
  itself a trusted proxy, so a chain of trusted proxies resolves to the
  client that reached the first of them and a client cannot forge an
  address by sending the header itself. `X-Real-IP` serves when there
  is no `X-Forwarded-For`. A value that is not an address leaves the
  peer's own.
- `X-Forwarded-Proto` and `X-Forwarded-Host`: the scheme and host the
  browser used, for the OIDC redirect URL when no public URL is set, and
  the `Secure` flag on the session cookie when the proxy terminates TLS
  (so `--secure-cookies` is not needed).

From any other peer the headers are ignored. The page says which
address the current request came from and whether it came through a
trusted proxy, so a wrong list shows at once. The list is audited
(`sso.trusted_proxies.update`), kept in `sso.json` and in the
configuration history.

The firewall ([FIREWALL.md](FIREWALL.md)) judges every request by the
address resolved this way, and reads the same list: the HEC inputs
honour it too, so an allow list on a HEC input behind a load balancer
sees the senders, not the balancer, and `@trusted-proxies` is a named
set its rules may use. A connection from a trusted proxy is never
closed before its handshake, whatever the deny lists say; its clients
are judged by their requests.

## Sessions

The session cookie is a random 256-bit value; only its SHA-256 lives on
disk. `HttpOnly`, `SameSite=Strict`, `Secure` when serving TLS (or with
`--secure-cookies` behind a TLS proxy). Twelve hours absolute, two hours
idle. Sessions persist across restarts. Every sign-in (password, LDAP,
OIDC, SAML) and every link of an SSO identity starts a new session with
a new id, and ends the session the browser brought with it, so an id
planted in a browser before it signs in is worth nothing after. A
logout ends its session; a password change, a disable, a delete and a
change of the account's role end every session of that account (its
API tokens stay, with the access the account has now).

Over TLS (the engine's own, or a TLS proxy's with `--secure-cookies`)
every answer carries `Strict-Transport-Security: max-age=31536000`, so
a browser that has been here once goes to HTTPS by itself for a year.
It names this host only: no `includeSubDomains` and no `preload`, since
the engine does not own the domain it is served under. To turn it off
(say, before moving the engine back to plain HTTP), set
`LOGLINE_HSTS=off` in `/etc/logline/engine.env` and `systemctl restart
logline`; a browser that already has the year keeps it until it runs
out or its HSTS entry for the host is cleared.

Every answer also carries a content security policy that lets the UI
load only its own scripts, styles and API, never be framed
(`frame-ancestors 'none'`), send its forms nowhere else
(`form-action 'self'`) and take no `<base>` from elsewhere
(`base-uri 'self'`); a `Permissions-Policy` that turns off the browser
features the UI does not use (camera, microphone, location, payment,
USB and the like; full screen and writing to the clipboard stay on for
its own pages); `Cross-Origin-Opener-Policy: same-origin` and
`Cross-Origin-Resource-Policy: same-origin`; `X-Content-Type-Options:
nosniff`, `X-Frame-Options: DENY` and `Referrer-Policy: no-referrer`.
API answers are `Cache-Control: no-store`, except the few a browser may
keep (the SPL vocabulary). The embedded panels under `/embed/`, which
other sites frame and load ([DASHBOARDS.md](DASHBOARDS.md), "Embedding
a panel"), have a policy of their own and no cross-origin isolation.

CSRF: on top of `SameSite=Strict`, every state-changing request from a
cookie session must carry `X-Logline-Client: <anything>`; a cross-site page
cannot add a custom header without a CORS preflight, which the server never
grants. Bearer-token requests do not need it.

## Roles and capabilities

A role is a name, a set of capabilities and the indexes its accounts may
search. What an account may do is its role's capabilities; what it may
search is its own index list when it has one, else its role's. Both are
resolved from the account's current role on every request, so a change
reaches open sessions, API tokens and queued search jobs at once, and a
token never acts with more than its owner holds now. The server enforces
all of it; the UI only hides what the account cannot use.

Four roles are built in, each holding everything the one below it holds.
`admin` holds every capability and every index and cannot be changed, so
the platform can always be administered. The other three keep their
capabilities as shipped (they move with the engine) but take a new index
list, description and search limits. Admins can add custom roles: any
name, any set of capabilities, any index list. Accounts written before
roles existed keep their role (`admin`, `user` or `readonly`) unchanged.

A role may also carry **search limits** (`search_limits`): how many
searches its accounts may run at once (`concurrent`), how many search
jobs each may hold (`jobs`), how many raw events one search returns
at most (`max_events`), how many rows one subsearch returns and how
many seconds it may run (`subsearch_rows`, `subsearch_seconds`), and
hourly quotas on the searches started and the rows read
(`searches_per_hour`, `rows_per_hour`). Each is
optional; one left out takes the
engine's default from [SEARCH-LIMITS.md](SEARCH-LIMITS.md) (per user,
or per admin for an account with `searches.admin`), or no quota. An account with
several roles gets the most generous value of each, so a role without a
quota leaves it none. An account may carry its own `search_limits`,
each set one winning over its roles'. The ClickHouse
search profile (time, memory, rows read) is per engine, not per role.

| Capability | What it allows | readonly | user | power | admin |
|---|---|:-:|:-:|:-:|:-:|
| `search` | run searches and search jobs; the data sources, the fields of an index, one's own history | ✓ | ✓ | ✓ | ✓ |
| `dashboards.read` | view dashboards | ✓ | ✓ | ✓ | ✓ |
| `dashboards.write` | create dashboards and change or delete one's own | | ✓ | ✓ | ✓ |
| `searches.save` | save searches of one's own and change, run and delete them ([ALERTS.md](ALERTS.md)) | | ✓ | ✓ | ✓ |
| `tokens.write` | create and revoke one's own API tokens, each acting within its owner's access | ✓ | ✓ | ✓ | ✓ |
| `inputs.read` | see the inputs and sourcetypes | | ✓ | ✓ | ✓ |
| `health.read` | the Health page | | ✓ | ✓ | ✓ |
| `dashboards.share` | share a dashboard with everyone who can view dashboards, or a private one with chosen accounts and roles, and make a panel's embed link; without it one's dashboards are private ([DASHBOARDS.md](DASHBOARDS.md)) | | | ✓ | ✓ |
| `searches.share` | share a saved search with everyone who can search | | | ✓ | ✓ |
| `searches.schedule` | give a saved search a schedule; with `alerts.write`, schedule a dashboard's reports | | | ✓ | ✓ |
| `alerts.write` | add an alert to a scheduled search: a condition and what it does when it fires | | | ✓ | ✓ |
| `inbox.read` | see the alert inbox, its items, cases and metrics, keep one's own views, and the bell ([INBOX.md](INBOX.md)) | | | ✓ | ✓ |
| `inbox.triage` | assign, set the status, comment, tag and snooze items; open and change cases; share a view | | | ✓ | ✓ |
| `lookups.write` | upload, replace, describe and delete lookup tables, write one with `outputlookup`, and load, replace and remove the GeoIP database ([LOOKUPS.md](LOOKUPS.md)) | | | ✓ | ✓ |
| `macros.write` | create, change and delete search macros ([SEARCH.md](SEARCH.md), "Macros") | | | ✓ | ✓ |
| `fields.write` | save, change, turn off and delete field extractions made with the field extractor ([EXTRACTIONS.md](EXTRACTIONS.md)); anyone who may search uses the extractor to try them | | | ✓ | ✓ |
| `summaries.write` | make summaries of one's own ([SUMMARIES.md](SUMMARIES.md)), backfill, pause, resume, rebuild and delete them; sharing one also takes `searches.share`. Anyone who may search sees and reads the summaries shared with them | | | ✓ | ✓ |
| `summaries.admin` | see, change, rebuild and delete anyone's summary | | | | ✓ |
| `agents.read` | see the collection agents, their groups and enrollment keys, and how each is doing ([AGENT.md](AGENT.md)) | | | ✓ | ✓ |
| `sourcetypes.workbench` | try sourcetypes and library entries against sample lines | | | ✓ | ✓ |
| `dashboards.admin` | change or delete anyone's dashboard | | | | ✓ |
| `searches.admin` | see and cancel everyone's running searches and jobs; change, run and delete anyone's saved search and the built-in alerts; the per-admin concurrency cap | | | | ✓ |
| `inbox.admin` | the alert inbox's settings; delete items and cases; change anyone's view | | | | ✓ |
| `tokens.admin` | list and revoke everyone's API tokens | | | | ✓ |
| `inputs.write` | create, change, try and delete inputs from the UI and API; apply the Vector configuration | | | | ✓ |
| `sourcetypes.write` | import and upgrade library sourcetypes; change sourcetypes from the UI and API | | | | ✓ |
| `agents.write` | set up agents, make enrollment keys, change groups (what agents read), rename, upgrade and remove agents ([AGENT.md](AGENT.md)) | | | | ✓ |
| `apps.write` | install, upgrade and remove apps: the connectors, sourcetypes, dashboards and saved searches they bring ([APPS.md](APPS.md)) | | | | ✓ |
| `services.control` | restart services and read their logs; support bundles and cases; apply the outbound proxy to ClickHouse | | | | ✓ |
| `operations.run` | the steps the root helper runs as jobs: back up now, the backup target, passphrase and how many are kept, restore, tune, and the cluster's node and shard changes ([SETTINGS.md](SETTINGS.md), "Steps through the helper") | | | | ✓ |
| `upgrades.run` | upgrade this host and the cluster: fetch, upload and stage a release, upgrade, roll back, the update check and the update banner ([INSTALL.md](INSTALL.md)) | | | | ✓ |
| `users.write` | list, create, change, reset and delete accounts | | | | ✓ |
| `roles.write` | create, change and delete roles; an account's own index list; the SSO mapping | | | | ✓ |
| `config.history` | the Configuration page: read the configuration history and its diffs, restore it, and set its mirror ([CONFIG-HISTORY.md](CONFIG-HISTORY.md)) | | | | ✓ |
| `settings.write` | read the engine's running settings on the Settings pages ([SETTINGS.md](SETTINGS.md)); set the retention policy ([RETENTION.md](RETENTION.md)); the firewall ([FIREWALL.md](FIREWALL.md)); see and decide the platform's own vulnerabilities ([VULNERABILITIES.md](VULNERABILITIES.md)); change the rest when that is built | | | | ✓ |
| Indexes | | `*`, `_metrics` | `*`, `_metrics` | `*`, `_metrics` | `*`, `_*` |

Why it is shaped this way, and what was left open, is in
[decisions/RBAC.md](decisions/RBAC.md).

Every capability's feature is built (the last reserved one, `macros.write`,
came with macros in #131). `operations.run` and `upgrades.run` were split
from `services.control` in 1.6.0 (#412): before, restarting a service and
reading its logs came with restore, the backup passphrase, cluster
changes and upgrades. On the upgrade to 1.6.0 every custom role, and
every API token with a capability list, that holds `services.control` is
given both new capabilities, once, with a `role.migrate` (or
`token.migrate`) line in the audit log and the configuration history, so
nobody loses what they could do; take them away afterwards to narrow a
role, and they stay away, through a rollback to 1.5 and the upgrade
back too: `capability-lists.json` records each list this release
writes that holds `services.control` without both new capabilities,
and only a list a release before 1.6.0 wrote (a role or token made or
changed on 1.5 meanwhile) is widened again (D412-17).

**`services.control` on input** (*deprecated since 1.6.0*, D412-15). A
capability list a client writes, for a role (`POST /api/roles`, `PATCH
/api/roles/{name}`, `logline roles add|set --caps`) or a token (`POST
/api/tokens`), that names `services.control` and neither
`operations.run` nor `upgrades.run` is read as 1.5 meant it: it gets
both, so a script written for 1.5 that makes a role or token to run
backups or upgrades keeps working. For a token, and for a role made
through the API, only the ones the caller holds are added (D412-16).
The answer carries a `deprecation` note saying what was added (the CLI
prints it), the audit line has it too, and the list reads back with the
new names. A list that names either new capability is taken as
written; to give `services.control` alone, send `"exact_capabilities":
true` (or `--exact-caps`), as the Roles and token pages do. 2.0 takes
every list as written. The built-in roles hold what the release ships:
only `admin` has any of the three. Elsewhere in the docs, "admins" means
accounts holding the capability in this table that the action needs.

### Index access

An index list is a set of patterns: an index name, a name with `*` as a
wildcard (`app-*`, `*-prod`), `*` for every ordinary index and `_*` for
the platform's own (`_internal`, `_audit`, `_metrics`). A pattern that
does not start with an underscore never reaches an underscore index, as
`index=*` in a search does not, so `_internal` and `_audit` are admin-only
unless a role or account names them. The built-in roles below `admin`
hold `*` and `_metrics`: the host and component metrics
(#5) are what the
Health page's trend charts search, so anyone with `health.read` can draw
them, and the name without a wildcard grants exactly that index. An
empty list reads nothing, and so does a role
whose `roles.json` entry has no `indexes` key at all: only the explicit
list `*`, `_*` (what `admin` holds) lifts the condition, so nothing can
widen access by being missing.

The planner puts the list into the base `WHERE` of every query, beside
the time range; every later command only narrows that, and `join`,
`append` and subsearches are refused by the planner, so no search, job,
dashboard panel or API call reads around it. A search over an index the
account may not read finds nothing, exactly as one over an index that
does not exist. The data sources and the fields of an index on the search
page leave such indexes out the same way.

An account can have an index list of its own (Users page, or `logline
users indexes`), which replaces its role's; setting it needs `roles.write`.

### Nobody grants more than they hold

An account can only create or change a role, assign one, set an index
list or map an SSO group to a role when what it hands out is within its
own capabilities and indexes; and with `users.write` it can only manage
(change, reset, disable, delete) accounts whose access it holds itself.
Nobody can change their own role or index list or disable or delete
themselves from the UI or API. The last active admin cannot be demoted,
disabled or deleted. Admins hold everything, so for them none of this
bites; it is what makes a custom "helpdesk" role with `users.write` safe.
`tokens.write` is the one capability left out of the comparison: it
makes only the holder's own tokens, which act within the holder's
access, so an account may grant `readonly` without holding it.

### Objects that run as their owner

Saved searches (scheduled or run from their page), a dashboard's
scheduled reports and embed links, summaries and Unusual activity alerts
run as the account that owns them, with that account's indexes of the
moment. Two rules keep that from reaching further than the owner, or the
person changing it, may (#412, D-SEC-2):

- **A change by someone else needs access that covers the owner's.**
  When an account other than the owner changes what such an object runs
  or where its results go (a saved search's query, time range, health
  check, schedule, alert or actions, or runs it now; a dashboard's
  searches, inputs, range or panel searches while it has reports or
  embed links, its reports, or a new embed link; a summary's settings, a
  rebuild or a backfill; an Unusual activity alert's rule), the
  change is refused unless the editor's indexes cover the owner's of now
  and the editor holds the capabilities the object's features need
  (`search`; for a saved search's schedule `searches.schedule`, for its
  alert `alerts.write`; for a dashboard `dashboards.read`). The refusal is
  `403` with `kind: "owner_access"` and the owner's name: "your access
  does not cover the owner's; ask the owner, or an admin who holds it".
  It is audited under the change's event with the owner. A title,
  description, tags, sharing or layout change is not a change of what
  runs. Admins hold every index, so for them nothing changes; it is what
  makes a delegated admin with `searches.admin` or `dashboards.admin` and
  a narrow index list safe.
- **An owner who may no longer, stops it acting as them.** When the
  owner is deleted, disabled, no longer holds `search` (and, for a
  dashboard, `dashboards.read`), or may read no index, a scheduled search
  or a report fails its run with the reason, an embed link answers 404,
  and the object's page says so (`owner_problem` in the API). The Health
  page's **run-as owners** check counts them. A summary keeps filling,
  since its readers are checked against its indexes themselves, but a
  rebuild needs an owner who may.

The built-in alerts are the platform's: they run with every index, so
their search, time range and health check are read-only for everyone,
admins included (`403` with `kind: "builtin"`); their schedule,
threshold and actions stay editable with `searches.admin`, and
**Duplicate** on the page of a built-in with a search makes a copy owned
by the editor, which runs with the editor's indexes.

A token's own index list goes with everything it runs: a dashboard
exported as PDF or SVG through a token is drawn over the token's indexes,
not its owner's whole access.

### Lookups and shared results

Lookups are read by every account that may search, whatever indexes it
may search ([LOOKUPS.md](LOOKUPS.md)); there is no per-lookup access
list. So a search that writes one with `outputlookup` copies rows from
its indexes to every searcher: the search says so in a message, and the
lookup records the indexes of the search that wrote it (`written_from`),
which the Lookups page shows. Sharing a search job's results by link
(D358-3) works the same way: when the job read an index some account that
may search cannot, the share answers a `warning` ("readers outside these
indexes will see the rows"), which the search page shows.

### SSO group mapping

For accounts that sign in through OIDC or LDAP (the next section):
directory groups map to roles (`GET`/`PUT /api/sso/mapping`, or the Roles
page). An account gets every role one of its groups maps to (group names
match without regard to case; several roles add up and the account holds
the union of their capabilities and indexes), else the default role, or,
with *deny unmapped*, its sign-in is refused. With neither set the default
role is `readonly`. The mapping is applied at every sign-in, so a change
to it, or to the directory, reaches an account the next time it signs in;
a session already open keeps its roles until it ends (twelve hours at
most).

Roles, the changes to built-in ones and the mapping live in `roles.json`
in the data directory (mode 0600); an account's own index list is in
`users.json`. Like those files, the CLI may change it while the engine runs.

## SSO sign-in

Single sign-on (#7; DESIGN.md
section 11) adds identity providers next to the local accounts: OpenID
Connect for Okta, Microsoft Entra ID and any other issuer, SAML 2.0
(#101) for the
tenants and providers that only speak it, and LDAP for Active Directory,
OpenLDAP and the like. Administrators set them up on the Authentication
page (`settings.write`), test one before turning it on, and the sign-in
screen shows what is on: a *Continue with …* button per OIDC or SAML
provider, and a *Sign in with* choice on the username and password form
when an LDAP provider exists. The local admin keeps signing in whatever
the providers do.

**Accounts.** An identity gets an account the first time it signs in
(just-in-time provisioning), named after the provider's username claim or
attribute (lower case; an e-mail address is fine), with its display name
and e-mail, and found again by provider and subject (the OIDC `sub`, the
LDAP DN, the SAML NameID), so a renamed user keeps the account and its
dashboards. The
account has no password here and no role of its own: at every sign-in
its roles are what the group mapping gives its groups, and `user.roles`
and `user.groups` say what they were last time. An administrator may
still disable it, delete it, give it a display name or an own index
list; a role change or a password reset answers 400, and the local
sign-in form treats it as a wrong password. SSO admins do not count as
the last admin: the last enabled local admin can never be demoted,
disabled or deleted, so there is always a way in when the provider is
down. A sign-in whose username belongs to another account (a local one,
or one of another provider or subject) is refused with that reason;
link the identity to that account (below), or rename or delete that
account first. Deleting a provider leaves its accounts in place and
unable to sign in.

**Linking an identity to a local account.** A local account can also
sign in through a provider by linking its identity there, from the
Account page (*Sign-in providers*): *Link* starts the provider's
sign-in, and when it comes back the identity that signed in is
attached to the account that started it. An LDAP identity is linked by
typing its directory username and password on the same page, under the
lockout policy. Both are proved: the account is signed in here, and the
identity signs in at the provider. Nobody else can link an account: not
an administrator, and never by a matching username or e-mail address,
since either would hand the account to whoever holds that name at the
provider. The start is a `POST` from the browser session
(`POST /api/auth/link/{id}`), so another site cannot start a link in a
signed-in browser.

After the link, that identity's sign-ins reach the local account. The
account keeps its role, its index list and its password: the group
mapping does not apply to it, so a directory change can neither demote
nor promote it, and its password still signs in when the provider is
down. One identity reaches one account: an identity that has its own
account, or is linked to another, is refused (delete that account, or
unlink it there, first), and an account links at most one identity per
provider. *Unlink* on the Account page, or on the Users page for an
administrator (`DELETE /api/users/{name}/links/{provider}`), ends it.
The audit log has `user.link` and `user.unlink` with the provider and
the subject, and a linked sign-in's `login` line names the account it
reached (`linked`). The links are on the account as `links` (provider,
subject, username, when), in the configuration history with it.

**Sign-ins waiting at a provider.** Starting an OIDC or SAML sign-in
needs no account, so the engine keeps at most 10,000 of each waiting
for the provider's answer, and at most 20 from one client (an address,
an IPv6 `/64`; a link counts against the account that asked for it).
Past either the start answers `429` with `Retry-After: 60`; the ones
that waited out their ten minutes are dropped once a minute.

**OIDC.** The authorization code flow with PKCE, a `state` the browser
must bring back in a cookie (`logline_oidc`, SameSite=Lax, ten minutes)
and a `nonce` the ID token must carry; discovery at
`<issuer>/.well-known/openid-configuration` (cached an hour), the ID
token verified against the issuer's keys ([coreos/go-oidc](https://github.com/coreos/go-oidc)).
Claims the ID token lacks are read from UserInfo, which is where Okta
puts the groups unless its authorization server adds them to the ID
token. The redirect URL to register at the provider is
`<public URL>/api/auth/oidc/<id>/callback`; the public URL is the one
the request came in on unless set on the Authentication page (behind a
proxy, list the proxy under Trusted proxies so the scheme and host come
from its headers, or set the public URL).
Presets fill the claim names and scopes: *Okta* (`preferred_username`,
the `groups` scope and claim), *Microsoft Entra ID* (issuer
`https://login.microsoftonline.com/<tenant id>/v2.0`; add the groups
claim under Token configuration and pick a name form, or map the group
object ids; the scopes include `User.Read` for the overage below) and
*Other* (Keycloak, Authentik, Dex, Google Workspace). The issuer must be
https except on localhost.

**Entra's groups overage.** When an account is in more groups than fit
in a token (200 in a JWT), Entra leaves the groups claim out and says so
with `_claim_names` (or `hasgroups`). For a provider with the Entra
preset, or with `graph_groups` set ("Read the groups from Microsoft
Graph" on the form), the sign-in then reads the account's memberships,
direct and transitive, from Microsoft Graph with its own access token:
`GET https://graph.microsoft.com/v1.0/me/transitiveMemberOf/microsoft.graph.group?$count=true&$select=id,displayName&$top=999`,
following `@odata.nextLink` on Graph's host only, up to 5,000 groups.
Each group counts by its object id and, when Graph gives it, its display
name, so the mapping may name either, as with LDAP's name and DN. The
delegated permission this needs is `User.Read`, the least Graph asks for
the signed-in user's own memberships; an Entra provider saved before
this needs `User.Read` added to its scopes and granted to the
application. The token's `_claim_sources` value is not used, as
Microsoft advises. When Graph refuses, the sign-in carries on without
groups (the default role, or the refusal for unmapped accounts), and the
warning in the audit line and the try says which permission is missing.
SAML has no delegated token to call Graph with; Entra's SAML overage
(past 150 groups) is not read.

**SAML.** SAML 2.0 Web Browser SSO, service-provider initiated: the
*Continue with* button leaves for the identity provider's single
sign-on URL with an AuthnRequest (the HTTP-Redirect binding, deflated
and base64) and a relay state the browser must bring back in a cookie
(`logline_saml`, ten minutes; SameSite=None over TLS, since the
provider's answer is a cross-site POST), and the provider posts its
Response to the assertion consumer service
`<public URL>/api/auth/saml/<id>/acs` (the HTTP-POST binding). The
engine publishes its own metadata at `<public URL>/api/auth/saml/<id>/metadata`,
which is also its entity id unless `sp_entity_id` says otherwise; a
provider is registered from that URL, or from the ACS URL and the entity
id typed in. The identity provider is described by its metadata, fetched
from `idp_metadata_url` (https) every time the provider is saved or
pasted as `idp_metadata`, which fills `idp_entity_id`, `idp_sso_url` and
`idp_cert_pem`; without metadata the three are typed. The response is
verified without a third-party library: the XML signature on the
response or on the assertion (RSA or ECDSA with SHA-256, SHA-384 or
SHA-512 over exclusive or inclusive canonicalization, ECDSA against an
EC certificate with the signature value as XML-DSig 1.1 writes it; SHA-1
only when `allow_sha1` is set for a provider that cannot do better)
against the pinned
certificates, never the one the message carries; exactly one assertion,
directly inside the response, is accepted, and the signed element must
be that assertion or the response around it, so a second assertion
smuggled in next to a signed one is refused; then the status, the
`InResponseTo` of the request this browser sent (a response answering
no request, that is a sign-in started at the provider, is refused unless
the provider allows those, below), the
`Destination` and the bearer confirmation's `Recipient` against the ACS
URL, the audience against the entity id, `NotBefore` and `NotOnOrAfter`
with three minutes of clock skew. An encrypted assertion is opened with
the engine's key (below) and then checked the same way. The account is
named after the NameID, or after `username_attr` when set; the display
name, e-mail and groups come from `display_attr`, `email_attr` and
`group_attr`, each matching an attribute's `Name` or `FriendlyName`.
The subject the account is found again by is the NameID, unless its
format is *transient* (a new value every sign-in): then it is the
username, and the try says so. Presets: *Okta (SAML)* (attribute
statements `email`, `displayName`, a group attribute statement
`groups`), *Microsoft Entra ID (SAML)* (the `emailaddress`,
`displayname` and `groups` claim URIs; the App Federation Metadata Url
is the metadata URL) and *Other* (ADFS, Shibboleth, Keycloak,
SimpleSAMLphp, PingFederate: `mail`, `displayName`, `groups`). The
metadata may also name the provider's single logout service and its
artifact resolution service, which the provider keeps as `idp_slo_url`
and `idp_artifact_url` for the two features below.

**The engine's SAML key.** A provider that needs the engine to sign
gets a key of the engine's own when it is saved: an RSA 2048 key and a
self-signed certificate for ten years, made for that provider. The
identity provider trusts the certificate by pinning it, from the
engine's metadata (a `KeyDescriptor` for signing and one for
encryption), not through a chain. The key is sealed with the master key
in `sso.json` like the client secrets, never returned by the API (the
provider says `sp_key_set` and shows `sp_cert`), and left out of the
configuration history. *Renew the key* on the provider's form
(`POST /api/sso/providers/{id}/sp-key`) makes a new one and keeps the
old one as the previous, listed in the metadata for encryption until
the next renewal; the provider must read the metadata again (or be
given the new certificate) before requests signed with the new key
verify. The provider test shows the engine's certificate and its
fingerprint, and the audit log has `sso.provider.key`.

**Signed requests.** With `sign_requests` ("Sign the requests with this
engine's key" on the form) the AuthnRequest carries a signature on the
HTTP-Redirect binding, `SigAlg` RSA-SHA256 and `Signature` over the
`SAMLRequest`, `RelayState` and `SigAlg` parameters exactly as they are
encoded, as the binding specifies, and the metadata says
`AuthnRequestsSigned="true"`. Turn it on for providers that refuse
unsigned requests (Keycloak's *Client signature required*, ADFS with
request signing, Entra's *Require verification certificates*).

**Encrypted assertions.** A provider may encrypt the assertion for the
engine's certificate (from the metadata). The engine opens it with its
key, or with the previous key after a renewal: the content key with
RSA-OAEP (`xmlenc#rsa-oaep-mgf1p`, or `xmlenc11#rsa-oaep` with its
digest and MGF1 hash) and the assertion with AES-128, -192 or -256 in
CBC or GCM. RSA PKCS#1 v1.5 key transport (`rsa-1_5`) is refused, as it
is open to padding oracle attacks; set the provider to OAEP. The
response's signature, when there is one, is checked over the encrypted
form as it came; the opened content must be exactly one assertion, which
is then checked as one in the clear is, its own signature included, so
encryption opens no way around those checks. With `want_encrypted` the
provider refuses an assertion that arrives in the clear, and the engine
makes its key when the provider is saved. The try and the login's audit
line say `encrypted`. An encrypted assertion with no key of the
engine's answers with what to do: make a key and give the provider the
metadata.

**Sign-ins started at the provider.** A provider's portal may offer a
tile that posts a response to the ACS without a request from the engine.
Those are refused unless the provider has `allow_idp_initiated`, since
the request is what keeps a response from being replayed and from
signing a browser in as someone else. With the switch on, a response
that answers no request is accepted, and the engine guards what the
request binding did:

- the assertion must say when it expires, and its id is recorded in the
  state store (`saml-assertions.json`, shared by a cluster's engines,
  each id kept until it expires) so a second presentation is refused
  on any engine;
- the assertion must name this engine's entity id as its audience and
  its ACS as the bearer confirmation's recipient (an assertion answering
  the engine's request may leave either out, the request's id binding
  it; one answering none has nothing else, D417-20);
- the relay state is used only as a path on this engine to land on
  (`/#dashboards`), never as a URL;
- a response that does answer a request is not taken this way.

**Single logout.** With `single_logout` (the provider's metadata must
offer an HTTP-Redirect `SingleLogoutService`) a SAML sign-in records
the NameID and the provider's session index on its session, and the
engine's metadata names its own single logout service,
`<public URL>/api/auth/saml/<id>/slo`, on the redirect and POST
bindings. Signing out of the engine ends the session here, then sends
the browser to the provider with a LogoutRequest the engine signs
(redirect binding, RSA-SHA256) naming that NameID and session index; the
provider's LogoutResponse comes back to the SLO service, must answer
that request and be signed, and lands on the sign-in screen. A
LogoutRequest the provider sends there (another application signed
out, or the provider's own sign-out) must be signed (the query
signature on the redirect binding, the XML signature on the POST
binding), addressed to this engine and unexpired; it ends every
session of that NameID from this provider, on every engine, limited to
the session indexes it names, and is answered with a signed
LogoutResponse to the provider's response location with the relay
state it came with. An encrypted NameID in a LogoutRequest is not
supported. The audit log has `logout` with `single_logout` (`done`,
`provider` with the NameID and how many sessions ended, or `refused`
with the reason). Keycloak, with *Force artifact binding* on for the
client, sends its own front-channel LogoutRequest unsigned, which the
engine refuses (an unsigned request could sign anyone out); turn that
setting off where logouts start at Keycloak, or sign out from the
engine, whose request Keycloak answers signed either way.

**The artifact binding.** With `binding` set to `artifact` (the
provider's metadata must offer a SOAP `ArtifactResolutionService`) the
AuthnRequest asks for the response by artifact, and the engine's
metadata lists an HTTP-Artifact assertion consumer service at the same
ACS URL. The provider sends the browser back with `SAMLart` (a GET or a
POST); the engine checks it is a SAML 2.0 artifact whose source is the
provider's entity id, then fetches the response from the artifact
service with an ArtifactResolve it signs (an enveloped XML signature,
RSA-SHA256), over SOAP and HTTPS (http only on localhost). The
ArtifactResponse must answer that request and, when signed, verify; the
Response inside it is checked exactly as a posted one is. The assertion
never passes through the browser; the cost is a connection from the
engine to the provider. The login's audit line says `binding:
artifact`.

The risk that remains is login CSRF: another site can post an assertion
of its own to a browser and sign it in as that identity. The form says
so beside the switch; leave it off unless the portal needs it. The
login's audit line says `started_at: provider`.

**LDAP.** `ldaps://` or `ldap://` with StartTLS (plain `ldap://` only on
localhost), the directory's CA pinned with a PEM when it is not public.
With a service account (`bind_dn`) the engine binds as it, finds the user
under `base_dn` with `user_filter` (`{username}` is the name typed,
escaped), binds as the user to check the password, binds as the service
account again and reads the groups; without one it binds as
`user_dn_template` with the name filled in and reads what the directory
lets the user see. Groups come from the user's `group_attr` (`memberOf`)
and from a search with `group_filter` (`{dn}` and `{username}` are the
user's) under `group_base_dn`; the *Active Directory* preset follows
nested groups through `LDAP_MATCHING_RULE_IN_CHAIN`, the *OpenLDAP*
preset matches `member`, `uniqueMember` and `memberUid`. Each group is
known by its `group_name_attr` (`cn`) and by its DN, so the mapping may
name either. An empty password is refused before the directory is
reached (an LDAP bind with no password is an anonymous bind and would
succeed), a wrong one, an unknown user and a user matched twice all
answer *invalid username or password*, and the lockout policy applies to
the name typed and the client address as for local accounts. When the
directory does not answer the sign-in says so (502) and does not count
as a failure. Binds wait for a turn as hashing does (Passwords, above):
`503` with `{"kind":"busy"}` when none comes in five seconds.

**Testing a provider.** `POST /api/sso/providers/{id}/test`: for OIDC,
discovery against the issuer, with what it does not list of the scopes
and claims asked for; for SAML, the signing certificates with their
lifetimes and fingerprints (a certificate expired or expiring within
thirty days is a warning; an expired one still verifies, since the trust
is in the metadata, not in a chain), the engine's own endpoints, and,
when the provider has a metadata URL, whether the metadata there still
matches what is stored (a rotated certificate shows up here before a
sign-in fails; saving the provider again takes it); for LDAP, the
connection and the service bind, or, with `{username, password}` in the
body, the whole sign-in as the form would run it, step by step, with the
DN, the attributes, the groups and the roles the mapping gives them,
without making or changing an account. A real OIDC or SAML sign-in is
tried through `GET /api/sso/providers/{id}/try` (`settings.write`): the
administrator signs in at the provider in a new tab and the callback (or
the ACS) shows the identity, the claims or attributes it came from, what
was signed and the roles it would get, again without an account or a
session changing. A provider can be tested while it is off.

**Storage.** `sso.json` in the data directory, mode 0600, holds the
providers; the client secret and the bind password are encrypted with
the master key ([INSTALL.md](INSTALL.md) "The master key"), as the HEC
tokens in `inputs.json` are, and in the clear only where the engine runs
without one (a development checkout). The API never returns a secret,
only whether one is set, and a provider saved back without one keeps the
stored one. A SAML provider's own secret is the engine's key, when it
has one (above), sealed the same way; the provider's certificates are
public.

## API tokens

Every account makes its own tokens: all four built-in roles hold
`tokens.write` (the `readonly` role since #364), and a custom role holds
it when an admin gives it. A token is made on the Account page or with
the API from a browser session, shown once, stored as a SHA-256 hash,
and prefixed `ll_` so leaks are easy to grep for. A token acts as its
owner, cut down to what was chosen when it was made, and never holds
more than its owner does at each use: a role change, a lost index or a
disabled account reaches every token at once. Scope `search` can only
call the search endpoints; scope `full` acts with the owner's
capabilities as they are at each use. Optional expiry (at most ten
years); last use is recorded. Tokens cannot create tokens or change
passwords.

**The token builder.** The Account page makes a token in one form:

- *What it is for*, as presets that fill the options below and can be
  changed after: search from scripts (`search` scope, 90 days), a
  dashboard screen (`full`, `search` and `dashboards.read`, a year), one
  saved search's results (a year), full API access (30 days).
- The name, the scope, and the expiry: a day, a week, 30 or 90 days, a
  year, never, or a date (it stops at the end of that day).
- The indexes: all the owner may read, or some of them, picked from the
  owner's own patterns and the indexes they reached in the last week,
  with a field for a pattern, checked as the API checks it.
- The capabilities: all the owner's, or some, as a checklist of the
  ones the owner holds, grouped and explained.
- The saved search, picked from those the owner can see.
- Whether it reads search results other people share (below).

A summary beside the form says what the token will and will not be
able to do, with an example request; the new token is shown once with
a copy button, and the example request with it filled in. The tokens
table says each token's restrictions in words, its expiry and its last
use, with Revoke.

Either scope may be narrowed to some of the owner's indexes: the token
takes a list of index patterns at creation, each covered by what the
owner may read at that moment (`web`, `app-*`; `_audit` only for an
owner who reads `_*` or `_audit`). At every use, and again when a
queued search job of the token's runs, the token's access is the owner's
current access cut down to those patterns, so a pattern the owner has
since lost is dropped and a token never reaches more than its
owner does now; an owner who loses every pattern leaves the token
reading nothing. The tokens table and `logline users tokens` show the
list, `GET /api/auth/me` under the token shows the resolved access, and
the `token.create` audit line carries the list. A token without a list
reads all its owner may.

A token may also be narrowed to some of its owner's capabilities
(`capabilities` at creation, each one the owner holds then): at every
use its capabilities are the owner's current ones cut to that list, as
its indexes are, so a token for a dashboard screen can hold `search`
and `dashboards.read` and nothing else, and a capability the owner
loses is gone from the token too. Scope `search` still keeps any token
to the search endpoints, and a `search` token, or one for a saved
search, whose list leaves out `search` is refused.

A token for one saved search (`saved_search` at creation, a search the
owner can see) may call only `GET /api/saved/{id}/results` for that
search, and everything else answers 403 naming the search. The engine
runs the saved query under the owner's access, narrowed by the token's
indexes and capabilities (it needs `search`), under the same caps as
any search, and returns what `POST /api/search` would; the alert's
actions never fire from it. The search's time range applies; `?limit=`
bounds the raw events. If the owner can no longer see the search, the
answer is 404. Wallboards and ticketing integrations poll a result this
way without a token that can run any search.

**Shared results.** A search job shared by link is open to every
signed-in account that may search, whatever its index access
([JOBS.md](JOBS.md), "Sharing a result"). A token reads such a job only
when its `shared_results` allows it. The setting is taken at creation;
left out, it is on for a token without an index list and off for one
with an index list (an owner who narrowed the indexes most likely wants
the token kept to them), and tokens made before the setting existed
follow the same rule. A token whose `shared_results` is off reads a
shared job only as it would were it not shared: its owner's own job
whose indexes its own cover, or any job for an owner with
`searches.admin`; anything else reads as 404. Sessions are not
affected. The tokens table, `logline users tokens`,
`GET /api/tokens`, `GET /api/auth/me` under the token and the
`token.create` audit line (with the expiry) show it. Why it is shaped
this way is in [decisions/TOKEN-BUILDER.md](decisions/TOKEN-BUILDER.md).

```bash
curl -H "Authorization: Bearer ll_..." http://127.0.0.1:8000/api/saved/web-errors/results
```

```bash
curl -H "Authorization: Bearer ll_..." -H "Content-Type: application/json" \
  -d '{"query":"index=web | stats count by status","earliest":"-24h"}' \
  http://127.0.0.1:8000/api/search
```

An installed engine serves its UI and API over HTTPS with a certificate
from the installer's local CA, which curl does not trust by default.
The token page's "Try it" command says how, from what `GET /api/tokens`
answers under `tls`: on the engine's host,
`--cacert /etc/logline/tls/ca.crt` with `https://localhost`; from another
machine, `-k --pinnedpubkey 'sha256//...'`, which skips the CA but checks
the engine's own key. With a public certificate (`--acme-email`, or
`LOGLINE_TLS_CERT`) no option is needed.

## Audit log

`audit/audit.jsonl` under the data directory, one JSON object per line:
time, event, actor, how they were authenticated (`session`, `token`,
`cli`), client address, target, success, a short error, and the
`request_id` of the HTTP request that caused it (the same id is on the
engine's request log line and in the `X-Request-Id` response header).
Events: `login` (an SSO sign-in carries the provider, the subject, the
groups, the roles and the roles before when they changed, a SAML one
which parts were signed; a failed one the stage and the reason), `logout`, `password.change`, `user.create`
(`jit: true` for an account an SSO sign-in made),
`user.update` (with the role and index list before and after),
`user.password.reset`, `user.delete`, `role.create`, `role.update` (with
the capabilities and indexes before), `role.delete`, `sso.mapping.update`
(with the mapping before), `sso.provider.update` and
`sso.provider.delete` (the settings without the secrets, and the
settings before), `sso.provider.test` (the type and the username tried),
`sso.public_url.update`, `token.create`,
`token.revoke`, `search` (with the query, range, limit, result count,
whether the cap was hit, elapsed time, the generated SQL, the
in-engine commands and the per-stage timing), `service.restart` and
`service.logs`. Refused requests are audited too, one line per account and
route a minute so a client retrying cannot flood the log: `auth.forbidden`
(a `403` because the caller lacks the capability, the target the route)
and `auth.disabled` (an API token of a disabled account). The one-time
role changes of an upgrade are `role.migrate` and `token.migrate`. The
endpoint matrix above names each changing route's events. Secrets never
appear. On an installed host the `self-audit` input tails the file into
`index=_audit` ([SELF-LOGGING.md](SELF-LOGGING.md)).

## Endpoints

| Method and path | Needs | Purpose |
|---|---|---|
| `POST /api/auth/login` | anyone | `{username, password, provider}`; `provider` names an LDAP provider, empty is a local account; sets the cookie; answers the account and its `access` |
| `GET /api/auth/providers` | anyone | the enabled SSO providers: `id`, `type`, `name` |
| `GET /api/auth/oidc/{id}/start` | anyone | leaves for the OIDC provider (302) |
| `GET /api/auth/oidc/{id}/callback` | the provider's redirect | finishes the sign-in and sends the browser to `/`, or to `/?sso_error=…` with the reason |
| `GET /api/auth/saml/{id}/start` | anyone | leaves for the SAML identity provider with an AuthnRequest (302) |
| `POST /api/auth/saml/{id}/acs` | the provider's form post | the assertion consumer service: verifies the response, finishes the sign-in as the OIDC callback does |
| `GET /api/auth/saml/{id}/metadata` | anyone | the engine's SAML metadata for the provider to read (`application/samlmetadata+xml`) |
| `POST /api/auth/logout` | session | ends the session |
| `GET /api/auth/me` | signed in, search tokens too | who am I, `access` (`role`, `capabilities`, `indexes`, `own_indexes`), must-change flag; under a token, `token`: its options without the hash, `shared_results` included |
| `POST /api/auth/password` | session | `{current, new}` |
| `GET/POST /api/auth/saml/{id}/slo` | none | the single logout service: the provider's LogoutResponse or LogoutRequest, signed |
| `GET /api/auth/saml/{id}/acs` | none | the assertion consumer service for an artifact (`SAMLart`); a posted response comes by `POST` |
| `POST /api/sso/providers/{id}/sp-key` | `settings.write` | renew the engine's SAML key for the provider, keeping the old one for decryption |
| `POST /api/auth/link/{id}` | session, local account | link a provider's identity: `{redirect}` to send the browser to for OIDC and SAML; `{username, password}` in the body for LDAP, which links at once |
| `DELETE /api/auth/link/{id}` | session, local account | unlink one's own identity of that provider |
| `GET/POST /api/users` | `users.write` | list, create (`password` optional: generated and returned once) |
| `PATCH /api/users/{name}` | `users.write` | `{display_name, role, disabled, indexes, search_limits}`; `indexes` (a list, or `null` for the role's) and `search_limits` (the account's own, `{}` for the roles') need `roles.write`; neither is one's own to change |
| `POST /api/users/{name}/password` | `users.write` | reset; returns a temporary password when none given |
| `DELETE /api/users/{name}` | `users.write` | delete with sessions and tokens |
| `DELETE /api/users/{name}/links/{provider}` | `users.write` | unlink an account's identity of that provider |
| `GET /api/roles` | `users.write` or `roles.write` | every role with its account count, and the capabilities with their descriptions |
| `POST /api/roles` | `roles.write` | create `{name, description, capabilities, indexes, search_limits, exact_capabilities}`; `services.control` without `operations.run` or `upgrades.run` gets them, with a `deprecation` note, unless `exact_capabilities` ("Roles and capabilities") |
| `PATCH /api/roles/{name}` | `roles.write` | `{description, capabilities, indexes, search_limits, exact_capabilities}`; built-ins take everything but the capabilities; `search_limits` replaces the role's whole set (`{}` clears it); `capabilities` read as for `POST` |
| `DELETE /api/roles/{name}` | `roles.write` | delete a custom role no account holds (409 otherwise) |
| `GET/PUT /api/sso/mapping` | `roles.write` | `{groups: {group: [roles]}, default_role, deny_unmapped}` |
| `GET /api/sso/providers` | `settings.write` | every provider without its secrets (`client_secret_set`, `bind_password_set`), the presets, `public_url`, `redirect_base`, the redirect URL per OIDC provider and `saml_endpoints` (ACS, metadata, entity id) per SAML provider |
| `PUT /api/sso/providers/{id}` | `settings.write` | create or replace a provider; a blank secret keeps the stored one; the type cannot change; a SAML provider with `idp_metadata_url` has the metadata fetched first |
| `DELETE /api/sso/providers/{id}` | `settings.write` | delete; its accounts stay |
| `POST /api/sso/providers/{id}/test` | `settings.write` | OIDC: discovery; SAML: the certificates, the endpoints and whether the metadata at its URL still matches; LDAP: connection and service bind, or the whole sign-in with `{username, password}` |
| `GET /api/sso/providers/{id}/try` | `settings.write` | a real OIDC or SAML sign-in whose end shows the result instead of signing in |
| `PUT /api/sso/public-url` | `settings.write` | `{public_url}`; empty goes back to the request's own |
| `GET/POST /api/tokens` | `tokens.write` (listing: or `tokens.admin`) | own tokens (`?all=1` with `tokens.admin`), each with its `shared_results`, and `capabilities`, the caller's with their descriptions, for the builder; create, from a session only, `{name, scope, ttl_hours, indexes, capabilities, saved_search, shared_results, exact_capabilities}` (`capabilities` read as for `POST /api/roles`, adding only what the caller holds): `scope` `search` (the default) or `full`, `ttl_hours` 0 (no expiry) to 87600, `indexes` optional patterns within the caller's own, `capabilities` optional, each one the caller holds (with `search` for a `search` or saved-search token), `saved_search` a search the caller can see, `shared_results` optional (the default: on without `indexes`, off with them); a bad option answers 400 with the reason |
| `DELETE /api/tokens/{id}` | `tokens.write` or `tokens.admin` | revoke own (`tokens.admin`: any) |
| `GET /api/dashboards`, `GET /api/dashboards/{id}` | `dashboards.read` | list, read ([DASHBOARDS.md](DASHBOARDS.md)); another account's private dashboards are left out and 404 |
| `POST /api/dashboards` | `dashboards.write` | create; the caller owns it; a shared one (`private: false`) or one with `shared_with` needs `dashboards.share` too |
| `PUT/DELETE /api/dashboards/{id}` | `dashboards.write` or `.admin` | change or delete own (`dashboards.admin`: any); `PUT` with the `updated_at` loaded answers 409 when it changed since; making one shared, or adding to its `shared_with`, needs `dashboards.share` |
| `POST /api/search`, `POST /api/parse`, `GET /api/datasources`, `GET /api/fields`, `GET /api/history` | `search`, search tokens too | search and the search page ([SEARCH.md](SEARCH.md)); only the indexes the account may read |
| `GET /api/searches` | `search`, search tokens too | searches running now: own (`searches.admin`: everyone's), with the caps |
| `DELETE /api/searches/{id}` | `search`, search tokens too | cancel a running search by its request id: own (`searches.admin`: any); someone else's reads as 404 |
| `GET /api/v1`, `GET /api/v1/openapi.json` | signed in, search tokens too | the versioned API's index and its OpenAPI 3.1 description ([JOBS.md](JOBS.md)) |
| `POST /api/v1/jobs`, `GET /api/v1/jobs` | `search`, search tokens too | submit a search job; list own (`searches.admin`: everyone's) |
| `GET /api/v1/jobs/{id}[/results]`, `DELETE /api/v1/jobs/{id}` | `search`, search tokens too | a job and its results; cancel and forget it. Own (`searches.admin`: any); someone else's reads as 404 |
| `GET /api/inputs`, `GET /api/sourcetypes[/{name}]` | `inputs.read` | inputs and sourcetypes, read-only ([INGESTION.md](INGESTION.md)) |
| `GET /api/health` | signed in, search tokens too | ClickHouse reachable, engine version |
| `GET /api/health/report` | `health.read` | the Health page ([HEALTH.md](HEALTH.md)) |
| `POST /api/services/{name}/restart`, `GET /api/services/{name}/logs` | `services.control` | service control through the helper |
| `GET`, `POST /api/ops`, `GET /api/ops/{id}` | `operations.run` or `upgrades.run` | the steps through the helper; starting one needs `upgrades.run` for an upgrade, a rollback, a release fetch or stage and the witness upgrade, `operations.run` for the rest ([SETTINGS.md](SETTINGS.md)) |
| `/api/upgrade...`, `/api/cluster/upgrades...` | `upgrades.run` | the Upgrade page, uploads, the update check and banner, a node's upgrade ([INSTALL.md](INSTALL.md)) |
| `/api/license...` | `services.control` (`GET /api/license/agreement`: signed in) | deprecated since 1.9.0 and removed in 2.0: each answers 200 with a `Deprecation` header, changes nothing and writes no audit line ([LICENSING.md](LICENSING.md), [VERSIONING.md](VERSIONING.md)) |
| `GET /api/settings` | `settings.write` | the authentication policy, search limits, Vector's paths and the engine's build, as the Settings pages show them |
| `PUT /api/settings/limits` | `settings.write` | the search limits' overrides; the root helper writes them and runs `logline tune` ([SEARCH-LIMITS.md](SEARCH-LIMITS.md)) |
| `GET`, `PUT /api/retention` | `settings.write` | the retention policy and what the events table carries ([RETENTION.md](RETENTION.md)) |
| `GET`, `PUT /api/firewall`, `POST /api/firewall/confirm`, `/preview`, `/check`, `GET /api/firewall/peers` | `settings.write` | who may connect to Logline's own listeners: the rules, a change (checked against the caller's own address, a trial for the UI's), the confirm, a preview over the peers, the verdict on an address ([FIREWALL.md](FIREWALL.md)) |
| `GET /api/saved[/{id}]`, `GET /api/saved/checks` | `search` | the saved searches, schedules and alerts the caller may see ([ALERTS.md](ALERTS.md)) |
| `POST /api/saved`, `PUT`, `DELETE /api/saved/{id}`, `POST /api/saved/{id}/run` | `searches.save` (own) or `searches.admin`; `searches.share`, `searches.schedule`, `alerts.write` for those parts | save, change, delete and run now |
| `POST /api/saved/builtins` | `searches.admin` | put back the deleted built-in alerts |
| `GET`, `PUT /api/mail`, `POST /api/mail/test` | `settings.write` | the SMTP settings alerts email with, and a test message |
| `GET /api/detections[/{id}]`, `GET /api/detections/mapping` | `search` | the Sigma rules of the Detections page and the logsource table ([DETECTIONS.md](DETECTIONS.md)) |
| `POST /api/detections`, `/api/detections/preview`, `/api/detections/test`, `/api/detections/bulk`; `PUT`, `DELETE /api/detections/{id}`; `PUT /api/detections/mapping` | `alerts.write` with `searches.schedule`, or `searches.admin` | review, import, change, turn on and off, test and delete rules; the operator's logsource rows |
| `GET /api/inbox...`, `GET /api/cases...` | `inbox.read` | the alert inbox, its items, cases, metrics and views ([INBOX.md](INBOX.md), "Endpoints") |
| `PATCH`, `POST /api/inbox/...`, `POST`, `PATCH /api/cases/...` | `inbox.triage` | triage items, bulk changes, cases and their timelines |
| `PUT /api/inbox/settings`, `DELETE /api/inbox/{n}`, `DELETE /api/cases/{n}` | `inbox.admin` | the inbox settings; delete items and cases |
| `GET /api/notifications`, `POST /api/notifications/read` | signed in | the bell: one's own notifications |
| `GET /api/lookups[/{name}]` | `search` | the lookup tables, one with its first rows, `?download=1` the CSV ([LOOKUPS.md](LOOKUPS.md)) |
| `PUT`, `DELETE /api/lookups/{name}` | `lookups.write` | upload or replace a lookup, change its description, delete it |
| `GET /api/intel`, `/api/intel/overview`, `/api/intel/indicators`, `/api/intel/indicator`, `/api/intel/feeds/{id}`, `/api/intel/presets`, `/api/intel/allowlist`, `/api/intel/settings`; `POST /api/intel/check` | `search` | the Threat Intel page: feeds, indicators, the matches from the indexes the caller may search, the check of values ([INTEL.md](INTEL.md)) |
| `POST`, `PUT`, `DELETE /api/intel/feeds...`, `POST /api/intel/preview`, `/api/intel/taxii/discover`, `/api/intel/build`, `PUT /api/intel/allowlist`, `/api/intel/settings` | `lookups.write` | add, change, refresh and remove feeds; the allowlist and the matching settings |
| `GET /api/geoip` | `search` | the GeoIP database `iplocation` reads, its attribution, and this engine's last load ([LOOKUPS.md](LOOKUPS.md), "GeoIP") |
| `PUT`, `DELETE /api/geoip`, `POST /api/geoip/uploads`, `GET`, `DELETE /api/geoip/uploads/{id}`, `POST /api/geoip/uploads/{id}/load` | `lookups.write` | upload and review a GeoIP database, load, replace and remove it |
| `GET /api/agents`, `/api/agent-fleet`, `/api/agents/{id}`; `/api/agents/setup`, `/api/agent-groups/...`, `/api/agent-keys/...`, `/api/agent-actions`, `/api/agent-configs/...`, `/api/agent-config-rollouts/...`, `/api/agent-filters/...` | `agents.read`; `agents.write` | the collection agents, their groups, configurations, jobs and enrollment keys ([AGENT.md](AGENT.md), "API") |
| `POST /api/agent/v1/{enroll,checkin,events}` | an enrollment key, then the agent's own credential | the agents' own endpoints, which take no session ([AGENT.md](AGENT.md)) |
| `GET /api/apps`, `/api/apps/library`, `/api/connectors/status`; `POST /api/apps/install`, `DELETE /api/apps/{name}` | `inputs.read`; `apps.write` | the apps and the connector inputs' states ([APPS.md](APPS.md), "API") |
| `GET /healthz` | anyone | `ok` or `degraded`, nothing else |

Error bodies carry `kind`: `auth` (401, sign in), `csrf`, `forbidden`
(403, with `capability` naming what the endpoint needs when that is why),
`owner_access` (403, a change to what someone else's object runs that
the caller's access does not cover), `builtin` (403, a built-in alert's
search),
`must_change_password`, `login` (bad credentials; 429 with `Retry-After`
when locked), `invalid` (400, a dashboard the store refuses, with what is
wrong), `conflict` (409, a dashboard that changed since it was loaded), `busy` (429 with `Retry-After`: too many searches running,
or too many jobs held, an endpoint's budget spent or too many sign-ins
waiting at a provider; see [SEARCH-LIMITS.md](SEARCH-LIMITS.md) and [JOBS.md](JOBS.md);
503 with `Retry-After` when no turn to check a password came in time), `not_found` (404, a job). A search counts against the
account that runs it, so an API token's searches count against its owner.

### Endpoint matrix

Every route the engine answers, generated from the server's route table
(`internal/server/routes.go`) by `go test ./internal/server -run
TestEndpointMatrix -update`; the test fails when this table and the
code differ. **Needs** is the guard: the capabilities that open the
route (any one of them), "signed in" for any account, or "none" for the
reviewed public routes, with the reason. **Audited as** is what the
route's handler writes to the audit log (read from the source), or why
it writes nothing. The handler checks more where an object is involved:
the owner, sharing, index coverage and the run-as rules below.

<!-- route-matrix:begin -->
| Method | Path | Needs | Notes | Audited as |
|---|---|---|---|---|
| any | `/` | none | the 404 for any other path |  |
| any | `/api/` | none | the JSON 404 for an API path nothing answers |  |
| GET | `/api/agent-actions` | `agents.read` or `agents.write` |  |  |
| POST | `/api/agent-actions` | `agents.write` |  | `agent.action.*` |
| GET | `/api/agent-actions/{id}` | `agents.read` or `agents.write` |  |  |
| POST | `/api/agent-actions/{id}/cancel` | `agents.write` |  | `agent.job.cancel` |
| GET | `/api/agent-config-rollouts` | `agents.read` or `agents.write` |  |  |
| POST | `/api/agent-config-rollouts/{id}/{action}` | `agents.write` |  | `agent.config.rollout.*` |
| GET | `/api/agent-configs` | `agents.read` or `agents.write` |  |  |
| POST | `/api/agent-configs/check` | `agents.read` or `agents.write` |  | no line: checks an agent configuration's draft; changes nothing |
| DELETE | `/api/agent-configs/{name}` | `agents.write` |  | `agent.config.delete` |
| GET | `/api/agent-configs/{name}` | `agents.read` or `agents.write` |  |  |
| PUT | `/api/agent-configs/{name}` | `agents.write` |  | `agent.config.update` |
| POST | `/api/agent-configs/{name}/diff` | `agents.read` or `agents.write` |  | no line: compares an agent configuration's draft with the stored one; changes nothing |
| POST | `/api/agent-downloads` | `agents.write` |  | `agent.download` |
| GET | `/api/agent-filters` | `agents.read` or `agents.write` |  |  |
| DELETE | `/api/agent-filters/{name}` | `agents.write` |  | `agent.filter.delete` |
| PUT | `/api/agent-filters/{name}` | `agents.write` |  | `agent.filter.save` |
| GET | `/api/agent-fleet` | `agents.read` or `agents.write` |  |  |
| POST | `/api/agent-groups/order` | `agents.write` |  | `agent.group.order` |
| DELETE | `/api/agent-groups/{group}/configs/{config}` | `agents.write` |  | `agent.config.unassign` |
| POST | `/api/agent-groups/{group}/configs/{config}` | `agents.write` |  | `agent.config.deploy`, `lookup.update`, `search` |
| DELETE | `/api/agent-groups/{name}` | `agents.write` |  | `agent.group.delete` |
| PUT | `/api/agent-groups/{name}` | `agents.write` |  | `agent.group.update` |
| POST | `/api/agent-groups/{name}/upgrade` | `agents.write` |  | `agent.rollout.start`, `lookup.update`, `search` |
| POST | `/api/agent-keys` | `agents.write` |  | `agent.key.create` |
| DELETE | `/api/agent-keys/{name}` | `agents.write` |  | `agent.key.delete` |
| POST | `/api/agent-keys/{name}/revoke` | `agents.write` |  | `agent.key.revoke` |
| POST | `/api/agent-rollouts/{id}/stop` | `agents.write` |  | `agent.rollout.stop` |
| PUT | `/api/agent-settings` | `agents.write` |  | `agent.settings` |
| GET | `/api/agent/v1/builds/{os}/{arch}` | none | the agent API: the agent's client certificate or token |  |
| POST | `/api/agent/v1/checkin` | none | the agent API: the agent's client certificate or token |  |
| POST | `/api/agent/v1/enroll` | none | the agent API: an enrollment key in the request |  |
| POST | `/api/agent/v1/events` | none | the agent API: the agent's client certificate or token |  |
| GET | `/api/agent/v1/install.ps1` | none | the agent install: an enrollment key in the request |  |
| GET | `/api/agent/v1/package/{os}/{arch}` | none | the agent install: an enrollment key in the request |  |
| GET | `/api/agents` | `agents.read` or `agents.write` |  |  |
| POST | `/api/agents/setup` | `agents.write` |  | `agents.setup` |
| DELETE | `/api/agents/{id}` | `agents.write` |  | `agent.remove` |
| GET | `/api/agents/{id}` | `agents.read` or `agents.write` |  |  |
| PATCH | `/api/agents/{id}` | `agents.write` |  | `agent.update` |
| POST | `/api/agents/{id}/certificate/{action}` | `agents.write` |  | `agent.cert.allow`, `agent.cert.revoke` |
| GET | `/api/agents/{id}/history` | `agents.read` or `agents.write` |  |  |
| GET | `/api/agents/{id}/tail` | `agents.read` or `agents.write` |  |  |
| GET | `/api/apps` | `inputs.read` |  |  |
| POST | `/api/apps/install` | `apps.write` |  | `app.install`, `app.upgrade` |
| GET | `/api/apps/library` | `inputs.read` |  |  |
| DELETE | `/api/apps/{name}` | `apps.write` |  | `app.remove` |
| DELETE | `/api/auth/link/{id}` | signed in |  | `user.unlink` |
| POST | `/api/auth/link/{id}` | signed in |  | `user.link` |
| POST | `/api/auth/login` | none | the sign-in itself |  |
| POST | `/api/auth/logout` | signed in | open while a password change is pending | `logout` |
| GET | `/api/auth/me` | signed in | search tokens too; open while a password change is pending |  |
| GET | `/api/auth/oidc/{id}/callback` | none | the OIDC provider returns the browser here; the state and the code are checked |  |
| GET | `/api/auth/oidc/{id}/start` | none | starts an OIDC sign-in |  |
| POST | `/api/auth/password` | signed in | open while a password change is pending | `password.change` |
| GET | `/api/auth/providers` | none | the sign-in page lists the providers before anyone is signed in |  |
| GET | `/api/auth/saml/{id}/acs` | none | the SAML provider redirects its signed response here |  |
| POST | `/api/auth/saml/{id}/acs` | none | the SAML provider posts its signed response here |  |
| GET | `/api/auth/saml/{id}/metadata` | none | the service provider metadata a SAML provider reads |  |
| GET | `/api/auth/saml/{id}/slo` | none | SAML single logout from the provider, signed |  |
| POST | `/api/auth/saml/{id}/slo` | none | SAML single logout from the provider, signed |  |
| GET | `/api/auth/saml/{id}/start` | none | starts a SAML sign-in |  |
| GET | `/api/backups` | `health.read` |  |  |
| GET | `/api/baselines` | `search` |  |  |
| POST | `/api/baselines` | `alerts.write` or `searches.admin` |  | `baseline.create` |
| POST | `/api/baselines/preview` | `search` |  | no line: runs a rule's draft as a search; changes nothing |
| POST | `/api/baselines/suggest` | `search` |  | no line: proposes a rule from a search; changes nothing |
| DELETE | `/api/baselines/{id}` | `alerts.write` or `searches.admin` |  | `baseline.delete` |
| GET | `/api/baselines/{id}` | `search` |  |  |
| PUT | `/api/baselines/{id}` | `alerts.write` or `searches.admin` |  | `baseline.update` |
| POST | `/api/baselines/{id}/build` | `alerts.write` or `searches.admin` |  | `baseline.build` |
| GET | `/api/baselines/{id}/entities` | `search` |  |  |
| POST | `/api/baselines/{id}/entities` | `alerts.write` or `searches.admin` |  | `baseline.*` |
| GET | `/api/baselines/{id}/progress` | `search` |  |  |
| GET | `/api/cases` | `inbox.read` |  |  |
| POST | `/api/cases` | `inbox.triage` |  | `case.create` |
| DELETE | `/api/cases/{id}` | `inbox.admin` |  | `case.delete` |
| GET | `/api/cases/{id}` | `inbox.read` |  |  |
| PATCH | `/api/cases/{id}` | `inbox.triage` |  | `case.update` |
| POST | `/api/cases/{id}/entries` | `inbox.triage` |  | `case.entry` |
| DELETE | `/api/cases/{id}/entries/{entry}` | `inbox.triage` |  | `case.entry.delete` |
| GET | `/api/cases/{id}/export` | `inbox.read` |  |  |
| POST | `/api/cases/{id}/items` | `inbox.triage` |  | `case.items` |
| GET | `/api/cluster` | `health.read` |  |  |
| GET | `/api/cluster/upgrades` | `upgrades.run` |  |  |
| POST | `/api/cluster/upgrades/{node}` | `upgrades.run` |  | `cluster.upgrade.request` |
| GET | `/api/config/diff` | `config.history` |  |  |
| GET | `/api/config/log` | `config.history` |  |  |
| DELETE | `/api/config/remote` | `config.history` |  | `config.remote.delete` |
| GET | `/api/config/remote` | `config.history` |  |  |
| PUT | `/api/config/remote` | `config.history` |  | `config.remote.update` |
| POST | `/api/config/restore` | `config.history` |  | `config.restore` |
| GET | `/api/connectors/status` | `inputs.read` |  |  |
| GET | `/api/dashboard-home` | `dashboards.read` |  |  |
| PUT | `/api/dashboard-home` | `dashboards.read` |  | no line: the caller's own home dashboard, a preference |
| GET | `/api/dashboards` | `dashboards.read` |  |  |
| POST | `/api/dashboards` | `dashboards.write` |  | `dashboard.create` |
| DELETE | `/api/dashboards/{id}` | `dashboards.write` or `dashboards.admin` |  | `dashboard.delete` |
| GET | `/api/dashboards/{id}` | `dashboards.read` |  |  |
| PUT | `/api/dashboards/{id}` | `dashboards.write` or `dashboards.admin` |  | `dashboard.update` |
| GET | `/api/dashboards/{id}/embeds` | `dashboards.read` |  |  |
| POST | `/api/dashboards/{id}/embeds` | `dashboards.write` or `dashboards.admin` |  | `dashboard.embed.create` |
| DELETE | `/api/dashboards/{id}/embeds/{eid}` | `dashboards.write` or `dashboards.admin` |  | `dashboard.embed.delete` |
| GET | `/api/dashboards/{id}/export` | `dashboards.read` |  |  |
| PUT | `/api/dashboards/{id}/favorite` | `dashboards.read` |  | no line: the caller's own favorites, a preference |
| GET | `/api/dashboards/{id}/reports` | `dashboards.read` |  |  |
| GET | `/api/datasources` | `search` | search tokens too |  |
| GET | `/api/destinations` | `settings.write` or `alerts.write` or `searches.admin` or `inbox.admin` |  |  |
| POST | `/api/destinations` | `settings.write` |  | `destination.create` |
| POST | `/api/destinations/preview` | `settings.write` or `alerts.write` or `searches.admin` or `inbox.admin` |  | no line: draws a destination's message from a draft; sends nothing |
| POST | `/api/destinations/test` | `settings.write` or `alerts.write` or `searches.admin` or `inbox.admin` |  | `destination.test` |
| DELETE | `/api/destinations/{id}` | `settings.write` |  | `destination.delete`, `inbox.settings`, `savedsearch.update` |
| GET | `/api/destinations/{id}` | `settings.write` or `alerts.write` or `searches.admin` or `inbox.admin` |  |  |
| PUT | `/api/destinations/{id}` | `settings.write` |  | `destination.update` |
| GET | `/api/destinations/{id}/deliveries` | `settings.write` or `alerts.write` or `searches.admin` or `inbox.admin` |  |  |
| GET | `/api/detections` | `search` |  |  |
| POST | `/api/detections` | `alerts.write` or `searches.admin` |  | `detection.import` |
| POST | `/api/detections/bulk` | `alerts.write` or `searches.admin` |  | `detection.*` |
| GET | `/api/detections/mapping` | `search` |  |  |
| PUT | `/api/detections/mapping` | `alerts.write` or `searches.admin` |  | `detection.mapping` |
| POST | `/api/detections/preview` | `alerts.write` or `searches.admin` |  | `detection.preview` |
| POST | `/api/detections/test` | `alerts.write` or `searches.admin` |  | `detection.test` |
| DELETE | `/api/detections/{id}` | `alerts.write` or `searches.admin` |  | `detection.delete` |
| GET | `/api/detections/{id}` | `search` |  |  |
| PUT | `/api/detections/{id}` | `alerts.write` or `searches.admin` |  | `detection.update` |
| GET | `/api/egress` | `settings.write` |  |  |
| PUT | `/api/egress` | `settings.write` |  | `egress.update` |
| POST | `/api/egress/clickhouse` | `services.control` |  | `egress.clickhouse_apply` |
| GET | `/api/egress/destinations` | `settings.write` |  |  |
| POST | `/api/egress/test` | `settings.write` |  | `egress.test` |
| GET | `/api/extractions` | `search` | search tokens too |  |
| POST | `/api/extractions` | `fields.write` |  | `extraction.create` |
| POST | `/api/extractions/detect` | `search` | search tokens too | no line: proposes fields from sample events; changes nothing |
| POST | `/api/extractions/explain` | `search` | search tokens too | no line: explains an expression; changes nothing |
| POST | `/api/extractions/generate` | `search` | search tokens too | no line: proposes an expression; changes nothing |
| POST | `/api/extractions/preview` | `search` | search tokens too | no line: tries an expression on sample events; changes nothing |
| DELETE | `/api/extractions/{id}` | `fields.write` |  | `extraction.delete` |
| GET | `/api/extractions/{id}` | `search` | search tokens too |  |
| PUT | `/api/extractions/{id}` | `fields.write` |  | `extraction.update` |
| POST | `/api/extractions/{id}/disable` | `fields.write` |  | `extraction.disable`, `extraction.enable` |
| POST | `/api/extractions/{id}/enable` | `fields.write` |  | `extraction.disable`, `extraction.enable` |
| GET | `/api/fields` | `search` | search tokens too |  |
| GET | `/api/firewall` | `settings.write` |  |  |
| PUT | `/api/firewall` | `settings.write` |  | `firewall.update` |
| POST | `/api/firewall/check` | `settings.write` |  | no line: checks an address against the rules; changes nothing |
| POST | `/api/firewall/confirm` | `settings.write` |  | `firewall.confirm` |
| GET | `/api/firewall/peers` | `settings.write` |  |  |
| POST | `/api/firewall/preview` | `settings.write` |  | no line: says what a firewall change would do; changes nothing |
| DELETE | `/api/geoip` | `lookups.write` |  | `geoip.remove` |
| GET | `/api/geoip` | `search` |  |  |
| PUT | `/api/geoip` | `lookups.write` |  | `geoip.load` |
| POST | `/api/geoip/uploads` | `lookups.write` |  | no line: stages a database for review; loading it is audited as geoip.load |
| DELETE | `/api/geoip/uploads/{id}` | `lookups.write` |  | no line: drops a staged upload that was never loaded |
| GET | `/api/geoip/uploads/{id}` | `lookups.write` |  |  |
| POST | `/api/geoip/uploads/{id}/load` | `lookups.write` |  | `geoip.load` |
| GET | `/api/guard` | `settings.write` |  |  |
| GET | `/api/guard/notice` | signed in | open while a password change is pending |  |
| POST | `/api/guard/preview` | `settings.write` |  | no line: says what a roll-off would take; changes nothing |
| POST | `/api/guard/resume` | `settings.write` |  | `guard.resume.now` |
| POST | `/api/guard/rolloff` | `settings.write` |  | `guard.rolloff.start` |
| PUT | `/api/guard/settings` | `settings.write` |  | `guard.update` |
| GET | `/api/health` | signed in | search tokens too |  |
| GET | `/api/health/report` | `health.read` |  |  |
| DELETE | `/api/history` | `search` |  | no line: clears the caller's own search history |
| GET | `/api/history` | `search` | search tokens too |  |
| DELETE | `/api/history/{id}` | `search` |  | no line: removes one of the caller's own history entries |
| GET | `/api/inbox` | `inbox.read` |  |  |
| POST | `/api/inbox/bulk` | `inbox.triage` |  | `inbox.bulk` |
| GET | `/api/inbox/metrics` | `inbox.read` |  |  |
| GET | `/api/inbox/people` | `inbox.read` |  |  |
| GET | `/api/inbox/settings` | `inbox.read` |  |  |
| PUT | `/api/inbox/settings` | `inbox.admin` |  | `inbox.settings` |
| GET | `/api/inbox/views` | `inbox.read` |  |  |
| POST | `/api/inbox/views` | `inbox.read` |  | `inbox.view.create`, `inbox.view.update` |
| DELETE | `/api/inbox/views/{id}` | `inbox.read` |  | `inbox.view.delete` |
| PUT | `/api/inbox/views/{id}` | `inbox.read` |  | `inbox.view.create`, `inbox.view.update` |
| DELETE | `/api/inbox/{id}` | `inbox.admin` |  | `inbox.delete` |
| GET | `/api/inbox/{id}` | `inbox.read` |  |  |
| PATCH | `/api/inbox/{id}` | `inbox.triage` |  | `inbox.change` |
| POST | `/api/inbox/{id}/comments` | `inbox.triage` |  | `inbox.comment` |
| GET | `/api/inbox/{id}/events` | `inbox.read` |  |  |
| GET | `/api/indexes` | `settings.write` |  |  |
| DELETE | `/api/indexes/{name}` | `settings.write` |  | `index.delete` |
| PUT | `/api/indexes/{name}` | `settings.write` |  | `index.create`, `index.update` |
| GET | `/api/inputs` | `inputs.read` |  |  |
| POST | `/api/inputs` | `inputs.write` |  | `input.create` |
| GET | `/api/inputs/glob` | `inputs.write` |  |  |
| POST | `/api/inputs/try` | `inputs.write` |  | no line: tries an input on sample lines; changes nothing |
| GET | `/api/inputs/units` | `inputs.write` |  |  |
| DELETE | `/api/inputs/{id}` | `inputs.write` |  | `input.delete` |
| PUT | `/api/inputs/{id}` | `inputs.write` |  | `input.update` |
| GET | `/api/inputs/{id}/tokens` | `inputs.write` |  |  |
| POST | `/api/inputs/{id}/tokens` | `inputs.write` |  | `hec.token.create` |
| DELETE | `/api/inputs/{id}/tokens/{name}` | `inputs.write` |  | `hec.token.delete` |
| PATCH | `/api/inputs/{id}/tokens/{name}` | `inputs.write` |  | `hec.token.update` |
| GET | `/api/intel` | `search` |  |  |
| GET | `/api/intel/allowlist` | `search` |  |  |
| PUT | `/api/intel/allowlist` | `lookups.write` |  | `intel.allowlist` |
| POST | `/api/intel/allowlist/preview` | `lookups.write` |  | no line: says what an allow-list draft would hide; changes nothing |
| POST | `/api/intel/build` | `lookups.write` |  | `intel.build` |
| POST | `/api/intel/check` | `search` |  | no line: looks values up in the indicators; changes nothing |
| POST | `/api/intel/feeds` | `lookups.write` |  | `intel.feed.create` |
| DELETE | `/api/intel/feeds/{id}` | `lookups.write` |  | `intel.feed.delete` |
| GET | `/api/intel/feeds/{id}` | `search` |  |  |
| PUT | `/api/intel/feeds/{id}` | `lookups.write` |  | `intel.feed.update` |
| GET | `/api/intel/feeds/{id}/list` | `search` |  |  |
| POST | `/api/intel/feeds/{id}/list` | `lookups.write` |  | `intel.list.edit` |
| POST | `/api/intel/feeds/{id}/refresh` | `lookups.write` |  | `intel.feed.refresh` |
| GET | `/api/intel/indicator` | `search` |  |  |
| GET | `/api/intel/indicators` | `search` |  |  |
| GET | `/api/intel/overview` | `search` |  |  |
| GET | `/api/intel/presets` | `search` |  |  |
| POST | `/api/intel/preview` | `lookups.write` |  | `intel.preview` |
| GET | `/api/intel/progress/{id}` | `search` |  |  |
| GET | `/api/intel/settings` | `search` |  |  |
| PUT | `/api/intel/settings` | `lookups.write` |  | `intel.settings` |
| POST | `/api/intel/taxii/discover` | `lookups.write` |  | `intel.taxii.discover` |
| GET | `/api/library` | `inputs.read` |  |  |
| GET | `/api/library/{name}` | `inputs.read` |  |  |
| POST | `/api/library/{name}/import` | `sourcetypes.write` |  | `sourcetype.import` |
| PUT | `/api/license` | `services.control` |  | no line: deprecated since 1.9.0, no license needed; changes nothing |
| GET | `/api/license/agreement` | signed in | open while a password change is pending |  |
| POST | `/api/license/agreement` | `services.control` | open while a password change is pending | no line: deprecated since 1.9.0, no license needed; changes nothing |
| GET | `/api/license/beacon` | `services.control` |  |  |
| POST | `/api/license/check-in` | `services.control` |  | no line: deprecated since 1.9.0, no license needed; changes nothing |
| PUT | `/api/license/lease` | `services.control` |  | no line: deprecated since 1.9.0, no license needed; changes nothing |
| GET | `/api/lookups` | `search` | search tokens too |  |
| DELETE | `/api/lookups/{name}` | `lookups.write` |  | `lookup.delete` |
| GET | `/api/lookups/{name}` | `search` | search tokens too |  |
| PATCH | `/api/lookups/{name}` | `lookups.write` |  | `lookup.update` |
| PUT | `/api/lookups/{name}` | `lookups.write` |  | `lookup.create`, `lookup.update` |
| POST | `/api/lookups/{name}/fetch` | `lookups.write` |  | `lookup.update` |
| POST | `/api/lookups/{name}/rows` | `lookups.write` |  | `lookup.update` |
| DELETE | `/api/lookups/{name}/rows/{key}` | `lookups.write` |  | `lookup.update` |
| GET | `/api/lookups/{name}/rows/{key}` | `search` | search tokens too |  |
| PATCH | `/api/lookups/{name}/rows/{key}` | `lookups.write` |  | `lookup.update` |
| PUT | `/api/lookups/{name}/rows/{key}` | `lookups.write` |  | `lookup.update` |
| GET | `/api/lookups/{name}/try` | `search` | search tokens too |  |
| GET | `/api/macros` | `search` | search tokens too |  |
| POST | `/api/macros/expand` | `search` | search tokens too | no line: expands a search's macros; changes nothing |
| DELETE | `/api/macros/{id}` | `macros.write` |  | `macro.delete` |
| PUT | `/api/macros/{id}` | `macros.write` |  | `macro.create`, `macro.update` |
| GET | `/api/mail` | `settings.write` |  |  |
| PUT | `/api/mail` | `settings.write` |  | `mail.update` |
| POST | `/api/mail/test` | `settings.write` |  | `mail.test` |
| GET | `/api/notifications` | signed in |  |  |
| POST | `/api/notifications/read` | signed in |  | no line: marks the caller's own notifications read |
| GET | `/api/ops` | `operations.run` or `upgrades.run` |  |  |
| POST | `/api/ops` | `operations.run` or `upgrades.run` |  | `ops.start` |
| GET | `/api/ops/{id}` | `operations.run` or `upgrades.run` |  |  |
| POST | `/api/parse` | `search` | search tokens too | no line: parses a search; changes nothing |
| GET | `/api/retention` | `settings.write` |  |  |
| PUT | `/api/retention` | `settings.write` |  | `retention.update` |
| POST | `/api/retention/preview` | `settings.write` |  | no line: says what a retention policy would remove; changes nothing |
| GET | `/api/roles` | `users.write` or `roles.write` |  |  |
| POST | `/api/roles` | `roles.write` |  | `role.create` |
| DELETE | `/api/roles/{name}` | `roles.write` |  | `role.delete` |
| PATCH | `/api/roles/{name}` | `roles.write` |  | `role.update` |
| GET | `/api/saved` | `search` | search tokens too |  |
| POST | `/api/saved` | `searches.save` or `searches.admin` |  | `savedsearch.create` |
| POST | `/api/saved/builtins` | `searches.admin` |  | `savedsearch.seed` |
| GET | `/api/saved/checks` | `search` | search tokens too |  |
| POST | `/api/saved/preview` | `alerts.write` or `searches.admin` |  | no line: runs an alert's draft as a search, without its actions; the search itself is audited |
| DELETE | `/api/saved/{id}` | `searches.save` or `searches.admin` |  | `savedsearch.delete` |
| GET | `/api/saved/{id}` | `search` | search tokens too |  |
| PUT | `/api/saved/{id}` | `searches.save` or `searches.admin` |  | `savedsearch.update` |
| GET | `/api/saved/{id}/results` | `search` | search tokens too; a token of that saved search too |  |
| POST | `/api/saved/{id}/run` | `searches.save` or `searches.admin` |  | `savedsearch.run` |
| POST | `/api/search` | `search` | search tokens too | `lookup.update`, `search`, `search.rejected` |
| GET | `/api/searches` | `search` | search tokens too |  |
| DELETE | `/api/searches/{id}` | `search` | search tokens too | `search.cancel` |
| GET | `/api/services/{name}/logs` | `services.control` |  |  |
| POST | `/api/services/{name}/restart` | `services.control` |  | `service.restart` |
| GET | `/api/settings` | `settings.write` |  |  |
| PUT | `/api/settings/limits` | `settings.write` |  | `settings.limits` |
| GET | `/api/sourcetypes` | `inputs.read` |  |  |
| POST | `/api/sourcetypes/guess` | `sourcetypes.workbench` |  | no line: guesses a sourcetype from sample lines; changes nothing |
| POST | `/api/sourcetypes/try` | `sourcetypes.workbench` |  | no line: tries a sourcetype on sample lines; changes nothing |
| DELETE | `/api/sourcetypes/{name}` | `sourcetypes.write` |  | `sourcetype.delete` |
| GET | `/api/sourcetypes/{name}` | `inputs.read` |  |  |
| PUT | `/api/sourcetypes/{name}` | `sourcetypes.write` |  | `sourcetype.save` |
| GET | `/api/sourcetypes/{name}/upgrade` | `inputs.read` |  |  |
| POST | `/api/sourcetypes/{name}/upgrade` | `sourcetypes.write` |  | `sourcetype.upgrade` |
| GET | `/api/spl/vocabulary` | `search` | search tokens too |  |
| GET | `/api/sso/mapping` | `roles.write` |  |  |
| PUT | `/api/sso/mapping` | `roles.write` |  | `sso.mapping.update` |
| GET | `/api/sso/providers` | `settings.write` |  |  |
| DELETE | `/api/sso/providers/{id}` | `settings.write` |  | `sso.provider.delete` |
| PUT | `/api/sso/providers/{id}` | `settings.write` |  | `sso.provider.update` |
| POST | `/api/sso/providers/{id}/sp-key` | `settings.write` |  | `sso.provider.key` |
| POST | `/api/sso/providers/{id}/test` | `settings.write` |  | `sso.provider.test` |
| GET | `/api/sso/providers/{id}/try` | `settings.write` |  |  |
| PUT | `/api/sso/public-url` | `settings.write` |  | `sso.public_url.update` |
| PUT | `/api/sso/trusted-proxies` | `settings.write` |  | `sso.trusted_proxies.update` |
| GET | `/api/storage` | `settings.write` |  |  |
| GET | `/api/summaries` | `search` | search tokens too |  |
| POST | `/api/summaries` | `summaries.write` or `summaries.admin` |  | `summary.create` |
| POST | `/api/summaries/check` | `search` | search tokens too | no line: says what a search would make as a summary; changes nothing |
| DELETE | `/api/summaries/{id}` | `summaries.write` or `summaries.admin` |  | `summary.delete` |
| GET | `/api/summaries/{id}` | `search` | search tokens too |  |
| PUT | `/api/summaries/{id}` | `summaries.write` or `summaries.admin` |  | `summary.update` |
| DELETE | `/api/summaries/{id}/backfill` | `summaries.write` or `summaries.admin` |  | `summary.*` |
| POST | `/api/summaries/{id}/backfill` | `summaries.write` or `summaries.admin` |  | `summary.*` |
| POST | `/api/summaries/{id}/pause` | `summaries.write` or `summaries.admin` |  | `summary.*` |
| GET | `/api/summaries/{id}/preview` | `summaries.write` or `summaries.admin` |  |  |
| POST | `/api/summaries/{id}/rebuild` | `summaries.write` or `summaries.admin` |  | `summary.rebuild` |
| POST | `/api/summaries/{id}/resume` | `summaries.write` or `summaries.admin` |  | `summary.*` |
| GET | `/api/support/bundle/{token}/file` | `services.control` |  |  |
| GET | `/api/support/cases` | `services.control` |  |  |
| POST | `/api/support/cases/{id}/reply` | `services.control` |  | `support.reply` |
| POST | `/api/support/prepare` | `services.control` |  | `support.prepare` |
| POST | `/api/support/send` | `services.control` |  | `support.send` |
| POST | `/api/support/sync` | `services.control` |  | `support.sync` |
| GET | `/api/tokens` | `tokens.write` or `tokens.admin` |  |  |
| POST | `/api/tokens` | `tokens.write` |  | `token.create` |
| DELETE | `/api/tokens/{id}` | `tokens.write` or `tokens.admin` |  | `token.revoke` |
| GET | `/api/upgrade` | `upgrades.run` |  |  |
| PUT | `/api/upgrade/check` | `upgrades.run` |  | `upgrade.check` |
| GET | `/api/upgrade/notice` | signed in | open while a password change is pending |  |
| POST | `/api/upgrade/notice/dismiss` | `upgrades.run` |  | no line: the caller's own dismissal of the update banner, a preference |
| POST | `/api/upgrade/uploads` | `upgrades.run` |  | `upgrade.upload` |
| PUT | `/api/upgrade/uploads/{id}/manifest` | `upgrades.run` |  | `upgrade.manifest` |
| GET | `/api/users` | `users.write` |  |  |
| POST | `/api/users` | `users.write` |  | `user.create` |
| DELETE | `/api/users/{name}` | `users.write` |  | `user.delete` |
| PATCH | `/api/users/{name}` | `users.write` |  | `user.update` |
| DELETE | `/api/users/{name}/links/{provider}` | `users.write` |  | `user.unlink` |
| POST | `/api/users/{name}/password` | `users.write` |  | `user.password.reset` |
| GET | `/api/v1` | signed in | search tokens too |  |
| GET | `/api/v1/jobs` | `search` | search tokens too |  |
| POST | `/api/v1/jobs` | `search` | search tokens too | `job.create`, `job.rejected`, `job.reuse` |
| DELETE | `/api/v1/jobs/{id}` | `search` | search tokens too | `job.cancel`, `job.delete` |
| GET | `/api/v1/jobs/{id}` | `search` | search tokens too |  |
| GET | `/api/v1/jobs/{id}/results` | `search` | search tokens too |  |
| POST | `/api/v1/jobs/{id}/search` | `search` | search tokens too | `search` |
| DELETE | `/api/v1/jobs/{id}/share` | `search` | search tokens too | `job.unshare` |
| POST | `/api/v1/jobs/{id}/share` | `search` | search tokens too | `job.share` |
| GET | `/api/v1/openapi.json` | signed in | search tokens too |  |
| POST | `/api/vector/apply` | `inputs.write` |  | `vector.apply` |
| GET | `/api/vector/diff` | `inputs.write` |  |  |
| GET | `/api/vulns` | `settings.write` |  |  |
| POST | `/api/vulns/check` | `settings.write` |  | `vuln.check` |
| GET | `/api/vulns/components` | `settings.write` |  |  |
| POST | `/api/vulns/decision` | `settings.write` |  | `vuln.*` |
| GET | `/api/vulns/export` | `settings.write` |  |  |
| GET | `/api/vulns/finding` | `settings.write` |  |  |
| GET | `/api/vulns/history` | `settings.write` |  |  |
| POST | `/api/vulns/inbox` | `settings.write` |  | `vuln.inbox` |
| GET | `/api/vulns/progress` | `settings.write` |  |  |
| POST | `/api/vulns/reopen` | `settings.write` |  | `vuln.reopen` |
| GET | `/api/vulns/sbom` | `settings.write` |  |  |
| GET | `/api/vulns/settings` | `settings.write` |  |  |
| PUT | `/api/vulns/settings` | `settings.write` |  | `vuln.settings` |
| POST | `/api/vulns/upload` | `settings.write` |  | `vuln.upload` |
| GET | `/embed/{token}` | none | an embed link: the token in the path is the credential |  |
| GET | `/healthz` | none | the liveness probe: ok and nothing else |  |
| GET | `/static/` | none | the UI's own files |  |
| GET | `/{$}` | none | the UI's page; it signs in through the API |  |
<!-- route-matrix:end -->

## Terminal

```bash
logline users list
logline users add jdoe --role user --display "Jane Doe"      # prints a temporary password
echo 'a-long-passphrase' | logline users add ops --role admin --password-stdin
logline users passwd jdoe                                     # reset, temporary password
logline users role jdoe readonly                              # any role, custom ones too
logline users indexes jdoe web 'app-*'                        # an index list of jdoe's own
logline users indexes jdoe --from-role                        # back to the role's
logline roles list                                            # every role: accounts, indexes, capabilities
logline roles capabilities                                    # what each capability allows
logline roles add analyst --caps search,dashboards.read --indexes 'web,app-*' --description "web team"
logline roles add svc --caps services.control --indexes '*' --exact-caps   # restarts only; without it, as 1.5 read it
logline roles set user --indexes 'web,os'                     # built-ins: indexes and description only
logline roles rm analyst                                      # only when no account holds it
logline users disable jdoe
logline users tokens                                          # every token, hashes never shown
```

The CLI writes to the same files as the server; it is the way back in when
the only admin is locked out: `logline users passwd admin` gives a new
password, which also lifts the account's lockout in the running engine
(Lockout, above).

### Searching from the terminal

`logline spl run` reads ClickHouse directly with the engine's
credentials. Those are in `engine.env`, which only root and the
`logline` group can read, together with the master key, so whoever runs
it that way already holds the engine's keys, and no check inside the
command could bind them. It searches every index then, and says so on
stderr. Two flags search as someone instead:

```bash
logline spl run --token ll_... 'index=web | stats count by status'         # through the engine's API
LOGLINE_TOKEN=ll_... logline spl run --url https://logline.example.com 'index=web'
logline spl run --as jdoe 'index=* | stats count by index'                  # root: what jdoe would see
```

- `--token` (or `LOGLINE_TOKEN`) sends the search to the engine's API
  at `--url` (`https://127.0.0.1` by default, or `LOGLINE_URL`) with
  that API token, so it runs with the token's access (its owner's,
  narrowed by the token's indexes and capabilities), under the
  concurrency caps, and is audited by the engine like any API search.
  Anyone with a token can search from a shell this way without the
  host's credentials. The engine's certificate is checked against the
  system's roots and `--ca` (the engine's own, `/etc/logline/tls/server.crt`
  for a member of the `logline` group); `--insecure` skips the check,
  for an engine on this host only, and a token goes over plain `http`
  only to this host.
- `--as <user>` plans with that account's index access, read from the
  data directory: the account's own list or its roles'. It is for root,
  to see what an account would see; it is not a sign-in.

## Not yet

- Entra's groups overage over SAML (past 150 groups): it would need an application permission across the tenant; the OIDC overage is read from Graph.
