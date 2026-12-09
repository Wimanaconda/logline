# Outbound calls: the proxy, trusted CAs, the allow-list and the address policy

*Since 1.6.0* (#404
and #405, part of
the firewall and proxy round #400).

Many organisations send the internet through a proxy (Zscaler, Blue
Coat, Squid, a cloud egress proxy), often one that inspects TLS and
re-signs it with a root CA of its own. One setting, **Settings,
Outbound and proxy**, decides how every outbound HTTP call the engine
and its commands make goes out, and which extra root certificates they
trust. It is `egress.json` in the state store: one setting for the
whole cluster.

**The page.** A row of status tiles says what is set up: the proxy in
use, the trusted certificates added, the allow-list's mode, the
address policy's mode, and how the destinations fared, each with the
one button that fixes what needs fixing. Under them, **What it calls
out to** draws the route (this engine, the proxy or direct, the
destinations) and lists every destination grouped by what uses it
(below). Then the one form, saved together: **Proxy**, **Trusted
certificates**, **Allow-list** and **Address policy**; then
**ClickHouse, the cold tier** when it applies, and **Test a URL**.

## The modes

| Mode | What it does |
|---|---|
| `environment` | The default, and what every release before 1.6.0 did: each process's own `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (or their lower-case forms), as set in `engine.env` or a drop-in ([INSTALL.md](INSTALL.md), "A release server or a proxy for the jobs"). An upgrade changes nothing for a host that set them by hand. On a cluster each node uses its own environment, which is how nodes in different networks can differ. |
| `manual` | Every outbound call goes through the proxy named here, except the `no_proxy` hosts. |
| `off` | Every outbound call is direct, even when the environment names a proxy. |

The proxy's URL is `http://host:port`, `https://host:port` (TLS to the
proxy, verified with the system's roots and the trusted CA bundle) or
`socks5://host:port`. Credentials are Basic only, a user name and a
password in their own fields, never in the URL; the password is sealed
with the master key (purpose `egress.proxy_password`), never answered by
the API, never logged and never in the configuration history or the
audit log. NTLM and Kerberos are not built (they would need
dependencies and domain membership the engine does not have): give the
host's address a rule on the proxy, or run a local authenticating proxy
such as cntlm or px on the host and point the setting at
`http://127.0.0.1:3128`; a proxy on loopback works, guarded clients
included.

PAC files are not read: evaluating downloaded JavaScript would run
third-party code on the server. Servers take an explicit proxy, and a
transparent client connector (Zscaler's, for one) needs only its root
CA below.

### no_proxy

One entry per line (or comma-separated, as the environment has it), at
most 256:

- `idp.corp.example`: that name and every name under it;
- `.corp.example` or `*.corp.example`: only the names under it;
- `10.1.2.3`, `2001:db8::1`: that address;
- `10.0.0.0/8`, `fd00::/8`: every address in the network;
- `*`: everything (the same as `off`);
- any of them with `:port` (`[2001:db8::1]:8443`): only that port.

Case and a trailing dot do not matter. The list is matched against the
name or address in the URL: a name is not resolved to match a CIDR.

Some hosts are direct whatever the mode or the list says: loopback
(`127.0.0.0/8`, `::1`), `localhost` and the names under it, the
cluster's node addresses and the ClickHouse DSN's host. The engine's
own storage traffic never goes to a proxy.

## The trusted CA bundle

PEM certificates added to the system's roots for every outbound TLS
connection the engine and its commands make, in every mode: the root of
a TLS-inspecting proxy, or of a private CA your webhooks or identity
provider use. At most 64 certificates and 256 KiB; each must be a CA
certificate (not a server's own) that has not expired, and repeats are
dropped. The page and `logline egress show` list each with its subject,
issuer, expiry, SHA-256, and whether the system's store already trusts
it.

Zscaler, as the example: export the Zscaler Root CA from a managed
workstation (or download it from the Zscaler admin portal, Policy, SSL
Inspection), paste it under **Trusted certificates** or run
`sudo logline egress ca add ZscalerRootCertificate-2048-SHA256.crt`, then
**Test** `https://logline.cloud`. Before the root is added the test
says:

> The certificate presented for logline.cloud is issued by Zscaler Root
> CA, not a public CA: a TLS-inspecting proxy is in the path. Add its
> root CA under Trusted CA.

After, it reaches the server and says the bundle trusted the chain.

## What follows the setting

Every outbound HTTP call takes its client from one package
(`internal/egress`), by purpose:

| Purpose | What |
|---|---|
| `release` | the update check, the newest release, `logline upgrade fetch`/`stage` |
| `download` | the installer's ClickHouse and Vector downloads during an upgrade |
| `support` | support cases and bundles, and the check for replies while a case is open |
| `apps` | the app library |
| `vulns` | OSV.dev, KEV and EPSS |
| `intel` | threat intelligence feeds |
| `lookups` | URL lookups |
| `rules` | Sigma rules fetched from a URL |
| `destinations` | Slack, Teams, PagerDuty and chat webhooks |
| `webhook` | a saved search's webhook action |
| `sso` | OIDC discovery and tokens, Microsoft Graph, SAML metadata and artifact resolution |
| `connectors` | the apps' connectors (behind their host guard) |
| `backup` | backups to a bucket (S3) |
| `acme` | Let's Encrypt or another ACME CA |

The calls that are not HTTP have purposes of their own for the
allow-list and its counts: `mail` (SMTP), `ldap`, `sftp` (backups) and
`confgit` (the configuration history's push).

The engine reads the setting again within two seconds of a change (on a
cluster, within the state store's poll), and the next request uses it.
The commands that call out (the backup, an upgrade's fetch, the
installer's downloads, the jobs the
Settings pages run through the helper) read it from the state store at
their first outbound call. In the environment mode they use their own
environment, and every `logline` command loads `engine.env`'s variables
when it starts, so the nightly backup follows the same proxy as the
engine although its unit loads no environment file.

Feeds, URL lookups and Sigma rule URLs go through the proxy too (before
1.6.0 they never did). Besides the address policy below, their guard
still refuses this host's loopback,
link-local (the cloud metadata address among them), multicast and
unspecified addresses: directly it checks each address it dials;
through a proxy it resolves the URL's host itself and refuses an unsafe
address before the proxy is asked, redirects included; one unsafe
address among several refuses it. A name this host cannot resolve at
all (servers behind an explicit proxy often have no outside DNS) is left
to the proxy. The proxy's own address is not checked, so a local proxy
on loopback works. The gap is a proxy that resolves a name differently
from this host; the proxy is the organisation's own control point.

### Not through the proxy

- **Inside the deployment**: ClickHouse, the cluster's ClickHouse, the
  HEC front's upstream, the agents' forwarder, Vector's API and doctor's
  own checks use a transport that never proxies, whatever the
  environment says.
- **Not HTTP**: email (SMTP), LDAP, SFTP backups and the configuration
  history's SSH push connect directly. Corporate proxies seldom allow
  CONNECT to those ports, and a SOCKS path for them would need a
  dependency. The destinations list shows them as "direct (not HTTP)".
- **Vector** has no outbound component: its one sink is ClickHouse.
  ClickHouse's own traffic to a cold tier's bucket follows the setting
  through ClickHouse's configuration: "The cold tier" below.
- `logline spl run --token` (a shell talking to a remote engine) keeps
  its own environment.
- **Collection agents** have a proxy setting of their own, per group:
  [AGENT.md](AGENT.md), "Through a proxy".

## The allow-list

*Since 1.6.0* (#405).
Some organisations require every server to name the hosts it may reach.
The allow-list is part of the same setting, `allow` in `egress.json`:

```json
"allow": {"mode": "enforce", "hosts": [{"match": "logline.cloud", "note": "releases and support"}, {"match": "*.slack.com"}, {"match": "203.0.113.0/24"}]}
```

| Mode | What it does |
|---|---|
| `off` | The default: nothing is checked. |
| `monitor` | A call to a host not on the list goes through, and is logged and counted. |
| `enforce` | Such a call is refused before any connection. |

Entries, at most 512, each with an optional note (the feature that
needs it):

- `logline.cloud`: that exact name, nothing under it;
- `*.slack.com`: every name below `slack.com`, at any depth, but not
  `slack.com` itself (list that on its own line); `.slack.com` is read as
  `*.slack.com`;
- `203.0.113.7`, `2001:db8::1`: that address;
- `203.0.113.0/24`: every address in the network.

No scheme, port or path. Case and a trailing dot do not matter, and a
name in another script matches its punycode form (`bücher.example` and
`xn--bcher-kva.example` are the same entry).

**What is checked.** The host a URL or a server setting names, never a
reverse lookup and never the address it resolves to: behind a proxy
the engine never learns the address, and the name is what you write and
what the proxy's own policy uses. A CIDR therefore matches only URLs
and servers given by address. Every outbound HTTP call is checked
before it connects, for every purpose, through a proxy or not, and again
at each redirect (a redirect to a host not on the list stops there).
Email (SMTP), LDAP, SFTP backups and the configuration history's push
are checked before they dial. Never checked: traffic inside the
deployment (ClickHouse, the cluster's nodes, Vector, the HEC front's
upstream, loopback), and ClickHouse's own calls to a cold tier's bucket
(below), which the engine does not make. A refused call fails with an
error that names the setting, which is what the feature's own page and
log show:

> egress: hooks.slack.com is not in the outbound allow-list (Settings, Outbound and proxy)

The **Test** of a URL meets the list first: under `enforce` it stops at
an `allow` step with that error; under `monitor` it says the call would
be logged, and goes on.

### Safeguards

- **Add the destinations in use** fills the list from the destinations
  list, each host with its feature as the note.
- **Monitor first.** A list's first save is in `monitor` unless the
  request says `enforce`; the page shows the last day's would-be blocks
  per host, so a list is seen working before it refuses anything.
- **No silent breakage.** Saving a list in `enforce` computes which
  destinations the configuration names it would block. If any, the save
  is refused (`409`, kind `would_block`) with each host and the features
  that use it, until the request names exactly those hosts in
  `confirm_blocked`; the page shows the list with **Save, blocking
  these**.
- **Break-glass**: `sudo logline egress allow off` on any host turns
  the list off for the cluster and keeps its entries.

On a cluster the list is one setting for every node, like the proxy.

### How it combines with the address policy

The allow-list says which names a feature may leave for; the address
policy below says which addresses a feature may reach. They are two
independent checks in the same round tripper: the allow-list on the
name before any connection, the address policy on the address dialed.
A call goes only when both let it; an internal host is exempt from the
allow-list, not from the address policy.

## The address policy

*Since 1.6.0* (#416).
The features that make requests on a user's behalf (a saved search's
webhook, a chat or paging destination, an app's connector) can be
pointed at the engine's own neighbours: ClickHouse's HTTP port,
Vector's API, the cloud metadata service, another cluster node. The
address policy judges the address every outbound call actually reaches,
whatever name it was given:

| Rule | Refused for | Exception |
|---|---|---|
| `metadata` | every feature: `169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `100.100.100.200`, the names `metadata.google.internal`, `metadata.goog` and `instance-data.ec2.internal`, and their NAT64 forms | none |
| `link-local` | every feature: `169.254.0.0/16`, `fe80::/10` | none |
| `unspecified` | every feature: `0.0.0.0/8`, `::` (they reach this host) | none |
| `multicast` | every feature: multicast and `255.255.255.255` | none |
| `own-port` | every feature: the ports of this deployment's own services where they listen. On loopback: ClickHouse's HTTP and native ports (8123, 9000, and the DSN's) and Vector's API (8686). On loopback and every address of the deployment (this host's interfaces, the cluster's nodes, the ClickHouse host): the engine's own port and, on a cluster, where ClickHouse listens on the node's address, every ClickHouse and Keeper port (8123, 9000, 8443, 9440, 9010, 9181, 9281, 9234). So a bucket on this host's address at port 9000 is reachable on a single host, ClickHouse is not | none |
| `loopback` | webhooks, chat and paging destinations, connectors | an internal service |
| `private` | webhooks, destinations and connectors, by the mode below: RFC 1918, `fc00::/7`, `100.64.0.0/10` | an internal service |

Email (SMTP), LDAP, single sign-on, backups (S3, SFTP), the
configuration history's push, the release and support servers, the app
library and the vulnerability feeds may reach loopback and private
addresses: a local mail relay, an identity provider or a bucket inside
the organisation are ordinary. URL lookups, intel feeds and Sigma rule
URLs keep their own guard, which refuses loopback (below), and may reach
private addresses.

**Private addresses** for webhooks, destinations and connectors follow
a mode, `policy.private` in `egress.json`:

| Mode | What it does |
|---|---|
| `monitor` | The default: the call goes, and is logged and counted (Health, the page). |
| `enforce` | The call is refused, unless the host is an internal service. |
| `allow` | The call goes without a count. |

Monitor is the default because a webhook to a chat server inside the
network is common and an upgrade must not stop it: the Health page
lists what enforcing would refuse, so the administrator can name those
hosts as internal services and choose enforce (D416-2). The rules marked
"none" above are enforced from the start: nothing legitimate reaches
them.

**Internal services**, `policy.internal`: up to 256 entries in the
allow-list's forms (an exact name, `*.suffix`, an address or a CIDR),
or a name or an address with a port (`relay.corp.example:8080`,
`127.0.0.1:8088`, `[::1]:8088`), which covers calls to that port only
(D416-17), each with an optional note. A name matches the host a URL
names; an address or a CIDR matches that too, and the address a name
resolves to. Webhooks, destinations and connectors may reach an
internal service at a private or loopback address; the rules marked
"none" above still refuse it.

**A webhook back into Logline.** An alert whose webhook posts to one of
this engine's HEC inputs on loopback (`http://127.0.0.1:8088/...`) is
allowed once that host and port (or the host) is an internal service:
the HEC port is not one of the deployment's own ports, and the token
the webhook carries is HEC's own check (D416-16). The engine's own
port (the UI and API), ClickHouse, Keeper and Vector's API stay refused
with no exception.

**Kept from before 1.6.** The first start of 1.6.0 judges every
webhook, chat and paging destination and app connector the
configuration names. One the policy refuses only because it reaches
loopback (an alert posting to a relay on the same host, which worked
before) becomes an internal service at its own host and port, with the
note `kept from before 1.6; review: <feature> <name>` and the mark
`policy.kept`, so it keeps working on the day of the upgrade. The start
audits what it kept as `egress.migrate` (committed to the
configuration history), the Outbound page shows the entries under
**Kept from before 1.6; review**, and the Health page's **outbound
destinations** line warns until an administrator removes an entry or
marks them reviewed (the page's **Mark reviewed**, `logline egress
policy internal reviewed`, or `"kept": []` in a `PUT`); `logline doctor`
has the same line (`outbound internal services`). It runs once
(`egress-migrations.json` records it; no release before 1.6.0 writes
it, so a rollback leaves it): a destination on loopback added
afterwards meets the rule. What a rule marked "none" refuses (the
engine's own port, metadata, link-local, `0.0.0.0`) cannot be kept;
the start audits those too, and Health names them while they are
configured (D416-15). Two narrower switches do the same for
one object: a chat or paging destination marked **an internal service**
on its own page (`settings.write`, [NOTIFICATIONS.md](NOTIFICATIONS.md)),
and an app installed with its **internal endpoints** acknowledged
([APPS.md](APPS.md)), which is also what an app whose connector names an
address rather than a host name needs to install.

**Where it is judged.** Directly, on every connection the transport
dials, after the name is resolved, so a name that resolves to loopback
or the metadata address is refused, and a redirect that leads there
stops at that hop (every hop opens its own connection); a call marked
internal never shares a connection with one that is not. Through a
proxy, which resolves the name in its own network, the engine resolves
it first and judges every address before the proxy is asked, for
webhooks, destinations, connectors, lookups, feeds and rule URLs; one
refused address among several refuses the call. A name this host
cannot resolve within three seconds is left to the proxy (servers
behind an explicit proxy often have no outside DNS), and for the other
features only an address the URL names is judged before the proxy, so
a lookup that hangs never holds a release call; the proxy is
then the organisation's control point. Email, LDAP, SFTP and the
history's push resolve the server's name before they dial and judge
every address. Internal traffic (Direct: ClickHouse, the HEC front's
upstream, the forwarder, Vector's API) is never judged.

**The refusal** is the call's error, and the feature's: the run's error
of a webhook, a destination's delivery log, a connector's status. It
names the rule and how to allow it:

> egress: 10.0.0.5 is a private address and webhooks may not reach it; mark it as an internal service under Settings, Outbound and proxy

> egress: 127.0.0.1:8123 is a port of this deployment's own services (the engine, ClickHouse, Keeper or Vector), which no outbound call may reach (the address policy's own-port rule; it has no exception)

A refused delivery is not retried.

**The page.** Under the allow-list, **Address policy**: the mode, the
internal services, and the addresses the policy refused, or in monitor
would have refused, in the last day, with the rule and the features. Each
destination under **What it calls out to** carries the policy's answer:
address allowed, address refused (with the rule), private address
counted in monitor, or judged at the call when the name does not
resolve on this host.

## The cold tier

A cold tier in a bucket ([INSTALL.md](INSTALL.md), "A cold tier") is
written by ClickHouse itself, so the setting reaches it through
ClickHouse's configuration, `/etc/logline/clickhouse/config.d/egress.xml`:

- the server-level proxy for https and http, with a `no_proxy` list of
  loopback, the cluster's node addresses and the setting's `no_proxy`
  (in the environment mode, `engine.env`'s `HTTPS_PROXY`, `HTTP_PROXY`
  and `NO_PROXY`, since ClickHouse's unit does not load that file);
- a client CA file, `/etc/logline/clickhouse/egress-ca.pem`, holding the
  system's roots, the trusted CA bundle and, on a cluster node, the
  cluster's CA.

The file is written when the host has a tier in a bucket and there is a
proxy, a trusted CA bundle or a cluster to apply, by the installer,
`logline tune`, an upgrade, `logline storage add-tier` and a membership
change, from the engine's copy of the setting (`egress-cache.json` in
its data directory, without the password), so none of them opens the
state store. It is removed when nothing applies any more.

On a cluster node ClickHouse's client trusts the cluster CA alone, so
before 1.6.0 a cold tier on a public endpoint (AWS S3, for one) failed
its certificate check there; the combined CA file fixes that as well.

What ClickHouse cannot follow: it sends no credentials to a proxy (give
the host's address a rule on the proxy, or run a local authenticating
proxy and point the setting at it), and it reads no SOCKS proxy (its
calls then go direct). The page, `logline egress clickhouse show` and
Health say so.

When the setting changes, ClickHouse keeps the files it has until they
are applied, since the CA file is read only when ClickHouse starts. The
page says **ClickHouse uses an older proxy setting** and offers **Apply
to ClickHouse**, which writes the files through the root helper and
restarts ClickHouse (searches fail and Vector buffers events for the
seconds it takes; the confirm gives the last measured restart). On a
cluster each node has its own files: apply on each node's page, one
node at a time, or run `sudo logline egress clickhouse apply` on each.

The destinations list shows each tier's endpoint as "by ClickHouse",
and its **Test** runs from the engine with the same setting.

## Testing

**Test a URL** on the page (`POST /api/egress/test`,
`logline egress test <url>`) reaches the URL with the setting in force
and shows each step, timed: the name lookup (direct) or the connection
to the proxy and its answer to CONNECT, the TLS handshake with who
issued the certificate and which roots trusted it, and the HTTP status
of a GET. Redirects are not followed, the body is not read, and nothing
secret is sent: no feature's credentials, and a destination is tested
by its scheme and host only. When the chain verifies only with the
bundle, or not at all for an unknown issuer, the answer names the
issuer and says what to do.

**Save** tests the release server (the release manifest,
`https://logline.cloud/api/releases/latest`, or `<release server>/latest`
with `LOGLINE_RELEASE_SERVER`) through the new setting right after
writing it, and shows the answer at the top of the page; **Test** with
no URL reaches the same address. A failure does not undo the save, since the proxy may only be down at
the moment.

## The destinations list

At the top of the page, under **What it calls out to**, grouped by the
feature that uses it, every outbound destination the configuration names:
the release server (the update check and release fetch), the support
server, the app library, OSV, KEV
and EPSS when on, each enabled intel feed, each chat and paging
destination, the webhook actions of saved searches, each enabled SSO
provider's issuer or metadata (and Microsoft Graph, and an LDAP
server's address as not HTTP), the installed apps' connector hosts,
the URL lookups, the ACME directory, the backup target when the engine
can read it, the SMTP server and the history's mirror. Each row says
how a call goes (through which proxy, direct by `no_proxy`, always
direct, not HTTP) and the last outcome this engine recorded for that
purpose and host: when, through a proxy or direct, the status or the
error (credentials removed; a URL's path, which may hold a webhook's
secret, is never kept), whether the allow-list names the host, and the
calls to it the list blocked (or, in monitor, would have) in the last
day. **Test** and **Test all** run the test above, one at a time, ten
seconds each.

## API

All need `settings.write`.

- `GET /api/egress`: `egress` (`mode`, `url`, `username`,
  `password_set`, `no_proxy`, `ca_bundle`, `cas` with each
  certificate's `subject`, `issuer`, `not_after`, `sha256`,
  `in_system`, `expires_soon`, `expired` and `pem`, `updated`,
  `updated_by`, `version`, `allow` with `mode` and `hosts`, `policy`
  with `private`, `internal` and `kept`), `modes`, `allow_modes`,
  `private_modes`, `environment` (the engine's own proxy variables,
  credentials removed), `blocked` (per host, the last day's `blocked`
  and `would_block` counts, the `purposes` and `last`),
  `policy_blocked` (the same per address, with the `rules`), `clickhouse`
  when the cold tier's part applies or lags (`applies`, `current`,
  `reason`, `notes`, `endpoints`, `applied`, `restart_ms`, `error`),
  `load_error` when the setting could not be read in full.
- `PUT /api/egress`: the whole setting with the `version` read
  (`""` when none is stored); a stale version is 409. `password`
  omitted keeps the stored one, `""` clears it; a user name changed
  without a password drops the stored one. `allow` omitted keeps the
  stored list; its `mode` empty keeps the stored mode, or starts a first
  list in monitor. An enforced list that blocks configured destinations
  is 409 with `kind` `would_block` and `destinations` (`host`,
  `features`, `note`) unless `confirm_blocked` names exactly those
  hosts. `policy` omitted keeps the stored address policy; given, it is
  the whole policy (`private`: `monitor`, `enforce` or `allow`, `""` the
  default; `internal`: entries with `match` and `note`; `kept` omitted
  keeps the marks of the entries it keeps, a list keeps only the marks
  it names, so `[]` marks every kept entry reviewed; a change never
  adds a mark). The answer is GET's plus `test`, the release server's
  test.
- `POST /api/egress/clickhouse` (`services.control`): apply the
  setting to ClickHouse on this node through the root helper (its
  `clickhouse-egress` action), restarting ClickHouse when the files
  changed: `result`, `clickhouse`.
- `POST /api/egress/test` `{"url": "https://logline.cloud"}`: the
  steps, `route`, `status`, `ok`, `error`, `issuer`, `trusted_by`,
  `inspected`, `message`.
- `GET /api/egress/destinations`: `destinations` (each with `allowed`,
  `blocked`, `would_block`, `through` `clickhouse` for a tier,
  `internal` for a destination or app marked as an internal service,
  and `policy`: the address policy's `result` (`allowed`, `refused`,
  `monitor`, `unresolved`), `rule`, `reason`, `addrs` and `internal`),
  `outcomes`, `blocked`, `allow_mode`, `policy_blocked`,
  `private_mode`.

Audit: `egress.update` (before and after without the password, the URL
never carrying credentials, `password_changed`, the allow-list's mode
and hosts, the address policy's mode and internal services,
`confirm_blocked`; a save refused as `would_block` with the
hosts), `egress.test` (the URL, how it went, the status, the issuer)
and `egress.clickhouse_apply` (the helper's answer).

## CLI

```
logline egress show [--json]
logline egress mode environment|manual|off
logline egress proxy <url> [--user NAME] [--password-file FILE|-]   (sets manual)
logline egress no-proxy ENTRY... | none
logline egress ca add <file> | ca remove <sha256>
logline egress allow show [--json] | off | monitor
logline egress allow add ENTRY... [--note TEXT] | remove ENTRY...
logline egress policy show [--json] | private monitor|enforce|allow
logline egress policy internal add ENTRY... [--note TEXT] | internal remove ENTRY... | internal reviewed
logline egress clickhouse show [--json] | apply
logline egress test [<url>] [--json]
```

Each change is audited and committed to the configuration history like
the page's. `allow off` is the break-glass. `allow add` keeps the mode
(a first list starts in monitor); `allow remove` is refused while the
list is enforced, and enforcing is done on the page or through the API,
which check the configured destinations first. `policy private allow`
is the way back when enforcing the address policy stops a webhook or a
destination inside the network. `clickhouse apply` runs as root, or
asks the root helper.

## Configuration history, backups, the support bundle

`egress.json` is in the configuration history without the password and
the update stamp; the secret check refuses a commit whose `egress.json`
holds a password or credentials in the proxy URL. A restore puts it
back like `mail.json`: the stored password stays when the proxy URL and
user name match, else the restore warns that it came back without one.
The support bundle carries it with the password redacted.

## Health and doctor

One `outbound` line: the mode and where calls go. It warns when a
trusted CA has expired or expires within 30 days, and when the mode is
manual and the last update check through the proxy failed (with the
error); in the off mode it notes a proxy the environment names and the
mode ignores. Its summary names the allow-list's mode and size.

`outbound allow-list` warns about calls the list blocked in the last
day, naming the hosts and the features; in monitor it says which hosts
enforcing would have blocked. The counts are the engine's own since it
started (the Health page), per node on a cluster.

`outbound address policy` warns about calls the policy refused in the
last day, naming the addresses, the rules and the features; in the
private monitor mode it says which private addresses webhooks,
destinations or connectors reached, which enforce would refuse; else
it names the mode and the number of internal services. Counted the same
way as the allow-list's.

`outbound internal services` warns about the internal services kept
from before 1.6 until they are reviewed or removed. `outbound
destinations` (the Health page only, since it reads the configuration)
warns about every webhook, chat and paging destination and connector
configured now that the policy refuses, naming the feature, the
object, the host and the rule, whether or not it has been called yet.

`outbound clickhouse` warns when ClickHouse's files for the cold tier
lag the setting ("ClickHouse uses an older proxy setting"), and about
what ClickHouse cannot follow (proxy credentials, a SOCKS proxy).

## Logging

`egress: blocked` at `WARN` (`egress: would block` at `INFO` in
monitor) with `purpose`, `host` and `count` (the calls since the line
before), at most one line per host a minute and 100 lines a minute per
engine; past that, one line, `egress: blocked N more hosts`, closes the
minute ([SELF-LOGGING.md](SELF-LOGGING.md)). The address policy's
lines are `egress: refused by the address policy` at `WARN` (`egress:
the address policy would refuse` at `INFO` for a private address in
monitor) with `purpose`, `address`, `rule` and `count`, under the same
bounds.

## Not yet

- Applying ClickHouse's part from the Cluster page, node by node: today
  it is each node's Outbound page, or `logline egress clickhouse apply`
  on each node.
- The address policy through a proxy for the features a user does not
  point (the release and support servers, SSO, backups): only an address
  the URL names is judged there, never a name, so as not to hold their
  calls on a lookup.
- Exceptions for the rules marked "none" in the address policy (a
  service on a link-local address, say): none is built, by design.
- The first start of 1.6.0 keeps only the destinations whose names
  resolve to loopback on the host at that moment; a name that does not
  resolve then is judged when it is called, and Health names it if it
  is refused.
- PAC files, and proxy authentication beyond Basic (and any proxy
  authentication for ClickHouse's own calls).
- SMTP, LDAP, SFTP and SSH through a proxy; blocking DNS lookups
  themselves.
