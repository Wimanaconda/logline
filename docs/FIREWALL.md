# Firewall

Who may connect to Logline's own listeners: the UI and API, the
collection agents' API, and each network input. The firewall governs
Logline's listeners and nothing else; it never changes the host's
firewall (nftables, ufw, firewalld, a cloud security group), which keeps
SSH, the cluster's ClickHouse and Keeper ports and everything else on
the host as the operator set them (D-FW-1). See "What it does not do".

Status: *new in 1.6.0.* The rules, their store, the API, the command line, the audit
and configuration history, the Health checks and the enforcement in the
engine's own listeners (the UI and API, the agent API and the HEC
inputs) are built (#401), and so are the Settings, Firewall page, an
input's Allowed senders and the trial banner on every page (#403), and
the rules of the inputs Vector listens for (syslog, tcp, udp, http),
written into Vector's configuration with the inputs (#402).

## Scopes

The rules are one document with a scope per listener:

| Scope | What it governs | Where it holds |
|---|---|---|
| `all` | every scope below: a deny list checked first, and an allow list of addresses always allowed (below) | the engine, and Vector's configuration (its addresses and networks, below) |
| `ui` | the main listener (`LOGLINE_ADDR`), every path but the agent API | the engine |
| `agents` | the agent API, `/api/agent/v1/...`, on the same listener | the engine |
| `input:<id>` | one network input (syslog, tcp, udp, hec, http) | the engine for HEC inputs; Vector's configuration for the rest ("Vector's inputs") |

File, journald and connector inputs have no listener and no scope.
`/healthz` is in no scope: a load balancer's health check from an
address nobody thought of would otherwise take a node out of rotation,
and it answers only "ok" or "degraded" (D-FW-7).

Each scope has a **mode**:

- `off`, the default: nothing is evaluated; everyone gets in.
- `monitor`: the rules are evaluated, and the addresses they would
  refuse are counted, recorded among the peers and logged as
  `firewall: would refuse`, but nobody is refused. A scope's first
  allow list is saved in monitor unless the change says `enforce`; a
  day of monitor shows whom it would have refused (Health, the peers,
  the preview).
- `enforce`: what the rules refuse is refused.

## Entries

An allow or deny entry is one of:

- an IPv4 or IPv6 address: `203.0.113.7`, `2001:db8::7`;
- a network: `10.0.0.0/8`, `2001:db8::/32`;
- a DNS name: `vpn.example.com`, matched by the addresses it resolves
  to (A and AAAA);
- a named set: `@private` (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
  100.64.0.0/10, fc00::/7), `@cluster` (the addresses of the cluster's
  nodes) or `@trusted-proxies` (the trusted proxies of
  [AUTH.md](AUTH.md), "Behind a reverse proxy").

Addresses are compared after unmapping, so `::ffff:10.0.0.1` is
`10.0.0.1`, and a mapped network (`::ffff:10.0.0.0/104`) is the IPv4
one. An entry may carry a note (up to 200 characters). A scope holds at
most 512 entries, and the document at most 64 distinct DNS names. A
name with a wildcard, an address with a zone and anything else that
does not parse is refused with the entry named.

**DNS names** are looked up forward, never in reverse (a reverse record
is set by whoever owns the address and proves nothing, D-FW-11): when a
change is saved, and again every 5 minutes on every engine. A failed
lookup keeps the last good answer and is reported on Health and in
`GET /api/firewall`; a name that never resolved matches nothing.

## How a connection is judged

For an address on a scope, in this order:

1. **Loopback is always allowed** (D-FW-5): `127.0.0.0/8` and `::1`.
   `ssh -L 8443:127.0.0.1:443 host` is always a way back in, and
   doctor's own check of `/healthz` and the command line never fail on
   a rule. A local reverse proxy that is not listed as trusted makes
   every client look like loopback; the peers show it (only loopback,
   with forwarding headers), and the page warns.
2. A match in the deny list of `all`, then of the scope, refuses.
3. An empty allow list lets everyone in; a non-empty one must match,
   or `all`'s allow list must.

**`all`'s allow list** holds the addresses always allowed: while `all`
is on (monitor or enforce), every listener with an allow list of its
own takes them as well, so a monitoring host or the admins' VPN gets
into every listener without being added to each. It never narrows a
listener: one with no allow list still lets everyone in. A deny entry,
`all`'s or the listener's, still refuses them (deny is judged first).
It only ever lets addresses in, so its mode matters only as on or off:
Off, its entries are kept and hold nothing.

An enforced refusal wins over a monitored one: `all` in enforce refuses
on a scope in monitor.

**When.** On the main listener and on each HEC input's listener, a
connection whose peer is on an enforced deny list (`all`'s, or the
input's own) is closed as it is accepted, before the TLS handshake, so
a scanner costs no handshake; a trusted proxy is never closed there,
since its clients are judged by their requests (D-FW-6). Every request
is then judged by its client: the peer, or behind a trusted proxy the
client the proxy forwards (the rightmost `X-Forwarded-For` hop that is
not itself a trusted proxy, as [AUTH.md](AUTH.md) says). The HEC front
honours the trusted proxies the same way (D-FW-8): HEC behind a load
balancer is common, and an allow list that saw only the balancer would
be useless.

**The answer.** A refused request gets 403 with the reason, which saves
a support call:

- a browser: a small page, "This address, 203.0.113.7, may not open
  this Logline instance. Its administrator sets who may under Settings,
  Firewall.";
- the API and the agent API (and a client that asks for JSON):
  `{"error": "...", "kind": "firewall", "address": "203.0.113.7"}`;
- a HEC input: `{"text": "Address not allowed", "code": 403}`.

## Limits and TLS

- **Connection limit** (`max_connections`, HEC inputs and Vector's TCP
  inputs, tcp and syslog over tcp; 0, the default, is none). It holds
  in every mode, as the TLS minimum does. Past it a HEC input answers
  `503 {"text": "Server is busy", "code": 9}` and closes the
  connection: senders read that as "busy, retry", where a dropped
  connection reads as a network fault (D-FW-9). There is no per-client
  request rate on HEC: a rate that drops a busy sender's data is worse
  than the abuse it stops. On a Vector input see "Vector's inputs"; on
  udp and http inputs the field is refused (a UDP listener has no
  connections, and Vector's http listener has no limit).
- **TLS minimum** (`tls_min`, "1.2", the default, or "1.3") on `ui` and
  on each HEC input with TLS; refused on Vector's inputs, whose
  listeners offer no minimum (TLS 1.2 or later is what Vector's TLS
  library negotiates). On `ui` it sets the main listener, so it
  holds for the agents too, who share it; it is read at every handshake
  and needs no restart. A HEC input's listener restarts when it changes.
- **With no setting** (D-FW-10): the main listener and the HEC
  listeners close idle connections after 2 minutes and refuse request
  headers over 64 KiB; requests have 10 seconds to send their headers.

## Vector's inputs

The syslog, tcp, udp and http inputs are Vector's own sockets. Their
rules are written into the configuration the engine writes for Vector
(`vector.yaml`), so they hold on every node that runs the input, with
the engine stopped too.

**What is refused where.**

| Input | Allow and deny lists | Refused how |
|---|---|---|
| tcp, syslog over tcp | the source's permitted origins (`permit_origin`): the allow list (or every address when there is none) without the deny lists of `all` and the input, plus loopback | the connection is closed as it is accepted; nothing is read from it |
| http | the source's custom authorization: a condition over the client's address, loopback or (not denied and allowed) | the request gets `401 Unauthorized` |
| udp, syslog over udp | a stage of its own after the source, `fw_<id>` | the datagram is dropped as an event, silently: UDP has no answer to give |

- Loopback is always allowed here too (D-FW-5).
- A TCP input's deny list is rendered as what stays allowed, since
  Vector's permitted origins have no "except" (D402-1): 10.20.0.0/16
  without 10.20.9.0/24 is eight networks. A long deny list with no
  allow list grows the list (up to 32 networks an IPv4 entry); past
  50,000 networks the apply is refused with a message.
- On a listener bound to an IPv6 address (`--bind '[::]'`) IPv4 senders
  arrive as IPv4-mapped addresses (`::ffff:10.0.0.5`); the rules hold
  for them as for the plain IPv4 address.
- **UDP rules are a filter, not authentication** (D-FW-20). A UDP
  source address is trivially forged; the rule keeps noise and
  misconfigured senders out, nothing more. On a udp input that decodes
  JSON (`--decoding json|ndjson`), Vector lets a sender's own `host`
  field stand in place of its address, so the rule judges what the
  sender says it is; `PUT /api/firewall` warns about it, and decoding
  as text keeps the address (D402-4).
- **Monitor renders nothing** on Vector's inputs (D-FW-19): Vector's
  permitted origins and authorization cannot count without refusing.
  The preview is how a rule is tried there before it is enforced.
- **`all`'s allow list** is added to a Vector input's own allow list
  while `all` is on and the input's scope is enforced; an input with no
  allow list gets none from it.
- **What a scope may hold** (D-FW-17): addresses, networks and
  `@private`. A DNS name, `@cluster` or `@trusted-proxies` on a syslog,
  tcp, udp or http input's scope is refused with the reason: Vector's
  configuration changes only with an apply, so a name's new answer
  would silently not apply. `all` may still name them; they hold on
  the engine's listeners only, and the answer warns. `tls_min` is
  refused, and so is `max_connections` on udp and http inputs.
- **Connection limit** on a TCP input renders Vector's
  `connection_limit`; past it Vector takes no new connection until one
  closes.
  On an input with TLS the handshake is also bounded at ten seconds,
  so slow handshakes cannot hold the slots (D-FW-18).

**Applied with the inputs** (D-FW-16). An apply renders the inputs and
the rules together, so applying on save would also apply someone's
half-finished input edits. A saved rule is pending until the next
apply: on the Inputs page (the diff shows it) and in the API's
`vector` part below; **Apply** on the Inputs page or `logline vector
apply` puts it in force. `PUT /api/firewall` answers which inputs'
rules are pending and whether the apply would take other saved changes
with them. `logline vector render`, the installer's render on
`upgrade` and `tune`, and every engine's apply read the same
`firewall.json`. Rules that cannot be rendered (a scope that names a
DNS name, saved before the input was made, or a `firewall.json` edited
by hand into one that does not parse) refuse the apply with the reason,
and Vector keeps what it runs until they are fixed (`logline firewall
disable` replaces a document that does not parse).

During a trial (a change to `ui` or `all`), Vector takes `all` as it
was before the trial, and the new one once it is confirmed and applied
(D402-2): an apply during the trial would otherwise keep the new rules
on Vector's inputs after the trial reverted them.

**A cluster.** The record of an apply (`vector/applied.json`) names
`firewall.json`'s version and the rules it gave Vector's inputs; every
other engine takes the same rules within ten seconds, as it takes the
inputs, and a node never takes rules nobody applied. A change that
renders nothing for Vector (the UI's own rules, a confirm of nothing on
`all`) does not hold the followers back ([CLUSTER.md](CLUSTER.md),
"Ingest on every node").

**The break-glass.** `logline firewall disable` on `all`, on a Vector
input's scope or on every scope writes the store and then applies
Vector's configuration on that node at once (with any other saved input
changes) and records it, so the other nodes follow within ten seconds.
`LOGLINE_FIREWALL=off` does not reach Vector: its rules change only
through an apply, which needs the store (D402-3).

**Counts.** Vector counts what it refuses, since it started: a UDP
input's dropped datagrams are its `fw_<id>` stage's discarded events, an
http input's refusals are its 401 errors, and a TCP input's refused
connections are its source's receive errors (which also count
connections that failed to read for another reason). `GET
/api/firewall` gives them per scope (`vector.counts`), and they go into
the firewall's `_metrics` samples as the scope's `refused`.

**Preview.** Vector's listeners record no peers. For a Vector input the
preview judges the addresses recorded as the `host` of its events of
the last day (`from: "events"`): a syslog header's hostname or
`--host-from dns` stands in place of the address, and those events are
not in it.

## Not locking yourself out

1. **Loopback is always allowed** (above).
2. **A change that would refuse you is refused.** `PUT /api/firewall`
   checks the new `ui` and `all` rules, as they will be enforced,
   against your address as the engine sees it, and against the proxy
   you came through when you came through a trusted one. If either
   would be refused the answer is 409, `kind: self_block`, naming the
   address and the entry. There is no override on the API; the host's
   command has no such check. A scope saved in monitor refuses nobody,
   so it passes, with a warning when enforcing it would refuse you.
3. **A trial for the UI's own rules** (D-FW-13). A change that tightens
   `ui` or `all` (enforce turned on with rules, a deny entry added, an
   allow list started or an entry taken out of one, the TLS minimum
   raised; on `all`, an always-allowed entry taken out, or `all` turned
   off with some, while `ui`'s allow list is enforced) is saved with `trial.until` three minutes ahead and the
   rules before it in `trial.previous`. Every engine enforces the new
   rules until `POST /api/firewall/confirm` arrives (from the page,
   through the new rules: the proof they let you in). Past `until`
   without a confirm every engine enforces the previous rules again, by
   its own clock, with no leader; the first engine to see it writes the
   document back (audited `firewall.revert`, actor `system`). A change
   made during a trial is measured against the last confirmed rules,
   which stay the previous ones. A change that only loosens, or touches
   only `agents` and the inputs, applies at once.
4. **Monitor first**: a scope's first allow list starts in monitor.
5. **Break-glass on the host.** `sudo logline firewall disable` turns
   every scope off in the store (or one, `--scope ui|agents|input:<id>|all`),
   puts the TLS minimum back to 1.2 and lifts the connection limits,
   with no trial and no check, audited with `via: cli`; the entries are
   kept. Every engine follows within 10 seconds; it works with the
   engine stopped. On `all` or a Vector input's scope it also applies
   Vector's configuration at once ("Vector's inputs"). A document
   edited by hand into one that does not parse is replaced with no
   rules, its bytes kept in the store as `firewall/invalid.json`. For a
   node whose store cannot be written, `LOGLINE_FIREWALL=off` in
   `/etc/logline/engine.env` (a line of your own, which the installer
   keeps) runs the engine's rules on that node alone as monitor
   (counted, nobody refused), with TLS 1.2 and no connection limits;
   Health says so on every page. It does not reach Vector's inputs,
   whose rules change only with an apply.

## The document

`firewall.json` in the state store ([STORE.md](STORE.md)): a file of
the data directory on one host (mode 0640), a document of `logline_meta`
on a cluster, so every engine reads the same rules (D-FW-3).

```json
{
  "version": 7,
  "scopes": {
    "all":    {"mode": "enforce", "allow": [{"match": "192.0.2.10", "note": "monitoring"}], "deny": [{"match": "198.51.100.0/24", "note": "abuse"}]},
    "ui":     {"mode": "enforce", "allow": [{"match": "@private"}, {"match": "vpn.example.com", "note": "VPN egress"}], "tls_min": "1.2"},
    "agents": {"mode": "monitor", "allow": [{"match": "10.20.0.0/16"}]},
    "input:hec_main": {"mode": "enforce", "allow": [{"match": "10.30.0.0/16"}], "max_connections": 2000, "tls_min": "1.3"}
  },
  "trial": {"until": "2026-11-21T10:03:00Z", "by": "admin", "previous": {"ui": {"mode": "off"}}},
  "updated": "2026-11-21T10:00:00Z",
  "updated_by": "admin"
}
```

- `version` counts the writes. A change names the version it was made
  to; another is 409 `kind: stale`.
- `scopes.<name>.disabled` (`{by, at, via}`) records a scope turned off
  from the host, for Health; the next change of the scope's mode clears
  it.
- `trial` is there while a change runs as a trial.

Each engine reads the document every 10 seconds (the cadence of the
inputs' follower) and at once after a write through it. The last good
copy is kept in the data directory as `firewall.cache.json`. When the
store cannot be read the engine keeps the rules it has; an engine that
starts during an outage enforces the cached copy, and Health fails
until the store answers; with neither, it runs without rules and Health
fails loudly (D-FW-12). Failing closed would lock everyone out exactly
when they need in.

## Peers, preview and check

Each engine records the addresses it sees per scope: how many requests
and connections, how many allowed, refused and (monitor) would have
been refused, first and last seen, and whether they carried forwarding
headers; over 24 hours, at most 10,000 addresses per scope in memory
(the least recently seen go first). Every 5 minutes it writes the 2,000
most frequent per scope, with its own view of the rules (cache, names,
`LOGLINE_FIREWALL`), to `firewall/peers/<node>.json` in the store
(`local` on one host), so a preview reads every node of a cluster
without calling them.

## The Firewall page

**Settings, Firewall** (`settings.write`, `#settings/firewall`), built
on the settings kit ([SETTINGS.md](SETTINGS.md), "How the pages look").
From the top:

- The header: what the page is for, and that the host's own firewall
  is not changed.
- **Needs attention**, when something does, each as a callout: a scope
  turned off from the host (who, when, how), `LOGLINE_FIREWALL=off` on
  this node, the cached rules in force, a store that cannot be read, a
  DNS name that does not resolve, and, when every request to the UI in
  the last day came from loopback with forwarding headers, a reverse
  proxy on the host that is not listed as trusted, with a link to the
  trusted proxies.
- **Two directions** to choose from, as two big cards (tabs; the arrow
  keys move between them): **Coming in** (ingress, this firewall) and
  **Going out** (egress, the outbound settings). Each says its policy in
  a sentence ("3 of 6 listeners restricted, 1 in Monitor, 1 entry denied
  everywhere, 2 entries always allowed.") and draws the host with its
  lanes of traffic (Web UI, Collectors, Inputs coming in; websites,
  private addresses, cloud metadata going out), each with its gate in
  words: open, watching, allowed only, some blocked, blocked. The card
  chosen shows its direction below; the choice is kept while the page
  is open.

**Coming in**:

- On a host with no rules yet, a callout says how to start, with
  **Start with Web UI and API**, which opens that listener at its
  allowed list.
- **Your way in**: your address as the engine sees it, the trusted
  proxy you came through, and loopback, always allowed. A save is
  checked against them.
- **How a connection is judged**, in four steps: loopback gets in;
  denied entries refuse (Everything's, then the listener's); allowed
  lists decide; Monitor, then Enforce.
- **Everything** (`all`): its mode as three tiles (Off, Monitor,
  Enforce, each with a line of what it does), then **Always allowed**
  and **Denied everywhere** side by side.
- **Listeners**: a card per scope, Web UI and API, Collectors (the
  collectors' API, `agents`), then each network input with its type,
  port and TLS. A card shows its mode as a state word, its allowed and
  denied counts, the last hour's allowed, refused and would-refuse
  counts on this node as a bar, and chips: unsaved, waits for an apply
  (a Vector input whose saved rules are not applied yet), off from the
  host, on trial. **Edit rules** opens it:
  - **Mode**: the same three tiles.
  - **Allowed** and **Denied**: the entries, each with its kind, its
    note and what it matched among the last day's senders (counted
    from a preview of the scope as if enforced); a set says what it
    stands for, a DNS name its addresses or its error. A new entry is
    an address, network or DNS name with an optional note, checked on
    the page first (a mistyped address or network is named under the
    box) and then by the server, whose message shows there too; the
    named sets (Private networks, Cluster nodes, Trusted proxies; a
    Vector input takes Private networks only) are one click each. A
    scope's first allowed list switches it to Monitor, as the API does.
  - **Who connected, last 24 hours**: the peers of the scope on every
    node, filtered to everyone, refused or would-refuse, the first 10
    with **Show all**, each with **Add to allowed** and **Add to
    denied**, which fill in the add form for a note and a click.
  - **More options**, folded: the TLS minimum on Web UI and API and on
    a HEC input with TLS; the connection limit on the inputs that take
    connections (HEC, tcp, syslog over tcp); elsewhere a line says why
    not.
- Changes are kept on the page until saved; a bar names the scopes
  changed, with **Review and save** and **Discard**. **Review and save**
  always shows the preview first (D-FW-21): per changed scope, whom the
  new rules would refuse among the last day's senders (address,
  requests, last seen, nodes, what happens to it now, the entry that
  decided; the ones whose answer would change marked), and, folded,
  whom they would still allow; a change to Everything shows every
  listener it refuses someone on. A Vector input's rows are the
  addresses as recorded on its events. When the change tightens the web
  UI's own rules the preview says it will run as a trial. Then **Save**
  or **Back to editing**.
- A save that would refuse you (409 `self_block`) is shown as such: the
  address, the listener and the entry or reason that decided, and, when
  you are simply not on Web UI and API's allowed list, a button that
  adds your address and previews again. A save made to an older version
  (409 `stale`) reads the rules again and lays the page's changes over
  them, to review and save again.
- **Check an address**: an address and a listener; the verdict, the
  entry that decided, the verdict with every scope enforced, and whether
  its connections are closed at accept or it is a trusted proxy.

**Going out** shows where the outbound settings stand, read from
`GET /api/egress`: the proxy, the allow-list's mode and hosts, the
address policy's mode for private addresses, and the calls refused in
the last day, the route drawn (this engine, the proxy or direct, the
checks, the internet), and what each of the three controls, with
**Open Outbound and proxy**. Nothing is set from here: the settings
are kept on that page ([OUTBOUND.md](OUTBOUND.md)).

**The trial banner** (D-FW-22) is on every page, for every account with
`settings.write`, while a trial runs: "The new web UI rules are on
trial. Confirm within 2:41 or they are undone.", with **Keep the new
rules** (`POST /api/firewall/confirm`) and **Undo now** (saves the rules
of `trial.previous`, which loosens and so applies at once). It counts
down by the engine's clock (`remaining_s`) and asks the engine every 5
seconds; if the engine refuses the browser (or stops answering) it
says "These rules refused this browser; they are undone at 10:03
without a confirm", which is what happens, and says so again when the
rules before the trial let it back in.

**On an input.** An existing network input's form on the Inputs page
has an **Allowed senders** section: the same editor and the same
preview for its `input:<id>` scope, saved to `firewall.json`, not to the
input (D-FW-23; [INGESTION.md](INGESTION.md), "Allowed senders"). An
input whose scope is in Enforce has a **restricted** badge on its card,
and the Inputs page's **Review and apply** lists the firewall changes
the apply carries.

### A first rule

1. Open Web UI and API (on a host with no rules, **Start with Web UI
   and API**), add your networks to Allowed (or Private networks), and
   look at what each entry matched. The first allowed
   list puts the scope in Monitor; **Review and save** shows whom
   enforcing it would refuse; save.
2. Leave it a day. The card's last hour and Who connected, filtered
   to "Would refuse", show who would have been refused; add the ones
   who belong.
3. Choose Enforce. The preview should say "Nobody seen in the last 24
   hours would be refused", or list only addresses you mean to refuse.
   Save: the change runs as a trial.
4. The banner counts down; reload a page or two through the new rules,
   then **Keep the new rules**. Left alone, or if the rules refuse you,
   every engine puts the rules before it back when the time runs out.

## API

Every endpoint needs `settings.write` (D-FW-4).

| Method and path | What |
|---|---|
| `GET /api/firewall` | `document`; `caller` (`address` as the engine sees it, `proxy` when through a trusted one); `trusted_proxies`; `names` (each DNS name's addresses, error, last resolved); `trial` (`state`: none, running or expired; `until`, `by`, `remaining_s`); `counts` (the last hour on this node per scope: `allowed`, `refused`, `would_refuse`); `status` (this node: `loaded`, `cache_in_use`, `error`, `off`); `scopes` (the scopes the rules may name, each with `enforced_by`: engine or vector, and an input's type, port, a syslog input's `protocol` and TLS; `pending` on a Vector input whose saved rules are not applied, which the page shows); `vector` on an engine that writes Vector's configuration: `pending` (anything to apply), `pending_scopes` (the inputs whose rules differ from what this node's Vector runs), `error` (why the rules cannot be rendered), `counts` (`refused` per scope since Vector started, `since`) |
| `PUT /api/firewall` | `{version, scopes}`, the whole set; 400 for an invalid entry (named), a scope for an input without a listener, or on a Vector input's scope what Vector cannot hold (a DNS name, `@cluster`, `@trusted-proxies`, `tls_min`, `max_connections` on udp or http); 409 `stale` or `self_block`; the answer has `document`, `trial`, `warnings` (a monitored scope that would refuse you, a name that does not resolve, a scope for an input that does not exist yet, a udp input that decodes JSON, a name in `all` that Vector's inputs leave out) and `vector` (as in GET, with `other_changes_pending`: the apply would also take changes saved before this one) |
| `POST /api/firewall/confirm` | ends a running trial; 409 `no_trial` or `trial_ended` |
| `POST /api/firewall/preview` | `{scopes, only}`, proposed rules (and, optionally, the scopes to answer for; every scope is still judged by the whole of `scopes`): per scope, the peers of the last day on every node that they would refuse and allow, as if enforced, with counts (`refused_count`, `refused_requests`, ...), the entry that decided, what happens to the address now and `would_change`; up to 500 addresses per list. A Vector input's scope (each one named, every one when `all` is) has the addresses recorded as the host of its events of the last day instead, with `from: "events"` and a `note`; `vector_error` when they cannot be read |
| `POST /api/firewall/check` | `{address, scope}` (scope defaults to ui): `verdict` (the action, the scope and entry that decided, why), `if_enforced` (the rules as if every scope enforced), `closed_at_accept`, `trusted_proxy` |
| `GET /api/firewall/peers?scope=` | the peers of the last day, every node's, per scope, and each node's last file |

`GET /api/health` carries `firewall` when there is something to say on
every page: `off` (LOGLINE_FIREWALL), `trial` (`until`, `by`,
`remaining_s`, so the banner counts down by the engine's clock),
`cache_in_use`, `no_rules`.

The trusted proxies stay in `sso.json` and their endpoint,
`PUT /api/sso/trusted-proxies` (D-FW-14); the firewall reads them.

## Command line

```
logline firewall show [--json]
logline firewall check <address> [--scope ui]
logline firewall allow <scope> <entry> [--note N] [--enforce]
logline firewall deny <scope> <entry> [--note N]
logline firewall remove <scope> <entry>
logline firewall mode <scope> off|monitor|enforce
logline firewall disable [--scope ui|agents|input:<id>|all]
logline firewall peers [--scope S] [--json]
```

It writes through the store as the logline user or root, as the other
state commands do, with no trial and no check of your address (you are
on the host), audited with `via: cli` and committed to the
configuration history. A change from the host settles a trial first:
an expired one is reverted, a running one's rules are kept and the
trial ends, so a trial ending later cannot undo a break-glass.

## Audit, logging and metrics

- `index=_audit`: `firewall.update` (the scopes before and after),
  `firewall.confirm`, `firewall.revert` (actor `system`),
  `firewall.disable`, with the actor, address and request id as every
  audited write.
- `index=_internal`: `firewall: refused` (and `firewall: would refuse`
  in monitor) with `scope`, `address`, `count` (the refusals since the
  line before) and `node`; at most one line per scope and address a
  minute and at most 100 lines a minute per engine, then one line
  `firewall: refused N more addresses` (D-FW-15). A DNS name that does
  not resolve, a trial that ends unconfirmed and a store that cannot be
  read are warnings there too.
- `index=_metrics`: `source=firewall` events, one per scope per sample
  with `allowed`, `refused` and `would_refuse` since the sample before.

## Configuration history, backups and a cluster

- The configuration history commits `firewall.json` as its scopes,
  without the version, the trial and who wrote last, which change
  without the rules changing ([CONFIG-HISTORY.md](CONFIG-HISTORY.md)).
  A restore from the Configuration page that tightens `ui` or `all`
  goes through the same check of your address and the same trial as a
  change; a restore on the host writes the rules as they were. The
  peers files and the cache are activity, not configuration, and are
  left out.
- Backups carry the store as they always have. A trial in a restored
  document is settled like any other: one whose time has passed
  reverts to the rules before it.
- A cluster has one document; each engine enforces it on its own
  listeners, and each writes its own peers file. Vector's inputs take
  the rules with an apply, and every node's Vector follows the apply
  ("Vector's inputs").

## Health and doctor

Checks of their own (`internal/install/doctor_firewall.go`), on the
Health page from the engine's live view and in `logline doctor` from
the store and the node's peers file:

| Check | When |
|---|---|
| `firewall` | ok: the scopes in force and their modes |
| `firewall store` | fail: no rules in force (the store cannot be read and there is no cache), or the cached copy in force; warn: the store cannot be read and the last good rules hold |
| `firewall trial` | warn: a trial running, with its end, or one ended and not yet written back |
| `firewall disabled` | warn: a scope turned off from the host (who and when), or `LOGLINE_FIREWALL=off` on the node |
| `firewall monitor` | ok, informative: what monitored scopes would have refused in the last day |
| `firewall names` | warn: a DNS name that does not resolve |
| `firewall listener` | warn: the UI listens on a non-loopback address without TLS and `ui` has no allow list |
| `firewall vector` | Health page only: warn when the rules of Vector's inputs were saved more than an hour ago and are not applied on this node, or cannot be rendered for Vector (no apply goes through until they can) |
| `firewall vector follow` | Health page only: warn when this node's Vector runs other rules than the cluster's last apply, a minute after it |

## What it does not do

- **The host's firewall.** Logline does not change nftables, ufw,
  firewalld or a cloud security group (D-FW-1). The engine's listeners
  and Vector's configuration cover every port Logline opens; the
  cluster's ClickHouse and Keeper ports are ClickHouse's own and need
  the host's or the network's firewall. A suggested snippet for them,
  to apply yourself (nftables; replace the addresses with your nodes'):

  ```
  table inet logline_cluster {
    set nodes { type ipv4_addr; elements = { 10.0.0.11, 10.0.0.12, 10.0.0.13 } }
    chain input {
      type filter hook input priority 0; policy accept;
      tcp dport { 8123, 8443, 9010, 9181, 9234, 9281, 9440 } ip saddr != @nodes drop
    }
  }
  ```
  ([CLUSTER.md](CLUSTER.md), "Ports", has the ports.)
- **The ACME HTTP-01 listener** (`--acme-http`) answers only the CA's
  challenges and a redirect to https; no scope covers it.
- Country rules, threat-intelligence feeds as automatic deny lists,
  client-certificate rules for HEC, and per-client request rates.

## Not yet

- The page's per-entry "matched in the last day" counts each address
  once, under the entry that decided it, from at most 500 addresses per
  list (the preview's bound); past that it says "at least".
- The `firewall vector` checks in `logline doctor` from a shell: they
  need the engine's render, so they are on the Health page only.
