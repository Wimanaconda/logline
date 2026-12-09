# Ingestion: inputs, sourcetypes and the generated Vector config

The engine owns Vector's configuration. Inputs and sourcetypes are small JSON
documents in the data directory (`./data` or `$LOGLINE_DATA`); `logline vector
apply` renders them into one `vector.yaml`, validates it with `vector
validate`, and only then swaps it into place. Vector reloads on its own with
`--watch-config`. A bad input therefore never takes ingestion down. Adding,
removing, enabling or disabling an input changes nothing until the next
`logline vector apply`; the commands say so.

```
data/
  inputs.json           every input; the HEC token secrets encrypted with the master key (INSTALL.md)
  sourcetypes/*.json    custom sourcetypes (override builtins of the same name)
  vector/vector.yaml    generated; do not edit
  vector/secrets.json   ClickHouse password and HEC tokens (hec_<input>_<token>) in the clear for Vector, mode 0600
```

## Inputs

| Type | Vector source | Flags | Notes |
|---|---|---|---|
| `syslog` | `socket` | `--port`, `--protocol udp|tcp`, `--tls` (tcp), `--bind`, `--host-from` | the full line stays in `_raw`; the `syslog` sourcetype parses the header |
| `tcp` | `socket` tcp | `--port`, `--tls`, `--decoding text|json|ndjson`, `--host-from` | newline-delimited |
| `udp` | `socket` udp | `--port`, `--decoding`, `--host-from` | one event per datagram; `ndjson` splits a datagram into lines |
| `hec` | `splunk_hec` behind the engine's HEC front | `--port`, `--tls` | tokens: the first (`default`) is made on add and shown once, more with `logline inputs tokens`; `/services/collector`, `/event`, `/raw` (its query parameters honored), `/ack`, `/health` as Splunk; see "The HEC front" |
| `http` | `http_server` | `--port`, `--tls`, `--http-path`, `--decoding` | custom HTTP endpoint |
| `file` | `file` | `--path` (glob), `--multiline` (regex that starts an event; without it, the sourcetype's `multiline` applies) | position tracking in Vector's data dir |
| `journald` | `journald` | `--units` (comma-separated systemd units; default the whole journal) | local journal; `unit`, `process`, `pid`, `priority` become fields and `source` is the unit |

**Who may send.** Every network input takes any sender until its
firewall scope, `input:<id>`, says otherwise ([FIREWALL.md](FIREWALL.md)):
an allow list of addresses and networks, a deny list, and for tcp,
syslog over tcp and HEC a connection limit. On syslog, tcp, udp and
http inputs the rules go into Vector's configuration with the inputs,
so a saved rule is pending here until **Apply**: a TCP listener refuses
the connection, an http listener answers 401, and a UDP listener drops
the datagram (a filter, since a UDP sender's address is easily forged).
HEC inputs are the engine's front and take the rules within ten
seconds, with no apply.

Hosts the engine does not run on send through Logline's collector (a
collection agent: the small program you install on other machines),
which reads files, the journal and the Windows event logs there and is
configured from the Collectors page ([AGENT.md](AGENT.md)), or through any
sender that speaks HEC or syslog.

### Connectors

What sits behind an API (an identity provider's log, a cloud's audit
trail) is read by a **connector** input: the engine polls the API with a
connector from an installed app, keeps a checkpoint so nothing is read
twice, and sends the events through the pipeline. Connectors and the
apps that carry them are in [APPS.md](APPS.md); a connector input has
no port or path, just its connector's settings, and Vector's
configuration does not name it.

Every input takes `--index`, `--sourcetype`, `--host` and `--source`
defaults. Events that already carry a value keep it: HEC payloads set their
own `index`, `sourcetype`, `source` and `host`, and an event's `fields`
object becomes its fields (indexed fields, searchable like the ones a
sourcetype extracts; the token's own `hec_token`, `hec_input` and
`index_denied` win over a sender's of the same name); syslog headers set
`host` and `_time`. Every event also gets the field `input_id`, the id of
the input that took it in, which wins over a field of that name the sender
or the sourcetype's parsing gave it. (Not `input`: Filebeat and other
shippers send an `input` object of their own, which is kept.) A `syslog`
input with no sourcetype gets `syslog` and a `journald`
input gets `journald`, whether it is added from the CLI or the Inputs
page; the other types leave the sourcetype empty unless one is given.

A network input (`syslog`, `tcp`, `udp`) names each event after the sender
unless the event names itself: by default `host` is the sender's IP address,
`--host-from dns` looks the address up (a failed lookup keeps the address),
and `--host` fixes one name for everything the input receives. Send JSON
with a `host` key, or syslog with a hostname in the header, and that wins
either way. The sender's port is not kept.

`--tls` makes a TCP listener (syslog over tcp, tcp, hec, http) speak TLS
with the host's certificate, the one the UI serves: on an installed host
the one `logline install` issued from the local CA, or the public one
`engine.env` points at ([INSTALL.md](INSTALL.md), "Trusting the
certificate"). Senders trust `/etc/logline/tls/ca.crt` (rsyslog's `gtls`
driver for syslog over TLS, RFC 5425; `curl --cacert` for HEC and HTTP);
the Inputs page shows a sending example for each. Vector runs as its own
user and cannot read the engine's key, so when the configuration is
applied the certificate and key are copied next to `vector.yaml`
(`tls.crt`, `tls.key`, readable by Vector's group) and refreshed on
every apply, so a reissued certificate follows (with ACME on, the
certificate the CA issued, which the engine exports; INSTALL.md "A public
certificate with ACME"). A HEC input's TLS is the engine's own listener
(see "The HEC front"), so no copy is made for it.
UDP has no TLS, and an input asking for TLS on a host whose engine has no
certificate is refused when the configuration is rendered.

```bash
logline inputs add --type hec --id hec --port 8088
logline inputs add --type syslog --id syslog --port 5514 --index os
logline inputs add --type syslog --id secure --port 5516 --protocol tcp --index os --sourcetype linux_secure
logline inputs add --type tcp --id app-json --port 5515 --index app --sourcetype json
logline inputs add --type tcp --id nginx --port 5517 --index web --sourcetype nginx:access --host-from dns
logline inputs list
logline inputs disable syslog
```

## Sourcetypes

A sourcetype is an index-time parsing recipe compiled to VRL. The declarative
parts run in this order:

1. `decoder` on `_raw`: `json`, `syslog`, `kv`, `cef`, `csv`, `xml` or
   `regex` (with `regex`, named groups become fields; an optional group
   that took no part in the match is no field at all, while a group that
   matched the empty string is a field with an empty value). `csv` reads
   one comma-separated record a line (quoted values may hold commas) and
   names the values by `columns`, a list of field names in order, then
   `column1`, `column2`, ... by their place past the last name (all of
   them when there are no names); a header line is an event like the
   others. `xml` reads one XML document an event into nested fields the
   way Vector's `parse_xml` does: the root element and its children by
   name (`Event.System.EventID`), an attribute as `@name`, an element's
   text beside its attributes as `text`, and repeated elements as a list.
2. `extract`: more regexes with named groups, merged into the fields.
3. `numeric`: fields converted to numbers (a field without a value is
   left alone).
4. `timestamp`: `field` plus a strftime `format` (empty means best effort:
   ISO 8601, `YYYY-MM-DD HH:MM:SS`, epoch seconds or milliseconds) and an
   optional `timezone` for formats without a zone.
5. `cim.map` (CIM field <- extracted field) and `cim.static`.
6. `vrl`: appended verbatim for anything the above cannot express.

A sourcetype whose events span lines (a Java stack trace under the line
that logged it) carries `multiline`, the regex that starts a new event: a
line matching it begins an event and every other line continues the one
before it. It applies where Vector breaks lines into events, the `file`
input: a file input with no `--multiline` of its own takes its
sourcetype's (the input's wins when both are set). Network inputs deliver
one event per line or message and ignore it. The decoder's regex then sees
the whole event, so it uses `[^\n]*` for the first line and a group of its
own for the rest.

The other half of a sourcetype runs when its events are searched.
`search_time` holds `extract` (regexes with named groups, run over
`_raw`), `aliases` (alias to field; both names hold the value) and
`calculated` (field to an eval expression over the event's fields, the
extracted and aliased ones included) and `lookups` (automatic lookups,
each the text of a `lookup` command without the word, naming its
outputs: `hosts host OUTPUT team AS owner`; [LOOKUPS.md](LOOKUPS.md),
"Automatic lookups"). Nothing is written at index time, so a change
applies to the events already stored, and the raw event stays as it
arrived; the planner turns them into SQL over this
sourcetype's events, when a search shows events or names one of the
fields ([SEARCH.md](SEARCH.md), "Search-time fields"). A field the event
already has keeps its value where a regex does not match. The index-time
half is the cheaper one for a field searched often; the search-time half
is for a field wanted on old events, or while the index-time regex is
still being written. Search-time extractions can also be made without
writing a regex, by pointing at values in sample events, with the field
extractor ([EXTRACTIONS.md](EXTRACTIONS.md)); they are kept beside the
sourcetype rather than in it, so a built-in, library or app sourcetype
keeps them through an upgrade, and they apply the same way.

Builtins: `syslog`, `linux_secure` (sshd, sudo and su, Authentication model),
`nginx:access` and `apache:access` (Web model), `json`, `kv`, `cef`,
`csv`, `xml`, `journald`, and the platform's own `logline:engine`, `logline:audit`
(login lines in the Authentication model), `vector` and `clickhouse:server`
(see [SELF-LOGGING.md](SELF-LOGGING.md)). A custom file with the same name
overrides a builtin.

The syslog decoder (the `syslog` and `linux_secure` builtins, and every
sourcetype whose decoder is `syslog`) reads the header into `app`, `pid`,
`severity`, `facility`, `msgid` (RFC 5424's message id; absent when the
line has `-`) and `message`, and keeps RFC 5424 structured data
as `structured_data`, an object with one object per element under its
SD-ID: `[exampleSDID@32473 order="4211"]` becomes
`structured_data.exampleSDID@32473.order`, and `table structured_data.*`
lists every path under it ([SEARCH.md](SEARCH.md), "Search-time
fields"). A header without a year (RFC 3164's `Oct 11 22:14:15`) is
read in the current year, in UTC. `linux_secure` sets `dest` to
the host on sshd, sudo and su lines, and `src` only on sshd lines, where the
log names the client's address; sudo and su lines have no source of their
own. On su lines (the wording RFC 3164 quotes, `'su root' failed for
lonvick on /dev/pts/8`, util-linux su's `FAILED SU (to root) deploy on
pts/1` and `(to root) deploy on pts/1`, and shadow su's `Successful su for
root by deploy` and `FAILED su for root by deploy`) `user` is the account
switched to, `src_user` the one who ran su, `tty` the terminal and
`action` `success` or `failure`.

When the decoder cannot read a line (not syslog for the syslog decoder,
not a JSON object for JSON, no CEF header, a broken CSV record or XML
document, no match for a regex decoder),
the event is still stored, as raw text with no decoded fields. A trial
says so on that event (`parse_error` in `POST /api/sourcetypes/try`,
"Not parsed" in the UI, `NOT PARSED` from `logline sourcetypes test`);
nothing marks it in the events table.

```bash
logline sourcetypes list
logline sourcetypes show linux_secure        # the JSON definition
logline sourcetypes vrl linux_secure         # the VRL it compiles to
logline sourcetypes add --file my_app.json
logline sourcetypes test nginx:access --file sample.log --host web-01
```

`sourcetypes test` replays sample lines through the same three VRL stages
Vector runs in production (input tagging, sourcetype parsing, finalize) and
prints the fields each event ends up with and whether the CIM models the
sourcetype claims are satisfied. It needs a `vector` binary on the PATH or
Docker, in which case the pinned Vector image is used.

Across the built-in and library sourcetypes the Common Information Model
fields mean the same thing. `severity` is one of the syslog words,
`emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info` and `debug`,
whatever the format wrote: the syslog decoder gives them as they are,
and an entry whose format has words of its own maps them (nginx's and
Apache's `error` and `warn`, PostgreSQL's `FATAL`, MySQL's `Note`,
Suricata's priority 1 to 4, Cloud Logging's `ERROR`), keeping the
original in the format's own field (`level`, `alert_severity`) where it
had one; the journal's numeric `priority` is kept as the number. `action`
takes the model's words: `success` or `failure` in the Authentication
model, `allowed`, `blocked` or `teardown` in Network Traffic, `created`,
`updated`, `deleted` or `read` in Change, where `status` says `success`
or `failure`; the Web model's `status` is the numeric HTTP status and its
`duration` is seconds. `src`, `dest`, `user` and `app` are filled from
what the event has, with the host the daemon runs on as `dest` of an
authentication that names no other, and `src_port` and `dest_port` are
numbers.

## The Inputs page

**Inputs** in the web UI opens on what is coming in. A row of tiles at
the top counts the inputs that are on, the ones receiving now (with the
events of the last hour), the quiet ones (on, nothing in the last hour)
and the ones with errors, each with its one action (**Add data**, or
**Show them**, which filters the list below). Under it every input is a
card: its kind's icon, its name, where it listens or reads in words
("Syslog · UDP port 514", a file glob, the journal units, a connector),
its state as a word and an icon (Receiving, Quiet, Off, Errors), the
events of the last hour in large type beside a bar for each hour of the
last 24 hours, its index and sourcetype as chips, when the newest event
came, and the errors and warnings Vector logged for its components in
the last hour (from `index=_internal sourcetype=vector`, matched by the
`span.component_id` Vector puts on its own log lines: `in_<id>` and
`tag_<id>`). A filter box, a kind picker and state chips (All,
Receiving, Quiet, Errors, Off) narrow the list. Logline's own `self-*`
inputs are folded away at the end under "Logline's own inputs". A host
with no input of its own yet shows a welcome with **Add data** and four
ways to start (syslog, files, HTTP Event Collector, collectors on other
machines).

The counts come from `GET /api/inputs?state=1`, which reads the last day
of events once (cached for 30 seconds) and answers, per input,
`events_1h`, `newest`, `events_24h` and `hourly`: 24 counts, oldest
first, an hour each counted back from now, so the last one is the last
hour's count and the buckets agree in every time zone.

Every event carries the input that took it in as the field `input_id`, so
an input's events are counted by that, whatever source the sender gave
them; the "i" beside the count says `counted by input_id=<id>`. A connector's events are
counted by their `connector` field, since they reach the events table
through a loopback HEC input. Events stored before 1.2.0 have no
`input_id` field and are counted as they were then: by the source the input's tagging
gives an event that arrives without one (`syslog:5514`, `tcp:5515`, the
file path, the journald unit; the index and sourcetype for an input that
reads the whole journal).

Each card has **Watch** (the input's live view: its newest events and a
line to send a test one), **Search** (its events of the last day), and,
for accounts with the `inputs.write` capability (admins), **Edit**, an
on/off switch and Delete; a HEC input's card has **Tokens** too (see
"HEC tokens" below). `#inputs/<type>` is one kind's page: what the kind
is for and how to send to it, with this host's name and the port of its
first enabled input filled in (an rsyslog line, `logger`, `nc`, `curl`).

### Add data

**Add data** is a guided flow of five steps (`#inputs/add`; a kind's
page and `#inputs/<type>/new` open it on that kind's settings):

1. **What to collect**: large cards for syslog from network devices,
   files on this host, the HTTP Event Collector, collectors on other
   machines (which opens the Agents page's enrollment), cloud and app
   connectors, then the journal, TCP, UDP and a plain HTTP endpoint, with
   a search box that knows device and program names (firewall, nginx,
   Windows, Okta, JSON).
2. **Settings**: the few that matter for the kind, filled in (a syslog
   input listens on UDP 514, or the next free port when another input
   has it; a name is made from the kind and port), and the rest under
   **More options** (TLS, the address to listen on, the host of an event
   that names none, a fixed host or source, a multiline pattern with
   examples, on or off). The form validates as `logline inputs` does and
   warns of a listener clash as you type, with a button for the next free
   port. The Files step previews what the glob matches on the host (as
   the engine's user; Vector's user must be able to read them too); the
   Journal step lists the host's service units to pick from; the
   connector step lists the installed apps' connectors and their
   settings (secrets are sealed and never shown again).
3. **What it is and where it goes**: the sourcetype, with the usual
   ones for the kind as chips and the library's entries in the list (an
   entry is added to the host when the input is created), and the index,
   from the ones that hold events, or a new one (made when its first
   event arrives; its retention is set on the Indexes page). Paste a
   sample to **Guess what it is** (`POST /api/sourcetypes/guess`, the
   best matches with a confidence bar and what each found) or **Try
   it**: the lines run through the input as set so far and its
   sourcetype, through Vector (the same three VRL stages Vector runs),
   and show the events and fields they become.
4. **Review**: the input in one plain sentence ("Listen on UDP 514 for
   syslog, tag it syslog, keep it in main."), a picture of the route
   from the senders to the index, every setting, and **Turn it on now**
   (on by default), which applies Vector's configuration right after the
   save; other changes waiting to be applied go with it, and the box
   says so.
5. **First events**: the save, the apply and Vector's answer as a
   checklist, a HEC input's first token (`default`, made by the server
   and shown this once, and put into the test command), a test to send
   with this host's name and the port filled in (`logger` for syslog, a
   `curl` for HTTP, a line appended to a matching file), and a live view
   that checks every few seconds (a search for `input_id=<id>` over the
   last hour, or the input's counts for an account that may not search)
   and shows the newest events as they arrive. If nothing arrives within
   about a minute it lists what to check for the kind: the host's
   firewall and the port, the sender's port and protocol, TLS on both
   sides, the token, file permissions, unit names, allowed senders, the
   sender's clock.

Editing an input (`#inputs/<type>/<id>`, or **Edit** on its card) is the
same flow opened on its settings; its kind and name stay. Nothing
changes until the review step's **Save the changes**; an edit keeps a
HEC input's tokens. `#inputs/<type>/<id>/watch` is an input's live view
on its own.

When the inputs or sourcetypes changed since Vector's configuration was
written, or Vector refused or stopped on the last one, a note at the top
of the page says so with **Review and apply** (see below). The Apps view
(`#inputs/apps`, **Apps** at the top) installs the apps that bring the
connectors.

### Allowed senders

An existing network input's settings step (syslog, tcp, udp, HEC and http) has an
**Allowed senders** section under it, for an account with
`settings.write`: the input's firewall scope, `input:<id>`, with its mode
(Off, Monitor, Enforce), its allowed and denied entries with what each
matched in the last day, its connection limit and TLS minimum where the
listener has them, and the senders it saw in the last 24 hours with
**Add to allowed** and **Add to denied**. It is the Firewall page's
editor for that one scope: the rules are saved to the firewall's
document (`firewall.json`), not to the input, with the same preview of
whom they would refuse before the save ([FIREWALL.md](FIREWALL.md),
"The Firewall page"). The input's own Save does not save them, and they
do not save the input. A new input gets the section once it is added.
An input whose scope is in Enforce has a **restricted** badge on its
card. HEC inputs take their rules at once (the engine's own listener);
Vector's inputs take them when the inputs are applied, and **Review and
apply** lists the firewall changes an apply carries, as the API reports
them ([FIREWALL.md](FIREWALL.md)).

### HEC tokens

A HEC input accepts any number of named tokens, one per team or
application, so each sender has a secret of its own to revoke, and its
own routing. A token has a default index, sourcetype and source for an
event that names none (they come before the input's own defaults), an
optional fixed host that names every event it sends, an optional list of
the indexes it may write to, an expiry, and an enabled flag. An event
sent under a token limited to some indexes and naming another lands in
the token's default index (else the input's, else `main`) with the name
it asked for in `index_denied`, so nothing is lost and the attempt is
searchable. Every event a token sends carries `hec_token` (its name) and
`hec_input`, which is how the token manager counts events per token.
**Tokens** on a HEC input's card opens its tokens (`#inputs/hec/<id>/tokens`):
each one's state, defaults, the indexes it may write to, its expiry and
its events of the last hour and day, with on/off and Delete, and a form
for a new one, whose secret is shown once.

### The platform's own indexes

*Since 1.6.0* (#416).
Four indexes are the platform's own: `_alerts`, `_audit`, `_internal`
and `_metrics`. The engine writes them itself, and a sender may not,
unless what it sends under says so by name. Any other index is an
ordinary one, an index of your own whose name starts with `_` (such as
`_staging`) included: a sender writes it as it did before 1.6.0
(D416-18).

- **A HEC token without an index list** may write any index but those.
  An event naming one lands in the token's default index (else the
  input's, else `main`) with the name it asked for in `index_denied`,
  as a token's own list does: nothing is lost and the attempt is
  searchable (`index_denied=_*`). A list that names the index
  (`--indexes main,_internal`), or `_*` for every index starting with
  `_`, allows it.
- An `index` key in a JSON event's body (or its `fields` object) names
  the event's index only when the event has no metadata index and the
  token no default index, as before 1.6.0; there it now meets the
  token's list and this rule (before 1.6.0 it could pass a token's
  list). A token's default still replaces it.
- **An agent group without an index list**: the same in the forwarder,
  the group's default index ([AGENT.md](AGENT.md)). A list that names
  the index allows it.
- **A TCP, UDP or HTTP input that decodes JSON**, whose sender can name
  its event's index: an event naming a platform index lands in the
  input's index with `index_denied`.
- **Inputs and tokens themselves**: pointing an input's index, or a
  token's default index or list, at a platform index takes
  `settings.write` as well as `inputs.write` (a 403 names the index).
  What an input already names is kept on an edit, so the built-in
  inputs and older setups keep working.

The engine's own writers are not affected: its log through the journal
input, the audit log, the self-monitoring samples and a saved search's
index action. Health and `logline doctor` have a **reserved indexes**
line: the events of the last day that named a platform index and went
elsewhere, per input, token or agent and the index asked for; the
leader writes the same, one line an hour per sender and index, to
`index=_internal` ([SELF-LOGGING.md](SELF-LOGGING.md)). The counts read
the events table by the time they were indexed, within the last two
days of event time.

Upgrading changes where such events go and nothing else: a sender that
wrote `_internal` with a token that has no list keeps sending, its
events land in the token's default index, and the Health page says so
until the token's list names `_internal`.

The secret is answered once, when the token is made (the page, or
`logline inputs tokens add <input> --name <team> --index <index>
--sourcetype <st> [--indexes a,b] [--ttl 720h]`), and is in `inputs.json`
(mode 0600, encrypted with the master key on an installed host,
[INSTALL.md](INSTALL.md) "The master key") and, from the next apply, in
`secrets.json` under `hec_<input>_<token>`, in the clear, since Vector
reads that file itself. Vector's configuration never holds a secret: the
input's `valid_tokens` are references into `secrets.json`, and the
tagging stage tells tokens apart by the SHA-256 of the one the event
arrived under (`store_hec_token` keeps it on the event). Disabling a
token, or its expiry passing at the next apply, takes it out of
`valid_tokens`, so senders get 401; an expiry that passes between
applies is enforced in the tagging stage, which drops the events. The
last token of an input cannot be removed (disable it, or remove the
input), since a HEC input with no token accepts nothing.
`logline inputs tokens reset <input>` drops every token of an input and
makes one new `default`, for a master key that was lost. Inputs written
before tokens were named carry one `token`; it becomes `default` when
the input is read. Every change is audited (`hec.token.create`,
`hec.token.update`, `hec.token.delete`) without the secret.

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/inputs/{id}/tokens[?state=1]` | `inputs.write` | the tokens (never their secrets); with `state=1` each one's events in the last hour and day and when it was last seen |
| `POST /api/inputs/{id}/tokens` | `inputs.write` | `{name, index, sourcetype, source, host, indexes, expires \| ttl_hours}`: make a token; the secret is answered this once |
| `PATCH /api/inputs/{id}/tokens/{name}` | `inputs.write` | change any of those, or `enabled`; `"expires": ""` clears the expiry |
| `DELETE /api/inputs/{id}/tokens/{name}` | `inputs.write` | remove a token (never the last) |

A saved change does not reach Vector until it is applied: the page says
so (and when the configuration cannot be rendered from what is stored,
because an input or sourcetype no longer validates, the banner shows that
error instead), and **Review and apply** shows the diff between the configuration
rendered from the inputs and the one Vector runs (secrets are references,
never values), then **Validate and apply** has Vector validate it and
writes it in place, as `logline vector apply` does. On a cluster node
the apply is recorded and the other nodes' engines apply the same
documents to their own Vector within ten seconds
([CLUSTER.md](CLUSTER.md), "Ingest on every node"). Vector runs with
`--watch-config` and reloads on its own. A configuration that validates
can still fail to start (a port something else listens on passes
`validate --no-environment`): the source binds after the reload, the
failure ends the Vector process, and systemd restarts it into the same
failure until the input is fixed. So after the write, both the page and
`logline vector apply` watch Vector's own counters (`reloaded_total`,
`reload_errors_total`, `uptime_seconds`, read from its metrics on
loopback) for up to ten seconds: "Configuration written and Vector
reloaded it" once it has kept answering for three seconds after the
reload; "Vector refused it" when it rolled back and still runs the old
configuration; "Vector stopped after taking it" when it stopped
answering. The last two come with the ERROR lines from Vector's journal
since the write, and the Inputs page keeps them in its banner until a
later apply succeeds; the command line prints the same or fails with
it. A refusal the page did not cause (an apply from the command line) is
noticed on the page's next load. Where there is no exporter to ask
(development), the page falls back to Vector's health endpoint and
offers **Restart Vector** when it does not answer. The input's card
still shows Vector's errors from `index=_internal` a minute or two
later, for everything that is not a reload.
Both `vector.yaml` and `secrets.json` are staged next to the live files
(`.staged.vector.yaml`, `.staged.secrets.json`; the staged configuration
names the staged secrets file, so a new HEC token validates) and swapped
in only after Vector accepts them: a configuration Vector refuses changes
neither file. The engine runs one Apply at a time (a second waits for the
first) and serializes writes to `inputs.json` and `sourcetypes.json`, so
two admins saving at once both land. Every change is audited
(`input.create`, `input.update`, `input.delete`, `vector.apply`).

The engine renders with the settings `logline vector apply` takes, from
`engine.env` on an installed host: `LOGLINE_VECTOR_CONFIG` (where it
writes, and where Vector reads), `LOGLINE_VECTOR_DATA`, `LOGLINE_VECTOR_API`,
`LOGLINE_VECTOR_BUFFER`, `LOGLINE_CH_USER`, `LOGLINE_CH_PASSWORD`, and
`--vector-ch-endpoint` (default `http://127.0.0.1:8123`).

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/inputs[?state=1]` | `inputs.read` | the inputs (tokens never), their group, listener and what they are counted by; with `state=1` the counts and Vector's errors (cached 30 s), and Vector's pending and health state |
| `POST /api/inputs` | `inputs.write` | add an input; a HEC input's first token is made here and answered this once |
| `PUT /api/inputs/{id}` | `inputs.write` | replace an input; its HEC tokens stay (the token endpoints change them), and an edit that makes it a HEC input answers its first token this once |
| `DELETE /api/inputs/{id}` | `inputs.write` | remove an input |
| `POST /api/inputs/try` | `inputs.write` | `{input, sourcetype, lines}`: the rows the lines become (up to 50 lines of 16 KiB, one trial at a time, 30 s) |
| `GET /api/inputs/glob?path=` | `inputs.write` | the files an absolute glob matches on the host (the first 50, with size and modification time) |
| `GET /api/inputs/units` | `inputs.write` | the host's systemd service units; empty with an `error` where they cannot be listed |
| `GET /api/vector/diff` | `inputs.write` | whether a change is pending, and the diff of the configuration |
| `POST /api/vector/apply` | `inputs.write` | validate with Vector and write; answers whether Vector is healthy after |

### The HEC front

While resource protection halts ingestion, the front answers every
event and raw request with a good token, and the health endpoint, `503`
`{"text":"Server is busy: ingestion is halted (...); send again later","code":9}`
with `Retry-After: 30`, before it reads the body; senders that retry
code 9 keep their events ([RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)).

The engine, not Vector, listens on a HEC input's port. Vector's
`splunk_hec` source sits on loopback, `127.0.0.1:<port + 20000>` (`28088`
for the default `8088`; the clash check counts that port too), and the
engine forwards each request to it, because Vector's source alone falls
short of Splunk's collector in four ways that senders notice:

- **`/services/collector/raw`** honors the `host`, `source`,
  `sourcetype`, `index` and `time` query parameters. The front splits the
  body into lines (gzip unpacked, blank lines dropped), makes an `/event`
  object out of each with those parameters, and forwards the batch to
  Vector; a parameter not given leaves the token's default to apply. The
  body is one request of up to 32 MiB, and up to 32 MiB unpacked: a
  gzip body that unpacks to more is refused with `413` once 32 MiB are
  read.
- **Channels and acknowledgements.** Acknowledgements are on end to end:
  an `ackId` answers `true` on `/services/collector/ack` once the events
  are in the ClickHouse sink's disk buffer, not merely received, and
  Vector keeps the channels. A client that sends a channel
  (`X-Splunk-Request-Channel`, or `channel=` in the query string) gets
  Vector's answer with its `ackId`; a client that sends none, which Vector
  would refuse with "Data channel is missing", is given the front's own
  channel and answered `{"text":"Success","code":0}` without an id. `/ack`
  is forwarded as it is, so a client asking without a channel gets
  Vector's refusal.
- **Each event of a batch on its own.** Vector's source gives an event
  that leaves out its `host`, `index`, `source`, `sourcetype` or `time`
  the value of the event before it in the same request, so a batch of
  one event with a sourcetype and one without would label both. The
  front reads every `/event` request with more than one event (gzip
  unpacked, up to 32 MiB) and writes into an event what it would get
  alone. A field an earlier event set and this one leaves out is marked
  unset, which the input's pipeline removes before the token's and the
  input's defaults apply. A missing time after an event with one becomes
  the time the request arrived. A batch that needs none of this goes on
  as it came, compressed or not.
- **TLS** with `--tls` is the engine's listener, with the engine's own
  certificate and key, so nothing is copied for Vector and a reissued
  certificate is picked up at the next reconcile.

The token is checked first. Before it reads the body of an `/event` or
`/raw` request, the front compares the token (the last word of the
`Authorization` header) with the input's enabled, unexpired tokens, the
list Vector is given, and answers `401 {"text":"Token is required","code":2}`
without one and `403 {"text":"Invalid token","code":4}` with any other,
so a sender without a token never has a body read or unpacked. A token
added or removed counts from the next reconcile (below), at once after an
apply through the engine. Vector still checks every request it is sent.

`/services/collector/event` (and `/1.0`, and `/services/collector`) are
otherwise forwarded as they are, the token, content type and encoding
with them, so Vector's own refusals (bad JSON) reach the client
unchanged.
`/services/collector/health` is Vector's answer; when Vector does not
answer, every endpoint replies `503 {"text":"Server is busy","code":9}`,
Splunk's shape for a retry.

The front holds each `/event` and `/raw` request in memory while it
reads and forwards it (the body, unpacked, and the events rebuilt), so
it keeps a budget of how many such bytes it holds at once across all
its inputs: an eighth of the host's memory, between 128 and 256 MiB
(256 MiB where the size cannot be read). A request that finds the
budget spent is answered `503 {"text":"Server is busy","code":9}` with
`Retry-After: 2` and nothing of it is forwarded, so a sender that
retries (every HEC client does on a 503) loses nothing; one that alone
would need more than the whole budget (a `/raw` body of very many short
lines) is answered `413`, as a body over the cap is. A request must
arrive whole within 60 seconds of its first byte, which a body at the
32 MiB cap does at under 5 Mbit/s; a slower one is cut. The answer,
which waits on Vector, is not part of that time.

The listeners follow the inputs: reconciled when the engine starts, after
every apply through the engine, and every ten seconds, so an apply from
the command line is picked up too. A port that cannot be bound (in use,
or TLS asked for on an engine with no certificate) is named on the input's
card and in the engine's log and retried at the next reconcile. The
engine runs as `logline`, which has `CAP_NET_BIND_SERVICE` through its
unit for port 443, so a HEC port under 1024 works too.

## The sourcetype library

Recipes for common formats ship with the engine under
`internal/ingest/library/`, each written from the format's public
documentation (linked in the entry) with sample events of our own, the
fields it extracts, its CIM mapping, and a test that runs every sample
through real Vector and compares the result field by field. A library
entry is not used until it is imported: importing copies it into the
tenant's sourcetypes as `"library": {"name": ..., "version": N}`, and the
copy is the tenant's to change.

| Entry | Format | CIM |
|---|---|---|
| `nginx:access`, `apache:access` | combined access logs (built in) | Web |
| `nginx:error` | nginx error log | |
| `apache:error` | Apache 2.4 error log | |
| `haproxy:http` | HAProxy HTTP log over syslog | Web |
| `syslog`, `journald`, `linux_secure` | RFC 3164/5424, the journal, auth.log (built in) | Authentication (`linux_secure`) |
| `docker:json` | Docker's json-file driver; the container id from the file path | |
| `kubernetes:container` | the CRI log format under `/var/log/pods`; namespace, pod and container from the path | |
| `postgresql` | the server log with the default `log_line_prefix` | Authentication |
| `mysql:error` | the MySQL 8 error log | Authentication |
| `windows:event:json` | Windows events as flat JSON (NXLog's shape) | Authentication |
| `windows:event:winlogbeat` | Windows events as Winlogbeat 7 and 8 ship them as JSON: the record under `winlog`, the ECS `event` and `log.level`, the shipper's `agent` and `ecs` dropped; the logon's account, client and outcome in the shared names | Authentication |
| `aws:cloudtrail` | one CloudTrail record per event | Authentication |
| `gcp:audit` | Cloud Audit Logs entries | Change |
| `auditd` | the Linux audit log: the record header, the key=value body and the nested msg='...' set, AVC denials, decoded proctitle and cmd | Authentication |
| `cron` | cron, crond, anacron and crontab over syslog: job starts and their commands, crontab changes, pam_unix sessions | |
| `postfix` | Postfix daemons over syslog: queue id, sender, recipient, relay, delays, DSN and status, clients, SASL logins, rejects | Email, Authentication |
| `bind:named` | BIND 9's query log and messages from a file channel: client, query name, class, type and flags, denials, RPZ rewrites, zone events | |
| `dhcpd` | ISC dhcpd over syslog: message type, MAC, address, host name, interface or relay, refusals | |
| `suricata:eve` | Suricata's EVE JSON: the five-tuple, the per-type object flattened (alert_, flow_, http_, dns_, tls_), the alert's signature and severity as words | Network_Traffic |
| `zeek:json` | Zeek's JSON logs (conn, dns, http, ssl, notice, weird): id.* as src and dest, the log inferred from the fields | Network_Traffic, Web |
| `pfsense:filterlog` | pfSense and OPNsense's filterlog CSV over syslog: rule, interface, action, direction, IPv4 or IPv6 header, addresses, ports, TCP, ICMP and CARP details | Network_Traffic |
| `cisco:asa` | Cisco ASA messages: id and severity, connections built and torn down, access-list denials, AAA and management logins, commands | Network_Traffic, Authentication |
| `iis:w3c` | IIS W3C extended logs with the default fields; header lines as directives | Web |
| `caddy:json` | Caddy's structured access log: the request object read into the Web fields, the record kept | Web |
| `traefik:json` | Traefik's JSON access log: client, request, downstream status and size, duration, router and service | Web |
| `tomcat:catalina` | Tomcat's own log in JULI's one-line format: level, thread, class and method, message, the stack trace kept with its line (multiline) | |
| `java:log4j` | a Java application's Log4j 2 or Logback pattern layout (`%d %-5level [%thread] %logger - %msg`): severity words, the stack trace kept whole, exception and its message | |
| `python:logging` | the logging module's `asctime - name - levelname - message` format: severity words, the traceback kept whole, the exception and the innermost File line | |
| `node:json` | pino's and winston's JSON lines: level numbers and words as severity, time or timestamp, msg or message, the serialized error's stack, pino-http's request as Web fields | Web |
| `envoy:access` | Envoy's default access log format: request line, status, response flags, bytes, durations, X-Forwarded-For as src, request id, authority, upstream host | Web |
| `redis` | the Redis server log: pid, the role letter and the level symbol as words, accepted clients, the replica's master, the version | |
| `mongodb:json` | MongoDB's structured log (4.4+): t.$date, the severity letter as a word, component, id, context, message, attr's remote, principal, mechanism, namespace and duration | Authentication |
| `elasticsearch:json` | Elasticsearch's JSON server log, the ECS shape of 8.x and the shape of 7.x: dotted keys flattened, level as a severity word, logger, thread, cluster and node, the logged exception and its trace | |
| `rabbitmq` | the RabbitMQ server log: level, Erlang pid, message with its further lines kept (multiline), connections as src and dest, logins and refusals as Authentication | Authentication |
| `kafka` | a Kafka broker's log4j server.log (`[%d] %p %m (%c)`): severity words, logger, the component bracket with broker id, topic and partition, the stack trace kept whole | |
| `dovecot` | Dovecot over syslog: logins and their failures, the auth process's verdicts, IMAP and POP3 logouts with their counters, LMTP and LDA deliveries | Authentication, Email |
| `unifi` | UniFi gateways and access points over syslog: the netfilter firewall's rule hits, dnsmasq's DHCP leases, hostapd and wevent's wireless associations and disassociations | Network_Traffic |
| `cisco:ios` | Cisco IOS and IOS XE messages: facility, severity and mnemonic with the sequence, origin and device timestamp; interface and line state, configuration and reloads, logins and SSH sessions, access-list hits | Change, Authentication, Network_Traffic |
| `paloalto:firewall` | PAN-OS firewall syslog: the TRAFFIC, THREAT, SYSTEM and CONFIG records read by their documented columns; sessions and threats, administrator logins, configuration changes and commits | Network_Traffic, Authentication, Change |
| `fortinet:fortigate` | FortiGate's key=value syslog: traffic sessions with NAT and byte counts, administrator and VPN logins, configuration edits, UTM verdicts (web filter, IPS, antivirus, application control) | Network_Traffic, Authentication, Change |
| `proxmox` | Proxmox VE over syslog: pvedaemon, pveproxy, pct and qm task lines with the UPID split, guest configuration updates, authentications; pveproxy's access log | Change, Authentication, Web |
| `vmware:esxi` | ESXi's syslog: hostd's events (sessions, passwords, virtual machine power, reconfiguration, creation, removal and migration), vpxa, vmkernel and vmkwarning, the shell's commands, sshd, vobd | Authentication, Change |
| `cloudflare:http` | Cloudflare Logpush HTTP requests as JSON: the client, request, edge and origin responses, cache status, the security verdict as the action, the ray id; timestamps in any of the three output forms | Web |
| `azure:activity` | Azure Monitor exports as JSON: the subscription activity log (operations, callers, resources and results) and the Entra sign-in logs in the same envelope | Change, Authentication |
| `okta:system` | Okta System Log events as JSON: actor, client, outcome and targets flattened; sign-ins and MFA, lifecycle, membership, policy and token changes | Authentication, Change |
| `github:audit` | GitHub's audit log as JSON from streaming or export: GitHub's action as the signature, the actor, repository, organization and enterprise, operation_type as the change; a Server instance's logins | Change, Authentication |
| `vault:audit` | HashiCorp Vault's audit device log as JSON: requests and responses with their path, operation, mount, client and token; logins under auth/ as authentications, the rest as changes | Authentication, Change |
| `google:workspace` | Google Workspace activities as the Reports API returns them: the application, actor and address, the first event's name and type with its parameters as fields; sign-ins and their challenges, account warnings, admin console, Drive and token events | Authentication, Change |
| `cloudflare:audit` | Cloudflare account audit logs (API v2) as JSON: the action, its result, the actor (dashboard, token or Cloudflare), the request, the resource, zone and account; dashboard logins | Change, Authentication |
| `m365:audit` | Microsoft 365's unified audit log in the Management Activity API's common schema: record types named, user types as words, the workload, result and client address, the workloads' own properties (files, sites, sharing targets, logon errors, alert severity) | Authentication, Change |
| `duo:admin` | Duo's Admin API authentication logs (results, factors, reasons, users, applications, devices and locations) and activity logs (administrator sign-ins and Admin Panel changes) as JSON | Authentication, Change |
| `leef` | IBM's Log Event Extended Format 1.0 and 2.0, alone or after a syslog header: the header's vendor, product, version and event id, every attribute by its own name with the declared delimiter, the predefined ones (src, dst, srcPort, dstPort, usrName, proto, devTime) in the shared names | |

The entries marked built in ship as built-in sourcetypes already; their
library entry adds the samples and tests, and importing one makes a copy
that replaces the built-in.

```bash
logline sourcetypes library                          # every entry, and which you imported
logline sourcetypes library show postgresql          # definition, samples, docs
logline sourcetypes test postgresql --library --samples         # its samples through Vector
logline sourcetypes test postgresql --library --file my.log     # your lines, before importing
logline sourcetypes guess --file my.log              # which sourcetypes fit these lines, ranked
logline sourcetypes import postgresql [--as pg]      # copy it into your sourcetypes
logline sourcetypes upgrade pg                       # a newer library version: the diff
logline sourcetypes upgrade pg --yes | --keep        # take it (your changes are dropped), or keep yours
logline vector apply                                 # imports and upgrades reach Vector here
```

`sourcetypes list` shows an imported copy as `library <entry> vN`, with a
`*` when a newer version is there and not kept. The library ships only an
entry's latest version, with a note per version; an upgrade replaces the
copy with it, so the diff shows the tenant's own changes (the `-` lines)
that it would drop. `--keep` keeps the copy and stops offering that
version; a later one is offered again.

Settings, Sourcetypes (see [SETTINGS.md](SETTINGS.md)) opens on **What
is this data?**, a box to paste a few lines into (or pick an example),
with tiles below for the sourcetypes on this host, how many inputs use
them, the library and any newer library versions waiting. Under it, **All
sourcetypes** puts the host's sourcetypes and the library's entries in
one catalog of cards, grouped by family (yours, network and firewalls,
Linux and Unix, Windows, web servers and proxies, cloud and containers,
security tools, apps, databases and mail, generic formats, Logline's
own), with a search box, a family filter and a choice of what to show
(everything, on this host, not imported yet, used by an input, with a
newer version); while everything is in view each family shows its first
cards and **Show all** the rest. Each card says where the sourcetype comes
from (built in, imported vN, yours, in the library) and which inputs use
it. Opening one (`#settings/sourcetypes/<name>`) shows what it is, how it
reads a line, the fields it pulls out, its own samples, the inputs and
HEC tokens that use it, **Try it** (pasted lines or its own samples
through Vector: `POST /api/sourcetypes/try`, up to 50 lines of 16 KiB,
one trial at a time, 30 seconds), a newer library version's notes and
diff with **Take** and **Keep mine**, **Import** (under its own name or
another), the workbench, and the VRL it compiles to. The engine runs
only the binary it is configured with, `$LOGLINE_VECTOR_BINARY` (set by
the installer's unit) or else `/opt/logline/bin/vector`; unlike the
command line it never takes a `vector` from the PATH or starts Docker,
and without the binary it answers 503. Admins import and upgrade from
there; the change reaches Vector when its configuration is applied.

**Which sourcetype is this?** Paste lines into **What is this data?**
(or `logline sourcetypes guess --file my.log`) and the host's
sourcetypes and the library's entries are ranked by how they fit, without
running Vector: each one's decoder is applied to the lines here (JSON must
parse, a syslog line must carry a header, a regex decoder must match, by
as much of its groups as took part), its extraction regexes are matched,
and the fields they or the decoder would produce are compared with the
fields the sourcetype is known to make, so `linux_secure` outranks plain
`syslog` for sshd and su lines and `zeek:json` outranks the other JSON
entries for Zeek's. The syslog header's own parts count as fields found
(facility and severity from the priority, `app`, `pid`, `msgid`,
structured data, the message), so a clean syslog line scores about 0.5
as plain `syslog`, more for a sourcetype whose extractions also match.
A sourcetype whose extractions match none of the lines, or none of whose
known fields appear, scores half: its decoder takes the shape (any
syslog, JSON or key=value line), not its format, and the generic
sourcetype fits better. For the JSON and key=value shapes a known field
must be one of the format's own to count: the keys every format writes
(`time`, `ts`, `level`, `msg`, `message`, `status`, ...) and the ones
four or more library entries know say nothing about which format a line
is, so plain logfmt ranks `kv` first rather than FortiGate, and plain
JSON `json` rather than `node:json`; an entry with no key of its own in
the lines is left off the list. An entry knows the fields it documents
and the keys its own samples carry (CloudTrail's `eventSource`,
Winlogbeat's `winlog.event_id`). CSV is a line of three or more
comma-separated values that is not JSON, XML or syslog; XML is one
well-formed document. The score is for ranking, not a probability.
Each candidate comes with a `preview`: the fields its decoder and
extractions read from the lines, each once with its first value (the
syslog priority in words, `facility` `auth`, `severity` `crit`), up to
16 and cut at 120 bytes. It is read before the sourcetype's own VRL
renames or adds anything; Try shows the real result.
The page shows the best three as cards: how well each fits (a bar with
the words strong, good or possible fit, and the score), whether it is on
this host or in the library, its CIM models, the reason in plain words
and the fields it reads from the lines with their values (the
`preview`); the weaker ones are folded under them. **Try it** runs the
lines through Vector with it and shows each event with its time, host,
fields and CIM gaps, how many lines were parsed, and which were not and
why. **Use it** imports a library entry (an admin's; others are sent to
its page) or, for one of the host's, points to Inputs, where an input is
given it. When nothing fits, the page offers the workbench with the
lines.

### The workbench

Under Settings, Workbench (capability `sourcetypes.workbench`; saving
needs `sourcetypes.write`) a sourcetype is a form in numbered steps
(start from, paste sample lines, say how to read a line, the common
names, search time, custom VRL, run it and look), with a bar holding
**Run through Vector**, **Save** and **Delete** that stays in view: name
and description, the decoder as tiles (as it is, JSON, syslog,
key=value, CSV with its columns, XML, CEF or a pattern with named
groups), the extraction regexes, the multiline pattern a file input
takes, the numeric fields, the timestamp field with its strftime format
and zone, the CIM data models with the field map and constants, custom
VRL for the rest, and the search-time half (extractions over the raw
event, aliases, calculated fields). **Run through Vector** sends the
definition as it stands with the sample lines (`POST
/api/sourcetypes/try` with `definition`) and shows what each event parses
to (a multiline sourcetype's text is split into events as its file input
would), the fields the search-time half adds to it, the CIM gaps, and the
VRL it compiles to; nothing is saved until
**Save** (`PUT /api/sourcetypes/{name}`). It starts blank, from one of the
host's sourcetypes (**Edit in the workbench** or **Open in the
workbench** on its page; saving a built-in under its own name overrides
it), or from a library entry (**Open in the workbench** on its page; saving makes an imported copy
linked to the entry, so newer versions are still offered and the upgrade
diff shows the changes). **Delete** removes one of the host's own; one an
input or a HEC token still names is refused until they are pointed
elsewhere. Saves and deletes are audited and reach Vector when its
configuration is applied. The command line does the same with `logline
sourcetypes add --file` and `rm`.

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/library` | `inputs.read` | the entries, with the tenant's copies of each |
| `GET /api/library/{name}` | `inputs.read` | an entry with its samples and compiled VRL |
| `POST /api/library/{name}/import` | `sourcetypes.write` | `{as}`; audited `sourcetype.import` |
| `GET /api/sourcetypes/{name}/upgrade` | `inputs.read` | the newer version's notes and the diff |
| `POST /api/sourcetypes/{name}/upgrade` | `sourcetypes.write` | `{keep}`; audited `sourcetype.upgrade` |
| `POST /api/sourcetypes/try` | `sourcetypes.workbench` | `{sourcetype or library or definition, lines, host}`: the events they parse to, with CIM gaps, each with `search_time`, the fields the sourcetype's search-time half gives it, and `parse_error` (`decoder`, `error`) when the decoder could not read its line; a multiline sourcetype's lines are split into events first; lines for a file-input entry run as that input reading the entry's sample path, named in the answer's `source`; a `definition` (a sourcetype written out, unsaved) is validated first and answers with its `vrl` too |
| `PUT /api/sourcetypes/{name}` | `sourcetypes.write` | create or replace one of the host's own from its JSON definition (201 created, 200 replaced; `apply: true`); over a built-in's name overrides it; a copy keeps its `library` link unless the body gives one; audited `sourcetype.save` |
| `DELETE /api/sourcetypes/{name}` | `sourcetypes.write` | remove one of the host's own; 409 for a built-in (override it instead) or one an input or HEC token still names (`used_by`); audited `sourcetype.delete` |
| `POST /api/sourcetypes/guess` | `sourcetypes.workbench` | `{lines}` (up to 200): the host's sourcetypes and the library entries that fit them, ranked, each with a score, what its decoder and extractions made of the lines and whether it is a `library` entry still to import, and a `preview` of the fields it reads (`name`, `value`) |

To add an entry: a directory under `entries/` with `entry.json` (the
sourcetype, plus `version`, `title`, `category`, `docs`, `fields`,
`changes`), `parse.vrl` when it needs VRL, `samples.log` with samples you
wrote, and `expect.json` written by
`go test -tags integration ./internal/ingest/library/ -update` and reviewed
against the format's documentation. `samples.log` holds one sample per
line; when the entry has a `multiline` pattern its lines are split into
events the way Vector's file source would (a line matching the pattern
starts an event, the lines after it continue it, and the first line must
match), so a stack trace is one sample and one expectation. A change to
an entry raises its `version` and adds a note to `changes`.

## The generated pipeline

```
in_<input>  -> [fw_<input>] (a UDP input with firewall rules: drops refused senders)
            -> tag_<input>  (defaults, _raw guarantee, HEC metadata)
            -> route        (by sourcetype)
            -> parse_<sourcetype>
            -> finalize     (builds the events row: _time, _indextime, index,
                             host, source, sourcetype, _raw, fields)
            -> clickhouse sink (basic auth, 1 s batches, disk buffer, never a proxy)
```

**While resource protection halts ingestion** on the node
([RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)), the configuration
is rendered without the file, journald, TCP and HTTP inputs' sources
(they resume from their checkpoints, or the senders reconnect), the UDP
inputs feed a `halted_udp` blackhole sink whose counter is the events
dropped, and the HEC sources and the ClickHouse sink stay (the front
answers HEC senders 503, the buffer drains). The file's third line says
so: `# halted: resource protection holds the inputs back ...`. Every
apply renders it that way while the hold lasts, and the engine renders
the inputs back when it ends.

A TCP input's firewall rules are its source's `permit_origin` and
`connection_limit`, an http input's its `auth` (a custom condition over
the client's address); the `# firewall:` line at the top of
`vector.yaml` names each input's rules, so the engine knows what Vector
runs ([FIREWALL.md](FIREWALL.md), "Vector's inputs"). The ClickHouse
sink sets `proxy.enabled: false`: its traffic is loopback or the
cluster's private network, and a proxy in Vector's environment must
never carry it.

Secrets never appear in `vector.yaml`. Vector 0.61 disabled environment
variable interpolation in config files by default, so the config references
`SECRET[logline.ch_password]` and `SECRET[logline.hec_<input>_<token>]`, resolved by
Vector's `file` secret backend from `secrets.json` next to the config.
`--vector-dir` (default `/etc/vector`) is where Vector sees that directory;
in Docker, mount the output directory there.

## Running Vector in Docker for development

```bash
docker network create logline
docker network connect logline logline-ch
logline vector apply --ch-endpoint http://logline-ch:8123 --ch-password logline --api 0.0.0.0:8686
docker run -d --name logline-vector --network logline \
  -p 127.0.0.1:28088:28088 -p 127.0.0.1:5514:5514/udp -p 127.0.0.1:5515:5515 -p 127.0.0.1:5516:5516 \
  -v "$PWD/data/vector:/etc/vector" timberio/vector:0.61.0-alpine \
  --config /etc/vector/vector.yaml --watch-config --watch-config-method poll
```

`--watch-config-method poll` matters on Windows and macOS, where inotify
events do not cross the bind mount; on a Linux host the default works.
Vector's HEC source listens on `28088` (the HEC front's loopback port for
an input on `8088`); the engine running on the host listens on `8088`
itself and forwards there, so senders use `8088` as on an installed host.

Every rendered configuration also exposes Vector's own metrics on
`127.0.0.1:9598` (`--metrics` or `LOGLINE_VECTOR_METRICS` moves it to
another loopback address; any other host is refused), for `logline bench
measure` ([BENCH.md](BENCH.md)). In Docker that address is inside the
container, so read it with `docker exec logline-vector wget -qO-
127.0.0.1:9598/metrics`.

Send something:

```bash
TOKEN=$(sed -n 's/.*"hec_hec": "\([^"]*\)".*/\1/p' data/vector/secrets.json)
curl -H "Authorization: Splunk $TOKEN" -d '{"event":{"level":"error","msg":"db timeout"},"sourcetype":"json","index":"app"}' http://127.0.0.1:8088/services/collector/event
echo '<13>Nov  5 14:22:09 web-01 sshd[1240]: Accepted password for alice from 10.0.0.5 port 51234 ssh2' | nc -u -w1 127.0.0.1 5514
logline spl run --dsn http://default:logline@127.0.0.1:8123 'index=app sourcetype=json | table _time host msg'
```

## Known gaps

- ClickHouse infers `DateTime64` for string values that look like timestamps
  when it inserts into the `fields` JSON column, so a `ts` field reads back
  as `2026-11-05 14:28:00.250000000` rather than the original string. The
  installer's ClickHouse profile will set `input_format_try_infer_datetimes=0`
  and `input_format_try_infer_dates=0`; the throwaway dev container does not.
- `inputs` and `sourcetypes` are files edited by the CLI. The web UI and the
  SQLite store come with the engine's HTTP server.
