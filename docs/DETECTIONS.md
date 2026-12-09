# Detections: Sigma rules

[Sigma](https://github.com/SigmaHQ/sigma-specification) is a shared,
vendor-neutral format for detection rules: a rule says which kind of log
it reads (its logsource) and what in those events is suspicious (its
detection). The **Detections** page imports Sigma rules, shows the
search each one becomes, and runs each rule that is turned on as a
scheduled alert over your events. Every match writes an alert to
`index=_alerts` with the rule's MITRE ATT&CK tags. Correlation rules
count other rules' matches over a time window ("ten failed sign-ins
from one address within five minutes", below). Built under
#317 and
#382; the decisions
are D317-1 to D317-9 and D382-1 to D382-10 in
[review/DECISIONS.md](review/DECISIONS.md).

```
index=_alerts detection=*                              every rule's firings
index=_alerts attack="*t1059*" | stats count by title  one technique's alerts
index=_alerts detection=* | stats count by detection, host
```

The converter is written in-house from the public specification; no
rule set ships with the engine. Rules from public collections come with
their own licenses (SigmaHQ's are under the Detection Rule License):
importing a rule set is your use of it under its terms.

## Bringing rules in

The page is **Content, Detections** in the top bar (`#detections`). Its
header says what detections are (rules that watch for threats and raise
alerts in the Inbox with a severity) and how many rules there are and
are on.

A card under the header, **Which one do I want?**, puts a saved search
and a detection side by side: what each is for, what happens when it
matches and where its results go, with this page marked and a link to
the other. A saved search is your own query, kept to run again, on a
schedule or as an emailed report, and acts only when you make it an
alert; a detection is a ready-made threat rule in the Sigma format that
raises an alert with the rule's severity and ATT&CK tags in the Inbox.
No path turns a search into a Sigma rule: a search of your own raises
alerts by being made an alert with a severity, and its firings reach
the Inbox like a detection's. Closing the card is remembered in that
browser.

Everything is on the page; nothing needs the command line. With no rules
yet, the page explains what rules need and shows the import area; later
it is the **Import rules** tab. Rules come in four ways:

- **Drop** files, a folder or a zip on the drop zone. The `.yml` and
  `.yaml` files are read wherever they sit in a folder or a zip; other
  files, hidden files and a Mac's resource folders are skipped.
- **Choose files or a zip**, or **Choose a folder**, with the pickers.
- **Paste** one or more rules; a line of `---` separates them.
- **From a URL**: a raw rule or a zip, fetched by the engine (so the
  engine must reach the address; loopback and link-local addresses are
  refused). A GitHub file page (`github.com/.../blob/...`) is fetched as
  its raw file; a web page is refused with the way to the raw link.

### The review

Nothing is stored until you import. The review screen lists every
document that was read, each with its title, level, logsource and the
search it becomes, or, in plain words, why it cannot run here (below),
and whether it is **new**, **replaces** a copy imported before (the same
Sigma `id`, or the same title for a rule without one) or is **already
imported, unchanged**. Documents that are not rules say so with the file
and line.

The ready rules start selected. One checkbox, on by default, turns the
imported rules on with the defaults, so importing and enabling is one
press:

| Setting | Default |
|---|---|
| Schedule | every 15 minutes; each run reads the minutes since the last, a minute behind now (`-16m@m` to `-1m@m`), so late events are still in and no minute is read twice |
| Severity | the rule's level: informational is `info`, the others by name (`medium` without a level) |
| Suppression window | an hour, per value of `host` (a correlation rule: per its group-by fields): a second host matching inside the hour still alerts, and what the window holds is counted on the next alert |
| Index scope | every ordinary index (`index=*`) |
| Actions | the `index` action: an event in `index=_alerts` |

**Test the selected against** runs the selected rules' searches over the
last hour to the last seven days, one after another, and shows per rule
how many events matched and the first five, so a noisy rule is seen
before it is turned on. A test only searches, as you, over the indexes
you may read; it fires nothing.

A rule that cannot run here may still be imported, to fix later (a
missing logsource row, say); it is listed as **cannot run here** and
cannot be turned on until it converts.

A correlation rule shows its correlation in words (`event_count >= 10
within 5m by IpAddress over windows_failed_logon`), its search and the
events it counts; it finds the rules it names in the same review or
among the rules imported before. Importing with the checkbox turns the
correlation on and leaves the rules it names off, since its search reads
their events whether they are on or not, unless the correlation says
`generate: true` (they also alert on their own).

## The rules

The **Rules** tab lists the rules with their level, state, logsource,
schedule, last run (when, and how many events it matched) and how many
of their last runs fired. The states: **on**, **off**, **fired** (the
last run matched and alerted), **failing** (the last run's search
failed: the reason is on hover and in the panel), **running**, **cannot
run here**, and **search gone** (its saved search was deleted on the
Saved searches page; turn the rule off and on to make it again). A
filter finds rules by title, technique (`t1059`), logsource or tag, and
by state and level.

Select rules to **turn on**, **turn off**, **test** (up to 50 at a time)
or **delete** them together.

### A rule's panel

A rule opens in a side panel (Esc closes it):

- **On or off.**
- **Search**: the search the rule is, a link to run it on the search
  page, a link to its saved search, and the fields it reads.
- **Test against recent data**, as in the review.
- **Settings**: the schedule (every 5, 10, 15 or 30 minutes, every hour,
  every 4 hours, once a day), the severity (the level's, or one you
  pick), the **suppression window**, how long to stay quiet after the
  alert fires, and the fields it is kept per (none: the rule as a
  whole), the index scope (index names or patterns separated by commas:
  `win, sec-*`), how its firings group in the alert inbox (the CIM
  fields, fields of your choice, or one item for the rule;
  [INBOX.md](INBOX.md)), and **field renames** for this rule alone, over
  the logsource table's. A correlation rule has no index scope or
  renames of its own (the rules it names have theirs) and groups by its
  group-by fields.
- **False-positive notes**: yours, beside the false positives the rule's
  author listed.
- **Chat and paging**: Slack, Teams, PagerDuty and chat webhook actions
  for the rule, each with its destination, mention, fields, rows,
  severity routing, a preview and Send test
  ([NOTIFICATIONS.md](NOTIFICATIONS.md)); saved on the rule's saved
  search in place of the chat and paging actions it had, and kept for
  a rule not yet turned on until it is.
- **Last runs**: when, how (the schedule, a catch-up, a person), how
  many events matched, and whether it fired or the suppression window
  kept it quiet, with how many matches it held.
- **The rule**: its description, Sigma name and id, the correlation
  rules that name it, status, author, tags, where it came from, who
  imported it, the references, and the rule as imported.
- **Delete**.

## How a rule runs

A rule that is on runs as the saved search `sigma-<id>`
([ALERTS.md](ALERTS.md)): a shared alert with the rule's title and
description, the condition "there are results", the rule's severity,
throttle and schedule, and the `index` action. It belongs to the account
that turned the rule on and reads the indexes that account may read, as
any saved search does (D317-5). Its search, schedule, severity and
throttle are the rule's: change them on the Detections page, since a
change on the Saved searches page is replaced at the rule's next change.
Actions added there (an email, a webhook) stay. A rule turned off keeps
its saved search, and the runs it remembers, with the schedule off;
deleting the rule deletes its saved search; the alerts it wrote stay in
`index=_alerts`.

Every firing's event in `index=_alerts` carries, besides an alert's own
fields, `detection` (the rule's id) and `attack`, the rule's ATT&CK tags
as one text (`attack.discovery attack.t1033`); the webhook body has
`detection` and `attack` as a list, and the email says both. The
`results` field has the first 50 matching events. Every firing is also
an item in the alert inbox, one per rule and user or host by default
([INBOX.md](INBOX.md)), where it is assigned, worked and closed; a false
positive there links back to the rule's settings here, and the inbox's
metrics name the noisy rules with "Tune" and "Turn off".

### The suppression window

Once a rule fires for a host (or a group of a correlation rule, or the
fields chosen in the panel), it stays quiet for that host for the
window, an hour by default: the runs inside it send nothing, while
another host still alerts at once. What the window holds is counted,
not lost: the matches and the runs it held for that host since its last
alert are kept with the saved search's state, and the host's next alert
reports them, as `suppressed`, `suppressed_runs` and `suppressed_since`
on its event, `suppressed` in the webhook body, a line in the email and
the end of the message (`; 37 matches in 4 runs held by the suppression
window since 2026-11-19 10:00:00 UTC`). A held run also counts on its
item in the alert inbox, as it always has (D332-3), and a rule's last
runs say how many matches each held. The count waits for the host's
next alert for up to seven days. The state lives where every saved
search's run state does (`saved-state.json` in the state store, so on a
cluster in ClickHouse and the leader's), so it survives a restart and a
change of leader. It is the saved search's throttle
([ALERTS.md](ALERTS.md)), so it applies to every rule, single-event and
correlation alike, and to saved alerts too.

## The search a rule becomes

The search is: the index scope, the logsource row's terms, then the
detection as search terms, with a `where` clause for what search terms
cannot say. Search terms are pushed to ClickHouse in the forms the
events table's indexes serve; the where clause runs over what they
leave.

```
index=* sourcetype="windows:event:json" Channel="Microsoft-Windows-Sysmon/Operational" EventID=1
  (Image="*\\whoami.exe" OR Image="*\\quser.exe") (ParentImage="*\\cmd.exe" OR ParentImage="*\\powershell.exe")
  NOT User="CORP\\svc-inventory*"
```

Values match without regard to case, as Sigma's do. A selection's
fields are all required, a list of values is any of them, a list of
selections any of them, and a list of plain values (keywords) is found
anywhere in the event.

| Sigma | Becomes |
|---|---|
| `field: value`, lists, `*` | `field="value"`, `(field="a" OR field="b")`, `field IN (...)` for three or more, `*` as a wildcard |
| `?` (one character), a literal `*` (`\*`) | a where clause: `match(field, "(?si)^...$")`, or an equality |
| keywords | `"text"`, found anywhere in `_raw` |
| `contains`, `startswith`, `endswith` | `*value*`, `value*`, `*value` |
| `all` | the values joined by and |
| `re`, with `i`, `m`, `s` | `match(field, "re")` in a where clause; RE2 syntax, so lookarounds and backreferences are refused |
| `cidr` | `cidrmatch("10.0.0.0/8", field)` in a where clause; a value that is not an address does not match |
| `base64`, `base64offset` (with `contains`), `wide`, `utf16le`, `utf16be`, `utf16` | the encoded value; `base64offset` as its three forms |
| `windash` | the value with a dash or slash that starts a word written as `-`, `/`, and the en dash, em dash and horizontal bar |
| `exists: true` / `false`, `field: null` | `field=*` / `NOT field=*` |
| `gt`, `gte`, `lt`, `lte` | `field>5`, ... |
| `fieldref` | `lower(field)==lower(other)` in a where clause (equality only) |
| `cased` | a case-sensitive comparison in a where clause |
| `condition` with `and`, `or`, `not`, parentheses, `1 of x*`, `any of x*`, `all of x*`, `them` | the same, parenthesized; `them` leaves out identifiers starting with `_`; a list of conditions is any of them |

Under a `not`, a field the event lacks counts as not matching, so `not
filter` keeps the events without the filter's field, as Sigma means.

### What is refused

A rule is converted whole or not at all. These are refused with the
reason, per rule:

- an aggregation in the condition (`| count() by x > 10`, Sigma v1) and
  `timeframe`: write the count as a correlation rule over the rule
  (below);
- filter rules (Sigma v2 meta rules) and the old rule collections
  (`action: global`, `reset`, `repeat`);
- the correlation rules "Correlation rules" lists as not supported;
- `near`, and `x of` with any number other than 1;
- the `expand` modifier (placeholders need values the engine does not
  have) and any modifier not in the table above;
- a regular expression RE2 cannot compile;
- a logsource no row of the table maps (below);
- YAML anchors, aliases and tags.

## Correlation rules

A correlation rule (Sigma's correlation rules specification) has no
detection of its own: it names other rules, by their Sigma `name` or
`id`, and says what of their matches within a time window, grouped by
fields, makes an alert. The rules it names are imported in the same
file (one document each, separated by `---`) or before it. Three types
run here:

| Type | Fires when, within the timespan and per group |
|---|---|
| `event_count` | the named rules matched at least the threshold of events (`condition: {gte: 10}`) |
| `value_count` | the matching events hold at least the threshold of distinct values of a field (`condition: {field: User, gte: 5}`) |
| `temporal` | every named rule matched (in any order), or at least `condition`'s number of them |

```yaml
title: Failed Windows sign-in
name: windows_failed_logon
logsource: {product: windows, service: security}
detection:
  selection: {EventID: 4625}
  condition: selection
---
title: Ten failed sign-ins from one address within five minutes
correlation:
  type: event_count
  rules: [windows_failed_logon]
  group-by: [IpAddress]
  timespan: 5m
  condition: {gte: 10}
level: high
```

### How a correlation runs

It runs as its own saved search, on the schedule its panel sets, as
one search (D382-1, D382-3):

```
index=* sourcetype="windows:event:json" Channel="Security" EventID=4625
  | sort 0 _time | streamstats time_window=300s count AS event_count by IpAddress
  | addinfo | where _time>=info_max_time-900 AND event_count>=10
  | stats min(_time) AS first_end, max(_time) AS window_end, max(event_count) AS event_count by IpAddress
  | eval window_start=first_end-300 | table IpAddress, event_count, window_start, window_end
```

The events the named rules match, in time order; at each, the count
over the window that ends there, per group, so a burst is caught
wherever it falls rather than only inside fixed buckets; the events
whose count reached the threshold in this run's own minutes; and one
row per group. A run every 15 minutes reads the 15 minutes since the
last run (a minute behind now, as every rule does) and the timespan
before them, so a window that began in the last run's minutes and ends
in this run's is whole here, and each window is reported by exactly one
run, the one its last event falls in. Nothing is kept between runs for
this but the schedule's own state, so a restart or a new leader on a
cluster changes nothing. The schedule stays one of the fixed choices
(D382-2): the window is read whole whatever the schedule, which decides
only how soon an alert comes.

Several named rules become one search too: their searches joined by
`OR`, each event marked with the rules it matches (their logsource
rows' terms and detections as `eval` expressions, and their index
scopes when they differ), so the whole correlation runs in ClickHouse
on one host and on a cluster (D382-4). An event two rules match counts
once for `event_count` and `value_count`, and for both rules for
`temporal`.

A field the correlation names (a group-by field, `value_count`'s field,
an alias) keeps the correlation's name: when a named rule's events
carry it under another (a logsource row's rename, an alias), the search
copies it (D382-5). `aliases` give one name to fields the rules carry
differently:

```yaml
correlation:
  type: temporal
  rules: [failed_ssh_login, web_not_found]
  aliases:
    source_address: {failed_ssh_login: src, web_not_found: clientip}
  group-by: [source_address]
  timespan: 30m
```

Each named rule is converted with its own settings (its index scope and
field renames). Events without a group-by field are not counted. A
named rule need not be on; a change to it, on the page or by an import,
reaches the correlation's search at once (D382-6).

### What a firing says

A correlation is held, and grouped in the alert inbox, per its
group-by fields unless its panel says otherwise. Each row of a firing
is one group: its fields, the count (`event_count`, `value_count` or
`rules_seen`), `window_start` and `window_end` (the first window that
reached the threshold in the run starts at `window_start`, the last
ends at `window_end`), `window` (the timespan), `correlation`, the row
in words (`12 matching events within 5m, 2026-11-19 10:02:11 to
10:06:40 UTC`), and, with the public URL set, `events_link`, the
search page on the events that made it: the events search narrowed to
the group, over the window. A firing for one group has those as fields
of its event in `index=_alerts`, its message says the group, the count
and the window, the email links the events, and its item in the alert
inbox says the same; the item's **Search again** searches the events
rather than counting again (D382-9). A test against recent data
counts the groups that crossed the threshold anywhere in the hours
tested, and shows them.

### What is refused

A correlation rule that asks for one of these is imported, if you want
it, and cannot be turned on; the review says why:

- `temporal_ordered` (rules in a set order), and the `value_sum`,
  `value_avg`, `value_percentile` and `value_median` types;
- a threshold other than a lower bound: `lt`, `lte`, `eq` and `neq`
  (a count over a sliding window crosses a threshold on its way up);
- a timespan over a day (each run reads the window again);
- a rule it names that is not imported, a named rule that cannot run
  here (with that rule's reason), and a correlation over another
  correlation;
- more than ten named rules or five group-by fields, and a field name
  an alert cannot group by.

A change to a named rule that would leave a correlation that is on
unable to run is refused, and so is deleting it while such a
correlation names it: turn the correlation off first. An import that
breaks one turns it off and says so.

## Logsources and fields

The **Logsources** tab is the table that says which events each kind
of rule searches. A row names a product, a category and a service (any
may be empty), the search terms that select the events (no index, no
pipe), and field renames from the names the rules use to the fields
the events carry. The most specific matching row wins. The built-in
rows map the logsources of the sourcetypes Logline ships:

| Logsource | Searches |
|---|---|
| windows, and the services security, system, application, sysmon, powershell, powershell-classic, windefend, taskscheduler, bits-client | `windows:event:json` with the channel (the collection agent and NXLog write it); `Provider_Name` is `SourceName` |
| windows process_creation, network_connection, image_load, file_event, registry_*, dns_query, pipe_created, wmi_event and the other Sysmon categories | Sysmon's channel and its event id (1, 3, 7, 11, 12 to 14, 22, ...) |
| windows ps_script, ps_module | PowerShell's channel, events 4104 and 4103 |
| linux; syslog, auth, sshd, sudo, cron, auditd | `syslog`, `linux_secure` (with `app` for sshd, sudo and su), `cron`, `auditd` |
| webserver | the web sourcetypes (`nginx:access`, `apache:access`, `iis:w3c`, `haproxy:http`, `caddy:json`, `traefik:json`, `envoy:access`, `node:json`); the W3C names (`cs-uri-query`, `c-ip`, `sc-status`, ...) renamed to the CIM fields, `cs-uri-query` to `url` since not every web sourcetype keeps the query apart |
| proxy | HTTP seen by Zeek and Suricata (the engine ships no forward-proxy sourcetype) |
| firewall | `cisco:asa`, `paloalto:firewall`, `fortinet:fortigate`, `pfsense:filterlog`, `unifi`; `src_ip`, `dst_ip`, `dst_port` to `src`, `dest`, `dest_port` |
| dns | Zeek's and Suricata's DNS, `bind:named` |
| zeek (conn, dns, http) | `zeek:json` by its log; `id.orig_h` and the like to `src`, `dest` |
| aws cloudtrail, okta, github audit, azure activitylogs, gcp gcp.audit, m365 (audit, threat_management, exchange), google_workspace admin, duo, cloudflare | the apps' sourcetypes, with the few renames their rules need (`eventtype` to `eventType` for Okta, GitHub's `action` to `signature`, `gcp.audit.method_name` to `protoPayload.methodName`, Microsoft 365's `eventSource`/`eventName`/`status` to `Workload`/`Operation`/`ResultStatus`) |

**Add a row** (or **Change** a built-in one) for a logsource the table
lacks, or to search other events: a row of yours with a built-in row's
logsource replaces it, and **Back to built-in** removes yours. A change
reaches the rules that are on at once; a change that would leave a rule
that is on unable to convert is refused and names it. A rule's own field
renames, in its panel, go over the table's.

## The built-in detection

"Threat intel match" is on the page from the start, off, marked built
in. It is turned on, scheduled, held, scoped, grouped and given chat
and paging actions like any rule, but it is not Sigma: its search is
`ioc` over the index scope with the fields, confidence and types of
the Threat Intel page's Matching tab, it runs as the saved search
`intel-match` every 5 minutes, held per `ioc_value`, it cannot be
turned on before a feed holds indicators, and it cannot be deleted or
given a rule's text ([INTEL.md](INTEL.md)).

## Rules in apps

An app ([APPS.md](APPS.md)) may ship Sigma rules in `detections`, a list
of rule texts. Installing it puts them on the Detections page off, with
the defaults; an upgrade replaces a rule's text and keeps its settings,
notes and state (a rule that is on takes its new search); removing the
app removes its rules and their saved searches. A rule the operator
imported with the same id is a conflict, as for any object of an app.

## Who may do what

Everyone who can search (`search`) sees the Detections page, the rules,
their searches and the logsource table. Importing, changing, turning on
and off, testing, deleting and editing the logsource table need
`alerts.write` with `searches.schedule` (the power and admin roles), or
`searches.admin`.

## Where things are

```
detections/<id>.json         each rule: its text, settings, notes and state
detections-mapping.json      your rows of the logsource table
searches.json                the saved searches the rules that are on run as (sigma-<id>)
```

The configuration history ([CONFIG-HISTORY.md](CONFIG-HISTORY.md)) holds
`detections/<id>.json` and `detections-mapping.json` as a record (a
restore does not bring them back) and the rules' saved searches under
`searches/`, which a restore does bring back. The audit log has
`detection.import`, `detection.update`, `detection.enable`,
`detection.disable`, `detection.delete`, `detection.mapping`,
`detection.test` and `detection.preview` (a URL fetch).

## Endpoints

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/detections` | `search` | every rule with its search or problems, settings with the defaults (`effective`), and its saved search's state (`last_run`, `last_count`, `last_error`, `fired`, `hits`, `runs_kept`, `next_run`, `search_missing`); a correlation rule's `correlation` (`type`, `rules`, `group_by`, `timespan`, `seconds`, `op`, `value`, `field`, `aliases`, `generate`) and `events`; a rule's `name` and `used_by`, the correlation rules that name it; `can_edit` |
| `GET /api/detections/{id}` | `search` | one rule with its text and last twenty runs |
| `POST /api/detections/preview` | `alerts.write` + `searches.schedule` | the review: `files` (`[{name, text}]`), `text` (pasted), `zip` (base64) and `zip_name`, or `url`; nothing is stored; a correlation rule has `correlation` in words and `events` |
| `POST /api/detections` | as above | import `{"rules": [{"yaml", "source"}], "enable": bool}`; each result `created`, `replaced`, `unchanged` or `failed`, and whether it is on; a correlation rule the import turned off is a result `disabled` with the reason |
| `PUT /api/detections/{id}` | as above | change `settings`, `notes`, `enabled` or `yaml` (the same rule); send `updated_at` as read, a stale one is 409 |
| `DELETE /api/detections/{id}` | as above | delete the rule and its saved search |
| `POST /api/detections/bulk` | as above | `{"action": "enable" \| "disable" \| "delete", "ids": [...]}`, a result per rule |
| `POST /api/detections/test` | as above | `{"ids": [...]}` (up to 50) or `{"yaml", "settings"}`, and `hours` (1 to 720, 24 by default): per rule the count and the first five events; for a correlation rule the groups that crossed its threshold anywhere in the hours |
| `GET`, `PUT /api/detections/mapping` | `search`; as above | the logsource table with each row's origin, and your rows |

Errors are 400 `invalid` with the reason (a change or a deletion that
would stop a correlation rule that is on names it), 400 `refused` with
the rule's `problems` when a rule that cannot convert is turned on, 404
for a rule that is not there and 409 `conflict` for a stale change.

## Not yet

- Ordered temporal correlations (`temporal_ordered`), the `value_sum`
  family, upper thresholds, and correlations over correlations.
- Placeholders (`expand`) from lookups.
- `fieldref` with `contains`, `startswith` or `endswith`.
- Rules from the library on logline.cloud as their own kind (they come
  in apps today).
- Windows missed while the engine was down: a catch-up run reports the
  newest schedule's minutes only, as for every rule (D382-1).
