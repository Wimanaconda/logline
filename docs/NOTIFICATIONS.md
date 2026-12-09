# Chat and paging

Alerts post to Slack and Microsoft Teams, page through PagerDuty, and
post to any chat that takes a Slack-like or a plain-text webhook
(Mattermost, Rocket.Chat, Google Chat). A **destination** is defined
once, under Settings, Chat and paging: its kind, where it goes, its
secret (kept encrypted, never shown again), the severities it takes,
its rate limit and its retries. An alert's **action** names a
destination and says how the message reads: who it mentions, which
fields it summarizes, how many rows it carries, and at which severities
it sends. Every message links back to the alert inbox item the firing
went to, and to its case when it is in one ([INBOX.md](INBOX.md)).

The `index`, `webhook` and `email` actions are unchanged
([ALERTS.md](ALERTS.md)). The webhook's body now carries the items too
(`items`, below).

## The products

| Kind | Takes | What arrives |
|---|---|---|
| Slack, incoming webhook | the webhook URL (`https://hooks.slack.com/services/...`) | a message in the webhook's channel: a line of text (the notification, with the mention) and an attachment in the severity's colour holding Block Kit blocks: the title, the severity, results, alert or detection and entity, the inbox items, the fields' top values, the first rows as a monospaced table, buttons to open the item, the alert and the search, and a line with the host, the time and the ATT&CK tags |
| Slack, bot token | a bot token (`xoxb-...`) with `chat:write` (and `chat:write.public` for channels it has not joined), a channel (`#name` or its id), and optionally the Web API URL (GovSlack's is `https://slack-gov.com/api`) | the same message through `chat.postMessage`; an item's later firings and its resolution are replies in the thread of its first message |
| Microsoft Teams | the URL of a workflow made from the template "Post to a channel when a webhook request is received" | an Adaptive Card 1.5: a band in the severity's style with the title, the message, a fact set, the items as links, the top values as a fact set, the first rows as a table, and buttons to open the item, the alert and the search; people named by address are @mentioned |
| PagerDuty | the integration key of an Events API v2 integration on a service, and the region (US, EU, or another URL) | an Events API v2 event: one trigger per inbox item with the item's dedup key, the severity mapped (critical to critical, high to error, medium to warning, low and info to info), the summary, the source (`logline on <host>`), the alert as the component, its title as the group, custom details (the message, results, search, items, top values, rows, ATT&CK tags) and links to the item, the case and the alert |
| Chat webhook, Slack-compatible | the webhook URL | a text line and one attachment with the colour, the title linking to the item, the text, the items, the rows, fields and a footer, as Mattermost and Rocket.Chat read Slack's attachments |
| Chat webhook, text only | the webhook URL | `{"text": ...}` alone, with `*bold*`, `` `code` `` and `<url|text>` links: Google Chat refuses any other field |

Where to get each URL or key is on the form, step by step, with a link
to the product's own page. The old Office 365 connector webhooks for
Teams are being retired by Microsoft; a workflow takes the same cards.
Logline sends to the services the operator sets up, under the
operator's own agreements with them; it adds no service of its own and
sends nothing anywhere else.

## Settings, Chat and paging

`settings.write` (admin). A row of status tiles says what is set up:
the destinations by kind, the last day's deliveries (with the day hour
by hour), what is failing now, how many something sends to, and whether
messages can link back (the public URL), each with its one button. Under
**Your destinations**, each destination is a card: its kind, where it
goes (a webhook's host, a bot's channel, PagerDuty's region; never the
secret), its last delivery, the last day hour by hour (sent and not
delivered), what was retried, the severities it takes and what sends to
it. A filter by kind and by text narrows them; one that failed its last
delivery is named over the list, with **Open it**.

**Add a destination** (and **New destination**) shows the products,
each with its mark and what you need from it (a webhook URL, a bot
token, a workflow URL, an integration key), then the product's form:
**Where it goes** (with the guide beside it), and **What it takes**,
each choice with an "i" tip:

| Setting | Default | |
|---|---|---|
| severities | all | only these reach the destination, whatever the action says |
| `per_minute` | 30 | at most this many messages a minute (1 to 600); past it a message waits up to 5 seconds for room, then is dropped and logged as rate limited; a resolve or an acknowledge always goes |
| `retries` | 2 | tries after a failure (0 to 5): no answer, a 5xx, a 429 (or Slack's `ratelimited`) is tried again after 1, 4 and 16 seconds, a 429's `Retry-After` instead (up to 20 seconds); any other answer is final |
| follow | on | PagerDuty acknowledges and resolves with the inbox items; a Slack bot replies in threads |
| turned on | on | off keeps it and its actions; each action records that it is off |
| `internal` (an internal service) | off | *since 1.6.0*: the destination is a server inside the network (a self-hosted Mattermost or Rocket.Chat, a chat webhook on a private address); the outbound address policy then lets it reach loopback and private addresses ([OUTBOUND.md](OUTBOUND.md), "The address policy") |

Every delivery meets the outbound address policy: a destination never
reaches the cloud metadata address, link-local or this deployment's own
ports, nor loopback unless it is marked internal or its host is an
internal service (one on loopback set up before 1.6.0 was kept that way
on the upgrade, for review: [OUTBOUND.md](OUTBOUND.md), "The address
policy"); a private address is
counted (the default) or refused, as the policy's mode says. A refusal
is final (no retries) and is the delivery's error, naming the switch.
A refusing answer's body is kept to its first 64 bytes, control
characters made spaces.

**Send a test** on the form tries the settings as they stand, saved or
not. A destination's page has its settings, what sends to it (alerts,
detections, the inbox's notices), a sample message drawn as the product
shows it, the counts of the last day, the incidents and threads it
follows now, and its **delivery log**: the last 300 messages, filtered
by status (sent, failed, rate limited, skipped) and alert, each with the
time, what it was about (a firing, a repeat, a test, a resolve, an
acknowledge, a notice) and its items, the status, the tries, the HTTP
status of the answer, how long it took and the error. The log never
holds the secret or the message.

**Send test** previews the message, asks to confirm ("Send to SOC
alerts"), sends it with the retries and shows the answer. A PagerDuty
test opens an incident, marked as a test, on a dedup key of its own and
resolves it at once; the page says so first, since the service's rules
may notify whoever is on call. Tests ignore the severity routing.

**Delete** lists what sends to the destination; when something does,
it asks for the name, then takes the action off each alert (each a
change of its own) and off the inbox's settings, and deletes the
destination and its log.

## The actions

In the alert editor (Saved searches, Edit, Actions, "Add action") and in
a detection's panel on the Detections page, the cards **Post to Slack**,
**Post to Microsoft Teams**, **Page with PagerDuty** and **Post to a chat
webhook** have:

| Option | | API |
|---|---|---|
| Destination | one of that kind; "New" opens the form | `destination` |
| Mention | Slack: `@here`, `@channel`, `@everyone`, a member id (`U0123ABCD`) or a user group id (`S0123ABCD`), separated by spaces; Teams: a person's sign-in address (`alice@example.com`), @mentioned; a chat: text put first. Not on PagerDuty | `mention` |
| Include fields | up to 10 fields, each with its three commonest values over the firing's rows and how many more there are | `fields` |
| Include the first rows | 0, 3, 5, 10 or 20 (any of 0 to 20 in the API), at most six columns | `rows` |
| Send at these severities | severity routing: the action sends only at these; all is every one. With the destination's own, both must allow it | `severities` |
| Message | the message's line in place of the run's ("12 results"), with tokens: `$result.user$ locked on $result.host$` ([ALERTS.md](ALERTS.md), "Tokens, modes and limits") | `message` |
| Send | once per firing, or for each result row (not PagerDuty, whose incidents follow the inbox items) | `mode`: `once`, `each_row` |
| Limits | the most sends a run (25 by default for each row, never past 1,000), an hour and a day | `limits` |
| Resolve the incident | PagerDuty: when the item closes (the default), when the condition clears, or never | `resolve`: `""`, `clear`, `never` |

**Preview** draws the message as the product shows it (a Slack message
with its coloured bar, a Teams card, a PagerDuty incident, a chat
message) beside its JSON, and redraws as the options change; a Message
is drawn with its tokens read from the first row. It uses
the alert's newest inbox item and its kept rows when the alert has one
the reader may see, made-up rows otherwise, and says which. **Send
test** is the flow above.

A firing that the action's or the destination's routing leaves out is
**skipped**, not failed: the run says why. A destination that is turned
off or gone fails the action with the reason; the run's other actions
still run.

On a saved search's page each action says where it goes and how; each
run lists the actions with their target (the destination's name and
where it points) and an error or "skipped".

```json
{"title": "SSH brute force on the bastion",
 "query": "index=linux app=sshd action=failure | stats count by src_ip | where count >= 5",
 "earliest": "-15m", "schedule": {"cron": "*/5 * * * *", "enabled": true},
 "alert": {"condition": "results", "severity": "critical",
   "actions": [{"type": "index"},
     {"type": "slack", "destination": "soc-alerts", "mention": "@here", "fields": ["src_ip"], "rows": 5},
     {"type": "pagerduty", "destination": "on-call", "severities": ["critical"]}]}}
```

A detection's actions are set in its panel and saved on its saved search
in place of the chat and paging ones it had; its `index` action and any
email or webhook added on the Saved searches page stay. A rule never
turned on keeps them until it is, and its saved search starts with them
([DETECTIONS.md](DETECTIONS.md)).

## Following the inbox

The scheduler files a firing in the alert inbox before the actions run
([D333-2](review/DECISIONS.md)), so each message knows the items it went
to: their numbers, entities, cases and links (`/#inbox/<n>`,
`/#inbox/cases/<n>`, at the public URL set under Settings,
Authentication; without one the messages have no links, and the page
says so). A message names up to five items and how many more.

**PagerDuty** ([D333-3](review/DECISIONS.md)): each item is one incident,
its dedup key `logline-<site>-item-<n>` (the site is a random id this
Logline made once, so two Loglines on one service never share a key). A
repeat firing of the item triggers the same incident, which PagerDuty
counts as one. When a person first acts on the item (an assignment, a
status, a comment) the incident is acknowledged; when the item closes
(resolved, false positive, benign) it is resolved. An alert whose
firings stay out of the inbox (or a report) has one incident per alert,
and per combination of its throttle fields, resolved by the next run
whose condition does not hold; `resolve: clear` does the same for an
alert that does feed the inbox, and `resolve: never` leaves resolving to
PagerDuty.

**Slack with a bot token**: the first message for an item is followed
by replies in its thread: the item's later firings ("Fired again"), its
acknowledgement and its resolution with who closed it and the note.
Incoming webhooks, Teams and chat webhooks cannot reply in a thread;
each firing is a message of its own (the throttle keeps them few).

The engine follows an item in two ways: at once, when a person changes
it on any engine; and every minute on the leader, which looks at every
followed item and resolves what was closed or removed without its
hearing of it (a change from the command line, the retention sweep, an
engine whose own follow-up failed). A resolve that does not get through
is tried again, up to ten times: an item's on the next minute, an
alert's on its next quiet run. What is followed is
kept in the state store (`destinations/follow.json`, at most 5,000, none
older than 90 days); the destination's page shows how many.

## The inbox's notices

The inbox settings (the gear on the Inbox page, `inbox.admin`) can post
its notices to a chat destination too (Slack, Teams or a chat webhook,
not PagerDuty), once per change, not once per person: an item given to
someone or a team, by default, and mentions, comments, status changes,
cases and replies on support cases when ticked. In the API:
`destination` and `destination_kinds` (`assigned`, `mention`,
`comment`, `status`, `case`, `support`)
in `PUT /api/inbox/settings`.

## Where it is kept

Destinations are one document in the state store, `destinations.json`
(on a cluster in `logline_meta.documents`, the state every engine
shares; [STORE.md](STORE.md)), the webhook URLs, bot tokens and
integration keys sealed with the master key ([INSTALL.md](INSTALL.md),
"The master key"). Each destination's log is
`destinations/log/<id>.json`. They are in every backup.

**On a cluster** the leader's scheduler sends the alerts' messages, and
the leader follows the items; any engine sends a test or a notice. The
rate limit is counted by each engine for what it sends.

The configuration history holds each destination as
`destinations/<id>.json` without its secret, a record: a restore does
not bring a destination back, since it could not send without the
secret ([CONFIG-HISTORY.md](CONFIG-HISTORY.md)). An alert restored with
an action naming a destination that is gone fails that action until it
is pointed at another.

The audit log has `destination.create`, `destination.update` (with
whether the secret changed), `destination.delete` (with the alerts it
was taken off), and `destination.test` (not a change). A firing is the
alert's `alert.fired`.

## Who may do what

| Capability | Lets an account |
|---|---|
| `settings.write` | add, change and delete destinations; test unsaved settings; see the delivery logs |
| `alerts.write` | pick a destination in an alert's actions; preview and send a test to a saved destination; see the destinations and their logs |
| `inbox.admin` | pick the inbox's notices destination |

## From the command line

```
logline destinations list [--json]
logline destinations show <id> [--json]
logline destinations add --type slack --name "SOC alerts" --url-file slack.url
logline destinations add --type slack --mode bot --name "Incident room" --token-file bot.token --channel '#incidents'
logline destinations add --type teams --name "Platform" --url-file teams.url
logline destinations add --type pagerduty --name "On call" --key-file pd.key [--region eu] [--severities critical]
logline destinations add --type chat --format text --name "Ops space" --url-file gchat.url
logline destinations set <id> [--per-minute 60] [--retries 3] [--severities high,critical|all] [--follow off] [--disabled on]
logline destinations test <id>
logline destinations log <id> [--status failed] [--limit 50] [--json]
logline destinations remove <id>
```

A secret is read from a file, or `-` for standard input, never from the
command line, where the shell's history would keep it. `remove` refuses
a destination an alert uses; the page's Delete takes it off them.

## Endpoints

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/destinations` | `settings.write`, `alerts.write`, `searches.admin` or `inbox.admin` | every destination without its secret (`secret_set`, `hint`, `target`), with `stats` (the last day: `sent`, `failed`, `rate_limited`, `skipped`, `retried`, `last`, `hours`) and `used_by`; the kinds, the defaults, the limits, whether a public URL is set |
| `POST /api/destinations` | `settings.write` | `{"name", "type", ...}`: `mode`, `channel`, `api_url` (Slack), `format` (chat), `region`, `endpoint` (PagerDuty), `url`, `token`, `routing_key` (the secrets), `severities`, `per_minute`, `retries`, `follow`, `disabled`; 201 |
| `GET /api/destinations/{id}` | as the list | one, with its first 100 deliveries and `following` |
| `PUT /api/destinations/{id}` | `settings.write` | replace; an empty secret keeps the stored one; the type does not change |
| `DELETE /api/destinations/{id}` | `settings.write` | 409 `in_use` with `used_by` while something sends to it; `?detach=1` takes it off them first |
| `GET /api/destinations/{id}/deliveries` | as the list | `?status=`, `?alert=`, `?limit=` (100, at most 300) |
| `POST /api/destinations/preview` | as the list | `{"destination" or "draft", "action": {...}, "alert": "<id>", "search": {...}}`: `payload` (the JSON as it would be sent, PagerDuty's key hidden), `message`, `notes`; nothing is sent |
| `POST /api/destinations/test` | as the list; a `draft` needs `settings.write` | the same body; sends a test; 502 with `sent.error` when it does not get through |

A saved search's `alert.actions` take the types `slack`, `teams`,
`pagerduty` and `chat` with `destination`, `mention`, `fields`, `rows`,
`severities`, `resolve`, `message`, `mode` and `limits`; a destination that is not there or of
another type is 400 `invalid`. A detection takes its chat and paging
actions as `actions` in `PUT /api/detections/{id}`. The webhook action's
body and the payload the chat actions are built from carry `page` (the
alert's page) and `items` (`id`, `entity`, `label`, `case`, `new`,
`link`, `case_link`).

## Not yet

- Slack's interactive buttons (acknowledge or resolve from Slack itself),
  which need a public endpoint Slack calls back; the buttons open
  Logline instead.
- Threads in Teams, which a workflow webhook does not answer with a
  message id.
- Opsgenie, Webex, Discord and SMS as kinds of their own (a Discord
  channel takes the Slack-compatible chat format at its `/slack`
  webhook URL).
- Mapping Logline accounts to Slack or Teams users, so an inbox notice
  @mentions the assignee.
