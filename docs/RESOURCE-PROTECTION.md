# Resource protection

What Logline does when a disk or the memory fills: every node watches
them, and before they are full it holds new events back (the default)
or, when an administrator chose so, rolls off the oldest days of events
to make room; everyone is told, and ingestion resumes by itself once
there is room again. Settings, **Resource protection** (`settings.write`)
shows a tile per state (protection, the fullest disk, the memory, what
is done at critical), a meter per disk and the memory with its warning,
critical and resume marks, what happens at each level in plain words,
the hold, **Make room now** (a roll-off's preview and **Roll off now**),
the settings and the history; `logline storage guard` does the same
from the host.

## What is watched

Every five seconds each engine measures, on its own node:

- **Every filesystem that holds something Logline writes**: ClickHouse's
  disks (read from `system.disks`, so a disk added with `logline storage
  add-disk` or a `path` cold tier is watched without more setup; a disk
  in a bucket fills no local disk and is left out), Vector's buffer
  (`/var/lib/logline/vector`), the engine's data, the logs
  (`/var/log/logline`) and the backups (`/var/lib/logline/backups` and
  ClickHouse's own). Paths on one filesystem are one resource, named by
  its mount point, with everything it holds; the share used is `df`'s
  (used over used plus what an ordinary writer may still take).
- **The memory**: the host's (`MemAvailable`), or, in a container or a
  slice with a memory limit, what is left under the tightest limit above
  the engine (its usage without the inactive page cache, as the kernel
  reclaims that first; the engine's own unit's limit is not the
  machine's and is left out); and ClickHouse's tracked memory against
  its own limit (`max_server_memory_usage`). The worse of the two counts.

Each resource has a state: **ok**, **warning** from the warning
threshold, **critical** from the critical one. Once critical it stays
so until it is back at or below its **resume point** (hysteresis), so a
value around the threshold does not halt and resume every few seconds.
A warning stays until two points under its threshold.

**The forecast.** A filesystem past its warning that, at the rate it
filled over the last three minutes, would be full within the forecast's
minutes (10 by default) is raised to critical early. A halt stops the
fill the forecast read, so a forecast's critical holds for the
forecast's minutes after it was last raised, unless the filesystem goes
back under its warning threshold. A restart of the engine keeps it.

**Merge headroom.** ClickHouse merges parts by writing the merged part
before it removes the ones merged, and keeps the parts a merge replaced
for about eight minutes (`old_parts_lifetime`) before it deletes them:
a table that was just loaded can briefly take up to twice its size. A
filesystem with less free space than 1.1 times its largest day of events
is at least a warning ("ClickHouse may not find room to merge it").

| | warning | critical | resume |
|---|---|---|---|
| disk | 80% | 90% | 85% |
| memory | 85% | 95% | 90% |

The defaults leave a tenth of a disk free at critical, which is room for
the day's merges on all but the smallest disks, and keep memory away
from the kernel's out-of-memory killer (ClickHouse's own limit is 90% of
the memory; at 95% of it ClickHouse fails a query rather than the host
killing it).

## What is done at critical

A **disk** at critical, as the setting says:

- **Halt new logs** (the default): new events are held back, in the way
  that loses the least (below), until the filesystem is back at its
  resume point.
- **Roll off old logs**: the oldest whole days of events are deleted,
  oldest first, until the filesystem is at its resume point (under its
  warning when the forecast raised it), and ingestion resumes. Ingestion
  is held back while the roll-off runs, and stays so when nothing more
  may go: today's events never go, every index keeps its minimum days,
  protected indexes are kept, and a filesystem that holds no events
  (Vector's buffer on a disk of its own, the logs) cannot be freed by
  deleting events. The banner and the page say which.

The **memory** at critical:

- **Halt new logs** (the default), as for a disk.
- **Shed load**: every five seconds the running search that holds the
  most of ClickHouse's memory (and has run for three seconds) is stopped
  and its owner told why; the scheduled searches wait (the health
  alerts still run) and are caught up once, as after a restart, when
  memory is back at its resume point; the summaries' backfills wait.
  Ingestion goes on. ClickHouse and the engine are never killed.

**Watch only** (`off`) measures and shows everything and does nothing.

### Holding new events back

While a node is halted:

| Where events come from | What it does | Lost |
|---|---|---|
| HEC | the engine's front answers `503` `{"text":"Server is busy: ingestion is halted (...)","code":9}` with `Retry-After: 30`, before it reads the body; HEC senders retry code 9 | nothing a sender keeps |
| Collection agents | the check-in answers `pause` with the reason: the agent stops sending, its inputs stop once its queue is full, and its file positions move only with what was sent; an agent from before 1.7 gets `503 busy` with `Retry-After: 30` for its events, which it waits out the same way | nothing |
| File and journald inputs | left out of Vector's configuration; they resume from their checkpoints | nothing, while the files are kept (a log rotated away twice in a long halt is beyond the checkpoint) |
| The platform's own logs (`_internal`, `_audit`) | the same file and journald inputs: the audit log is a file the engine keeps writing, read from where it stopped | nothing |
| TCP, syslog over TCP and HTTP inputs | the listeners close; senders that queue (rsyslog, syslog-ng, Vector, Fluent Bit with a queue) keep their events and reconnect | lines a sender had written into the connection when it closed (6 of 524 in the test below); a sender without a queue drops what it cannot send |
| UDP and syslog over UDP | still listening, into a sink that drops and counts: UDP senders cannot be asked to wait | what arrives while halted, counted on the banner, the page and in the history |
| Connector inputs | not polled; they resume from their cursor | nothing |

Vector's ClickHouse sink stays, so what is already in its buffer drains.
Vector's configuration while halted is rendered with a header line that
says so (`# halted: ...`), from the same inputs, firewall rules and
sourcetypes, and validated by Vector like any apply; a halt that a
roll-off lifts within a few seconds does not reload Vector at all (the
HEC front and the agents follow at once, Vector after the hold has
settled for three seconds). `logline vector apply` from a shell writes
the halted configuration while the engine reports a halt, and says so.
The engine's own writes go on (the `_metrics` samples, an alert's
`index` action into `_alerts`): they are small, and the alerts are how
the halt is told.

## Rolling off old days

The events table is partitioned by day, and dropping a day's partition
is the one deletion that frees space at once without needing free space
first (a delete by mutation rewrites the parts it changes, and
ClickHouse reserves room for them before it starts). So a roll-off works
in whole days (UTC), oldest first, among the days with parts on the
filesystem that is full:

1. **With a cold tier** on another filesystem or in a bucket, a day is
   first moved to the tier (`MOVE PARTITION ... TO VOLUME`): the host's
   disk is freed and the events are kept.
2. **First pass**: each day older than today loses the events of every
   index that may go. A day where nothing stays is dropped
   (`DROP PARTITION`). Otherwise the events of the indexes that stay are
   copied to a side table made for the step as the events table is
   (`events_rolloff`: its columns, codecs, skip indexes, keys and storage
   policy, on the plain engine), counted, and the day is replaced by them
   in one statement (`REPLACE PARTITION ... FROM`): at no moment is the
   events table without the kept events, so two replicas of a shard
   rolling off the same day at once both leave them there. What stays: the **protected** indexes (`_audit` by default),
   an index the retention policy **exports** (its days would never
   reach the backup target), an index younger than its **minimum days**
   (1 by default: yesterday may go, today never), and, in this pass, the
   platform's own indexes (`_alerts`, `_audit`, `_internal`, `_metrics`).
3. **Second pass**, only when the first was not enough: the platform's
   own indexes that are not protected go too.

A day whose kept events would not fit in the free space twice over is
not touched. Space ClickHouse is about to free on its own (the parts
merges replaced, which it removes about eight minutes later) is counted
first: a roll-off deletes a day only for what that space does not
cover, and otherwise waits for ClickHouse (on the small test disk, a
bulk load left as much as 1.3 GiB of replaced parts for a 420 MiB
table). After each day the filesystem is measured again, and the
roll-off stops at its target. A step that stops part way leaves at
most the side table, which the engine clears when it starts (a note in
the state store, `guard/journal/<node>.json`, says there may be one);
the day is either untouched or replaced. An event of a kept index that
arrives for that old day while the step runs (Vector's buffer draining
during a halt) would go with the replace: the step copies the day again
while the count of its kept events moves, up to three times, so what
remains is the moment between the last count and the replace. A roll-off waits
while ClickHouse writes a backup (`system.backups`): the backup holds the
parts, so the drop would free nothing until it ends.

Every day rolled off is a `guard.rolloff` line in the audit log (the
day, the events and bytes deleted per index, the events kept, what the
filesystem freed, the node and who asked), a line in the engine's log
and an entry in the history. Summaries, which are tables of their own,
keep what they hold of a day that goes.

**On a cluster**, each node rolls off its own table: a data node's
replicated table drops the day on every replica of its shard. An ingest
node holds no events, so its disks are freed only by hand and it halts
its own intake when they fill. The Distributed table of a node that
writes to a halted node's shard queues the inserts on its own disk,
which its own guard watches.

**Preview.** **Make room now** on the page (**Preview**, then **Roll
off now**), and `logline storage guard
preview`, plan the roll-off against the table as it is and change
nothing: each day, what goes and what stays and why, what it frees and
whether that reaches the target. The banner's **Roll off old logs**
shows the same before it switches the setting.

## Telling everyone

- **The banner**, on every page for every signed-in account, while a
  node halts ingestion or sheds load: what, where, how full, since when,
  what the senders do, and the UDP events dropped. An administrator
  (`settings.write`) also gets the way out in place: **Roll off old
  logs**, which previews what would go and switches the disks to
  rolling off (ingestion resumes by itself once there is room), **Resume
  now**, which works only when every resource is below critical, and a
  link to the page. Anyone else reads that an administrator has been
  told. The session polls `GET /api/guard/notice` every ten seconds.
- **The built-in alert** `resource-guard` (every minute, critical,
  throttled to an hour) rides on the `resource guard` health check at
  its failures, so a halt is an item in the alert inbox within a minute
  and goes wherever the alert's actions send: add an email, webhook,
  chat or paging action to it on the Saved searches page, as for the
  other built-ins ([ALERTS.md](ALERTS.md)). `disk-space` and
  `disk-forecast` still warn earlier.
- **Health and doctor**: the `resource guard` check fails while this
  node, or another node of the cluster, halts or sheds or has a
  resource at critical, warns at a warning (or with the guard off), and
  in `logline doctor` warns when the engine has not reported for two
  minutes.
- **Senders**: the HEC answer and the agents' pause carry the reason.
- **Audit and history**: `guard.halt`, `guard.resume`, `guard.rolloff`,
  `guard.shed`, `guard.grace` (the system), `guard.update`, `guard.rolloff.start`,
  `guard.resume.now` (an administrator); the page and `logline storage
  guard history` list the last 300 per node.

## After an upgrade: watched only

Resource protection is on from the first start of 1.7, halting at
critical. A host that ran on an older release with its disk at, say, 92%
would otherwise stop taking new events the moment it upgrades, and its
UDP senders would lose what they send. So an upgrade never halts what
ran before it (D448-21):

- **Before the upgrade**, `logline upgrade --check` (and so the Upgrade
  page, and the upgrade itself) on a host older than 1.7 measures the
  disks and the memory as the guard will and has a `resource
  protection` line: a warning naming each resource at or past critical,
  else the thresholds and where the host is now. It never refuses the
  upgrade. Freeing space or shortening retention first is the way to
  start guarded.
- **The guard's first start on a node** (it never wrote a status there,
  or wrote its last before the host's last upgrade from a release
  without resource protection, as after a rollback and the upgrade
  back): each resource at or past its critical threshold when first
  measured, within the first five minutes, is **watched only**. It is
  shown as critical with "watched only" on the page and in `logline
  storage guard status`; the banner says so on every page; the
  `resource guard` health check fails with the reason, so the
  `resource-guard` alert reaches the administrators; nothing is held
  back, rolled off or shed for it. A resource that reaches critical
  later, after the start or after its watch ended, is guarded as usual.
- **The watch ends**, and the resource is guarded from then on, when it
  is back at its resume point; when a disk, at the rate it fills, would
  be full within the forecast's minutes (a full disk loses more than a
  halt does); or when an administrator saves the settings (the page's
  Save, the banner's **Roll off old logs**, `logline storage guard set`):
  they have chosen what is done at critical. A restart of the engine
  keeps it. Its start and end are in the history (`grace`, `grace-end`)
  and the audit log (`guard.grace`).

A fresh install is a first start too: a disk past critical on the first
day is watched only in the same way.

## Settings

One document for the tenant, `resource-guard.json` in the state store,
so every node guards itself with the same rules; a change is audited
(`guard.update`) and in the configuration history, and every engine
acts on it within seconds. Until it is first saved the defaults hold:
the guard on, halting for both kinds, nothing deleted unless an
administrator chooses roll-off.

| Setting | Default | |
|---|---|---|
| `disk`, `memory` | 80/90/85, 85/95/90 | warning, critical and resume, in percent (10 to 99; resume at least 2 under critical) |
| `disk_action` | `halt` | or `rolloff` |
| `memory_action` | `halt` | or `shed` |
| `early_minutes` | 10 | the forecast; 0 turns it off |
| `min_days` | 1 | the days back every index keeps through a roll-off |
| `index_min_days` | none | per index, e.g. `{"web": 30}` |
| `protected` | `["_audit"]` | indexes a roll-off never takes |
| `off` | false | watch only |

```bash
logline storage guard status                  # every node's resources, the hold, the last roll-off
sudo logline storage guard set --disk-action rolloff --min-days 3 --protected _audit,billing
sudo logline storage guard set --disk 75/88/82 --memory 85/95/90 --early 15
sudo logline storage guard set --index-min-days web=30,audit=365
logline storage guard preview [--fs dev:7:2] [--target 70]   # what a roll-off would take, changing nothing
sudo logline storage guard rolloff [--target 70] [--yes]      # roll off now (the node's engine does it)
sudo logline storage guard resume              # lift a halt; refused while a resource is at critical
logline storage guard history
```

`rolloff` and `resume`, from the shell or for another node from the
page, are requests the node's engine takes at its next sample (a
request older than ten minutes is dropped, not run late); the engine
that measures is the one that acts.

## API

| Method and path | Needs | |
|---|---|---|
| `GET /api/guard/notice` | signed in | the banner: `active`, `nodes` (each halted or shedding node, or one with a resource watched only: `reason`, `since`, `kinds`, `held`, `udp_dropped`, `grace` (a sentence for each resource watched only); for an administrator also the critical `resources`, `room`, `rolloff`, `no_rolloff`), `admin`, and for an administrator `disk_action` and `memory_action` |
| `GET /api/guard` | `settings.write` | this node's `status` (`resources`, each with `grace` while watched only, the hold, `held`, `udp_dropped`, `shedding`, `rolloff`, `grace`), the other nodes' last `status` with `stale`, `settings`, `defaults`, `history` |
| `PUT /api/guard/settings` | `settings.write` | the whole settings; 400 says what is wrong |
| `POST /api/guard/preview` | `settings.write` | `{"fs", "target_pct", "settings"}` (all optional; `settings` plans with a draft): `plan` (`steps` with each day's `indexes`, `frees`, `need`, `enough`, `blocked`) and `summary` |
| `POST /api/guard/rolloff` | `settings.write` | `{"fs", "target_pct", "node"}`: starts a roll-off (202 with the plan), 409 while one runs; for another `node`, a request it takes |
| `POST /api/guard/resume` | `settings.write` | `{"node"}`: lifts the halt; 409 `no_room` while a resource is at critical |

## Tried on a small instance

A throwaway Ubuntu 24.04 systemd container (3 GiB memory limit) whose
`/var/lib/logline` (ClickHouse's data, Vector's buffer, the engine's
data, the backups) was a 2.4 GiB ext4 image mounted on a loop device,
installed with `logline install --profile small`; HEC, syslog TCP and
UDP, file inputs and a collection agent fed by a generator that
numbers its events, a webhook receiver on loopback as the alert's
destination. Over two runs of nine and ten minutes, with ten halts and
eight days rolled off (648 MiB): every HEC event the front accepted
(596,200 and 527,750) and every line of the file input and the agent
(22,972 each, held for 6 minutes 25 seconds) reached ClickHouse exactly
once; plain TCP lost the lines in flight when its listener closed (6 of
524, then 2 of 27,529); UDP dropped what came while halted, 29,464
counted by the guard of 30,463 not stored (the rest during Vector's
reloads). The halts began at 90% under a steady load and at 80% by the
forecast during bulk loads; a roll-off of two days, protected events
copied aside and the day replaced, took one to two seconds and ingestion resumed at
once; the alert reached the webhook 41 seconds after the halt; with the
memory thresholds lowered for the test, shedding stopped a 10-second
search within its first five and the memory halt held and resumed as a
disk's does.

## Not yet

- TCP senders without a queue lose what they had written into the
  connection when the listener closes; keeping the listener open and
  not reading would need Vector to hold a source back on purpose.
- A roll-off finer than a day, or of one index's events alone without
  copying the rest (a day's partition holds every index).
- Moving a day back from the cold tier; a cold tier on a filesystem the
  guard watches is rolled off like the hot disks.
- The memory's forecast.
- Two engines sharing one ClickHouse outside a cluster ([STORE.md](STORE.md),
  "More than one engine"): both are node `local`, so they write one
  status, history and journal, and both measure the same ClickHouse
  disks. Halting works on each; **do not choose roll-off** there, since
  two roll-offs at once share one side table and one may replace a day
  from the other's copy (D448-22). A cluster's nodes each have their
  own name and ClickHouse, and are not affected.
