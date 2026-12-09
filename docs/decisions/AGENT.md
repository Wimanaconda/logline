# The collection agent: decisions for review (#118)

Written for the owner with the pull requests that build #118: `logline-agent`,
a small program that collects logs on Linux, Windows and macOS hosts and
ships them to the engine, and the deployment server in the engine that
enrolls agents, hands them their configuration and upgrades them. Each
decision says what was built, why, and what else was possible.
Numbered D118-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). How to use it is in
[AGENT.md](../AGENT.md).

The aim, in the owner's words: lightweight, safe, non-invasive, full of
error handling and safety checks, no impact on the host's performance,
downloaded from the UI already configured, and managed from the engine
the way a deployment server manages forwarders.

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | One repository, one release | the agent is `cmd/logline-agent` in the engine's repository and module, built and versioned with it; release builds embed every agent build in the engine | proposed |
| 2 | Agents talk to the engine's HTTPS port only | enroll, check in, send events and download upgrades on one port, with the cluster's CA pinned; no listener on the agent | proposed |
| 3 | No local spool: positions advance on acknowledgement | a file offset, a journal cursor or an event log bookmark moves only once the engine says the events are on disk; a host that cannot reach the engine stops reading instead of filling a disk | proposed |
| 4 | The engine stamps what an agent may not choose | the host name is the agent's enrolled name, the index is held to the group's list, the agent id is a field; an agent cannot speak for another host | proposed |
| 5 | Parsing stays on the engine | the agent sends lines with a sourcetype; timestamps, extractions and the library's rules run in the engine's pipeline, as for every other input | proposed |
| 6 | Budgets, not best effort | a CPU target, a memory ceiling, events and bytes per second, open-file and line-length caps, low scheduling priority, and the service manager's own limits on top | proposed |
| 7 | Groups, the deployment server's classes | an agent's configuration is every input of every group that matches its name, OS or tags; the engine sends it when its hash changes, at check-in | proposed |
| 8 | Enrollment keys, then a secret per agent | a download carries an enrollment key (expiring, revocable, limited uses); the agent trades it for its own id and secret, kept 0600; the engine keeps only hashes | proposed |
| 9 | Least privilege by platform | Linux: a system user with read access through `CAP_DAC_READ_SEARCH` and a hardened unit; Windows: a virtual service account in Event Log Readers, a job object capping CPU and memory | proposed |
| 10 | Upgrades from the engine, checked and reversible | the agent fetches its new build from the engine over the pinned connection, checks its SHA-256 and size, runs it once as a self-test, switches, and switches back when the new one does not check in | proposed |
| 11 | Agents report through the events they ship | each check-in becomes an event in `_internal` (sourcetype `logline:agent`), so the Agents page reads the fleet from the events table on any node; the registry changes only on enrollment and edits | proposed |

## 1. One repository, one release

The agent lives at `cmd/logline-agent` with its code under
`internal/agent` (the wire protocol, shared with the engine) and
`internal/agentd` (the program), in the engine's private repository and
Go module. It shares the protocol types with the engine, so the two
cannot drift; it imports nothing else of the engine's, so it stays small
(no ClickHouse client, no UI). It is versioned with the engine: an
engine at 1.2.0 carries agents at 1.2.0, and a release builds both.

The engine needs the agent builds to offer them for download and for
upgrades. A release build compiles the agent for each platform it
supports (Linux on amd64 and arm64, Windows on amd64, macOS on amd64 and
arm64), compresses each, and embeds them in the engine binary under a
build tag (`agents`), with a manifest of versions, sizes and SHA-256
sums. An engine built without the tag (development, the test suite)
offers no downloads and says so, or serves builds from a directory
(`LOGLINE_AGENT_DIR`). The alternative was a directory of builds the
package installs beside the engine; the installer, the upgrade command
and the backups would each need to know about it, where one binary is
already what every one of them moves.

## 2. Agents talk to the engine's HTTPS port only

An agent opens connections and never listens. Everything goes to the
engine's HTTPS port under `/api/agent/v1/`: enrollment, check-in,
events, and the upgrade download. One outbound port is the easiest rule
to get through a firewall, and the engine's TLS is already there. The
agent trusts the CA its download carries (the cluster's own CA, which
signs every node's certificate) and, when the operator says the engine
has a public certificate, the system's roots instead. It refuses
anything below TLS 1.2 and checks the name.

The engine checks the agent's credential, then forwards the events to
Vector's HEC source on loopback, with acknowledgements, the way the HEC
front does for other senders (D128 and #93 for the front). The
alternative was to give every agent its own HEC token on a HEC port:
every enrollment would rewrite Vector's configuration and reload it, a
fleet of a thousand agents a thousand reloads, and the token would be
the only thing standing between an agent and every other host's name.

## 3. No local spool: positions advance on acknowledgement

The agent writes nothing but its small state files. It keeps, for each
source, the position it has read to and the position the engine has
acknowledged, and only the second is saved: a file's offset, the
journal's cursor, an event log's bookmark. A batch is acknowledged once
Vector has the events in its disk buffer (the same end-to-end
acknowledgement HEC clients get), and only then does the position move.
After a restart, a crash or an outage the agent starts from the last
acknowledged position: no event is lost, and an event may be sent twice
in the window between the engine's write and the agent saving the
position (at-least-once, as every shipper of this kind is).

When the engine cannot be reached the agent stops reading and waits,
with backoff; the logs stay where they are. A rotated file the agent has
not finished is kept open (up to eight per input, and for at most a day)
so a rotation during an outage does not lose its tail; past those caps
the agent says what it gave up. The journal and the event logs keep
their own history. The alternative was a disk queue on the agent, which
is what makes other agents fill disks during a long outage and write
everything twice in normal running; the owner asked for no impact on the
host, and reading the source again is free.

## 4. The engine stamps what an agent may not choose

Every event an agent sends is rewritten by the engine before it reaches
Vector: `host` is the name the agent enrolled with (an operator can
rename an agent on the Agents page), `agent_id` is added as a field, and
the index must be one of its groups' indexes, or the event goes to the
group's default index with the index it asked for in `index_denied`, as
a HEC token's events do. An agent's credential therefore speaks for one
host only, and a stolen one cannot write as another host or into an
index the group does not name.

## 5. Parsing stays on the engine

The agent reads lines (or joins them with a multiline rule, for stack
traces), and sends each event's raw text, the time it was read, its
source and its sourcetype. Timestamp extraction, field extraction, the
library's sourcetype rules and the search-time fields all run in the
engine, through the same router every input goes through. The agent
stays small and has nothing to configure per sourcetype, and a change to
a sourcetype applies to every agent at once. The event logs of Windows
and the journal are the exceptions only in that their records carry
their own time and fields, which the agent sends as they are.

## 6. Budgets, not best effort

The agent is held to budgets it enforces itself, with the service
manager's limits behind them:

| Budget | Default | How |
|---|---|---|
| CPU | 5 % of one core on average | the agent measures its own CPU time every five seconds and slows its reading when it is over; Go uses one thread for its work (`GOMAXPROCS=1`) |
| Memory | 64 MiB soft, 160 MiB hard | Go's memory limit at the soft figure; over the hard one the agent stops reading until it is back under, and restarts itself when it stays over for a minute |
| Throughput | 2,000 events and 2 MiB a second | token buckets in front of the batches; a burst waits rather than spikes |
| Files | 128 open, lines of 64 KiB, events of 256 KiB | longer lines are cut and marked; binary files (a NUL in the first 4 KiB) are skipped with a warning |
| Priority | below normal | `nice 10` and the best-effort I/O class at its lowest level on Linux, `BELOW_NORMAL_PRIORITY_CLASS` on Windows |
| Disk | under 1 MiB of state and 6 MiB of its own log | checkpoints written at most every two seconds, atomically; the log rotates at 2 MiB, three files |

Behind those, the systemd unit sets `CPUQuota=`, `MemoryMax=`,
`Nice=`, `IOSchedulingClass=idle` and `TasksMax=`, and on Windows the
agent puts itself in a job object with a hard CPU rate and a memory
ceiling, so a fault in the agent's own accounting cannot take more than
the operating system allows it. Each budget can be raised per group for
a busy server. Every input runs under a supervisor that recovers a
panic, records it, and restarts the input with backoff, so one bad file
or channel stops only itself.

Files are opened so as never to get in the way of the program writing
them: read-only, and on Windows with sharing for read, write and delete,
so log rotation and deletion work while the agent reads. The agent never
follows paths into `/proc`, `/sys` or `/dev`, reads only regular files,
and never writes outside its own directories.

## 7. Groups, the deployment server's classes

A group is the deployment server's server class: a name, a rule that
matches agents (agent names as globs, operating systems, tags the agent
was installed with), the inputs those agents run, and their settings
(budgets, check-in interval, the indexes they may write, whether they
upgrade on their own). An agent's configuration is the inputs of every
group that matches it, and the settings of the first that matches, in
the order the groups are listed. The engine computes it at check-in and
sends it when its hash differs from the one the agent reports, so an
edit reaches the fleet at the next check-in, a minute by default. The
agent checks a new configuration before it applies it and keeps running
the old one when the new one is wrong, and it keeps the last one it was
given, so it starts with it when the engine is out of reach.

## 8. Enrollment keys, then a secret per agent

A download carries an enrollment key, made on the Agents page with an
expiry, an optional number of uses, the tags to give the agents that use
it and, optionally, a group. On its first start the agent sends the key
with what it knows of its host and gets back its own id and a random
secret, which it keeps in a file only it can read; every later request
carries the id and secret. The engine keeps a SHA-256 of each key and
secret, never the values, so its state and its backups hold nothing an
agent could be impersonated with. A key can be revoked without touching
the agents it enrolled, and an agent can be removed on its own, after
which its secret is refused and it stops sending.

The download is a secret-bearing file for as long as its key is valid,
so making one needs `agents.write`, is audited, and the key defaults to
seven days and can be revoked.

## 9. Least privilege by platform

On Linux the agent runs as the system user `logline-agent`, not root.
Logs are often readable by root alone (`/var/log/secure`), so the unit
grants one capability, `CAP_DAC_READ_SEARCH`, which lets a process read
any file and nothing more, and adds the user to the journal's group. The
unit makes the file system read-only for the agent except its own
directories (`ProtectSystem=strict`), forbids new privileges, hides home
directories' writes, and restricts it to IP and Unix sockets. On a host
without systemd the agent installs an OpenRC service, or runs under
whatever supervisor the operator has.

On Windows it runs as a virtual service account,
`NT SERVICE\LoglineAgent`, added to the Event Log Readers group, which
reads the Security log. That account can read what the Users group can;
a file only Administrators can read needs the service switched to
LocalSystem, which the installer offers. The agent places itself in a
job object with a hard CPU cap and a memory ceiling.

## 10. Upgrades from the engine, checked and reversible

The engine knows the agent version it carries. A group set to upgrade on
its own, or an operator's Upgrade on the Agents page, puts an upgrade in
the agent's next check-in: the version, the size and the SHA-256 of the
build for its platform. The agent downloads it over the same pinned
connection, slowly (under its byte budget), checks the size and the
hash, runs the new build once with `--self-test` (which loads the
configuration and the state and exits), switches to it, and restarts. A
new build that has not checked in within ten minutes, or exits three
times, is switched back. The old build stays on disk until the new one
has checked in.

Integrity rests on the pinned TLS connection to the engine and the
hash: the engine is already trusted with the agent's configuration,
which decides what it reads and where it sends it. Signing the builds
with a release key the agent checks would protect against an engine
that is itself compromised; it is the next step if wanted, with the key
kept beside the license signing key.

## 11. Agents report through the events they ship

Each check-in carries the agent's status: its version, uptime, the state
of every input (reading, waiting, failed and why), how far behind it is,
what it sent, its CPU and memory, and anything it gave up. The engine
turns it into an event in `_internal` with the sourcetype
`logline:agent`, and the Agents page reads the fleet from the events
table: the last check-in, the status, and the history behind it, from
any node of a cluster, with nothing written to the shared state per
check-in. The registry in the state store (the agents, their names and
secrets' hashes, the groups and the keys) changes only when an agent
enrolls or an operator edits something. The same events make an alert on
an agent that stopped checking in a saved search like any other.

## Round two (#278)

Built under #278:
mutual TLS, group-wide upgrades, a live tail per agent, enrollment keys
on the Agents page with a one-line install, and the `agent-silent`
alert. Numbered D278-n in [docs/review/DECISIONS.md](../review/DECISIONS.md).

### D278-1. An agents CA of the engine's own, in the state store

The engine signs the agents' client certificates with a CA made for
them, kept in the state store as a private document, rather than with the
cluster's CA. The cluster's CA key is root's alone on the first node and
signs the nodes' server certificates; the engine runs as `logline` and
must sign at a check-in on any node, so it could not use it without
copying root's key to every node. A CA in the state store is shared by
every engine of a cluster with nothing else to distribute. Its key is in
the backups like the agents' secret hashes; sealing it with the master
key is a follow-up (the "Not yet" list).

### D278-2. A certificate is renewed by presenting it; the secret alone gets only the first

The agent makes its own key pair and never sends the private key. The
engine issues a certificate at enrollment, and at a check-in only (a) to
an agent it never issued one (enrolled by an older version, or allowed a
new one after a revocation) or (b) to a check-in that presents the
current certificate in its last 30 of 90 days, or the previous one (the
answer that carried the new one was lost). So a stolen secret cannot get
a certificate for an agent that holds one. A presented certificate that
is not the agent's current or previous one, or that names another agent,
is refused whatever the groups say; an expired current one is renewed at
a check-in only. The registry keeps each agent's current serial and the
previous one until the new one is seen, which is the revocation list.

### D278-3. Required per group, with any matching group's requirement holding; off for a TLS-ending proxy

Groups carry the requirement, as the brief asked ("once its group
requires it"), and the issue's Settings, Agents switch turns certificates
off altogether for an engine behind a proxy that ends TLS, which never
passes them on. Unlike the other settings, which come from the first
matching group, the requirement holds when any matching group sets it,
so a security setting does not depend on the groups' order and a
catch-all group can require it of every agent. The engine asks for a
certificate only on a connection that offers the agents' ALPN protocol,
so browsers are never shown a certificate picker; the cost is that a
request made by hand with curl cannot present one.

### D278-4. Group upgrades: name order, batches, a health check, rollback of the failing agent

The issue asked for a pace (N at a time, a wait between), progress and a
stop; the brief added a controlled order and a rollback on a failed
health check. Agents go in name order, a batch at a time; the next batch
waits for every agent of the last to pass and for the wait. The health
check is what the engine can see without a search: after the agent
reports the new version it must keep checking in for the health window
with no newly failing input and its configuration taken, and, when the
operator asks, events sent. A failure stops the upgrade and asks only
that agent to roll back, to the build it kept; the agents that passed
keep the new build. The rollout lives in the state store and moves on at
check-ins and page reads, so it needs no timer and survives a restart.
One runs at a time.

### D278-5. The live tail is in memory, for watched agents only, and speeds the agent's check-ins

The tail shows the events as the engine accepted them (after the rewrite)
and the agent's own log, which the agent sends with each check-in (the
lines since the last one, at most 50). Nothing is stored: the engine
keeps the last 200 of each only for agents someone watched in the last
two minutes, and tells a watched agent to check in every five seconds;
its status still goes to `_internal` once per its interval. On a
cluster the engine the agent sends to holds its tail (the "Not yet"
list).

### D278-6. The one-line install pins the engine's key and does not use the key up

A key made on the page comes with `curl ... | tar xz && sudo sh
./logline-agent-*/install.sh`, which fetches the same package as a
download, for the host's `uname` platform, with the key as its
credential. With the engine's own certificate, curl pins its public key
(`--pinnedpubkey`, checked even with `-k`), so the host needs no CA
first; with a public certificate it needs neither. Fetching the package
does not count as a use of the key (only enrolling does), so a key for
three hosts installs three hosts. Windows has its own line since #383
(D383-1 and D383-2).

## The fleet and its management (#310)

Built under #310: a
page for a fleet of hundreds or thousands of agents, lifecycle actions
on one agent or many, configurations as versioned objects with a
builder, and their staged rollout to groups. Numbered D310-n in
[docs/review/DECISIONS.md](../review/DECISIONS.md).

### D310-1. The engine pages the fleet, from memory, and reads the registry through a cache

The page used to read every agent with its last check-in in one answer,
and the last check-ins came from a search over `_internal` at every
request. For a fleet, the engine filters, searches, sorts and pages
(`GET /api/agent-fleet`), counts by status, version, group and system,
and answers one page; selecting "every agent matching the filter" sends
the filter, not the ids, so a selection across pages costs nothing in
the browser. The last check-ins are the engine's memory, with the status
events read once and then at most once a minute in the background for
the agents other engines saw. A check-in authenticated, worked out its
configuration and compared its facts by parsing `agents.json` and
`agent-groups.json` each time, several times a second at a fleet's rate;
the registry now reads them through a cache keyed on the document's
version, and the check-in paths that may write first ask the cache
whether they have anything to do. A fleet of 1,500 agents answers a page
in 1 to 2 ms on the engine; 930 simulated agents checked in within a
second on a laptop.

### D310-2. Actions are jobs, carried by check-ins, offered only to agents that report them

Nothing listens on an agent (D118-2), so an action rides its next
check-in's answer and its result the check-in after. Each action has the
job's id; the agent does it once however many answers repeat it, and
keeps its result until a check-in takes it, so a lost answer or a
restart loses nothing. The agent reports what it can do as capabilities
in its facts; an agent before 1.3 reports none and ignores fields it
does not know, so the engine never sends it an action, marks it
**unsupported** in the job and greys it on the page with why, rather
than sending something that fails silently. Restart and rollback are
reported only by an agent installed as a service, since nothing would
start an agent run by hand again. The engine's own actions (move, tags,
pin, revoke, forget) are done at once and work with every version. Every
job is audited once, with the selection and the counts, and kept with
each agent's outcome (the last 100 jobs, one document each).

### D310-3. Configurations are versioned objects that groups run; a group's own inputs stay

The issue asked for configurations as versioned objects assigned to
groups. A configuration is a named set of inputs in the agents' own
format, a version per change, and a group runs it at the version
deployed to it, so a new version is a deliberate step and the old one
is there to go back to. The groups' own inputs, which every engine since
#118 holds, keep working as they were (no versions, no stages), so no
group needs migrating; the page calls them "inputs of its own" and
points to configurations for new ones. A configuration's inputs are
named `<configuration>/<input>` and a group's `<group>/<input>`; a group
and a configuration never share a name, so the ids never meet. The
builder writes the agents' existing format: a directory with patterns
and recursion is written as globs, which every agent reads, and the only
new field, `encoding`, is ignored by an older agent (the builder says
so).

### D310-4. Staged rollouts halt and roll everyone back; the agent also tries each configuration itself

A rollout offers a version to a canary set (a share of the group, or
agents picked by name), then to the rest in batches, holding each agent
to a health window: the configuration reported taken, then no input of
it failing that was not failing before, and no configuration error.
Failures past the allowance halt it and every agent that took the
version goes back to the group's version, since a group half on one
version and half on another is harder to reason about than either. The
canaries pause for an operator by default. Independently, an agent of
1.3 or later tries every new configuration for 30 seconds and goes back
to the one before when an input it adds or changes fails, and does not
try it again until the engine sends another: the host is never left
with a broken input waiting for the engine's verdict. An older agent is
covered by the rollout's health window. A file input that matches files
and can open none of them now reports itself failed, so a permission
problem counts.

### D310-5. Every action is in the configuration history, through the agents' records

The brief asked that every action appear in the agent's history and in
the configuration history. The history holds configuration; an agent's
record as operators set it (its name, tags, the group it was moved to, a
pin, stopped reading, a revocation, an upgrade asked) is configuration
of the fleet, so it is exported as `agents/<id>.json`, with the last
action asked of it, which makes every action a commit of its own whose
subject is the audit event. It is a record, as `apps.json` is (D130-6):
a restore does not bring agents back, and it holds nothing of an agent's
facts, secret or certificate. Configurations are exported with their
versions and restored like groups.

### D310-6. Moving an agent puts it in a group first and keeps the catch-all groups

Groups pick agents by rules; "move to a group" is the operator's word
for "this agent belongs there". A moved agent takes that group first,
so its settings win, and keeps the groups that match every agent, so a
catch-all that requires a client certificate cannot be escaped by a
move (D278-3); it leaves the groups it matched by its name, system or
tags. Moving it back to the rules, or deleting the group, undoes it.

### D310-7. Revoke keeps the record; decommission is confirmed by the agent; forget removes

Revoke refuses an agent's credential as a removal did, but keeps its
record and history, and Reinstate takes it back (the agent asks every
ten minutes). Decommission is for a host that leaves: the agent stops,
reports it, then forgets its identity, key, configuration and
positions, and idles until it is uninstalled (exiting would have its
service manager start it again and again); the engine refuses it once
the report arrives and keeps the record, marked decommissioned, until
it is forgotten. Forget removes the record and its history.

### D310-8. A page of its own

The fleet needs the window's width, so the Agents page is a page of its
own (`#agents`) with tabs (Fleet, Configurations, Groups, Rollouts,
Jobs, Enrollment, Settings); the Settings menu's Agents entry opens it,
and an old `#settings/agents` link lands there.

## Through a proxy (#406)

Built under #406
(part of the firewall and proxy round,
#400); how it works
is in [AGENT.md](../AGENT.md), "Through a proxy". The round's own
decisions, D-PX-17 to D-PX-20, are below; the choices made building it
are D406-n in [docs/review/DECISIONS.md](../review/DECISIONS.md).

### D-PX-17. The engine never hands an agent proxy credentials

A group's proxy URL has no user or password, and the engine refuses one
that does. Sending one password to every agent of a group would spread
it to every host and every agent's state; a proxy that needs
credentials gets them on the host at install (`--proxy`, `logline-agent
proxy set`, in `agent.json`, readable by the agent and administrators
only) or allows the hosts by address.

### D-PX-18. "System" means the machine-wide proxy a service can see

On Windows that is WinHTTP's machine proxy, the one Windows services
use; the per-user Internet Options proxy belongs to a logged-on user,
not to a service running as its own account. On macOS it is the system
configuration (`scutil --proxy`); on Linux the service's environment,
else `/etc/environment`. A system set to a PAC file or auto-detection
is reported, and the agent goes direct.

### D-PX-19. A group's proxy that cannot reach the engine falls back to the last one that did

The same idea as a configuration's trial (`config_trial_s`): a wrong
field in one group must not orphan thousands of agents who would then
need a hand on each host. Three failed attempts over at least five
minutes send the agent back to the last setting that reached the engine
(`proxy-good.json`); it reports the fallback at its check-ins and tries
the wanted setting once every 30 minutes, keeping it when it works.

### D-PX-20. Never trust a proxy's CA for the engine connection

The pin is what stops a man in the middle; an inspecting proxy is one,
however friendly, and the engine connection carries the agent's secret
and its events. The agent names the issuer of the certificate it was
shown and asks for the engine's address to be exempted from inspection.

## Windows: the one-line install and a live run (#383, #315)

Built under #383
and run under #315.

### D383-1. The one-line install keeps the program where the installer puts it

The issue asked for the agent under Program Files. `logline-agent
install` has always put it in `%ProgramData%\Logline Agent\bin`, the one
folder the service's virtual account may write, because the agent swaps
its own program when it is upgraded from the engine and goes back to
the kept one when it is rolled back. Moving it would change where every
installed Windows agent lives and how it upgrades, on code paths that
need an elevated prompt to run. So the line downloads the package to a
temporary folder of its own and runs the package's `install`, as
`install.cmd` does, and removes the folder afterwards.

### D383-2. The line checks the pin itself, before it sends the key, over HTTP/1.0

PowerShell's web cmdlets have no public key pin and differ between
Windows PowerShell 5.1 (`ServicePointManager`) and PowerShell 7
(`HttpClient`, where a script block as a certificate callback runs on a
thread with no runspace). The line and the script open the connection
with `SslStream` over a `TcpClient`, whose callback runs on the calling
thread, accept the certificate there, and then compare the SHA-256 of
its SubjectPublicKeyInfo (found by walking the certificate's DER) with
the engine's pin before writing the request; with a public certificate
the callback takes only a certificate the system accepts. The request
is HTTP/1.0, so the answer ends with the connection and needs no
chunked decoding. The line fetches a script the engine makes for the
key rather than holding every step itself, so it stays one line, and
the script can be read before it runs.
