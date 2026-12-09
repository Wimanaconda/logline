# Collectors

Collectors (collection agents) are the small program you install on
other machines to collect their logs and send them here. Not an AI
agent: an installed program, `logline-agent`, that reads logs on the
hosts the engine does not run on and sends them to the engine: files on
Linux, macOS and Windows, the systemd journal on Linux, and the event
logs on Windows. The engine configures every collector from one place:
groups say which collectors read what, and a collector takes its
configuration at its next check-in.

Until round 4 of the UI work the pages and these docs called them
agents, and everything a collector or a script depends on still does:
the program and its service (`logline-agent`, `LoglineAgent`), its
file `agent.json`, the API under `/api/agent/v1` and `/api/agents`, the
capabilities `agents.read` and `agents.write`, the page's address
`#agents`, the history's `agents/`, `agent-groups/` and
`agent-configs/`, and this guide's file name. Built under
#118; the decisions
are in [decisions/AGENT.md](decisions/AGENT.md).

The **Collectors** page (Settings, Collectors opens it) is built for a fleet of
hundreds or thousands of collectors: the fleet a page at a time, searched,
filtered and sorted by the engine; each collector's own page; lifecycle
actions on one collector or every collector a filter matches, each a job; a
builder for the collectors' configurations, kept as versions and rolled out
to groups in stages; the groups, the upgrades, the enrollment keys and
the settings. Its management side was built under
#310 ("The fleet",
"Managing collectors", "Configurations" below).

The page says what collectors are at the top (the small program you
install on other machines, which reads the logs there and sends them
here) and has a
tab for each job: **Fleet**, **Add a collector**, **Groups**,
**Configurations**, **Rollouts**, **Jobs** and **Settings**. Each tab
starts with what is set up and what needs doing, as tiles with the one
step that fixes it, then a section per job with a line on what it is
for; options that are not obvious carry an "i" tip.

The collector is made to stay out of the host's way. It runs as its own
unprivileged account, below normal priority for the CPU and the disk,
under budgets it holds to (5% of one core, 64 MiB of memory, 2,000
events and 2 MiB a second by default) and a ceiling the service manager
enforces on top. It keeps no spool: it reads a file or a channel from the
position the engine last acknowledged, so a host whose engine is away
keeps its logs where they are, in its own files, until it is back.

## Encryption

Yes: everything a collector sends is encrypted. A collector talks to the
engine only over HTTPS (TLS 1.2 or later) on the engine's own port, and
checks the engine's certificate against the CA its download carried, so
it sends nothing to a host that is not the engine. Since 1.3 the engine
checks the collector too (mutual TLS): it issues each collector a client
certificate from its own collector CA at enrollment, the collector presents it
on every connection, and a group can **require** one, so a collector
without its certificate is refused even when it has its secret. Nothing
a collector sends travels in the clear, and nothing listens on the collector.

How it works:

- The collector makes its own key pair once, in `client.key` in its state
  directory (readable by its account alone; the private key never
  leaves the host), and sends the public key when it enrolls and at each
  check-in. The engine answers a certificate for it, with the collector's id
  as its name, valid for 90 days, which the collector keeps in `client.crt`.
- At a check-in in the last 30 days of a certificate's life, presented
  with that certificate, the engine issues a new one; the old one is
  accepted until the collector is seen with the new one. A certificate is
  renewed only by presenting it: the secret alone does not get a new one
  for a collector that holds one.
- The engine refuses a certificate that is not the collector's current one
  (revoked, rotated away, another collector's, or signed by another CA)
  whatever the groups say, and refuses an expired one except at a
  check-in, which renews it.
- **Require a client certificate** in a group's settings refuses an
  collector of that group that presents none. Unlike the group's other
  settings, which come from the first group that matches, it holds when
  any group that matches the collector sets it, so a catch-all group with no
  inputs can require one of every collector. A collector enrolled before 1.3
  gets its first certificate at its first check-in after it is upgraded;
  a collector too old to hold one is refused where one is required.
- The collector CA is the engine's own, made the first time it is needed
  and kept in the state store (`agent-ca.json`, private), so every engine
  of a cluster issues and checks with the same one; the cluster's CA,
  whose key is root's alone, is not used.
- The engine asks only the collectors' connections for a certificate: the
  collector offers its own TLS application protocol (`logline-agent`) beside
  HTTP's, and a browser, which never offers it, is never asked.

**Collectors, Settings** (the Encryption box) turns
client certificates **off** for an engine behind a proxy that ends TLS,
which never passes the collectors' certificates on: collectors are then known by
their secret alone, no certificate is issued or checked, and a group's
requirement is not enforced (the page says so). The connection from the
collector to the proxy is still TLS.

On a collector's page, **Revoke certificate** refuses its certificate
from its next request and issues it no new one: where a group requires
one, the collector stops reading and asks again every minute; elsewhere it
goes on by its secret. **Allow a new certificate** lifts that, and the
collector gets a new one at its next check-in. A collector whose certificate
the engine refuses drops it, says so in its log, and stops reading until
the engine takes it again.

## Setting up

Collectors send to the engine's HTTPS port, the one the UI uses. The engine
forwards their events to a HEC input on loopback, `logline-agents`
(`127.0.0.1:18089`, Vector's source on `38089`), and answers a collector only
once Vector has acknowledged its events.

While the engine's resource protection halts ingestion
([RESOURCE-PROTECTION.md](RESOURCE-PROTECTION.md)), a check-in answers
`pause` with the reason and an interval: the collector stops sending (its
status says "the engine asked it to wait"), its inputs stop once its
queue is full, its file positions move only with what was sent, and it
checks in every 30 seconds until the answer no longer carries the pause;
then it sends what waited. Its events meanwhile are answered `503 busy`
with `Retry-After: 30`, which a collector from before the pause also waits
out, keeping its positions the same way.

**Collectors, Settings, Set up** (`agents.write` and `inputs.write`) adds that
input, imports `windows:event:json` from the sourcetype library (unless
the host has its own sourcetype of that name) and applies Vector. Until
then collectors enroll and check in, and their events are refused with
`busy`, which they retry.

## Groups

A group is which collectors read what, and how. Its **match** picks the
collectors; every rule that is set must hold, and a group with none matches
every collector:

- **Collector names**: globs (`web-*`, `db-0?`) on the collector's name.
- **Systems**: Linux, Windows, macOS.
- **Tags**: the collector has all of them. Tags come from the enrollment key,
  from the collector's own file, and from operators (the **Add tags** and
  **Remove tags** actions).

What a group's collectors read comes from the **configurations** it runs,
each at the version deployed to it ("Configurations" below), and from
**inputs of its own**, kept in the group as before configurations: those
change at once, with no versions and no stages, and a configuration is
the better home for new ones. A collector takes the inputs of every group
that applies to it, a group's own named `<group>/<input>` and a
configuration's `<configuration>/<input>` (a configuration two of its
groups run is taken once, at the version of the first), and the
**settings** of the first group in the page's order (**Up** moves a
group). An input that cannot run on the collector's system is left out of
its configuration: a journal input on Windows, an event log input on
Linux. A group and a configuration never share a name, so the ids never
meet.

**Moving** a collector to a group (the **Move to group** action) puts it in
that group whatever its rules say, first, so its settings win; it keeps
the groups that match every collector (a catch-all that requires a client
certificate still holds) and leaves the groups it matched by its name,
system or tags. Moving it back to the groups' rules undoes that, and
deleting the group does too.

A changed group reaches its collectors at their next check-in (60 seconds by
default, with jitter). A collector restarts only the inputs whose spec
changed; the others keep reading. A configuration the collector finds wrong
is refused and the one it runs is kept, and the page says so. A collector
of 1.3 or later also tries every new configuration: when an input it
adds or changes fails within 30 seconds, it goes back to the
configuration it ran before ("Deploying a configuration").

### Inputs

Every input has an **id** (lower-case letters, digits, `.`, `_`, `-`),
an optional **sourcetype** and **index**, and **start**: new lines only
(`end`, the default) or from the beginning, for what the collector finds the
first time it starts. What appears later (a new file, a rotated one) is
read from its beginning either way.

| Type | Reads | Options | Sourcetype when none is set |
|---|---|---|---|
| `file` | files matching globs | **paths** (`*`, `?`, `[...]`, and `**` for any depth, down to eight levels), **exclude** globs on the full path, **multiline** (a regex that starts an event), **ignore_older_h**, **encoding** (`utf-8`, `utf-16le`, `utf-16be`, `latin-1`; since 1.3) | `unknown` |
| `journald` | the systemd journal, through `journalctl` | **units** (all when empty), **priority** up to which (`0`-`7` or `emerg`..`debug`) | `journald`, with `unit`, `process`, `pid` and `priority` as fields and the unit as the source |
| `wineventlog` | Windows event log channels | **channels** (`Security`, `System`, `Application`, any operational log), **query** (an XPath filter), **render message** | `windows:event:json`, the source `eventlog:<channel>` |

**Files.** The collector follows a file through renames (log rotation by
rename, `copytruncate` and truncation), keeps a renamed file open until
it has read it to the end, tells a new file on a reused inode by a hash of
its first bytes, reads UTF-16 files with a byte-order mark as text and
skips files with NUL bytes. A line over the line limit (64 KiB) is cut,
and a multiline event stops at 500 lines or 2 seconds without a new one.
`/proc`, `/sys`, `/dev` and `/run/user` are never walked, and a pattern
that would match more than 5,000 files is cut there, with a note on the
page.

**The journal.** The collector runs `journalctl --output=json --follow`
under its own account and keeps the journal's cursor, so a restart goes
on from the last acknowledged record. The account is in
`systemd-journal` and `adm` where those groups exist.

**Windows event logs.** Each event is flat JSON with the shape the
library's `windows:event:json` reads: `EventTime`, `EventID`,
`SourceName`, `Channel`, `RecordNumber`, `Severity`, `EventType`, the
event's data fields by name, and `Computer`, the machine's own name (the
event's host is the collector's name). **Render message** adds `Message`,
the text the provider's message file makes, which costs CPU on a busy
Security log. The collector keeps each channel's last acknowledged record;
a log that was cleared, or wrapped past it, is read again from where it
can be, with a note. A channel that is not there or that the account
cannot read is retried every five minutes while the others are read.

### Settings

| Setting | Default | Range | What it does |
|---|---|---|---|
| Check-in | 60 s | 10-3600 | how often the collector reports and asks for its configuration |
| CPU | 5% of a core | up to 400 | the reading pace: the collector slows itself to stay under it |
| Memory | 64 MiB | 16-4096 | the soft ceiling; the collector stops reading above it until it is back under, and the service manager's hard ceiling is 2.5 times it |
| Events/s, bytes/s | 2000, 2 MiB | | a token bucket on what is sent |
| Indexes | any but the platform's own | | the indexes the collectors may write; an event that names another goes to the default index with the name it asked for in `index_denied`. Without a list, any index but the platform's own (`_alerts`, `_audit`, `_internal`, `_metrics`; one of your own whose name starts with `_` is an ordinary index; *since 1.6.0*, #416); a list allows one of those by naming it (collectors read the names in a list, so `_*` is not a pattern here) ([INGESTION.md](INGESTION.md), "The platform's own indexes") |
| Default index | the input's, else `main` | | |
| Upgrades | manual | auto, manual | auto: collectors behind this engine's build take it on their own; manual: an operator asks per collector or per group ("Upgrades") |
| Require a client certificate | off | | refuse a collector that presents no client certificate; holds when any matching group sets it ("Encryption") |
| Proxy to the engine | inherit | inherit, environment, system, manual (a URL without credentials), none | how the collectors reach the engine; inherit leaves each its own `agent.json` setting ("Through a proxy") |

## Enrollment keys

A new collector enrolls with a key: `lle_` and 48 hex characters, valid for
7 days by default (up to 366), for any number of collectors or a set number,
and carrying tags its collectors take. The engine keeps only a hash of it.
Enrolling trades the key for the collector's own id and secret, which it
keeps in `identity.json` (readable only by its account); the key is not
used again. Enrollment is limited to ten a minute from one address.

Keys are made on the **Add a collector** tab of the Collectors page
(`agents.write`), a guide in three steps: pick the machine's system
(Linux, Windows or macOS), make the key and its install line (the key's
name, the tags its collectors take, the days it is valid and how many
machines it may add are under **Options**, with defaults), and watch the
new collector join: the tab looks at the fleet every few seconds and shows
each collector that enrolled since the key was made, with its status and
whether a group picks it. Under the guide, **Enrollment keys** lists each
key's uses (a bar when it has a limit), when it expires and its state
(valid, expired, used up, revoked), never its value or its hash.

A new key is shown once, with a **one-line install** for Linux and
macOS hosts and one for Windows hosts: the guide shows the line for the
system picked, and the others under **The lines for the other
systems**. On Linux and macOS:

```bash
curl -fsSL -k --pinnedpubkey 'sha256//...' -H 'Authorization: Bearer lle_...' "https://engine:8443/api/agent/v1/package/$(uname -s)/$(uname -m)" | tar xz && sudo sh ./logline-agent-*/install.sh
```

It downloads the package for the host's platform from the engine (the
same package as **Download a collector**, with this key in its
`agent.json`) and runs its install script. When the engine's certificate
is its own, curl pins the certificate's public key (`--pinnedpubkey`,
which curl checks even with `-k`, the flag that skips the CA check the
pin takes the place of), so the host needs nothing from the engine
beforehand; with a public certificate the line has neither. The address
is the one the page was opened at (or the public URL), so make the key
from an address the hosts can reach. Downloading with the key does not
use it up; enrolling does. The line holds the key: keep it to people who
may add hosts.

### On Windows

The Windows line (built under
#383) is pasted
into a PowerShell run as administrator: Windows PowerShell 5.1, which
every supported Windows has (PowerShell 7 is meant to take it too, and
has not been tried). It is one long line that starts `&{$h='engine';...`, and
it does in order:

1. It opens a TLS connection to the engine itself (.NET's `SslStream`;
   PowerShell has no public key pin as curl does) and, when the
   engine's certificate is its own, checks the certificate's public key
   against the engine's pin, the same `sha256//` pin as the Linux line,
   **before** it sends anything. A connection whose key does not match
   ends there with "the engine's certificate does not match the pin;
   nothing was sent", so the key never reaches another host. With a
   public certificate, Windows checks the certificate and its name
   instead, and there is no pin.
2. It asks for the install script, `GET /api/agent/v1/install.ps1`,
   with the key, and runs it. The engine makes the script for that key:
   it holds the key, the engine's address and pin, and the version and
   SHA-256 of the Windows build.
3. The script stops at once unless PowerShell runs elevated ("run the
   line in an elevated PowerShell (Run as administrator); nothing was
   downloaded").
4. It downloads the Windows package over a connection checked the same
   way into a folder of its own under the temporary folder, unpacks it,
   and checks `logline-agent.exe` against the SHA-256 of the engine's
   manifest; another program stops it ("nothing was installed").
5. It runs `logline-agent.exe install` from the package, which puts the
   collector in `%ProgramData%\Logline Agent`, registers the `LoglineAgent`
   service (delayed automatic start, restarted on failure), starts it
   and waits up to twenty seconds for it to enroll, as `install.cmd`
   does ("Installing a collector"). The temporary folder, whose
   `agent.json` holds the key, is removed afterwards.

The requests are HTTP/1.0, so the answer ends with the connection and
the line reads it without a client library. The page shows, with the
line, the one that removes the collector, also for an elevated PowerShell:

```powershell
& "$env:ProgramData\Logline Agent\bin\logline-agent.exe" uninstall --purge
```

It stops and deletes the service and removes the program, its state and
`agent.json` (without `--purge`, the state and `agent.json` stay). The
collector stays on the Collectors page until it is forgotten there.

Every account may make a folder under `%ProgramData%`, and whoever made
one owns it and may change its permissions later, whatever they say. So
`install` refuses a `Logline Agent` folder (or its `bin` or `state`) that
is there before it and is owned by anyone but SYSTEM, Administrators,
TrustedInstaller or the administrator installing, or that is a link or a
junction rather than a folder: remove it from an elevated PowerShell
(`Remove-Item -Recurse "$env:ProgramData\Logline Agent"`) and install
again. Each folder it makes is owned by Administrators, with SYSTEM and
Administrators alone, before the program and `agent.json` are put in it.

The program goes where `install.cmd` has always put it,
`%ProgramData%\Logline Agent\bin`, not under Program Files: the service
runs as its own virtual account, which swaps its own program when it is
upgraded, and that folder is the one the installer lets it write
(D383-1). A host where PowerShell runs in Constrained Language Mode
(AppLocker or WDAC policies) refuses the line's .NET calls; use
**Download a collector** there.

**Revoke** stops a key from enrolling more collectors; the collectors it
enrolled keep running. **Revoke**, **Forget** and **Decommission** on an
collector ("Managing collectors") refuse its secret from its next request: it
stops reading, says so in its log, and checks in every ten minutes in
case it is taken again. It stays installed until it is uninstalled on
the host.

## Downloading a collector

**Download a package** (Collectors, Add a collector, "Or download a package";
`agents.write`) makes a package
for one platform: Linux on x86-64 or ARM64, Windows on x86-64, macOS on
Intel or Apple silicon. It is a `.tar.gz` (a `.zip` for Windows) with a
folder holding:

- the collector, the build of this engine's version for that platform;
- `agent.json`, with the engine's addresses, its CA and a new
  enrollment key;
- `install.sh` (`install.cmd` on Windows) and a `README.txt`.

The form sets the key's tags, how many days it is valid (7 by default)
and how many hosts it may enroll (any by default, so one package can go
to a fleet through configuration management), and the engine addresses
the collectors use. Those start as the public URL when one is set (Settings,
Authentication), else the address the page was opened at, then the
cluster's other engines, with this engine first; a loopback address is
left out when there is another. The package is made on request and
not kept; the key is named `download-<os>-<arch>-<time>` in the keys
list, where it can be revoked once the hosts are in. The folder holds a
key, so keep it to people who may add hosts.

The collectors pin the engine's own CA when the certificate the engine
serves is signed by it. When it is not (ACME, a certificate the operator
put in), they trust the system's roots as well, with the CA kept for the
cluster's other nodes.

On the host, as root or an administrator:

```bash
tar xzf logline-agent-1.2.0-linux-amd64.tar.gz
cd logline-agent-1.2.0-linux-amd64
sudo ./install.sh
```

On Windows, unzip it and run `install.cmd` from an elevated prompt
(Windows may ask before running a program downloaded from the web). The
installer waits up to twenty seconds for the collector to enroll and says
what happened: the name and id it enrolled as, or the warnings in its
log (an engine it cannot reach, a certificate it does not trust, a key
the engine refused).

### Where the builds come from

A release carries the collector builds inside the engine (D118-1): the
release recipe builds them with `cmd/mkagents` and the engine with the
`agents` build tag, which embeds them with a manifest of versions,
sizes and SHA-256 sums.

```bash
go run ./cmd/mkagents --version 1.2.0
go build -tags agents -ldflags "-X main.version=1.2.0" -o dist/logline-linux-amd64 ./cmd/logline
```

`LOGLINE_AGENT_DIR` (in `engine.env`) names a directory of builds
`mkagents --out` wrote, which the engine serves instead. An engine with
neither offers no downloads and says so on the page. The manifest is
checked when the engine starts, and a build is read whole and checked
against its SHA-256 before its first download.

A release's builds are **signed with the release key** (D-SEC-5,
[VERSIONING.md](VERSIONING.md), "The release key"): `mkagents
--release-key FILE` (or a path in `LOGLINE_RELEASE_KEY`) writes beside
each build `<file>.sig`, the key's Ed25519 signature over the build's
system, architecture, version and SHA-256. The engine serves the
signature with the build and names it in the upgrade offer; the Collectors
page says whether this engine's build is signed. `mkagents` without the
key makes unsigned builds, which a collector that carries the release key
takes only when it was installed with `--trust-unsigned-builds`
("Upgrades").

## Installing a collector

The collector is one file per system. A download carries it with its file;
for scripted installs it is built from this repository
(`go build ./cmd/logline-agent`; `GOOS` and `GOARCH` for linux/amd64,
linux/arm64, windows/amd64, darwin/amd64 and darwin/arm64), and next to
it goes `agent.json`:

```json
{
  "servers": ["https://logline.example.com"],
  "ca": "-----BEGIN CERTIFICATE-----\n...the engine's CA...\n-----END CERTIFICATE-----\n",
  "enroll_key": "lle_...",
  "tags": ["prod"]
}
```

`servers` are tried in order: an address that does not answer, answers
with a server error, or has no collector endpoints (an engine of an older
version during a rolling upgrade) sends the collector to the next; a
cluster's check-in answer replaces them with its nodes. `ca` is the PEM
of the CA that signs the engine's certificate (`/etc/logline/tls/ca.crt`
on an engine host), and the collector trusts only that CA; with
`public_tls` true it trusts the system's roots too, and with `ca` empty
only those. `name` sets the collector's
name (the host name when it is missing), which every one of its events
carries as `host` and which the page can change. `state_dir` moves the
state from the default. `proxy` is how it reaches the engine ("Through a
proxy").

Then, as root or an administrator (what `install.sh` and `install.cmd`
run):

```bash
sudo ./logline-agent install --config agent.json
```

A key the engine refuses (expired, revoked, used up) is not retried
soon: the collector logs it and tries again an hour later, rather than
exiting and being started again every few seconds.

| System | Service | Account | Files |
|---|---|---|---|
| Linux, systemd | `logline-agent.service` | `logline-agent`, with only `CAP_DAC_READ_SEARCH` (read any file, write none); `ProtectSystem=strict`, `NoNewPrivileges`, `Nice=10`, best-effort I/O at 7, `CPUQuota=50%`, `MemoryMax=256M`, `TasksMax=64` | `/opt/logline-agent/versions/<version>` with `current` pointing at the one that runs, `/etc/logline-agent/agent.json` (root and the collector's group, 0640), `/var/lib/logline-agent` |
| Linux, OpenRC (Alpine) | `/etc/init.d/logline-agent` under `supervise-daemon` | `logline-agent`, no capabilities: it reads what `adm` and the account can | as above |
| macOS | `/Library/LaunchDaemons/cloud.logline.agent.plist` | `root` (launchd has no capability set to give instead), at `Nice` 10 with low-priority I/O; `_logline` with `--run-as-user` (below) | `/Library/Application Support/Logline Agent` |
| Windows | `LoglineAgent`, delayed automatic start, restarted on failure | the virtual account `NT SERVICE\LoglineAgent`, in Event Log Readers; a job object caps its memory and CPU | `%ProgramData%\Logline Agent` (`bin`, `agent.json`, `state`), only SYSTEM, Administrators and the service writing there |

On Windows the Security log needs Event Log Readers, which the installer
adds the service's account to; `--localsystem` runs the service as
LocalSystem instead, for channels that need more. On every system the
collector also lowers its own priority, so the limits hold under a
supervisor that sets none.

On macOS, `--run-as-user` runs the collector as a dedicated user instead of
root: the installer makes a hidden `_logline` user and group (the first
free id from 300, no shell, no home), gives them the collector's directory,
and names them in the plist's `UserName` and `GroupName`. Logs only root
may read then need Full Disk Access for
`/Library/Application Support/Logline Agent/bin/logline-agent`, granted
in System Settings, Privacy & Security, Full Disk Access, or by a
configuration profile from a device manager (a Privacy Preferences
Policy Control payload for that program; a profile that names the
program by its code signature waits for signed macOS builds).
`uninstall --purge` removes the user. Root stays the default until the
flag has been checked on a real Mac.

`--trust-unsigned-builds` (every system) lets the collector take upgrades
the release key did not sign, by the engine's SHA-256 alone: for an
engine that serves builds its operator made with `mkagents` and no key.
It is written into `agent.json` as `"trust_unsigned_builds": true`;
remove the line and restart the collector to go back.

`logline-agent uninstall` removes the service and the program and keeps
the state and `agent.json`; `--purge` removes those too. It can be run
from the installed program itself (on Windows that program moves itself
to the temporary folder and is deleted at the next restart). Uninstalling
does not remove the collector from the page.

## Through a proxy

A collector that reaches the engine only through a proxy (a laptop, a
branch office, a network that allows the web through one gateway) is
given the proxy in one of two places: its group, for many collectors at once,
or its own `agent.json`, written by the installer's `--proxy` or by
`logline-agent proxy set`. The engine's own outbound calls have a
setting of their own; this one is the collectors'.

**The modes:**

| Mode | The engine connection goes |
|---|---|
| `environment` | through `HTTPS_PROXY` (or `https_proxy`) of the collector's service, except the hosts in `NO_PROXY`: what collectors did before the setting existed, and the default when neither place sets one |
| `system` | through the machine's proxy as a service sees it: on Windows WinHTTP's machine proxy (`netsh winhttp set proxy`, or `netsh winhttp import proxy source=ie` to copy your own) with its bypass list and `<local>`; on macOS the system configuration's HTTPS proxy (`scutil --proxy`) with its exceptions and "exclude simple host names"; on Linux `HTTPS_PROXY` of the service's environment, else of `/etc/environment` |
| `manual` | through the URL given: `http://`, `https://` or `socks5://` `host:port` |
| `none` | direct |

A group also has `inherit`, its default: each collector keeps its own
setting. Like the other settings, the first group of a collector (the one
it was moved to, else the first that matches) sets it. A group's URL
never carries a user or password (D-PX-17): the engine would hand it to
every collector of the group. A proxy that wants credentials gets them on
the host, in `agent.json` (readable only by the collector and
administrators), or allows the collectors' hosts by address. Loopback
addresses are never proxied.

`system` reads the machine's setting, not a user's: a service runs with
no logged-on user, and the per-user Internet Options proxy on Windows is
a user's (D-PX-18). It is read again every five minutes; a change takes
effect with the next connection. A machine set to a PAC file or to
auto-detection gives no proxy the collector can use: the collector goes direct,
and its log and its page say "the system proxy is a PAC file ..., which
the collector does not read, so it goes direct; set the proxy in the group or
with --proxy". The collector does not run PAC files (D-PX-2).

**The pin holds through the proxy.** The proxy carries the collector's own
TLS connection in a `CONNECT` tunnel (or SOCKS5), so the engine's CA
stays pinned and the client certificate reaches the engine; an
`https://` proxy is itself checked against the system's roots and never
sees the client certificate. A proxy that inspects TLS (it ends the
connection and makes a certificate of its own CA for the engine's name)
breaks the pin by design, and the collector refuses it rather than trusting
the proxy's CA (D-PX-20). Its log, its page and its fallback say whose
certificate it was shown:

> the certificate for logline.example.com is issued by Example Root CA,
> not the engine's CA: a proxy (proxy.example:3128) is inspecting TLS.
> Exempt the engine's address from inspection; the collector never trusts a
> proxy's CA for the engine connection

Every inspecting proxy has a list of destinations it passes through
untouched (an SSL inspection exemption, bypass or "do not decrypt" rule,
by host name or address): put the engine's addresses there, as the
`servers` of `agent.json` name them. A collector whose `agent.json` has
`public_tls` trusts the system's roots as well as the engine's CA, so a
proxy whose CA the host trusts can inspect it unseen; an engine with its
own CA keeps the pin.

**A setting that cannot reach the engine falls back.** When the setting
the collector should use changes (a group saved with another proxy, or
`logline-agent proxy set`), the collector tries it. If it cannot reach any
of its servers through it, over at least three attempts and five
minutes, it goes back to the last setting that reached the engine (kept
in `proxy-good.json` in its state directory), says so in its log and at
its next check-ins, and tries the new one again every 30 minutes, once
each time, keeping it when it works (D-PX-19). A wrong field in one
group therefore costs its collectors five minutes of waiting, not a visit to
every host. An answer from the engine (any answer: the connection is
pinned, so it is the engine's) counts as reaching it.

On the Collectors page, each collector's page has a **Proxy** line: the mode in
use, through which proxy or direct, where it comes from, and, while it
falls back, the setting it should use, why it could not and when it
tries again. A collector falling back is **degraded** on the fleet, with
"proxy falling back" and the error, and the fleet's **Proxy** chips
filter by **Falling back**, **Through a proxy** and **Direct** (the
`proxy:fallback`, `proxy:proxied`, `proxy:direct` and `proxy:<mode>`
terms do the same). Saving a group whose proxy changed says how many
collectors it reaches (those that take their settings from it), each of
which falls back on its own if it cannot connect.

**The engine's firewall.** When the engine's firewall refuses an
collector's address (403 with `kind` `firewall`), no proxy setting would
help: the collector logs it once an hour with the address the engine saw,
tries again at its check-in interval, and does not fall back. The
engine refused it, so the Collectors page has nothing new from it; the
firewall's list of refused peers on the engine shows it.

**Installing through a proxy.** `sudo` drops the proxy variables of the
shell that runs it, so the installer is told:

```bash
sudo ./install.sh --proxy http://proxy.example:3128     # or --proxy system, --proxy none
```

`install.sh`, `install.cmd` and `logline-agent install` take
`--proxy` with a URL (credentials allowed: `http://user:password@host:port`),
`system`, `none` or `environment`, and write it into the installed
`agent.json`. On the page, a new key's one-line installs have a
**Through a proxy** field: with a URL there, the Linux and macOS line
downloads through it (`curl -x`) and passes it to `install.sh --proxy`,
and the Windows line opens a `CONNECT` tunnel through it, checks the
same pin over it, and runs the script with `-Proxy`. The URL is put into
the lines in the browser; it is not sent to the engine. The Windows
line and `install.ps1 -Proxy` speak to `http://` proxies; `-Proxy system`
downloads through the proxy Windows gives the PowerShell session and
writes `system` into `agent.json`, where the service reads WinHTTP's
(`netsh winhttp import proxy source=ie` copies one to the other).

**Changing it on a host:**

```bash
sudo logline-agent proxy show                         # agent.json's setting, and the one in use
sudo logline-agent proxy set system
sudo logline-agent proxy set manual http://user:password@proxy.example:3128
sudo logline-agent proxy set environment              # the default: removes the setting
```

(on Windows, `& "$env:ProgramData\Logline Agent\bin\logline-agent.exe" proxy set system`
in an elevated PowerShell). `proxy set` rewrites `agent.json`, keeping
its owner and permissions, and restarts the service; a group with a
setting of its own comes before it. The new setting is tried as a
group's is, so a mistyped proxy falls back to the last one that worked.
A build before 1.6 does not read a file with a proxy setting, so **Roll
back** to one is refused until the setting is removed.

`agent.json`:

```json
{
  "servers": ["https://logline.example.com"],
  "ca": "...",
  "proxy": {"mode": "manual", "url": "http://proxy.example:3128"}
}
```

A group, in the API: `"settings": {"proxy": {"mode": "system"}}`.

## Upgrades

An engine offers its own collector build (D118-10). A collector is offered it
when the engine has a build for its platform and either an operator
asked it to **Upgrade** (an action, on its page or on many collectors at
once, which **Cancel upgrade** takes back), or the first group that
matches it has **Upgrades** set to upgrade on their own and the collector's
version is older than the build's. Automatic upgrades never go back to
an older version. A **pinned** collector is held at its version: it is
offered no build, automatic or a group's, until it is unpinned. The engine paces a
fleet: at most twenty collectors are offered a build in any ten minutes.

The collector upgrades off its check-in's path, one build at a time:

0. It checks the offer's signature with the release keys it carries
   (D-SEC-5; any one of them, while the key is rotated,
   [VERSIONING.md](VERSIONING.md), "Rotating the release key"): the
   key's signature over its own system and architecture,
   the version offered and the SHA-256 announced. A build that is not
   signed, or signed for anything else, is refused before a byte is
   downloaded: the collector keeps running its build, and its state says
   "refused, the build is not signed by the release key" on the Collectors
   page and in its problems. A refusal is not a failed upgrade, so the
   version is offered again at the next check-in and taken once the
   engine serves a signed build. A collector installed with
   `--trust-unsigned-builds` takes the build anyway and says so; an
   collector that carries no release key (every collector before 1.6, and a
   build from a tree whose `internal/releasekey/release.pub` is empty)
   takes it by its SHA-256, as before. So a collector from before the key
   takes one upgrade by SHA-256, to a version that carries the key, and
   checks signatures from then on. The collector's status says which of the
   three it does (`upgrade_trust`: `release-key`, `unsigned-allowed` or
   `sha256`), shown as "Takes builds" on its page.
1. It downloads the build from the engine over its pinned connection
   (`/api/agent/v1/builds/<os>/<arch>`, with its own credential), paced
   to its CPU budget, and checks the size and SHA-256 the engine
   announced.
2. It runs the new build's `version`, which must be the one offered, and
   its `self-test` with the collector's file and state. A problem the
   running build has too (an input this host cannot run) is no reason to
   stay; any other is.
3. It notes what it is about to do in `upgrade.json` in its state
   directory and switches. On Linux, `current` points at
   `versions/<version>`, and the two newest builds are kept. On Windows
   and macOS, the program is swapped in place, with the previous one
   kept as `logline-agent.old`.
4. It saves its positions and exits, and its service manager starts the
   new build: systemd and OpenRC through the service's restart, launchd
   through KeepAlive, Windows through the service's recovery actions.
   About five seconds pass.
5. The new build clears the note at its first check-in. One that does
   not start cleanly three times, or cannot check in for five minutes,
   switches back. The old build, started again, records the version in
   `upgrade-failed.json` and does not take it again for a day.

The collector's state says where an upgrade stands (`upgrade_state` in its
status: upgrading, upgraded from, failed and why, undone and why), shown
on the page with the collector's details. A collector run by hand rather than
as an installed service is not upgraded from the engine; it is upgraded
by installing a new download.

### Upgrading a group

**Upgrade collectors** on a group (`agents.write`) takes the group's collectors
to this engine's build in a controlled order:

- **Order and pace.** The collectors go in name order, a batch at a time
  (**collectors at a time**, 1 by default). The next batch is offered once
  every collector of the last one passed its health check and the **wait
  between batches** is over (60 seconds by default).
- **Left out at the start**, with the reason on the page: collectors already
  on the build or newer, pinned collectors, collectors on a platform the engine
  has no build for, and collectors not seen or silent.
- **The health check.** After a collector reports the new version, it must
  keep checking in for the **health window** (120 seconds by default)
  with no input failing that was not failing before the upgrade, its
  configuration taken and, when **needs events** is set, events sent in
  that window. A collector that does not take the build, or does not pass,
  within fifteen minutes of the offer fails too, as does one that went
  back to its old build on its own (its own checks of "Upgrades" above).
- **Rollback.** When a collector fails the health check, the upgrade stops:
  that collector is asked at its next check-in to go back to the build it
  ran before (which it keeps: the previous version directory on Linux,
  `logline-agent.old` on Windows and macOS), and it records the version
  as undone, so it does not take it on its own for a day. The collectors
  already upgraded stay; the ones offered the build and not upgraded yet
  are not offered it any more; the rest are not offered it.
- **Progress** is on the Rollouts tab: the batches as steps, the
  collectors by state as a bar, and each collector's state (pending, offered,
  upgraded, healthy, failed, rolling back, rolled back, skipped,
  cancelled) and why, followed every ten seconds while the upgrade
  runs, with **Stop**. A timeline under it lists every upgrade and
  configuration rollout, newest first.

One group upgrade runs at a time. It is kept in the state store
(`agent-rollouts.json`, the last twenty) and moves on at the collectors'
check-ins and when the page is read, so any engine of a cluster carries
it on, and a restart does not lose it. The pace of twenty collectors in ten
minutes applies to the per-agent and automatic upgrades, not to a group
upgrade, which sets its own.

## The fleet

The **Fleet** tab shows the collectors a page at a time (50 by default, up
to 500), and the engine does the work: it filters, searches and sorts
the whole fleet and answers one page, so the browser never holds every
collector. Over it, tiles say how many collectors are online, how many need a
look, how many run an older build than this engine's, and how many
groups and valid enrollment keys there are, each with the step that
shows or fixes them; **The fleet at a glance** draws the collectors by
status as a ring, and the whole fleet's counts by **status**,
**system**, **version** (an older one marked), **group** and **proxy**
are chips: a click filters by one, another click takes it off. A fleet of 1,500 collectors answers a page in 1 to 2 ms on the
engine (D310-1).

A collector's status is the first that holds of:

| Status | When |
|---|---|
| decommissioned | it confirmed it was decommissioned; refused from then on |
| revoked | an operator revoked it: refused at its check-ins until reinstated |
| not seen yet | it enrolled and never checked in |
| silent | no check-in for three of its intervals, at least five minutes |
| stopped | an operator stopped its reading |
| error | it refused its configuration, went back from one, or reading is paused |
| degraded | an input is failing, its proxy setting falls back ("Through a proxy"), or a budget is holding it back |
| ok | none of the above |

The table has each collector's name, status, host, system, version (pinned,
or upgrading to), groups, tags, last check-in, events a second (since
the check-in before), CPU and memory, and its certificate; a click on a
column sorts by it. At phone width the table keeps the name, the status,
the version, the last check-in and the rate.

**The search box** takes words, which match the name, the host, the id,
an address, a tag, a group or the version, and terms:

| Term | Matches |
|---|---|
| `name:web-*`, `host:*.corp` | a glob on the name or the host |
| `os:windows` (`macos` for darwin) | the system |
| `version:1.3`, `version:<1.3.0`, `version:>1.2.0` | the version, or one older or newer |
| `group:web`, `group:none` | a group the collector belongs to, or none |
| `tag:prod`, `status:silent`, `addr:10.2.`, `id:a3f`, `cap:restart` | a tag, a status, an address prefix, an id prefix, a capability |
| `proxy:fallback`, `proxy:proxied`, `proxy:direct`, `proxy:system` | falling back from its proxy setting, through a proxy, direct, or a mode in use |
| `seen:<1h`, `seen:>7d` | checked in within, or not for (`m`, `h`, `d`) |

A leading `-` negates a term (`-tag:prod`). A term the engine does not
know is refused with the list. **Save filter** keeps the search, the
filters and the sort under a name, shared with everyone who sees the
page (`agents.write` to save or delete one).

**Selecting.** A tick selects a collector; the box in the header selects the
page. With a page selected, **Select all N matching the filter** selects
every collector the filter matches, across every page; unticking one leaves
it out. The selection bar stays in view with the actions ("Managing
collectors"), and an action on "all matching" is sent as the filter, so the
engine applies it to the fleet as it is when the action starts.

The last check-ins are this engine's memory and, for collectors other
engines of a cluster saw (or this one before it started), their status
events in `_internal`, which the engine reads once and then at most once
a minute in the background, so a page never waits for a search.

Every check-in is also an event, in `_internal` with the sourcetype
`logline:agent`, so the fleet can be searched and alerted on:

```
index=_internal sourcetype=logline:agent | stats latest(cpu_percent) latest(memory_mb) latest(events_sent) by agent_id
```

Since 1.3 the event also carries `config_reported` (the configuration
the collector runs), `collection`, `config_rolled_back`, the collector's
`capabilities`, and each input's `bytes` and `sources`.

On the host, `logline-agent status` prints the last status (written
every fifteen seconds) and `agent.log` in the state directory is the
collector's log, three files of 2 MiB at most.

The built-in alert `agent-silent` ([ALERTS.md](ALERTS.md)) fires on the
`agents` health check: a collector that checked in before and has not for
three of its intervals (at least five minutes) is silent, and the check
names it. A collector never seen is named without a warning, and a
removed, revoked or decommissioned one is not counted. The check runs in
the engine (the Health page and the alerts), not in `logline doctor`
from a shell.

## A collector's page

A collector's name opens its page. Its actions (`agents.write`) are grouped
as **Run**, **Version**, **Organize** and **Remove**, and tiles give its
health, throughput, resources, version and certificate at a glance; then:

- **Health**: its status, last check-in and interval, uptime, events and
  bytes sent, its throughput since the check-in before, CPU and memory,
  send errors, what it gave up, whether it reads, and its proxy: the
  mode in use, through which proxy or direct, and a fallback with why.
- **Versions**: its version, this engine's build for its platform, a
  pin, an upgrade asked or how the last one went, and its capabilities
  (a collector before 1.3 has none).
- **Host**: the host name, system, kernel, CPUs and memory, addresses,
  tags, when it enrolled and with which key.
- **What is wrong**, in words: a configuration refused or gone back
  from, failing inputs with their errors, a failed send, an undone
  upgrade, a silence, a configuration version that is gone.
- **Inputs and throughput**: each input with the group or configuration
  it comes from, its type, state, events, events and bytes a second, how
  far behind it is, and its last problem.
- **Configuration**: its groups and why each applies (moved, every collector,
  its match), the configurations it runs with their versions (and a
  rollout when one decides it), whether it took the configuration it
  should run, and that configuration as the collector gets it.
- **Certificate** ("Encryption"), the **live tail** ("A live tail"), and
  its **history**: every job that asked it something with the outcome,
  and what the engine saw happen at its check-ins (a new version, a
  configuration taken or gone back from, reading stopped or started,
  decommissioned), the last 100 events, a page at a time.

Over it are its actions. One the collector cannot do is shown greyed, with
why ("needs collector 1.3 or later; this one runs 1.2.0", "this engine has
no collector build for windows/amd64", "it holds no certificate yet").

### A live tail

**Start the live tail** on a collector's page shows, every two seconds
while it is open, the last events the collector sent as this engine accepted
them (with the index, the sourcetype and the input the engine gave
them), and its own log. An operator sees data arrive without writing a
search. The events are shown only from the indexes the viewer may
search, as a search would; the rest are left out and counted ("N lines
from indexes you cannot read are left out", `hidden` in the API), so
`agents.read` is not a way around an index list. The collector's own log
lines carry no index and are shown to everyone with `agents.read`. While someone watches, the collector is told to check in every five
seconds, and it sends the lines of its log since its last check-in (the
last 50, each cut at 500 bytes) with every check-in; it goes back to its
interval when nobody has asked for two minutes. Its status still goes to
`_internal` at most once per its interval.

The engine keeps the tail in memory, only for collectors someone watches
(the last 200 events and lines of each, at most 50 collectors at once), so
nothing is stored. On a cluster, the engine the collector sends to keeps its
tail: open the page on that engine.

Every event a collector sends carries `agent_id` and `agent_input` (the
`<group>/<input>` that read it) as fields.

## Managing collectors

Every action is a **job** (`agents.write`): on one collector from its page, or
on the collectors selected in the fleet, up to every collector a filter matches.
Before anything is done the page shows a preview: how many collectors would
be asked, followed or changed at once, and the first ones that would be
skipped or cannot do it, and why. A job keeps every collector's outcome; the
**Jobs** tab lists the last 100, and a job's page shows its collectors a page
at a time by state, with **Cancel** for what it has not done yet.

| Action | What happens | Collectors |
|---|---|---|
| Restart | the collector saves its positions and exits; its service manager starts it, and its first check-in reports the restart | 1.3, installed as a service |
| Stop reading, Start reading | every input stops; the collector keeps checking in and stays stopped across restarts, until started | 1.3 |
| Upgrade, Cancel upgrade | offers this engine's build at its next check-ins (twenty collectors in ten minutes); done when it reports the version | every version |
| Pin version, Unpin | holds it at a version (its own by default): no upgrade of any kind | every version |
| Roll back | the collector goes back to the build it kept from its last upgrade; done when it reports the older version | 1.3, installed as a service |
| Rotate certificate | a new client certificate at its next check-in, for a new key pair the collector makes | 1.3 (a collector with a certificate but no key rotation gets a new certificate for its key) |
| Move to group | the group applies whatever its rules say ("Groups") | every version |
| Add tags, Remove tags | the tags the groups match on | every version |
| Revoke, Reinstate | its credential is refused from its next request, the record kept; it stops reading and asks every ten minutes | every version |
| Decommission | the collector stops for good: it reports it, then forgets its identity, key, configuration and positions, never enrolls again, and idles until it is uninstalled; the engine refuses it from then on | 1.3 |
| Forget | the record and its history go; its credential is refused | every version |

The engine's own actions (move, tags, pin, revoke, reinstate, forget,
cancel upgrade) are done at once. The collector's own (restart, stop and
start, rotate, roll back, decommission) wait for its next check-in, which
carries them; the collector does each once, whatever answers repeat it, and
its next check-in carries the result, which it keeps until a check-in
takes it, so a lost answer loses nothing. An action sent and not answered
within fifteen minutes fails, one waiting for a collector that does not
check in within a day expires, and an action is sent again after two
minutes without a result.

**Older collectors.** A collector before 1.3 reports no capabilities, ignores
what it does not know, and is never sent an action it cannot do: those
are marked **unsupported** for it in the job and greyed on its page. It
still takes upgrades, pins, moves, tags, revocation and forgetting, which
are the engine's. Upgrading it to 1.3 brings the rest. A collector reports
`restart` and `rollback` only when it runs as an installed service.

Every job is audited (`agent.action.<action>`, with the selection and the
counts) and is in each collector's history. Each action also changes the
collector's record in the configuration history (`agents/<id>.json`, with the
last action asked), so every action is a commit there.

## Configurations

A **configuration** is a named set of inputs in the collectors' own format,
kept as **versions**: every save that changes its inputs is the next
version, numbered from 1 (a save that changes only the description or
the note makes none), and the last 50 are kept, never one a group runs.
A save made from a version that is not the latest any more is refused,
so two people editing one configuration do not overwrite each other. A
group runs a configuration at the version deployed to it, and a new
version reaches the group's collectors in stages ("Deploying a
configuration"). Every change is a commit in the configuration history
(`agent-configs/<name>.json`, with its versions), and a restore brings a
configuration back.

The **Configurations** tab lists them with their latest version, the
groups that run them and a rollout that runs. The **builder** writes one
without a hand-written file. Each input is a card:

- **Files and directories.** A **directory** with the patterns of the
  files in it (`*.log`, `access-*.txt`) and, ticked, its
  subdirectories down to eight levels; or **paths and globs** (`*`, `?`,
  `[a-z]`, `**` for any depth). **Leave out**: patterns on a file's name
  or its full path (`*.gz`). **Events**: one line, one event, or a rule
  that says which line starts an event (a date or a time; a line that
  does not start with a space or a tab, for stack traces; `[`; `{`; or a
  regular expression of your own). **Encoding**: UTF-8 (or UTF-16 after a
  byte-order mark, the default), UTF-8, UTF-16 either way without a mark,
  or Latin-1. **Start**: new lines only, or from the beginning, for
  files there already. **Skip files not written for** some hours, and the
  **source** (the file's path when empty).
- **The systemd journal**: the units (all when empty) and the priority up
  to which.
- **Windows event logs**: the common channels as boxes (Security, System,
  Application, Setup, Sysmon, PowerShell, Defender, the task scheduler)
  and any other by name, an XPath filter, and whether to render the
  message text.
- On every input: its **id**, the **sourcetype** and the **index** it
  feeds.

A directory with patterns is written as globs (`/var/log/nginx` with
`*.log` and its subdirectories is `/var/log/nginx/**/*.log`), so the
configuration is the collectors' own format, which a collector of any version
reads; the builder reads such globs back as a directory. Beside the
cards, the configuration **as a collector gets it** (each input's id behind
the configuration's name) follows every change, with every problem shown
beside its field (an id used twice, a glob or a regular expression that
does not compile, an encoding on a journal, ...) and notes on collectors
that would not take it all (an encoding read as UTF-8 by a collector before
1.3; a journal input left out on Windows). **Compare** shows the lines
that differ between the builder's inputs and what a group runs, or any
version; **Changes** on a version shows what it changed, and **Load into
the builder** puts an older version's inputs back, to save as the next.

### Deploying a configuration

**Deploy a version to a group** (on a configuration's page) starts a
staged **rollout**:

1. **The canaries**: a share of the group's collectors (10% by default, at
   least one, the first in name order) or the collectors picked by name.
   With **wait for me after the canaries** (on by default), the rollout
   pauses once they pass, until **Continue** on the Rollouts tab.
2. **The rest**, in batches of a share of the group (all at once by
   default), a wait between stages (30 seconds by default).

A collector is offered the version at its next check-in. It **passes** when
it reports the configuration taken and then keeps checking in for the
**health window** (60 seconds by default) with no input of the
configuration failing that was not failing before the offer and no
configuration error. It **fails** when it refuses the configuration,
goes back from it on its own, fails the health window, or does not get
there within ten minutes. Failures past the **allowance** (none by
default) **halt** the rollout: every collector that took the version goes
back to the version the group ran (none, for a configuration new to the
group), which is the rollback. **Roll back** on the Rollouts tab does the
same at any time. A rollout that ends well deploys the version to the
group: from then on every collector of the group, those left out at the
start included, runs it. One rollout runs per group at a time.

Collectors not checking in when the rollout starts (not seen, silent,
revoked, decommissioned, reading stopped) are left out, with why, and
take the version once it is deployed. A group with no collector checking in
takes the version at once.

**On the collector.** A collector of 1.3 or later tries every new configuration
it is given (from a rollout or not) for 30 seconds: when an input it adds
or changes cannot be made or fails in that time (journalctl missing, a
channel it cannot open, files it matches and cannot open), it goes back
to the configuration it ran before at once, reports
`config_rolled_back` with why, and does not try that configuration again
until the engine sends another. An older collector takes it as it is, and the
rollout's health window catches the failure and sends it back. The
Rollouts tab shows every rollout with each collector's stage and state and
why; the engine moves rollouts on at the collectors' check-ins and when the
page is read, and keeps them in the state store, so a restart or another
engine of a cluster carries them on.

## API

The collectors' own endpoints, under `/api/agent/v1`, take their credential
as `Authorization: Bearer <id>.<secret>` (enrollment takes the key in its
body):

| Endpoint | What |
|---|---|
| `POST /enroll` | the key, the host's facts and the collector's public key; answers the id, the secret, the name and its client certificate |
| `POST /checkin` | facts (with `capabilities` since 1.3), status, the configuration's hash, the public key, its log since the last check-in and the `results` of earlier actions; answers the name, the configuration when it changed with `config_trial_s`, the servers, an upgrade or a rollback when there is one, a new certificate when one is due, the `actions` waiting for it, and `tail_s` while it is watched |
| `GET /builds/{os}/{arch}` | the build an upgrade offered, the program as it is |
| `GET /package/{os}/{arch}` | the one-line install's package, with `Authorization: Bearer lle_...` (an enrollment key, not used up); `uname -s` and `uname -m` names are taken |
| `GET /install.ps1` | the Windows one-line install's script for the key in `Authorization: Bearer lle_...` (not used up): the engine's address and pin and the Windows build's version and SHA-256 in it; 404 when the engine has no Windows build or its own certificate cannot be pinned |
| `POST /events` | gzip NDJSON of events (`t` time, `r` raw, `i` input, `s` source, `st` sourcetype, `x` index, `f` fields), at most 10,000 events, 8 MiB compressed and 32 MiB raw; answers once they are stored |

An error answers `kind`: `revoked` (the collector stops), `busy` (retry
later, with `Retry-After`), `invalid` and `too_large` (the collector splits
the batch, and drops an event refused on its own three times), and
`certificate` (403: the client certificate is missing where required,
expired, or not the collector's; the collector checks in, and stops reading
when the check-in is refused too), and `firewall` (403 with the
`address` the engine saw: the engine's firewall refuses it; the collector
waits its check-in interval, logs it once an hour, and keeps its proxy
setting). Since 1.6 the check-in's facts carry `proxy` (`using`, and
`wanted`, `error` and `retry_at` while the collector falls back), which the
engine keeps with the collector; a collector that reports the `proxy`
capability gets its first group's `settings.proxy`, an older one never
does.

The page's endpoints:

| Endpoint | Capability | What |
|---|---|---|
| `GET /api/agents` | `agents.read` | the collectors with their last status and certificate (left out with `?agents=false`), the groups, the keys (without their hashes, with `state` and `uses_left`), the group upgrades, the configuration rollouts, the configurations, the certificate mode, and whether collectors are set up |
| `GET /api/agent-fleet` | `agents.read` | a page of the fleet: `q`, `status`, `os`, `version`, `group`, `tag`, `proxy` (`fallback`, `proxied`, `direct`) (lists comma-separated), `sort` (name, host, os, version, status, last_seen, events, eps, cpu, memory, enrolled, group), `dir`, `offset`, `limit` (500 at most); answers `agents` (each with `proxy`, and `proxy_fallback` and `proxy_error` while it falls back), `total` (matching), `fleet`, `counts` by status, version, group, os and proxy over the whole fleet, and `took_ms`; `ids=1` adds every matching id |
| `GET /api/agents/{id}` | `agents.read` | a collector's page: its row, facts, last status, inputs with their rates, problems, the configuration it should run with its groups and configurations, what each action would do (`supports`), its pending actions and certificate |
| `GET /api/agents/{id}/history` | `agents.read` | `?offset&limit`; its jobs' entries and its events, newest first |
| `POST /api/agent-actions` | `agents.write` | `{"action", "args", "ids"}` or `{"action", "args", "filter", "except"}` (every collector the filter matches, less some); `"preview": true` answers what each would come to and does nothing; else starts a job (201) |
| `GET /api/agent-actions`, `GET /api/agent-actions/{id}` | `agents.read` | the jobs; one job with its collectors a page at a time (`?offset&limit&state`) |
| `POST /api/agent-actions/{id}/cancel` | `agents.write` | cancel what a job has not done |
| `GET`, `PUT`, `DELETE /api/agent-filters/{name}` (`GET /api/agent-filters`) | `agents.read`, `agents.write` to change | saved filters: `{"params": {"q", "status", ...}}` |
| `GET /api/agent-configs`, `GET /api/agent-configs/{name}` | `agents.read` | the configurations with their latest version and the groups that run them; one with every version, its groups and its rollouts |
| `POST /api/agent-configs/check` | `agents.read` | `{"name", "inputs"}`: every problem by input and field, the inputs as a collector gets them (`rendered`), and notes on collectors that would not take them |
| `PUT /api/agent-configs/{name}` | `agents.write` | `{"description", "inputs", "note", "base"}`: the next version, made from version `base` (0 for a new one); 409 when another version came in between |
| `DELETE /api/agent-configs/{name}` | `agents.write` | delete one no group runs |
| `POST /api/agent-configs/{name}/diff` | `agents.read` | `{"group" or "from", "to" or "inputs"}`: the lines that differ, as a collector gets them |
| `POST /api/agent-groups/{group}/configs/{config}` | `agents.write` | `{"version", "canary" or "canary_percent", "batch_percent", "wait_s", "health_s", "max_failures", "pause", "timeout_s"}`: a staged rollout (201) |
| `DELETE /api/agent-groups/{group}/configs/{config}` | `agents.write` | take a configuration off a group at once |
| `GET /api/agent-config-rollouts`, `POST /api/agent-config-rollouts/{id}/rollback`, `.../continue` | `agents.read`, `agents.write` | the configuration rollouts; roll one back, or continue one paused after its canaries |
| `GET /api/agents/{id}/tail?after=N` | `agents.read` | the live tail's events (from the indexes the caller may search) and log lines after N, `hidden` (the events left out), and `next`; asking keeps the collector watched |
| `POST /api/agents/{id}/certificate/revoke`, `.../allow` | `agents.write` | revoke the collector's client certificate, or allow it a new one |
| `PUT /api/agent-settings` | `agents.write` | `{"client_certs": "on"}` or `"off"` |
| `POST /api/agent-groups/{name}/upgrade` | `agents.write` | `{"batch", "wait_s", "health_s", "require_events", "timeout_s"}`; starts a group upgrade to this engine's build (409 while one runs) |
| `POST /api/agent-rollouts/{id}/stop` | `agents.write` | stop a group upgrade |
| `POST /api/agents/setup` | `agents.write`, `inputs.write` | make the input, import the sourcetype, apply Vector |
| `PATCH /api/agents/{id}` | `agents.write` | `{"name": ...}` renames; `{"upgrade": true}` asks for an upgrade to the build for its platform (409 when there is none), `false` takes it back (the `upgrade` action does the same for many) |
| `DELETE /api/agents/{id}` | `agents.write` | remove a collector (the `forget` action does the same for many) |
| `PUT`, `DELETE /api/agent-groups/{name}` | `agents.write` | create or replace a group, delete one; a save that changes `settings.proxy` answers `proxy_agents`, how many collectors take their settings from the group |
| `POST /api/agent-groups/order` | `agents.write` | `{"names": [...]}`, the groups' order |
| `POST /api/agent-keys` | `agents.write` | `{"name", "tags", "days", "max_uses"}`; answers the key's value and its one-line installs (`install` for Linux and macOS, `install_windows`, and `uninstall_windows`, the line that removes the collector from a Windows host), this once, and the same through a proxy (`install_proxy`, `install_windows_proxy`) with `proxy_placeholder` where the page puts the proxy's URL; a line is empty when the engine cannot make it |
| `POST /api/agent-keys/{name}/revoke`, `DELETE /api/agent-keys/{name}` | `agents.write` | revoke or delete a key |
| `POST /api/agent-downloads` | `agents.write` | `{"os", "arch", "servers", "tags", "days", "max_uses", "key"}`; makes a key and answers the package, its key's name in `X-Logline-Agent-Key` |

Changes are audited (`agents.setup`, `agent.update`, `agent.remove`,
`agent.group.update`, `agent.group.delete`, `agent.group.order`,
`agent.key.create`, `agent.key.revoke`, `agent.key.delete`,
`agent.download`, `agent.enroll`, `agent.cert.issue`, `agent.cert.revoke`,
`agent.cert.allow`, `agent.settings`, `agent.rollout.start`,
`agent.rollout.stop`, `agent.action.<action>` for every job,
`agent.job.cancel`, `agent.config.update`, `agent.config.delete`,
`agent.config.deploy`, `agent.config.unassign`,
`agent.config.rollout.rollback`, `agent.config.rollout.continue`, the
engine's own `agent.config.rollout.done` and
`agent.config.rollout.halted`, `agent.filter.save` and
`agent.filter.delete`), never with a key or a secret. The collectors, groups
and keys are kept in `agents.json`, `agent-groups.json` and
`agent-keys.json` in the engine's state store ([STORE.md](STORE.md)),
with the collector CA in `agent-ca.json`, the engine-wide settings in
`agent-settings.json`, the group upgrades in `agent-rollouts.json`, the
configurations in `agent-configs.json`, their rollouts in
`agent-config-rollouts.json`, the jobs in `agent-jobs/<id>.json`, each
collector's events in `agent-history/<id>.json` and the saved filters in
`agent-filters.json`, so they are in the backups, and in the support
bundle without the hashes (the CA is left out of the bundle). The
documents a check-in reads are read through a cache that reads one
again only when its version moved.

The groups and the configurations are configuration: every change to
them is a commit in the configuration history, as
`agent-groups/<name>.json` with its place in the order and the
configurations it runs, and `agent-configs/<name>.json` with every
version, and `logline config restore` brings one or all of them back
([CONFIG-HISTORY.md](CONFIG-HISTORY.md)). Each collector's record as
operators set it is in the history too, as `agents/<id>.json` (its name,
tags, the group it was moved to, a pinned version, stopped reading, a
revocation, an upgrade asked, the last action asked of it), so every
action on a collector is a commit of its own; it is a record, which a
restore does not bring back, and holds nothing of the collector's facts,
secret or certificate. The keys are not in the history. Setting collectors
up is a commit too, since it adds an input and a sourcetype.

## Tried on Windows and macOS

Round two and the fleet (#278, #310) were built and run on Linux collectors.
#315 ran them on a
real Windows collector on 2026-11-19 and read the macOS paths.

**Windows.** A Windows 11 workstation (build 26200), against the lab's
single host engine built from the branch, whose Windows build was a
second version of the collector (`1.5.0-dev.383.2`, from `mkagents`) so that
an upgrade had somewhere to go. The collector (`1.5.0-dev.383.1`) ran as a
normal user, not elevated and not as a service: from the installed
layout (`<ProgramData>\Logline Agent\bin\logline-agent.exe` and
`agent.json` beside `bin`) under a `ProgramData` of its own, which the
collector takes from the environment, with a PowerShell loop standing in
for the service manager's recovery actions (start it again five seconds
after it exits). So it took itself for an installed collector and offered
restart and rollback. What ran, each to its outcome on the Collectors page:

| Step | What happened |
|---|---|
| Enroll | enrolled with a key, client certificate issued at enrollment; its group required one |
| Restart | the collector exited with 75, came back, the job done |
| Stop reading, start reading | stopped; stayed stopped across a restart; started again and read the line written while it was stopped |
| A configuration with an event log input and a file input | `Application`, `Windows PowerShell` and `Microsoft-Windows-PowerShell/Operational` with rendered messages, and a `*.log` glob; passed its 30-second trial; the events searchable with `agent_id` and `agent_input`, the file's CRLF lines without the CR; a UTF-16 file with a byte-order mark read as text; a log renamed and deleted while the collector held it (the collector opens files with delete sharing), then the new file read |
| A failing configuration | a new version adding the `Security` channel, which this unelevated account may not read: the collector went back to the version before within the trial, said why ("access denied: ... Event Log Readers ..."), and the rollout halted |
| Rotate certificate; revoke and allow | a new key pair and certificate; revoked, the engine refused the collector and it stopped sending; allowed, it took a new certificate at its next check-in and went on |
| Live tail | the events (both inputs, with index, sourcetype and input) and the collector's own log lines, checking in every five seconds while watched |
| Upgrade | downloaded the build, ran the new program as `logline-agent.exe.new` (version and self-test), swapped it in with the old one kept as `logline-agent.exe.old`, exited with 75, and the new build confirmed the upgrade at its first check-in |
| Roll back | back to the kept build, the new one kept as `.failed`, the version recorded as undone for a day |
| Decommission, forget | the collector forgot its identity, key, configuration and positions and idled; the record was forgotten on the engine |

The Windows one-line install (above) ran against the same engine: the
line fetched the script over the pinned connection and stopped at the
elevation check; the script's own download, unpacking and digest check
took the real package, and a wrong pin and another digest were refused.

**Not run on Windows**, because each needs an elevated prompt and would
change the workstation: `logline-agent install` and `uninstall`
(registering, starting and deleting the service, the folder
permissions, adding the virtual account to Event Log Readers), and so
the line's last step and the uninstall line; the collector as the
`LoglineAgent` service under the service manager (its recovery actions
on exit code 75 in place of the loop above, the job object as the
service's); the `Security` channel read through Event Log Readers; and
PowerShell 7. The tests run the line and the script's functions in
Windows PowerShell 5.1 (`internal/agentbuilds/winstall_windows_test.go`).

**macOS, read and not run** (there is no Mac here). The collector builds for
Intel and Apple silicon, and the code was read for what a Mac would
do:

- `install` copies the program to `/Library/Application Support/Logline
  Agent/bin` and writes a launchd daemon
  (`/Library/LaunchDaemons/cloud.logline.agent.plist`, `KeepAlive`,
  `ThrottleInterval` 5, `Nice` 10, low-priority I/O) loaded with
  `launchctl load -w`, the legacy form recent macOS still takes.
  `KeepAlive` starts the collector again after any exit, which is what
  restart, upgrade and rollback rely on.
- Upgrades swap the one program file as on Windows (a running file can
  be renamed on macOS too), and the new build is run first as
  `logline-agent.new`.
- Unverified: whether Gatekeeper lets the program run when the package
  came through a browser (**Download a collector**), which marks the
  folder as quarantined; the curl line and the collector's own upgrades
  leave no such mark. If it refuses, `xattr -dr com.apple.quarantine`
  on the unpacked folder lifts it. Whether an Apple silicon build cross
  compiled on another system runs as it is (Go's linker signs it ad
  hoc). Whether the daemon, running as root, reads files that macOS's
  privacy controls guard (user folders, Mail and the like): that needs
  Full Disk Access for the program. And the curl line's
  `--pinnedpubkey` with the curl macOS carries.
- macOS keeps most of its own logs in the unified log, which the collector
  does not read; it reads files.

## Not yet

- **Proxies, run on real hosts.** The proxy modes, the fallback and the
  installers' flags are tested against a `CONNECT` proxy in the tests,
  and the Windows line and script through one in Windows PowerShell 5.1;
  WinHTTP's answer was read on a Windows host with no proxy set. Not run
  yet: a Linux collector behind a Squid proxy with direct access blocked, a
  Windows collector with `netsh winhttp set proxy` (an elevated change), a
  Mac reading `scutil --proxy`, and a group set to a wrong proxy with its
  collectors falling back on the page.
- **PAC files, WPAD, and NTLM or Kerberos proxy authentication.** A
  system set to a PAC file or auto-detection goes direct, and a proxy
  that wants more than Basic credentials needs the collectors' hosts
  allowed by address (D-PX-2).
- **The Windows line through an `https://` or SOCKS5 proxy.** The
  PowerShell line and `install.ps1 -Proxy` speak to `http://` proxies;
  install by hand with `install.cmd --proxy URL` for the others.

- **Canaries spread across a group.** A share of a group as the first
  stage takes the collectors first in name order; pick the canaries by name
  to spread them across racks or zones.
- **Trying again a configuration a collector went back from.** The collector
  does not try that configuration again until the engine sends another:
  save a fixed version, or roll the rollout back.
- **A restart of a collector run by hand.** Restart and rollback are
  offered only by a collector installed as a service, which a service
  manager starts again; one run from a shell reports neither.
- **Spreading a fleet's restart.** A restart of many collectors reaches each
  at its next check-in, so a fleet restarts over one check-in interval,
  not in batches.

- **A live tail across a cluster.** The engine a collector sends to keeps
  its tail; the page on another engine of the cluster shows nothing for
  it. Open the page on that engine.
- **Rolling back more than the failing collector.** A failed group upgrade
  rolls back the collector that failed and stops; the collectors already
  upgraded keep the new build.
- **The collector CA's key sealed with the master key.** It is a private
  document of the state store, as the collectors' secret hashes are, and so
  it is in the backups (which can be encrypted, [BACKUP.md](BACKUP.md)).
- **Client certificates through tools other than the collector.** The engine
  asks for a certificate only on a connection that offers the collectors'
  TLS protocol, which curl cannot offer, so a request made by hand with
  a collector's secret is refused where a group requires a certificate.
- **Signed builds, run on real hosts.** The signature check, the
  refusal and `--trust-unsigned-builds` are tested in the collector's tests;
  an upgrade of collectors on Linux, Windows and macOS from a release made
  with the release key has not been run yet (it needs the key, which the
  owner makes).
- **Code signing certificates for the Windows and macOS programs.** The
  release key signs what the engine offers; Windows SmartScreen and
  macOS Gatekeeper know neither program (an owner purchase decision).
- **`--run-as-user` on a real Mac**, and with it the dedicated user as
  the default; until then root stays the default.
- **The Windows service and install, run.** The collector ran on Windows
  as a user's process in the installed layout; the elevated steps
  (installing and removing the service, the service under the service
  manager, Event Log Readers) have not been run ("Tried on Windows and
  macOS").
- **A live run on macOS.** The collector is built and its service written for
  launchd, and has not been run on a Mac; "Tried on Windows and macOS"
  says what reading it left open.
- **PowerShell 7 for the Windows line.** It is written for both, and
  has been run in Windows PowerShell 5.1 only.
