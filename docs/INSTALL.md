# Installing on a host

One binary installs everything. On an Ubuntu 22.04 or 24.04 host (amd64 or
arm64) with systemd:

```bash
sudo ./logline install
```

It looks at the host, prints what it will do, asks once, and ends with
the URL and a one-time admin password. `--yes` skips the question, for
an unattended install. Logline is open source and needs no license, so
there is no license step and no agreement to accept
([LICENSING.md](LICENSING.md)); `--accept-license`, which 1.8 needed, is
accepted and ignored:

```bash
sudo ./logline install --yes
```

`--name logs.example.com` adds names to the certificate; `--addr 0.0.0.0:8443`,
`--hec-port` and `--syslog-port` move the listeners; `--profile small|medium|large`
overrides the memory sizing; `--backup-keep 14` changes how many nightly
backups are kept (default 7). Everything it does is logged to
`/var/log/logline/install.log` with the exact commands it ran, under a
header naming the run (`==== logline install <time>`), with a `== phase:
<name>` line as each step begins that says how long the previous one
took, and `== done in <duration>` or `== failed in <phase> after
<duration>: <error>` at the end. `logline backup`, `restore` and
`storage add-disk|rebalance|remove-disk` log their runs to the same file
the same way, so the file is the history of everything that changed the
host. The next engine start writes one `msg=install` event for the run
into `index=_internal` with the command, version, outcome, duration and
phases ([SELF-LOGGING.md](SELF-LOGGING.md), "How errors are reported").

The installer is idempotent. Run it again after a failure, after changing
flags, or after adding RAM: it keeps the CA, the ClickHouse password and the
accounts, rewrites configuration, repairs ownership and permissions, and
restarts what changed. A newer `logline` binary moves the host to its
versions with `sudo ./logline upgrade` ("Upgrading" below), which runs the
same steps after a compatibility check and a backup.

## From a Debian package

The packages and the bare binaries are downloaded from
[logline.cloud](https://logline.cloud/install) by anyone, without an
account ([VERSIONING.md](VERSIONING.md) says what a version number
promises), or built from source (README.md, "Build from source").
Logline is open source under the Apache License 2.0
([LICENSING.md](LICENSING.md)).

```bash
sudo dpkg -i logline_1.9.0_amd64.deb              # or arm64
sudo logline install                              # as above
sudo logline install --yes                        # unattended
```

The package puts the binary at `/usr/bin/logline` with the README and
the license under `/usr/share/doc/logline` (the Apache License 2.0 is
`/usr/share/doc/logline/copyright`), and nothing else: the
services, ClickHouse and Vector come from `logline install`, which copies
the binary to `/usr/local/bin/logline` as it does from a download (the
installed copy is the one on the path and the one the units run). A
newer package's `postinst` says so, with the unattended form
(`sudo logline upgrade --yes`, or `sudo logline install --yes` on a host
not set up yet): on a host that is installed, run
`sudo logline upgrade` afterwards ("Upgrading" below), which moves the
install to the new binary with a backup first; `dpkg -r logline` removes
the package's copy and leaves the install as it is (`logline uninstall`
removes that). The package is built from the release binary with
`go run ./cmd/mkdeb` (README.md, "Build from source"); it needs no dpkg tooling.

## What it does

1. **Preflight**: root, OS, architecture, systemd, RAM (2 GiB minimum, 4 GiB
   practical), free disk under `/var/lib/logline` (5 GiB minimum), the ports
   it needs, clock synchronization, git, an existing install. A failure
   stops before anything changes and says what to fix.
2. **System users** `logline`, `logline-vector`, `logline-clickhouse`, no
   shell, no home.
3. **Binaries**: the engine to `/usr/local/bin/logline`; ClickHouse and
   Vector to `/opt/logline/bin`, downloaded from the projects' GitHub
   releases and verified against SHA-512 and SHA-256 sums pinned in the
   engine. A download that does not match is deleted and the install stops.
   `git` and `openssh-client` are installed with apt when the host lacks
   them, the only packages the installer takes from apt: the engine keeps
   its configuration history in a git repository
   ([CONFIG-HISTORY.md](CONFIG-HISTORY.md)).
4. **TLS**: a local CA (`/etc/logline/tls/ca.crt`, ten years) and a server
   certificate (two years) for the host name, FQDN, `--name` values,
   `localhost` and the host's addresses. The CA key is root-only.
5. **ClickHouse**: `config.xml` (loopback only, data under
   `/var/lib/logline/clickhouse`, memory limits from the profile, query and
   part logs kept 30 days, no crash reports, a `backups` disk at
   `/var/lib/logline/clickhouse-backups` as the only allowed backup
   destination) and `users.xml` with two
   accounts, passwords hashed, loopback only: `logline` for ingest, the
   schema, backups and health, and `logline_search`, which runs searches
   under a read-only profile whose time, memory, scan, result and thread
   limits no query can raise (see [SEARCH-LIMITS.md](SEARCH-LIMITS.md)).
   The system tables and `information_schema` are closed to an account
   without a grant (`access_control_improvements` in `config.xml`).

   | Account | Grants | For |
   |---|---|---|
   | `logline` | everything, with access management | ingest, the schema, backups, health, `KILL QUERY` |
   | `logline_search` | `SELECT` and `dictGet` on `logline.*`; on a cluster node also `REMOTE` | searches: the events, lookups, summaries, baselines, intel and GeoIP; `cluster()` across the shards |

   Every install, upgrade and tune rewrites `users.xml`, so a host
   upgraded from 1.5 loses the search account's `REMOTE` on a single
   host and keeps it on a cluster node; a cluster rewrites it on every
   node whenever its membership changes.
   Both keep `input_format_try_infer_datetimes=0` so JSON fields keep
   their strings.
6. **Engine**: `/etc/logline/engine.env` holds the data directory, the
   ClickHouse DSN and the search account, the listen address, the
   certificate paths, the Vector paths, its API and metrics addresses
   (`LOGLINE_VECTOR_API=127.0.0.1:8686`,
   `LOGLINE_VECTOR_METRICS=127.0.0.1:9598`, loopback only), where the
   engine's state lives (`LOGLINE_STORE=files`, this host's data
   directory; `clickhouse` for more than one engine, see
   [STORE.md](STORE.md)) and the search limits. The unit loads it; every
   `logline` subcommand reads it too, so `logline inputs list` on an
   installed host needs no flags.
7. **No license**: since 1.9.0 the install has no license step and
   records no acceptance. `--license FILE` is not needed: the run logs
   that the file is not copied, and the flag goes away in 2.0. A license
   file and an acceptance record left by 1.8 are kept as they are, for a
   rollback ([LICENSING.md](LICENSING.md), "Upgrading from 1.8 and older").
8. **Ingestion**: three default inputs (HEC on 8088 with a generated token,
   the engine listening and Vector behind it on loopback, syslog udp and
   tcp on 514) and four self-monitoring inputs (the engine,
   helper and Vector journals and the ClickHouse logs into `index=_internal`,
   the audit log into `index=_audit`; see [SELF-LOGGING.md](SELF-LOGGING.md))
   rendered to `/var/lib/logline/engine/vector/` and validated with the
   installed Vector before being written. Vector's own metrics are exposed
   on `127.0.0.1:9598` for `logline bench measure` ([BENCH.md](BENCH.md)).
9. **systemd units** `logline-clickhouse`, `logline-vector`, `logline`,
   unprivileged, with `ProtectSystem=strict`, `NoNewPrivileges`,
   `PrivateTmp`, `PrivateDevices` and the rest of the sandbox; only the
   directories each service writes are writable. Vector and the engine get
   `CAP_NET_BIND_SERVICE` for 514 and 443; Vector also joins
   `systemd-journal` to read the platform's own journal, and so does the
   engine, to quote Vector's journal when a configuration it wrote stops
   Vector ([INGESTION.md](INGESTION.md)). The three also have a system
   call filter and a short list of socket families, the engine and
   Vector refuse memory that is writable and executable, and the engine
   has a soft memory ceiling ("The sandbox" below). A fourth unit,
   `logline-helper`, is the one root process: the service-control helper
   behind the Health page (see [HEALTH.md](HEALTH.md)), sandboxed too. And
   `logline-backup.timer` with `logline-backup.service`: the nightly
   backup ([BACKUP.md](BACKUP.md)).
10. **Start ClickHouse**, wait for it, create the `logline` database and the
    `events` table.
11. **Admin account** `admin` with a generated password that is printed once
    and must be changed at first login (`--admin-password-stdin` with
    `--yes` sets one instead).
12. **Start Vector and the engine**, wait until both answer; enable the
    backup timer.
13. **Doctor**, then the summary.

## Where things are

```
/usr/local/bin/logline                 the engine and CLI
/opt/logline/bin/{clickhouse,vector}   pinned components, versions.json
/etc/logline/engine.env                engine settings (root:logline 0640), rewritten by every install, lines of your own kept; the passwords in it are encrypted
/etc/logline/master.key                the master key (root:logline 0440): every stored secret is encrypted with it
/etc/logline/engine.local.env          the operator's search-limit overrides; written once, never rewritten
/etc/logline/logline.license           only on a host that ran 1.8 or older: its license file, kept for a rollback, otherwise unused (LICENSING.md)
/etc/logline/install.json              what was installed, the choices to keep (root 0600)
/etc/logline/clickhouse/{config,users}.xml
/etc/logline/clickhouse/config.d/cluster.xml   on a cluster node: the ports, the Keeper and the replicas (CLUSTER.md)
/etc/logline/clickhouse/tls/              on a cluster node: ClickHouse's own certificate and a copy of the CA
/etc/logline/cluster.json                 on a cluster node: the membership and this node's name (root:logline 0640)
/etc/logline/cluster.joining              while `cluster join` runs, and after one that stopped: the join is run again
/etc/logline/keeper/keeper.xml            on a witness: the standalone Keeper's configuration, run by logline-keeper.service
/etc/logline/tls/{ca,server}.{crt,key}
/var/lib/logline/engine/               inputs, sourcetypes, users, sessions, tokens, dashboards (the documents; on LOGLINE_STORE=clickhouse they live in ClickHouse's logline_meta and this directory holds a copy taken by each backup, see STORE.md)
/var/lib/logline/engine/history/       each account's search history
/var/lib/logline/engine/audit/         audit.jsonl (logline:logline-vector, Vector tails it)
/var/lib/logline/engine/vector/        generated vector.yaml and secrets.json (logline:logline-vector)
/var/lib/logline/engine/acme/          with ACME: the account, the certificates, current.crt and current.key
/var/lib/logline/engine/config.git/    the configuration history, a bare git repository (CONFIG-HISTORY.md); its deploy key, known_hosts and remote-status.json when a mirror is set
/var/lib/logline/engine/config-git-status.json   the last configuration commit's outcome, for doctor and the Health page
/var/lib/logline/engine/retention.json           how long each index keeps its events (RETENTION.md); retention-state.json says what the engine applied
/var/lib/logline/engine/searches.json            saved searches, schedules and alerts (ALERTS.md); saved-state.json holds their last runs, mail.json the SMTP settings
/var/lib/logline/engine/agents.json             the collection agents, with agent-groups.json and agent-keys.json (AGENT.md)
/var/lib/logline/engine/lookups/                 the lookup tables as CSV files, listed in lookups.json beside the directory (LOOKUPS.md); each is mirrored into a ClickHouse table lookup_<name>
/var/lib/logline/vector/               Vector disk buffers and file positions
/var/lib/logline/clickhouse/           ClickHouse data
/var/lib/logline/keeper/               on a cluster node or a witness: Keeper's log and snapshots
/var/lib/logline/backups/              backup archives (root 0700; they hold secrets, see BACKUP.md)
/var/lib/logline/clickhouse-backups/   ClickHouse's backups disk (logline-clickhouse 0700)
/var/lib/logline/backup-status.json    the last backup's outcome, for doctor and the Health page
/var/lib/logline/backup-index.json     the backups on the host and the target's state, for the Health page's Backups panel
/var/lib/logline/backup-check.json     the last check of the backup target inside the nightly backup's sandbox
/var/lib/logline/backup-verify.json    the last verification of each backup, on the host and at the target
/run/logline/helper.sock               the helper's socket (root:logline 0660; it answers the engine's user and root alone)
/var/log/logline/install.log           every install run
/var/log/logline/helper.log            the destructive steps the helper started for the Settings pages (root:logline 0640, HEALTH.md)
/var/log/logline/clickhouse/           ClickHouse logs (rotated at 100 MB x 5; group logline-vector, tailed)
/var/cache/logline/                    downloaded release tarballs
```

Everything under `/var/lib/logline` is the data root; mounting a bigger
volume there before installing is the simplest way to size storage.
Engine, helper and Vector logs go to the journal as JSON lines:
`logline service logs` or `journalctl -u logline -u logline-vector -u logline-helper`.
All of them, and the ClickHouse logs, are also searchable as
`index=_internal` ([SELF-LOGGING.md](SELF-LOGGING.md)).

### The sandbox

Every unit runs in a systemd sandbox; since 1.6.0 it is narrower
(#414). `systemd-analyze security <unit>` scores the exposure from 0
(least) to 10:

| Unit | Before | Since 1.6.0 | Added |
|---|---|---|---|
| `logline` (the engine) | 3.7 | 1.9 | system call filter, socket families, no writable and executable memory, `MemoryHigh=30%` |
| `logline-vector` | 3.7 | 1.9 | system call filter, socket families, no writable and executable memory |
| `logline-clickhouse` | 3.7 | 1.9 | system call filter, socket families |
| `logline-helper` (root) | 7.9 | 2.9 | read-only `/usr`, `/boot` and `/etc` but for `/etc/logline` and the units' directory, a capability bounding set, no devices, the kernel's logs, clock, hostname and namespaces out of reach, system call filter, socket families, no writable and executable memory |

What each line stops, and why nothing Logline does needs it:

- `SystemCallFilter=@system-service` with `SystemCallErrorNumber=EPERM`:
  systemd's set of calls for an ordinary service; module loading,
  mounts, reboot, the clock, raw I/O, tracing and the like fail with
  `EPERM`. The calls the engine, Vector, ClickHouse and the helper make
  were counted under `strace -f` on an installed host through a
  workload (HEC and syslog ingest, searches, merges, a backup and its
  restore, the helper's actions, doctor): every one is in the set. A
  call outside it fails rather than killing the service, so a code path
  not measured degrades instead of stopping ingest. The programs the
  engine runs (git, ssh, `journalctl`, `vector validate`) inherit it.
- `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK`: sockets
  of other families (packet capture, Bluetooth and so on) cannot be
  opened. The inputs, HEC, syslog on 514, the UI on 443, ClickHouse's
  ports, Keeper and the journal all use these four.
- `MemoryDenyWriteExecute=true` (the engine, Vector, the helper): no
  memory that is writable and executable at once, so injected code
  cannot be run from a buffer. None of them, nor what they run,
  generates code; ClickHouse does (it compiles expressions) and does not
  get it.
- `MemoryHigh=30%` (the engine): above 30% of the host's RAM the kernel
  reclaims the engine's memory and slows it, long before the OOM killer
  has to choose; ClickHouse is sized to about half the host and the
  engine normally uses a few hundred megabytes. It is no hard limit, and
  ClickHouse, Vector and the helper have none.
- The helper's `ProtectSystem=full` with `ReadWritePaths=/etc/logline
  -/etc/systemd/system`, `ProtectHome=true`, `PrivateTmp` and
  `CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH
  CAP_FOWNER CAP_FSETID CAP_KILL CAP_SETUID CAP_SETGID
  CAP_NET_BIND_SERVICE`: what its own actions write (the
  limits, cluster and outbound files, the Keeper drop-in) and the file
  capabilities they use. The steps it starts for the pages (a backup, a
  restore, an upgrade, a tune) run in transient units of their own
  through `systemd-run`, outside this sandbox, as `sudo logline ...`
  would.
- The nightly backup (`logline-backup.service`) may write under
  `/var/lib/logline` alone; a `path` backup target gets a drop-in,
  `logline-backup.service.d/target.conf`, that opens its directory
  (before 1.6.0 it did not, and the nightly copy to such a target failed
  with a read-only file system; an upgrade writes it). The drop-in
  quotes a directory with a space, orders the run after the share's
  mount, and opens home directories read-only for a target under one;
  `logline backup target test` checks the target inside this same
  sandbox, and doctor and the Health page report it as `backup target
  access` ([BACKUP.md](BACKUP.md), "The nightly backup's sandbox"). The
  run logs to the journal (`journalctl -u logline-backup.service`), not
  to `install.log`, which its sandbox keeps read-only.

Every line can be undone for one host with a drop-in, which `logline
install` and upgrades leave alone:

```bash
sudo systemctl edit logline-clickhouse    # under [Service], for example:
#   SystemCallFilter=
#   RestrictAddressFamilies=
sudo systemctl edit logline               # MemoryHigh=infinity, or MemoryDenyWriteExecute=false
sudo systemctl restart logline-clickhouse logline
```

## Sizing

The profile is chosen from RAM and can be forced with `--profile`.

| Profile | Host RAM | ClickHouse limit | Query limit | Vector buffer | Events per search |
|---|---|---|---|---|---|
| small | under 6 GiB | 55% of RAM | 60% of that | 512 MiB | 5 000 |
| medium | 6 to 24 GiB | 50% | 60% | 2 GiB | 10 000 |
| large | 24 GiB and up | 50% | 60% | 4 GiB | 20 000 |

Mark and uncompressed caches are an eighth and a sixteenth of the
ClickHouse limit. The rest of the host is left to the OS page cache, Vector
and the engine. ClickHouse's merge pool is one thread per core, never
under its default of 16 (its start-up check refuses a smaller pool) and
at most 32. After changing RAM, `sudo logline tune` resizes the profile
and the limits and restarts the services, and nothing else; `doctor`
warns until it has run. A profile forced with `--profile` is kept by
later tunes and upgrades until `--profile auto`
([SEARCH-LIMITS.md](SEARCH-LIMITS.md), "Changing the limits").

### Events per hour a host takes

Measured with `logline bench` ([BENCH.md](BENCH.md)): the rate held for
the whole run with bursts at twice it, lag p95 under a few seconds, no
rejected inserts, no Vector discards, parts bounded, no restarts and
flat memory; `bench check` judges each run by that list. Rows are added
as hosts are measured; nothing here is an estimate. The disk column is
the events table's growth over the run scaled to a day at the rate
(the generator's events compressed 6.9x in the measured runs; real logs vary).

| Host (CPUs, RAM, disk) | Profile | Sustained rate | Lag p95 | CPU (ClickHouse, Vector) | Memory (ClickHouse, Vector) | Disk a day | Run | Measured |
|---|---|---|---|---|---|---|---|---|
| systemd container under Docker Desktop on a 16-core, 32 GiB workstation (29 GiB visible), overlay disk on NVMe | large | 2,800 a second asked with 30s bursts at 5,600 every 5m, 3,120 to 3,129 indexed (11.3 million an hour) | 965 ms (p50 up to 432 ms, max 9.18 s) | 5 to 491% of a core; 1 to 72% of a core (of 16 cores) | 842.3 MiB to 1.1 GiB; 199.9 MiB | about 13.9 GiB (55 bytes an event, compressed 6.9x) | 25m0s, 3,779,032 events, a backup of 20s halfway | 2026-11-10 |
| systemd container under Docker Desktop on a 16-core, 32 GiB workstation (29 GiB visible), overlay disk on NVMe | large | 11,200 a second asked with 30s bursts at 22,400 every 5m, 12,345 to 12,395 indexed (44.6 million an hour) | 973 ms (p50 up to 407 ms, max 8.73 s) | 12 to 184% of a core; 1 to 135% of a core (of 16 cores) | 914.4 MiB to 1.4 GiB; 253.0 MiB | about 54.2 GiB (54 bytes an event, compressed 6.9x) | 25m0s, 14,876,980 events, a backup of 5s halfway | 2026-11-10 |
| systemd container under Docker Desktop on a 16-core, 32 GiB workstation (29 GiB visible), overlay disk on NVMe | large | 28,000 a second asked with 30s bursts at 56,000 every 5m, 30,761 to 30,828 indexed (111.0 million an hour) | 951 ms (p50 up to 433 ms, max 8.24 s) | 10 to 379% of a core; 1 to 324% of a core (of 16 cores) | 956.1 MiB to 2.1 GiB; 351.9 MiB | about 133.8 GiB (54 bytes an event, compressed 6.9x) | 25m0s, 36,990,190 events, a backup of 7s halfway | 2026-11-10 |

These rows are twenty-minute steps on a container that shares a
workstation's sixteen cores and NVMe with everything else on it, not a
bare host and not a day. They say the pipeline holds 28,000 a second
(100.8 million an hour) on that much hardware with the lag at the sink's
one-second floor and ClickHouse and Vector together under eight of the
cores, and that at 56,000 a second lag p95 went to 6.34 s and the
slowest search over five seconds, so a host of this size is sized at or
below the third row ([BENCH.md](BENCH.md), "The ceiling run", has the
run and the steps that gave). The 24-hour run on a bare host, one host
size at a time, is the row still wanted.

## Growing the disk

When the disk fills, add another instead of rebuilding the host. `doctor`
and the Health page forecast when it fills: they take the bytes a day of
events used over the last three complete days (the events table is
partitioned by day) and the space ClickHouse may still use. They warn
under 30 days and fail under 7. The space on ClickHouse's own disk is
the data directory's filesystem, which logs, Vector's disk buffer and
backups draw on too, so the forecast says how much of the free space is
that shared part; a disk added with `add-disk` is the events table's
alone.

**From the UI.** Settings, **Storage and backups** (`settings.write`)
shows what is set up: the data disk, every disk of the events table
with its space and parts, the cold tier below, the room left at the
day's rate, what each filesystem holds, and the storage checks. The
disks and tiers are added as root, so the page gives each change as the
command to run on the host, with a copy button; it changes nothing
itself.

```bash
# mount the new volume first (an fstab entry), e.g. at /mnt/data2
sudo logline storage add-disk /mnt/data2     # adds it, restarts ClickHouse once, moves old parts over
logline storage list                         # the disks, what each holds, the forecast
sudo logline storage rebalance               # even the disks out again (also --max-gib, --spread)
sudo logline storage remove-disk data2       # move its parts off and retire it
sudo logline storage use-policy              # only if add-disk failed at its last step (doctor says)
```

- **What add-disk does.** It makes `<path>/clickhouse` for ClickHouse and
  writes three files:
  - `/etc/logline/clickhouse/config.d/storage.xml`: the disk, and a
    storage policy `logline` with one JBOD volume (named `default`)
    holding ClickHouse's data disk and every added one;
  - a systemd drop-in letting ClickHouse write there;
  - `/etc/logline/storage.json`.

  Then it restarts ClickHouse once, which is needed for the drop-in to
  take effect. Searches pause for that time; Vector holds events in its
  disk buffer. If ClickHouse does not come back with the new disk, the
  three files go back to what they were, ClickHouse is restarted on them,
  and the command fails saying so (the `clickhouse` directory stays,
  empty). On the first added disk, the events table moves to the
  `logline` policy; if that last step fails, the disk is configured but
  takes no parts until `sudo logline storage use-policy` retries it, and
  `doctor` and `storage list` say so meanwhile. New parts go to the disk
  with the most free space, and existing parts are moved oldest first
  until the disks are within 10% of each other. Ctrl-C stops the moves;
  `rebalance` resumes them.
- **The path must be a mounted volume.** A directory on the same
  filesystem as ClickHouse's data adds no space and is refused
  (`--force` adds it anyway, for testing). So is a path that is, under
  another name (a symlink, a bind mount), or that contains or lies
  inside, ClickHouse's data directory or a disk already added: the same
  directory registered twice would hold one set of parts under two
  names.
- **When a move fails.** A part that merged away between being listed
  and being moved is skipped. A part ClickHouse refuses to move for any
  other reason (the target filled, the part is locked by a merge) stays
  where it is; the run moves the rest, then ends with an error counting
  the parts left and the first reason, and exits non-zero. Fix the cause
  and run `rebalance` or `remove-disk` again.
- **Removing a disk.** ClickHouse never lets a disk leave a table's
  storage policy once it is in. So `remove-disk` retires it instead: the
  disk is marked to take nothing new (a reload, no restart), its parts
  are moved to the other disks, and its entry stays in the configuration.
  `remove-disk` reports the disk empty only when nothing is left on it:
  no active part, no outdated part (ClickHouse keeps the old copy of a
  moved or merged part for a few minutes before deleting it) and no move
  on its way there. Until then it says what remains and exits with an
  error; run it again a few minutes later. Once it reports the disk
  empty, the volume may be unmounted.
  ClickHouse still needs the directory `<path>/clickhouse` to exist when
  it starts, retired or not, and inside its sandbox it cannot create one,
  so after unmounting put an empty directory in its place on the root
  filesystem:

  ```bash
  sudo umount /mnt/data2
  sudo mkdir -p /mnt/data2/clickhouse && sudo chown logline-clickhouse:logline-clickhouse /mnt/data2/clickhouse
  ```

  `doctor` warns while it is missing. A retired disk takes nothing even
  with a directory there.
- **Never unmount a disk that is not retired.** Its parts become
  unreachable. ClickHouse then does not start, since the directory is
  gone and it cannot create one; and if a directory exists at that path
  on the root filesystem (the volume failed to mount at boot, say),
  ClickHouse starts and writes new parts there instead. `doctor` fails on
  a missing directory and on a disk whose path is not a mounted volume.
  To recover from the second case: stop `logline-clickhouse`, move the
  directory on the root filesystem aside, mount the volume, start
  ClickHouse. Parts written meanwhile sit under `store/` in the copy set
  aside; to bring one back, copy its directory to the same place under
  the mounted volume's `detached` directory and run
  `ALTER TABLE logline.events ATTACH PART '<name>'`.
- Re-running the installer leaves the added disks alone; it rewrites
  `config.xml`, not `config.d`. `uninstall --purge` removes the added
  disks' `clickhouse` directories but not the volumes.

### Moving everything to a bigger volume

To move the whole data root instead (one big new volume rather than
several), with the services stopped:

```bash
sudo systemctl stop logline logline-vector logline-clickhouse
sudo rsync -aHAX --info=progress2 /var/lib/logline/ /mnt/bigger/logline/
sudo rsync -aHAX --checksum /var/lib/logline/ /mnt/bigger/logline/   # verify: nothing should be sent
sudo mv /var/lib/logline /var/lib/logline.old
sudo mkdir /var/lib/logline && sudo mount --bind /mnt/bigger/logline /var/lib/logline   # and an fstab line for it
sudo systemctl start logline-clickhouse logline-vector logline
sudo logline doctor
# once doctor passes and searches look right:
sudo rm -rf /var/lib/logline.old
```

Mounting the new volume at `/var/lib/logline` itself (instead of the bind
mount) works too; every path stays the same either way, so nothing is
reconfigured. Keep the old copy until `doctor` passes. Disks added with
`storage add-disk` are outside the data root and stay where they are.

## A cold tier

Older events can live somewhere cheaper than the host's own disks: an
S3-compatible bucket, or a mounted volume (a share, a big slow disk). A
host has one cold tier at a time. Events stay on the host's disks for
the **hot window**, a number of days set beside retention
([RETENTION.md](RETENTION.md)), and ClickHouse moves them to the tier
after that. A search reads both places as one table; nothing changes in
a query, and retention deletes expired events from the tier as from the
host. On a cluster the tier is per node: each replica moves its own
parts, so give each node its own prefix in a shared bucket
([BACKUP.md](BACKUP.md), "On a cluster").

```bash
# a bucket; the secret key from a root-only file or LOGLINE_S3_SECRET_KEY, never the command line
sudo logline storage add-tier s3 --bucket logs --prefix host-a/cold --endpoint https://s3.example.net --access-key K --secret-key-file /root/s3-secret
# or a mounted volume (an fstab entry first)
sudo logline storage add-tier path /mnt/cold
logline storage list                              # the tier, what it holds, how the hot window fits the host's disks
sudo logline retention set default --hot 14       # the hot window: 14 days on the host's disks, then the tier
sudo logline retention set audit --hot 0          # one index that never leaves the host's disks
sudo logline storage remove-tier cold             # move its parts back and retire it
```

- **What add-tier does.** For a bucket (`s3`): it checks the bucket by
  writing and removing a probe object (`--no-test` skips that), then
  adds to `/etc/logline/clickhouse/config.d/storage.xml` an s3 disk and,
  in front of it, ClickHouse's filesystem cache
  (`/var/lib/logline/clickhouse/cache/<tier>`, `--cache-gib`; left out,
  a tenth of the data filesystem, between 1 and 64 GiB), and a volume
  named after the tier (`cold`, then `cold2` and so on) after the
  `default` volume of the `logline` storage policy. ClickHouse takes it
  on a reload of its configuration, with no restart. The access key and
  the secret go in that file in the clear, since ClickHouse signs with
  them; the file is readable by ClickHouse's account alone, and in
  `/etc/logline/storage.json` the secret is sealed with the master key.
  For a mounted volume (`path`): as `add-disk`, the directory
  `<path>/clickhouse` is made, the path is checked (a mounted volume, not
  under ClickHouse's data, not a disk or tier already added; `--force`
  for a path on the same filesystem), a systemd drop-in lets ClickHouse
  write there, and ClickHouse is restarted once; if it does not come
  back with the tier, the files go back and ClickHouse restarts on them.
  Either way the events table moves to the `logline` policy if it is
  not on it yet. Then, when no hot window is set, one is set from the
  disks' size and the daily rate (six tenths of what the host's disks
  have for events, at most the default retention, seven days before a
  full day has been measured) and the policy is applied; `retention set
  default --hot DAYS` changes it at any time.
- **Through a proxy.** A bucket is ClickHouse's own outbound call: with
  an outbound proxy, a trusted CA bundle, or on a cluster node, add-tier
  also writes `config.d/egress.xml` and `egress-ca.pem` and restarts
  ClickHouse once, since it reads its CA file at start
  ([OUTBOUND.md](OUTBOUND.md), "The cold tier").
- **What moves, and when.** The hot window becomes part of the events
  table's TTL: `... TO VOLUME '<tier>'` beside the `DELETE` clauses
  retention adds. ClickHouse moves a part once every row in it is past
  its window, in the background, within minutes of that. The table is
  partitioned by day, so a day's events of every index share a part: a
  day moves when the longest hot window among the indexes in it has
  passed, and an index set to never move (`--hot 0`) keeps every day it
  has events in on the host's disks. Per-index windows are therefore
  coarse: use them to pin an index to the host, or to let a chatty one
  go early where it has days to itself, and size the host's disks by the
  longest window. A late event older than the window lands on the host's
  disks and moves at the next TTL pass; nothing is written into the
  bucket on insert. `logline retention list` says what the table carries.
- **Searches.** A search over the hot window alone never touches the
  tier. One that reaches further reads the parts there, through the
  cache for a bucket, so the first read of a day is at the bucket's
  speed and the next ones at the disk's. If the bucket does not answer,
  ClickHouse still starts (both disks skip its access check at start;
  verified: six seconds with the bucket down) and the host's parts and
  what is in the cache answer as before; a search that needs a part not
  in the cache waits for the bucket until the search's own time limit,
  and moves to the tier fail and are retried. `doctor` fails the
  `cold tier` check with the error the probe got. A `path` tier whose
  volume is not mounted is the same hazard as an unmounted disk, above:
  ClickHouse does not start without the directory and `doctor` checks
  the mount.
- **The forecast.** With a tier, `doctor`, `storage list` and the Health
  page no longer count the days until the host's disks fill; they size
  the hot window against them: what the window holds at the daily rate,
  against the space the host's disks have for events, failing when it
  does not fit and warning past 80%. A `path` tier gets its own
  days-until-full line; a bucket has no bound. While no hot window is set
  the tier takes nothing, and the forecast says so.
- **Backups** cover the table wherever its parts are: `BACKUP TABLE`
  reads the parts on the tier back through the host (verified: a restore
  of a table with most of its parts in a bucket has every row). A
  restored table's parts land on the host's disks and move out again
  with the next TTL pass ([BACKUP.md](BACKUP.md)).
- **Removing a tier.** ClickHouse never lets a volume leave a table's
  policy, so `remove-tier` retires it: the move clause comes off the
  table first (or the next TTL pass would send the parts out again), the
  tier is marked to take nothing new (a reload), and its parts are moved
  back to the host's disks oldest first. It reports the tier empty only
  when no active part, no outdated part and no move remains; until then
  it says what is left and exits with an error, and running it again
  resumes. A retired `path` tier's volume may then be unmounted, leaving
  an empty `<path>/clickhouse` in its place as for a retired disk; a
  bucket's objects are ClickHouse's to remove as parts leave, and the
  prefix can be deleted once the tier is empty. The next tier gets the
  next name. `doctor` warns while a retired tier still holds parts.
- Re-running the installer leaves the tier alone (it rewrites
  `config.xml`, not `config.d`); `uninstall --purge` removes a `path`
  tier's `clickhouse` directory and leaves a bucket as it is.
- Not yet: more than one tier (hot, warm, cold); a second host sharing
  the bucket; a tier added from the Settings pages (the bucket's secret
  stays off the pages).

## A second host

One host is the default and most installs stay there. When the host
must survive its own loss, or more people search than one host serves,
a second host takes a replica of everything and a third, small one
votes ([CLUSTER.md](CLUSTER.md) has the whole of it):

```bash
# on the installed host, which becomes node one; its private address
sudo logline cluster init --addr 10.0.0.11
# a bundle for the second host, named by that host's address; carry the file over
sudo logline cluster bundle --for 10.0.0.12 --out node-b.bundle
# on the second host, a fresh Ubuntu with the package installed and nothing else
sudo logline cluster join --bundle node-b.bundle --name node-b      # --yes for an unattended join
# a third host, a Keeper alone, so one of the three may be down
sudo logline cluster bundle --for 10.0.0.13 --out witness.bundle     # on a data node
sudo logline cluster join --bundle witness.bundle --witness           # on the third host
logline cluster status                                                # on any node
```

Afterwards both data nodes serve the UI with the same accounts, inputs
and dashboards, each takes events and searches its own replica (the
other's when its own is behind or down), the leader among the engines
runs the scheduled searches, retention and the nightly backup, and the
Cluster page beside Health shows the whole. A backup taken on a node
restores on a node, or onto a single host.

## Day two

```bash
logline doctor                       # every check, exit 1 on a failure; --json for scripts
sudo logline backup                  # a backup now; the timer takes one nightly (BACKUP.md)
sudo logline backup target set --path /mnt/backups/log-01   # copies off the host; doctor warns until one is set (or `target none`)
sudo logline backup passphrase generate   # encrypt the copies; a lost passphrase is a lost backup (docs/BACKUP.md)
sudo logline service status          # the four units
sudo logline service restart vector  # engine | vector | clickhouse | helper
sudo logline service logs engine
sudo logline support-bundle          # a redacted tar.gz for a bug report (SELF-LOGGING.md)
sudo -u logline logline inputs add --type tcp --id app --port 5515 --index app --sourcetype json
sudo -u logline logline vector apply # re-render and validate; Vector reloads on its own
sudo logline users list              # accounts; the running engine picks up changes at once
sudo logline tune                    # resize the limits from the RAM and the overrides, then restart
```

A command that fails prints one `error: ...` line and exits 1 (2 for a
mistake on the command line); `logline --verbose <command>` (or `-v`)
shows the steps, which for `doctor` and `storage` is every command they
run and file they write.

Commands that write under `/var/lib/logline/engine` are best run as the
`logline` user. Run as root they still work: files written by root take the
directory's owner, so the engine can read them afterwards. Either way
they read the master key (below), which other users cannot.

### Settings of your own

The engine's settings are in `/etc/logline/engine.env`; change one and
`systemctl restart logline`. Every install, upgrade, tune and restore
writes the file again, and it holds two kinds of line:

- **The installer's**: every variable it writes there (the paths, the
  ClickHouse accounts, `LOGLINE_ADDR`, the search limits, Vector's
  buffer, `LOGLINE_STORE`, the ACME names when ACME is on). A rewrite
  writes them as the installer's choices say, so a hand edit of one is
  replaced. Each has its own way to change it: the address with `sudo
  logline install --addr`, the search limits in
  `/etc/logline/engine.local.env` (or on the Search limits page)
  followed by `sudo logline tune`, which applies them to the engine and
  to ClickHouse's search profile alike ([SEARCH-LIMITS.md](SEARCH-LIMITS.md)),
  and `LOGLINE_STORE` with `sudo logline store migrate files|clickhouse`
  (engine stopped), which moves the documents with it
  ([STORE.md](STORE.md)).
- **Yours**: any other variable, such as `LOGLINE_UPDATE_CHECK=off`,
  `LOGLINE_RELEASE_SERVER`, `LOGLINE_ACME_DIRECTORY` or
  `LOGLINE_FIREWALL=off` (the firewall's break-glass for a node whose
  state store cannot be written: its rules are counted there and
  nothing is refused; [FIREWALL.md](FIREWALL.md)). *Since 1.4.0* a
  rewrite keeps these lines, set or commented out, with the comment
  lines right above each, under a line that says so at the end of the
  file, and says which it kept. Before 1.4.0 they were lost.

`logline doctor` has an `engine.env` check: it lists the settings of
your own the next rewrite keeps, and warns when an installer's line
says something the next install, upgrade or tune would replace, naming
the line and the value it will have
([decisions/ENGINE-ENV.md](decisions/ENGINE-ENV.md)).

## Upgrading

### From the UI

*Since 1.4.0* ([decisions/UPGRADE-UI.md](decisions/UPGRADE-UI.md)).
**Settings, Upgrade** (an administrator, `upgrades.run`) shows what
the host runs, the newest release on logline.cloud with what is in it,
the releases staged on the host, the last upgrade, a rollback when there
is one to make, and the history of every upgrade and rollback since
1.4.0. The steps are the CLI's below, run as root by the helper as jobs
(SETTINGS.md, "Steps through the helper"):

1. **Get the release.** *Fetch from logline.cloud* downloads the newest
   release, or the one named; logline.cloud gives release files to anyone,
   and the request names neither the host nor a license. Or *upload* the file logline.cloud lists for
   the host, `logline-linux-amd64` or `-arm64`, or a `.tar.gz` holding it;
   a host that does not reach logline.cloud uploads the release's manifest
   too, the file `https://logline.cloud/api/releases/<version>` serves.
   Either way the helper **stages** it in `/var/lib/logline/upgrades/<version>/`,
   root's alone, only when the binary's SHA-256 is the one the release's
   manifest gives and the manifest's signature verifies: with the
   offline release key, or for releases up to 1.6.0 with the issuer
   key ([VERSIONING.md](VERSIONING.md), "The release key").
   Nothing it cannot verify is staged, nor a manifest past its
   `not_after`, a release whose `min_version` is newer than the host
   (the message names the release to take first), or an older release:
   a downgrade runs only from a shell (`sudo logline upgrade --staged X
   --force`), never from the page.
2. **Check.** *Upgrade to X...* beside a staged release runs the check,
   `sudo logline upgrade --staged X --check`: the staged release is
   verified again and the new binary says what moves and what it
   refuses, shown as a checklist, the refused and warned checks first
   with what to do, under what moves (engine, ClickHouse, Vector).
   Nothing changes.
3. **Confirm and run.** When the check passed, the confirm says what the
   upgrade restarts, how long searches and the page are away and what
   happens to events sent meanwhile, per input kind ("The outage" below,
   and [logline.cloud/upgrade](https://logline.cloud/upgrade)); type the
   version. The upgrade runs as a
   job: verify, the compatibility check, the pre-upgrade backup, keeping
   the running binary, the install's steps with their restarts, doctor;
   each step is marked as it passes. The page loses the engine for a few
   seconds while it restarts and picks the job up again; a reload, or
   another tab, finds it too. Then the page waits until the engine
   answers with the new version, and offers a reload for the new
   version's page. A run that fails says whether the host changed, offers
   the rollback when there is one and names the pre-upgrade backup.
4. **Roll back.** *Roll back to X...* runs the rollback's check, then the
   rollback after the version it goes back to is typed, the same way. A
   release before 1.4.0 has no Upgrade page: after a rollback to one, the
   page that loads is the older one.

On a cluster node the page fetches or uploads and stages a release, and
the upgrade itself runs from the Cluster page, node by node in the
cluster's order ([CLUSTER.md](CLUSTER.md), "Upgrading a cluster").

A check that refuses is drawn as the table a passed one is, the refused
and warned checks first with what to do, under a headline that says it
is refused; what the command printed is behind the disclosure below it.

### A release server or a proxy for the jobs

*Since 1.6.0* the proxy is one setting, **Settings, Outbound and proxy**
(`logline egress`, [OUTBOUND.md](OUTBOUND.md)): its manual and off
modes reach the engine, every job and every command, the backup
included, with no variable to set. Its default, the environment mode,
keeps what follows working as before.

Each step from the page runs as a job in a transient unit of its own,
`logline-op-<id>`, which inherits neither the engine's environment nor
the helper's. The steps that reach a release server (fetch, stage, the
check, the upgrade and the rollback, which may download ClickHouse and
Vector, and the witness's relay) are given these variables, *since
1.4.0*: `LOGLINE_RELEASE_SERVER` (a test release server in place of
logline.cloud), `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` (and their
lower-case forms). Each is taken from the helper's environment when it
has it, else from the engine's. A drop-in on either unit lasts (the
installer rewrites the units on every upgrade and tune, but not their
drop-ins), and so does a line of your own in `engine.env` ("Settings
of your own" above):

```bash
sudo systemctl edit logline-helper     # under [Service]:
                                       #   Environment=HTTPS_PROXY=http://proxy.example.internal:3128
                                       #   Environment=LOGLINE_RELEASE_SERVER=https://releases.example.internal/api/releases
sudo systemctl restart logline-helper  # a running job goes on in its own unit
```

The Upgrade page's newest release and the update check are asked by
the engine itself, so a test release server goes on the engine too
(`sudo systemctl edit logline`, the same lines), where the jobs then
find it without the helper's. Nothing else is passed through, and nothing to the other steps (a backup
to a bucket goes as it always did). The values are kept in the job's
directory, root's, until the job ends, and never shown on the page: a
proxy's address may carry a password. A release server elsewhere gains
nothing: the manifest is trusted for its signature with the keys the
binary holds and a file for its sum, never for where they came from.
Jobs started by a helper before 1.4.0 do not get them; for those, and for
a witness's own run, `sudo systemctl set-environment NAME=value` sets
them for every unit systemd starts until the next boot.

### The update check

*Since 1.4.0* ([decisions/UPGRADE-NOTICES.md](decisions/UPGRADE-NOTICES.md)).
The engine asks logline.cloud for the newest release when it starts and
every 12 hours (on a cluster the leader alone), and keeps the answer only
when its signature verifies. An administrator who may upgrade
(`upgrades.run`) then sees "Logline 1.5.1 is available" in a banner
under the top bar, with a link to the Upgrade page, until they dismiss
that version; a newer one shows again. A host that does not reach
logline.cloud stays quiet: the Upgrade page says the check failed, the
engine logs it once, and asks again an hour later, then less often.

The check is off when the Upgrade page's switch says so (one switch for a
whole cluster), when `/etc/logline/engine.env` has
`LOGLINE_UPDATE_CHECK=off` (for a host that must never call out; the page
cannot turn it on), and by default on a host that ran under an offline
license before 1.9.0 (its `/etc/logline/logline.license` says
`lease_days` 0), which was set up not to reach logline.cloud; the switch
turns it on there.
With it off, opening the Upgrade page does not ask either; Ask
logline.cloud again does.

### What every user sees

When an upgrade or a rollback starts from the Upgrade page or the Cluster
page, every signed-in user on every engine of the cluster sees a banner:
what runs, to which version, who started it, and that the service is
briefly unavailable (or, for another node, that this engine stays up).
While the engine restarts the page says it is restarting for the upgrade
and reconnects by itself; sessions stay signed in. When the engine
answers as the new version the page offers a reload. The banner says how
the run ended (done, or failed with what to do) for two minutes, and
goes by itself when nobody hears from the job for five minutes. An
upgrade run from a shell writes no notice: the pages say the engine is
not answering, then offer the reload.

### The outage

`upgrade` and `upgrade --rollback` restart ClickHouse, then the helper,
Vector and the engine, near their end; the pre-upgrade backup runs first,
while everything is up. Measured on a small test host with a probe every
100 ms (the decisions note has the runs): an upgrade took 15 to 17
seconds in all, ClickHouse was down about 10 of them, Vector 1 to 2 and
the engine under 1; a rollback took 4 seconds. A host with many events
takes longer: the backup copies them, and ClickHouse takes longer to stop
and to open its tables. The upgrade waits up to 90 seconds for
ClickHouse and 30 for the rest. Meanwhile:

| | |
|---|---|
| Searches, dashboards, scheduled searches | fail while ClickHouse restarts (the pages still load); run them again. A schedule due while the engine itself restarts runs once when it is back |
| HEC (8088) | answered 503 or refused while Vector and the engine restart; every event it accepted was stored; senders that retry lose nothing |
| Collection agents | send again from where the engine last acknowledged: nothing lost |
| Syslog and TCP over TCP | refused while Vector restarts; senders that reconnect and queue lose nothing |
| Syslog and UDP over UDP | datagrams sent while Vector restarts, 1 to 2 seconds of them, are lost |
| HTTP inputs | refused while Vector restarts; senders that retry lose nothing |
| Files, the journal, connectors | read on from their checkpoints: nothing lost |
| Anything sent while only ClickHouse restarts | kept in Vector's disk buffer and written when it answers |

### From a shell

The page's steps, for a script or a host without a browser:

```bash
sudo logline upgrade fetch [--version 1.5.1]      # the release from logline.cloud, verified and staged; refuses without room for it
sudo logline upgrade stage --from logline-linux-amd64 [--manifest 1.5.1.json]   # or a file, verified and staged
sudo logline upgrade staged                       # what is staged
sudo logline upgrade --staged 1.5.1 --check [--json]
sudo logline upgrade --staged 1.5.1 --yes
sudo logline upgrade --rollback --check [--json] [--expect 1.5.0]
```

`--staged` verifies the staged release again and runs its own `upgrade`
with the flags given, so what follows is the new binary's upgrade. The
upgrade itself, as it has always run, with the new binary in hand:

```bash
sudo ./logline upgrade --check       # what would move, and what refuses to; changes nothing
sudo ./logline upgrade               # asks once; --yes does not
sudo ./logline upgrade --yes                    # unattended
sudo logline upgrade --rollback      # back to the versions of before the last upgrade
```

Run the **new** binary's `upgrade` on an installed host. It:

1. **Checks compatibility** and prints the report: the engine, ClickHouse
   and Vector versions the host has against the ones this binary pins, the
   running ClickHouse answering and at the recorded version. A downgrade
   of any of the three is refused (`--force` allows it, from a shell as
   root; a staged release's downgrade is refused from the page and the
   operations jobs whatever force says, *since 1.6.0*: a ClickHouse
   downgrade can leave data it wrote unreadable, and the pre-upgrade
   backup is then the way back), and a ClickHouse jump of more than a year
   of releases is a warning, since ClickHouse upgrades best one year at a
   time. `--check` stops here. Nothing is asked about a license or an
   agreement since 1.9.0; `--accept-license` is accepted and ignored.
2. **Takes a pre-upgrade backup**, `pre-upgrade-<time>.tar.gz` in the
   backups directory with the events table ([BACKUP.md](BACKUP.md)); the
   last two are kept. `--no-backup` skips it.
3. **Keeps the engine binary it replaces** as
   `/opt/logline/bin/logline.previous` and records the versions of before
   and after, the backup and the outcome in `/var/lib/logline/upgrade.json`.
   The version of before is the one the kept binary reports (`logline
   version`); when `install.json` records another (the binary was
   replaced by hand since the install), the check warns and the record
   keeps both (`from_engine`, `from_engine_recorded`), *since 1.4.0*.
4. **Runs the install steps** with the choices the host recorded (listen
   address, names, ports): the binaries (ClickHouse and Vector are
   downloaded when their pinned versions moved, from the cache for an
   offline host, "Offline hosts" below), configuration, units, the
   schema, and restarts what changed; then doctor. The run is logged to
   `install.log` under `==== logline upgrade`, and the engine's next start
   logs one `msg=install` event with `command=upgrade`. When a version
   changes the events table's skip indexes or codecs, the schema step
   adds them to the existing table and ClickHouse builds the indexes
   over the existing events in the background (189 s for 298 million events on the 16-core test host;
   searches use an index once it is built, and read as before until
   then); `logline doctor` shows the build running under `events schema`.

Searches and ingestion pause while the services restart ("The outage"
above has the measured seconds and what happens per input kind);
Vector's disk buffer holds what senders deliver meanwhile, senders with
retries lose nothing, and UDP datagrams sent while Vector itself
restarts are lost.

On a cluster node `upgrade` also looks at the other nodes first and
refuses what the cluster's procedure forbids (the order, a node unfit,
a third version), takes the events table's backup once per shard and
records the round; on a witness it moves the Keeper
([CLUSTER.md](CLUSTER.md), "Upgrading a cluster").

`--rollback` puts the previous engine binary back, re-extracts the previous
ClickHouse and Vector when their versions moved (from the download cache,
or downloaded again, each checked against the sum the kept binary pins
for its own versions, which it prints with `install --artifacts`: a
tarball that is not that release is refused, as on the way forward; a
kept binary that does not say leaves the download unchecked, with a
warning), and runs that binary's own `install
--yes`, so the configuration and the units are the previous version's.
The events table stays as the upgrade left it; when the data of before is
needed too, `sudo logline restore <the pre-upgrade backup>` follows, and
after a ClickHouse downgrade that is the way when the older server will
not open the newer parts. A failed upgrade leaves the record and the copy
in place and names the rollback command. `--rollback --check` says what
the rollback would do and what refuses it (no upgrade recorded, one
rolled back already, the previous binary gone, a third version on a
cluster) without changing anything, and warns before a rollback to a
release before 1.9.0 on a host with no `/etc/logline/logline.license`:
that release needs a license and would start in limited mode, where
search, alerts and dashboards are refused while ingestion goes on
([LICENSING.md](LICENSING.md), "Upgrading from 1.8 and older"); the
warning is not on a witness. `--expect V` refuses a rollback that would
not go back to V. It goes back to the version the kept binary
reports, since that binary is what it puts back; an `upgrade.json`
written before 1.4.0 that names another is said in the check (`previous
version`), and the page labels the rollback by the binary too. On a
cluster node the rollback leaves the node's version record to its
engine when the engine has recorded itself since the previous
version's install restarted it, and a count of three versions that
rests on a record an upgrade or a rollback wrote seconds ago, or on one
long unrefreshed, says it may be stale and to ask again in a minute.

Every upgrade and rollback since 1.4.0 adds a line to
`/var/lib/logline/upgrade-history.jsonl` (the versions, the outcome, the
pre-upgrade backup, who ran it and whether from the page or a shell),
which the Upgrade page lists.

## The master key

`logline install` generates `/etc/logline/master.key` (32 random bytes
in hex; root:logline, mode 0440) the first time it runs on a host and
keeps it on every re-run. Every secret Logline stores is encrypted with
it (XChaCha20-Poly1305, bound to the kind of secret): the ClickHouse
passwords in `engine.env` and `install.json`, the HEC tokens in the
engine's `inputs.json`, the OIDC client secrets and LDAP bind passwords
in `sso.json`. A stored value reads `enc:v1:...`; the engine and the CLI
decrypt it as they read the file, and the clear value is never written
back. The engine gets the key from systemd
(`LoadCredential=master.key:/etc/logline/master.key` in `logline.service`,
so the process finds it under `$CREDENTIALS_DIRECTORY`); the CLI, run as
root or as the `logline` user, reads the file, which is why the `logline`
group may read it rather than root alone. `logline doctor` has a *master
key* check: the key is there and `engine.env` uses it.

A host installed before the key existed gets one on the next
`sudo logline install`, which rewrites `engine.env` and `install.json`
with the passwords encrypted and encrypts the HEC tokens in
`inputs.json`; the engine encrypts `sso.json` when it next starts.

Two files still hold secrets in the clear, each for a program that
cannot decrypt: Vector's `secrets.json` (the working copy the engine
renders for it; `logline:logline-vector`, mode 0640) and ClickHouse's
`users.xml`, which holds password hashes only.

**Losing the key loses every stored secret.** Every backup carries it
with the rest of `/etc/logline` ([BACKUP.md](BACKUP.md)), so restoring
the key from one is the way back. Without any copy: move the key aside
and run `sudo logline install` again; it generates a new key and new
ClickHouse passwords, written to `engine.env`, `install.json` and
`users.xml` alike. The HEC tokens cannot be read any more and the engine
says so instead of starting; `sudo -u logline logline inputs tokens reset <input>`
gives a HEC input one new `default` token in their place (hand it to the
senders), and `sso.json` in the engine's data directory is removed and
the providers set up again on the Authentication page. Moving the
engine's data directory to a host with another key is the same loss.

Outside an installed host (a development checkout, a container without
systemd) the engine has no key unless `LOGLINE_MASTER_KEY` names a key
file; it then stores secrets in the clear and says so when it starts. A
file holding encrypted secrets does not open without the key.

## Trusting the certificate

The UI serves a certificate signed by the CA at `/etc/logline/tls/ca.crt`.
Install that file where the browsers are:

- Ubuntu or Debian: `sudo cp ca.crt /usr/local/share/ca-certificates/logline.crt && sudo update-ca-certificates`
- macOS: `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ca.crt`
- Windows: `certutil -addstore -f Root ca.crt`
- Firefox keeps its own store: Settings, Privacy and Security, Certificates, Import.

For a public host with a certificate of your own, point `LOGLINE_TLS_CERT`
and `LOGLINE_TLS_KEY` in `engine.env` at it. For one from Let's Encrypt,
the next section.

## A public certificate with ACME

```bash
sudo ./logline install --name logs.example.com --acme-email ops@example.com
```

`--acme-email` turns ACME on for the `--name` names (the CA must resolve
them to this host; the hostname and `localhost` are not asked for) and
accepts the CA's terms of service with that contact. The engine then gets
the certificate itself and keeps it renewed, answering the CA's
TLS-ALPN-01 challenge on its own port (so the UI must be on 443, the
default) and the HTTP-01 challenge on port 80, where it also redirects
plain HTTP to https. `engine.env` gains `LOGLINE_ACME_DOMAINS`,
`LOGLINE_ACME_EMAIL`, `LOGLINE_ACME_DIR` (`/var/lib/logline/engine/acme`:
the account, the certificates, and `current.crt` and `current.key`, the
one being served) and `LOGLINE_ACME_HTTP=0.0.0.0:80`; `LOGLINE_ACME_DIRECTORY`
names another CA (Let's Encrypt's staging directory for a try). The
choice is kept by re-runs and upgrades; remove the lines from `engine.env`
and `acme_email` from `install.json` to go back to the local CA.

Until the CA has issued, and whenever it cannot (the name does not resolve
here, the ports are not reachable from the internet), the local CA's
certificate is served instead, the UI stays reachable, and the engine's
log says what the CA answered (`journalctl -u logline | grep ACME`);
`logline doctor` reports the certificate being served and its issuer. The
HEC front serves the same certificate as the UI, picking a renewal up
within seconds; Vector's own TLS listeners (syslog, tcp, http inputs with
`--tls`) get the renewed files at the next `vector apply`.

Inputs with `--tls` (syslog over tcp, tcp, HEC, HTTP) use the same
certificate: when the ingestion configuration is applied it is copied
next to `vector.yaml` for Vector, so a reissued or replaced certificate
reaches the listeners on the next apply ([INGESTION.md](INGESTION.md),
"Inputs").

## Offline hosts

Put the two tarballs the installer wants into `/var/cache/logline` (or the
directory given with `--cache-dir`) before running it; a cached file with the
right checksum is used without any network access. `logline install
--artifacts` prints the file names, URLs and checksums this version wants
for both architectures.

## Rehearsing without a host

`logline install --root /tmp/rehearsal --yes` writes every file under that
directory and creates no users, downloads nothing and starts nothing, on any
operating system. It is how the installer's own tests run, and a way to read
the generated units and configs before touching a real host.

`--no-start` on a real host writes everything, including users and
binaries, but does not enable or start the units: for images baked ahead of
time and for containers without systemd.

## Removing

```bash
sudo logline uninstall          # stops and removes services, binaries and the download cache
sudo logline uninstall --purge  # also configuration (the CA, passwords), data, backups, logs and the users
```

`--purge` deletes the backups with the rest of `/var/lib/logline`; copy
them off the host first if you want to keep them.

Without `--purge`, running `logline install` again restores the install with
the same CA, password and accounts.

## Not yet

- A package repository to install from with apt; the packages are
  downloaded from logline.cloud today.
- Removing a node from a cluster or changing a node's address
  ([CLUSTER.md](CLUSTER.md), "Not in step one").
