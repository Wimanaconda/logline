# Backups and restore

A backup is two things taken together: one archive of the files that make
an install (`/etc/logline` and the engine's data directory) and a
ClickHouse backup of the events table. `logline install` sets up a nightly
timer for it; `logline restore` puts one back and checks that it worked.

```bash
sudo logline backup                    # take one now
sudo logline backup list               # what there is, newest first
sudo logline restore --dry-run logline-20261106T023512Z   # verify everything, change nothing
sudo logline restore logline-20261106T023512Z             # put it back
sudo logline backup target set --bucket ...   # copy every backup off the host: a bucket, a mount, another host
sudo logline backup verify logline-20261106T023512Z      # read one back completely (--remote: the copy at the target)
sudo logline backup schedule 01:00     # when the nightly backup starts, host time
```

Settings, **Backups** does all of it from the UI ("From the UI" below).
The commands need root: the archive holds secrets (see below).

## What is in a backup

With disks added by `logline storage add-disk`, the events table uses the
`logline` storage policy. A restore onto a fresh host recreates it with
that policy, so add the same disks (`storage add-disk`, in the same
order) before restoring the events table; `/etc/logline/storage.json` in
the backup lists them. A cold tier ([INSTALL.md](INSTALL.md), "A cold
tier") is in a backup like the rest of the table: `BACKUP TABLE` reads
the parts on the tier back through the host, so a backup is complete
wherever the parts sit (verified: a table with most of its parts in a
bucket restored with every row). A restored table's parts land on the
host's disks and move to the tier again with the next TTL pass, so a
host restoring a table whose hot window is far shorter than its history
needs room on its own disks for the whole table meanwhile, or a tier
added (`storage add-tier`) before the restore.


| Part | Where it goes | What |
|---|---|---|
| Archive | `/var/lib/logline/backups/<name>.tar.gz` (root 0600, directory root 0700) | `/etc/logline` (engine.env, install.json, the CA and server keys, ClickHouse's config.xml and users.xml) and `/var/lib/logline/engine` (inputs, sourcetypes, users, sessions, tokens, dashboards, search history, the audit log, the generated Vector config and secrets.json). With `LOGLINE_STORE=clickhouse` the documents live in ClickHouse; the backup writes a current copy of them into the directory first, so the archive is the same either way, and a restore onto a host whose `engine.env` says `clickhouse` loads them back into ClickHouse before the engine starts ([STORE.md](STORE.md)) |
| ClickHouse part | `/var/lib/logline/clickhouse-backups/<name>/` (logline-clickhouse 0700) | `BACKUP TABLE logline.events TO Disk('backups', '<name>')`: every row of every index, `_internal` and `_audit` included; a complete copy once a week, an increment on the night before otherwise |

Names are `logline-` and the UTC time, so they sort by age. The archive is
a gzip tar whose last member, `MANIFEST.json`, lists every file with its
size, mode, owner and SHA-256, and every file of the ClickHouse part with
its SHA-256. Each new archive is read back and verified before the backup
counts as done.

**Complete copies and increments.** The files are archived in full every
night; they are small. The ClickHouse part is a complete copy of the
events table when the chain's last complete copy is seven days old or
older (or on `--full`), and on the other nights an **increment**: only the
parts ClickHouse wrote since the night before (`SETTINGS base_backup`),
which for a table of a few terabytes is a day's ingestion rather than the
whole table. The manifest records the backup an increment rests on
(`base`) and the whole chain back to the complete copy (`chain`). An
increment restores only with every backup in its chain present on the
`backups` disk, so retention keeps the chain, `--from-remote` fetches it,
and the restore checks every link against its own archive's manifest
before ClickHouse reads any of them. `logline backup list` says which
backups are increments and on what; `pre-restore` and `pre-upgrade`
copies and `--to` backups are always complete.

Not in a backup: Vector's disk buffers and file positions (rebuilt), the
download cache, ClickHouse's own logs and the binaries (re-run
`logline install` to get those), and the GeoIP database `iplocation`
reads: its rows, and the uploads waiting under
`/var/lib/logline/engine/geoip-uploads`. The database is a public file
the administrator keeps; after a restore onto a new host, load it again
under Settings, Lookups, GeoIP ([LOOKUPS.md](LOOKUPS.md), "GeoIP"), which
is what a search with `iplocation` says there. Nor are the threat
intelligence feeds' indicators and matches (`intel_*`): the feeds are
fetched again within ten minutes of a restore, while the feeds' own
settings, list feeds and the allowlist are state documents and are in
the backup ([INTEL.md](INTEL.md)).

The ClickHouse `backups` disk is declared in the generated `config.xml`,
and it is the only destination ClickHouse accepts for `BACKUP` and
`RESTORE`. It lives outside the root-only backups directory because
ClickHouse, which runs as its own user, writes it.

## Secrets: who can read a backup

**A backup contains every secret of the install**: the master key
(`/etc/logline/master.key`), and with it everything encrypted under it
(`engine.env`, `install.json`, `inputs.json`, `sso.json`), Vector's
`secrets.json` in the clear (HEC tokens and the ClickHouse password), the
CA's private key and the server key, and the password hashes and session
tokens of every account. That is why:

- the archive is root-owned, mode 0600, in a root-only 0700 directory;
  `logline backup` repairs the directory's mode every run, and `--to DIR`
  creates its directory 0700 and warns if an existing one is open to
  others;
- `logline backup` and `logline restore` refuse to run without root, and
  `restore` refuses an archive that is not root-owned or is writable by
  group or others;
- nothing a backup or restore prints or logs carries a secret: paths,
  names, sizes, counts and errors only.

Reading the trees, root opens each file without following a symlink and
without blocking on a FIFO, and records the owner and mode of the file it
actually read; root's audit lines go through the same no-follow opens. An
unprivileged account that owns part of a tree cannot make a backup read,
or a restore write, a file elsewhere.

Treat a copy of an archive the way you would treat `/etc/logline/tls/ca.key`.
The ClickHouse part holds your events but no platform secrets. Copies at
a backup target are encrypted when the host has a backup passphrase
("Encryption" below).

## The nightly backup

`logline install` writes and enables two units:

- `logline-backup.timer`: every night at 02:30 host time (`logline
  backup schedule HH:MM` changes it) plus up to 30 random minutes; a
  night the host was off is caught up at the next boot.
- `logline-backup.service`: one `logline backup --scheduled --keep N`, as
  root (it reads root-only files), at low CPU and I/O priority, with the
  same sandbox as the other units and write access to `/var/lib/logline`
  only (and to a `path` target's directory, below). It logs to the
  journal; its sandbox keeps `/var/log/logline` read-only, so the run
  does not write `install.log` (*since 1.6.0*; before, every run logged
  that it could not open it).

```bash
systemctl list-timers logline-backup.timer     # the next run
journalctl -u logline-backup.service           # what the last runs said, phase by phase ("==> [3/5] ...")
sudo logline backup keep 14                    # change retention: install.json and the unit
sudo logline install --backup-keep 14          # or with a re-run of the installer
sudo logline backup schedule 01:00             # change the time: install.json and the timer, restarted
```

### The nightly backup's sandbox

The unit runs in the sandbox every Logline unit has (`ProtectSystem=strict`,
`ProtectHome`, a private `/tmp`, ...), so a backup that works from a shell
can still fail at night: before 1.6.0 the copy to a `path` target did,
with a read-only file system. Three things keep the two the same:

- **The drop-in.** A `path` target gets
  `/etc/systemd/system/logline-backup.service.d/target.conf`, written by
  `backup target set`, `test`, `none` and `clear` and by every install and
  upgrade, and removed with the target:

  ```ini
  [Unit]
  After=remote-fs.target mnt-backup\x20share.mount

  [Service]
  ReadWritePaths="-/mnt/backup share"
  ```

  The `-` lets the run start when the share is not mounted (the backup on
  the host still happens; the copy then fails saying the share is not
  mounted, naming its mount unit). A directory with a space or a single
  quote is quoted and a `%` doubled; one with a double quote, a backslash,
  a control character or text that is not UTF-8 cannot be named in a unit
  and is refused by `set` (the same rules as 1.5.2; an install that finds
  one set earlier warns and goes on). The run is ordered after the
  network mounts and, for a target that was a mount point when it was
  set, after its mount unit, so a run caught up at boot does not start
  before the share is there. A target under `/home`, `/root` or
  `/run/user` gets `ProtectHome=read-only`, since the unit otherwise
  hides those; one under `/tmp`, `/var/tmp`, `/dev`, `/proc` or `/sys` is
  refused, since the unit has private ones (its copies would vanish).
- **The check in the same sandbox.** `logline backup target test` writes,
  reads back and removes a probe as root, then again in a transient unit
  (`systemd-run`) with the nightly unit's own properties, taken from the
  same text the unit is written from, plus the target's drop-in; `set`
  does the second for a `path` target before it stores anything, and
  `set --test` does every check and stores nothing (the Backups page's
  Test). A manual `logline backup` to a `path` target follows its copy
  with the same check and warns if the night could not do it. The engine
  asks the root helper for the check twice a day (three minutes after it
  starts, then every twelve hours) while a target is set, and doctor, as
  root, runs it for a `path` target every time. Each records the outcome
  in `/var/lib/logline/backup-check.json` (root:logline 0640, no
  secrets), with the space free at a `path` target.
- **What the Health page says.** The `backup target access` check reads
  that record: ok with when it worked (and the space there), a warning
  with the reason when it failed, and a warning whatever the record says
  when the drop-in is missing or out of date (`backup target test`
  rewrites it) or the path cannot be used. The built-in alert
  `backup-target-access` ([ALERTS.md](ALERTS.md)) follows it, at most once
  a day, so a target the night cannot reach is known in the afternoon.

The run and every check in the sandbox carry `LOGLINE_BACKUP_SANDBOX=1`,
which is how they tell they are inside it. A write the sandbox refuses
says so: "read-only file system: the backup's sandbox may not write DIR;
its drop-in is missing, or the share was not mounted when the run
started", with the command that checks it.

**A proxy.** A copy to a bucket goes through the outbound setting
(*since 1.6.0*, [OUTBOUND.md](OUTBOUND.md)): its manual and off modes
apply to the nightly run as to the engine. In the environment mode the
run uses `engine.env`'s `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`,
which every `logline` command loads when it starts, though the unit
loads no environment file. An SFTP target is not HTTP and connects
directly.

**Retention**: after a successful backup the oldest archives beyond `N`
(default 7; the install keeps the last value of `--backup-keep`) are
removed with their ClickHouse parts. Only root-owned archives count. A
ClickHouse part with no archive in the directory being pruned is left
alone (it may belong to a `--to` backup); a failed backup removes its own
part. A manual `logline backup` applies the same retention to its
directory; `--keep 0` keeps everything.
A backup that a kept backup rests on is kept with it, whatever `N`
says (the log line reads `retention: kept X, which Y rests on`), and
goes once nothing rests on it; so with the default of seven and a
complete copy every seven days the disk holds at most two complete
copies and the increments between them. With a backup target the host
keeps only the current chain and the target keeps `N` ("Copies off the
host" below).

## On a cluster

On a cluster ([CLUSTER.md](CLUSTER.md)) the events table is one table
with a replica on each data node, so it is backed up once a night, by
the node whose engine leads: `logline backup --scheduled` on another
node says `node X takes the nightly backup of this node's events` and
exits, and doctor's `backup` line there points at the leader. The
timer stays enabled on every node, so the backup moves with the lease.
`logline backup` by hand works on any data node and backs up that
node's replica, every part of the table. The manifest records the
node and the cluster (`node`, `cluster`), the data node's shard
(`shard`) and that the table was a replica (`replicated`). `logline
backup list` and the archives are per node; a backup target set on
each node keeps every node's copies in one place.

**On a cluster of shards** each shard's events table is a table of its
own, so each shard is backed up once a night by one of its nodes, to
that node's disk and target: the leader takes its own shard's, and for
every other shard it records, every minute, the node it finds furthest
ahead among the shard's replicas in step (`cluster/backup-nodes.json`
in the state store). The timer on each node reads that record to know
whether its shard's backup is its own; with no record younger than
fifteen minutes (no leader for that long) a shard is backed up by its
first data node by name. Each such backup is recorded in the store as
its shard's last (`cluster/backups/shard-N.json`), and the leader's
doctor checks every shard's (`backup shards`: one recorded, worked,
copied, less than 36 hours old); `cluster status` prints the node that
takes each shard's backup and its last one, and the Cluster page shows
them. A shard's backup holds that shard's events, so `logline restore`
refuses it for the events table on a node of another shard (it is
fine with `--no-clickhouse`, and on a host that is not in a cluster).
The pre-upgrade backup of a cluster upgrade is one per shard too: the
first node of a shard to upgrade backs up the events table and records
it in `cluster/upgrade.json`, the shard's other node backs up its files
alone ([CLUSTER.md](CLUSTER.md), "Upgrading a cluster"); every node's
files carry a copy of the state store.

What a backup holds is the same; what a restore does with it differs:

- **The cluster's own files are never restored.** `cluster.json`, the
  join marker, ClickHouse's `config.d/cluster.xml` and its certificate
  under `clickhouse/tls` stay as the host has them, and a cluster
  node's backup restored onto a host that is not in a cluster brings
  none of them along. `config.xml` and `users.xml` are rewritten for
  the host afterwards from the restored `install.json` and the host's
  own membership (loopback alone on a single host), so the listen
  addresses and the accounts' networks are the host's, not the
  backup's.
- **On a data node the tables are not exchanged**, which would part
  the live table from its twin. The scratch table is created in the
  live table's form (a replica of its own) and the backup restored
  into it; then the live table takes the scratch table's partitions
  (`ALTER TABLE ... REPLACE PARTITION ... FROM`), which the other data
  node follows through the replication log, and drops the partitions
  the backup does not have. What was replaced is kept on the restoring
  node alone, in a plain table named `events_pre_restore` as on one
  host; the other node keeps nothing. Restore on one node; the other
  follows within seconds.
- **A cluster node's backup restores onto a single host** (a fresh
  install, as "On a new host" below): the scratch table is created in
  the host's plain form and the replicated backup restored into it
  (`SETTINGS allow_different_table_def = 1`), then exchanged as on one
  host. The restored `engine.env` names the `clickhouse` state store,
  and the documents are loaded into the host's own ClickHouse.
- **Disks and tiers are per node.** `storage.json`, the disks and a
  cold tier belong to the node; each replica moves its own parts, so a
  bucket two nodes share holds two copies, under a prefix per node so
  their objects can be told apart.

Tried on the test containers (2026-11-10): a backup on node A
(177,029 rows, taken in a second) restored on A with a row inserted
since: one partition replaced, B at the same count as A a few seconds
later, the inserted row in `events_pre_restore` on A alone, both
replicas active with an empty queue; `backup --scheduled` on B exited
at once naming A, and B's doctor pointed at A; the same backup copied
onto a fresh single-host install restored as a plain table with every
row and without the cluster's files.

With two shards (2026-11-10; A and B on shard 1 with B leading, C on
shard 2): `backup --scheduled` on all three at once; A said node-b
takes it and exited, B backed up shard 1 (137 KB) and C shard 2 (66
KB), each in a second and each recorded in the store; the leader's
doctor listed both shards' backups, A's pointed at B for shard 1, and
a dry-run restore of C's backup on A was refused, naming shard 2.

## Copies off the host

A backup on the host alone goes with the host. A **backup target** names
where every backup that worked is copied to, and `logline restore
--from-remote` brings one back onto a host that lost everything. Until a
target is set, `doctor` warns (`backup target`) and the install summary
says so; `logline backup target none` records that backups stay on this
host on purpose, and the warning becomes an ok line that says as much.
Three kinds, one command:

| Kind | What it is | `logline backup target set` |
|---|---|---|
| `s3` | an S3-compatible bucket: AWS S3, MinIO, Ceph RGW, Garage and the like | `--bucket B --prefix hosts/log-01 --endpoint URL --region R --access-key K`, the secret key in `LOGLINE_S3_SECRET_KEY` or `--secret-key-file` |
| `path` | a directory on this host that is a mounted share (NFS, SMB) or a second disk | `--path /mnt/backups/log-01` |
| `sftp` | a directory on another host, over SSH: a backup server, a NAS, the warm standby | `--host backup.example.net --user logline --path /srv/logline/log-01 --key-file /root/.ssh/logline-backup`, then `--host-key SHA256:...` once the fingerprint is checked |

```bash
# a bucket
export LOGLINE_S3_SECRET_KEY=...        # or --secret-key-file /root/s3-secret
sudo -E logline backup target set --bucket acme-logline --prefix hosts/log-01 \
    --endpoint https://s3.eu-west-1.amazonaws.com --region eu-west-1 --access-key AKIA...
# a mounted share or a second disk
sudo logline backup target set --path /mnt/backups/log-01
# another host: the first run prints the host key's fingerprint and stores nothing
sudo logline backup target set --host backup.example.net --user logline \
    --path /srv/logline/log-01 --key-file /root/.ssh/logline-backup
sudo logline backup target set --host backup.example.net --user logline \
    --path /srv/logline/log-01 --key-file /root/.ssh/logline-backup --host-key SHA256:...

sudo logline backup target             # show it (secrets are never shown)
sudo logline backup target test        # write, read back and remove a probe object, here and in the nightly backup's sandbox
sudo logline backup target set ... --test   # every check set makes, nothing stored
sudo logline backup list --remote      # what the target holds
sudo logline backup verify --remote NAME    # read a copy back from the target completely, writing nothing
sudo logline backup --local-only       # this one stays on the host
sudo logline backup --full             # a complete copy of the events table, a new chain
sudo logline backup target none        # keep backups on this host on purpose; doctor stops warning
sudo logline backup target clear       # stop copying; the copies made so far stay
sudo logline backup passphrase generate   # encrypt the copies ("Encryption" below); s3 and sftp need it first
sudo logline backup seal               # copy the newest backup again, encrypted
```

**A target off the host needs the passphrase first.** Since 1.6.0
`backup target set` refuses a new `s3` or `sftp` target while the host
has no backup passphrase (from the CLI and from the Backups page alike),
so copies that leave the host are encrypted from the first one: run
`sudo logline backup passphrase generate` and keep a copy of it apart
from the host, then set the target. A `path` target, on this host, does
not need one. A target set before 1.6.0 without a passphrase keeps
working, and setting it again with new credentials (the same endpoint,
bucket and prefix, or the same host, port, account and directory) is
allowed; doctor and the Health page warn about it (`backup encryption`)
until a passphrase is set and the newest copy is encrypted.

`set` validates the target, writes a probe object, reads it back and
removes it, then stores `/etc/logline/backup-target.json` (root 0600)
with its secrets (the S3 secret key, the SFTP private key or password)
sealed under the master key ([INSTALL.md](INSTALL.md) "The master key");
a secret is taken from the environment or a file, never from the command
line, and is never printed or audited. The kind is inferred from the
flags (`--bucket`, `--host`, or `--path` alone); `--type` names it. A
`path` target also gets a drop-in for the nightly backup's unit,
`/etc/systemd/system/logline-backup.service.d/target.conf`, that opens
its directory to the unit's sandbox, and `set` checks the directory
inside that sandbox before it stores anything ("The nightly backup's
sandbox" above); `none` and `clear` remove it. Before 1.6.0 there was
none, and the nightly copy to a `path` target failed with a read-only
file system while a backup run from a shell worked; an upgrade writes
it.

**`s3`.** The endpoint is a scheme and a host; left out, it is AWS in
the region (`us-east-1` when that is left out too, which is what most
compatible stores expect). Objects are addressed path-style
(`https://endpoint/bucket/key`), which every compatible store and AWS's
regional endpoints accept. The bucket must exist; the access key needs
to put, get, head, delete and list objects under the prefix. Each
upload is signed with its SHA-256 as the payload hash, so the store
refuses a body that does not match what was sent, and the store's ETag
is compared with the upload's MD5. Objects are single uploads of up to
5 GB each (a ClickHouse backup is many files, each well under that).

**`path`.** The directory must exist (mount the share, or make the
directory on the second disk, first) and be absolute. A path under
`/var/lib/logline` or `/etc/logline` is refused: that is what the
backups protect. So is one under `/opt/logline`, `/var/log/logline`,
`/run/logline` or `/var/cache/logline`, which Logline itself uses
(ClickHouse writes its logs under the second). A path on the same disk as the data is accepted with a
warning, since copies there do not survive the disk. `set` records
whether the path is a mount point; a copy that later finds the mount
gone (the directory a plain one on the disk under it again) fails
rather than filling the system disk with copies that are no backup.
Files are written root 0600 in directories 0700, next to their final
name and renamed into place once the checksum matches.

**`sftp`.** Any SSH server with the SFTP subsystem: OpenSSH on another
Linux host, a NAS, a backup appliance. The account needs to make
directories and write, rename and remove files under `--path`, which is
absolute or relative to the account's SFTP root; a chrooted
`internal-sftp` account with no shell and that directory alone is the
right shape for it. The sign-in is a private key file (`--key-file`,
PEM, unencrypted, what `ssh-keygen -t ed25519 -N ''` writes) or a
password (`LOGLINE_SFTP_PASSWORD` or `--password-file`). The host key is
pinned: `set` connects, prints the fingerprint of the key the host
presents, and stores nothing until it is run again with `--host-key
SHA256:...`; check the fingerprint on the host itself (`ssh-keygen -lf
/etc/ssh/ssh_host_ed25519_key.pub`). From then on a host presenting
another key is refused before anything is sent. The client is the
engine's own (`internal/sftp`, SFTP version 3 over
`golang.org/x/crypto/ssh`, no other dependency): one connection carries
the copy's parallel workers with their requests pipelined, and each
file is written as `<name>.partial` and renamed once its size reads
back.

**What is copied.** After the archive has been written and verified, it
goes to `<root>/<name>.tar.gz`, and every file of the ClickHouse part to
`<root>/<name>/clickhouse/<path>` (unless the target was set with
`--no-clickhouse`), the root being the bucket prefix or the directory.
Every object is checked back by size, and the ClickHouse files by the
manifest's checksum, so a copy that arrived damaged is an error now,
not a surprise at restore. The copy happens after the backup is
complete on the host, and a failure of the copy is reported (below) but
does not undo the backup.

**Retention** with a target is split: the target keeps the newest `N`
(`--backup-keep`, default 7) and whatever they rest on, counted by the
names under its prefix or directory, so give each host its own; this
host keeps only the **current chain**, the newest backup of the events
table with everything back to its complete copy, so the disk holds one
copy of the table rather than two. The night the copy fails, the host
keeps `N` as it would without a target and removes from the target only
what it removed from itself, so nothing is lost while the target is
unreachable; the next night that copies first copies whatever of the
chain the target lacks, so the chain there is whole, then prunes the
host back to the chain. A `--local-only` backup prunes the host only. Copies of
`pre-restore` and `pre-upgrade` backups are not made; `--to` backups are
not copied either.

**What it costs.** The nightly backup also copies the archive and the
ClickHouse part: a complete copy of the table once a week (compressed,
about the table's size on disk), the increment's own files on the other
nights. The complete copy is the bulk of that week's work and of the
target's space; retention removes the copies of a chain once nothing
rests on it, as on the host.

**Secrets.** The archive carries every secret of the install (above);
at the target it is protected by the target's own access control: the
bucket's policy and encryption at rest, the share's permissions, the
account on the other host, unless the host has a backup passphrase,
which seals every copy so the target's operator cannot read it
("Encryption" below). Either way, treat the target's credentials as you
would the host's backups directory: a bucket policy limited to the
prefix, an SFTP account that can reach nothing else, are the least to
ask for.

### Exported days

The target also holds the days of exported indexes as Parquet, under
`exports/` ([RETENTION.md](RETENTION.md), "Exporting expiring events"):
the nightly run writes them after its copy, sealed as the backups are.
The backups' retention does not touch them; they stay until removed by
hand.

### Encryption

A lost passphrase is a lost backup: the copies at the target open with
the passphrase and nothing else, so keep a copy of it apart from the
host (a password manager, a sealed envelope) before relying on them.

```bash
sudo logline backup passphrase generate      # a new random passphrase in /etc/logline/backup-passphrase (root 0600)
sudo logline backup passphrase set --from F  # or your own, from a file (- for standard input); 16 characters at least
sudo logline backup passphrase               # whether one is set
sudo cat /etc/logline/backup-passphrase      # to copy it somewhere safe
```

With a passphrase every object copied to the target is sealed on the
way: the archive, and each file of the ClickHouse part, its metadata
included. The copies on the host stay as they are, since ClickHouse
reads its own `backups` disk in the clear and the host holds the master
key anyway. Each object is chunks of 64 KiB, each sealed with
XChaCha20-Poly1305 under a nonce of the object's own random prefix and
the chunk's number, with whether it is the last chunk bound into it, so
an object that was changed, reordered or cut short does not open. The
key is derived from the passphrase with Argon2id (time 3, 64 MiB,
4 threads) under a salt of the backup's own, once a backup; the
object's header carries the salt and those costs. The passphrase is in
no archive (the `etc` tree leaves it out) and a restore keeps the
host's, so a backup never opens itself. `logline backup passphrase set
--replace` changes the passphrase, and the copies made with the old one
open only with the old one.

**Unencrypted copies on a target with a passphrase are refused.** The
host seals every copy once it has a passphrase, so an object the target
holds in the clear was either copied before the passphrase was set or
put there by someone else who can write the target, and root would
restore it. A restore from the target therefore refuses it: "the backup
<key> is not encrypted but the target has a passphrase: someone else may
have written it; restore it with `--allow-unsealed` from the host if you
made it before the passphrase was set". `--allow-unsealed` exists on the
command line alone, for root on the host; the Backups page's restore
never passes it. After setting a passphrase, `sudo logline backup seal`
copies the newest backup on the host to the target again, sealed, with
every backup its events part rests on, replacing the plain copies (a
name restores that one instead of the newest); the nightly backups after
it are sealed anyway, and retention removes the old plain ones in turn.
Reading what an increment rests on, for retention, and fetching an
exported Parquet day still take a plain object: neither is restored.

`restore --from-remote` opens the copies with the host's passphrase; on
a new host give it with `--passphrase-file F`, or the restore asks for
it on the terminal when the copies turn out to be encrypted. A wrong
passphrase stops the fetch before anything is written. No archive
carries the passphrase, so after a restore onto a new host set it
there again (`logline backup passphrase set --from F`) for that host's
copies to be encrypted too. The `backup encryption` check, in doctor and
on the Health page, warns while a target is set and no passphrase is
(for `s3` and `sftp` naming `backup seal` as the step after the
passphrase), and while the newest copy at the target was made before
the passphrase; `logline backup target set` says which it is, and the
Backups panel marks each copy that is encrypted.

### Restoring from the target

```bash
sudo logline backup list --remote
sudo logline restore --from-remote --dry-run logline-20261106T023512Z
sudo logline restore --from-remote logline-20261106T023512Z
```

`--from-remote` first fetches what the host does not have: the archive
into `/var/lib/logline/backups` (root 0600), then, once the archive
verifies, every file of the ClickHouse part into the `backups` disk,
each checked against the manifest's SHA-256 as it is written and the
whole tree handed to ClickHouse's user only when every file matched;
then the same for every backup an increment rests on, so the chain is
complete. From there the restore is the local one described below, every check
included: ClickHouse never sees the target or its credentials. A part
or archive already on the host is used as it is. On a new host, install
first, set the same target, and restore from it; the "On a new host"
steps below are then unnecessary; for encrypted copies add
`--passphrase-file` with the passphrase kept apart from the old host.

**Reporting.** `backup-status.json` records the target, whether the copy
worked and the error if not; the `backup.run` audit line carries `copy`,
`copied` and `copy_error`; `logline backup` exits non-zero when the copy
failed (the backup on the host stands, and says so); doctor's `backup`
check and the Health page warn until a backup's copy works again, and
the ok line names the target.

## Freshness: doctor and the Health page

Every backup, scheduled or not, writes `/var/lib/logline/backup-status.json`
(root:logline 0640; no secrets): when, whether it worked, the name, the
size, whether the events table was in it, and the error if not. One check,
shared by `logline doctor` and the Health page, reads it:

| Check | ok | warn |
|---|---|---|
| `backup` | the last backup worked and is under 36 hours old, and the events table was in one under 36 hours old (a manual `--no-clickhouse` run does not hide last night's full one); or the install is younger than 36 hours and none ran yet; with a backup target, the ok line names the target the backup was copied to | the last backup failed (with its error), is older than 36 hours, the events table has not been backed up for 36 hours, none was ever taken, or the last backup's copy to the backup target failed (with the store's error) |
| `backup target` (doctor as root; the Health page from `backup-index.json`) | every backup is copied to the target, or backups stay on this host as chosen (`backup target none`) | no target is set: backups stay on this host alone |
| `backup encryption` (with a target) | the copies are encrypted with the backup passphrase | no passphrase is set, or the newest copy at the target was made before it ("Encryption" above) |
| `backup target access` (with a target) | the last check in the nightly backup's sandbox worked, with when and the space at a `path` target; or none recorded yet | the last check failed (with its reason); the drop-in is missing or out of date; the `path` cannot be named in a unit or is one of the sandbox's private directories ("The nightly backup's sandbox" above). Doctor as root checks a `path` target there and then |
| `backup timer` | (silent when enabled) | `logline-backup.timer` is disabled or missing |
| `backup archive` (doctor only, as root) | the latest archive reads back and every checksum matches; its ClickHouse part is present | the ClickHouse part is gone (fail: the archive does not verify) |
| `restore leftover` (with the ClickHouse checks) | (silent) | the table a restore replaced is still kept (see below) |

**The Storage page's Backups section** (Settings, "Storage and backups")
shows the target's state, the last run and every backup on the host:
when it was taken, its size, whether it is a complete copy or an
increment and on what, and whether its copy reached the target. The
backups directory is root's alone, so root writes what the page reads,
`/var/lib/logline/backup-index.json` (0640, the engine's group), after
every backup, every `--from-remote` fetch and every `backup target`
change; the engine serves it as `GET /api/backups` (`health.read`),
with the schedule and its next window, the last check of the target
(`backup-check.json`), the verifications (`backup-verify.json`) and the
space where the backups are. The status also carries the last backup
that worked and the last failure with its reason (`last_ok`,
`last_failure`, a copy that failed counting as one), whatever ran last.

So a restore is checked by doctor every time it runs, not assumed. The
Health page runs unprivileged and cannot read the archives; it shows the
first two.

## Restore

```bash
sudo logline restore --dry-run <name>      # every check below, then stop
sudo logline restore <name>                # asks once; --yes does not
sudo logline restore --no-clickhouse <name>  # files only; the events table stays
sudo logline restore /mnt/usb/logline-20261106T023512Z.tar.gz   # an archive elsewhere
sudo logline restore --keep-system-config <name>  # the events and the engine's data; /etc/logline stays
```

**Two kinds of restore.** `sudo logline restore`, run by root from the
host's shell, puts back everything a backup holds: the events,
`/var/lib/logline/engine` and the system configuration in
`/etc/logline` (`install.json`, `engine.env`, the TLS keys, the master
key, ClickHouse's users and configuration). A restore started through
the root helper (the Backups page, an operations job) is always the
second kind, `--keep-system-config`: it puts back the events and the
engine's own data only, and never writes `/etc/logline` or the units.
The engine may set the backup target and the passphrase, so the
archive that reaches the helper may be one an engine made, and root
takes from it only what the engine's own user could have written
anyway (F-417-6, D417-25). It reads nothing of the archive's
`/etc/logline` but the checksums, and refuses, with nothing changed, a
backup taken under another master key than the host's (the engine's
sealed secrets would not open), naming the full restore for root
instead. Its dry run and its end say that the system configuration was
left as it is and give the command that brings the backup's back from
the host's shell, where root decides:

```bash
sudo logline restore --no-clickhouse <name>    # [--from-remote] as the page's restore had it
```

(`--no-clickhouse`, so the events stay as the first restore made them,
and `logline.events_pre_restore` keeps what was there before it.) Run
it only for a backup you trust: check its manifest's host and date with
`sudo logline restore --dry-run <name>` first.

What `sudo logline restore` does, in order (with `--keep-system-config`
steps 2's configuration checks and 9 are skipped, step 5 stages
`/var/lib/logline/engine` alone, and step 11 does not restart
ClickHouse):

1. **Checks the archive file**: a regular file (a symlink is not
   followed), owned by root, not writable by group or others.
2. **Verifies everything, writing nothing**: reads the whole archive and
   rejects absolute paths, `..`, names outside `etc/` and `engine/`,
   symlinks, hard links, devices, duplicates, any entry not in the
   manifest or missing from it, and any checksum, mode or owner that
   differs; then checksums every file of the ClickHouse part against the
   manifest and, for an increment, every backup it rests on against that
   backup's own archive. A damaged backup stops here with the file that
   is wrong; a missing link is named, with `--from-remote` as the way to
   fetch the chain. Then **reads ClickHouse's configuration in it**:
   of `etc/clickhouse/`, only the files the installer writes are
   restored (`config.xml`, `users.xml`, `config.d/cluster.xml`,
   `egress.xml` and `storage.xml`, the egress CA and the `tls/`
   directory); anything else there is left out, and the restore says
   which. If one of those files would have ClickHouse run a program or
   read configuration from elsewhere (an executable function or
   `user_defined_executable_functions_config`, a dictionary whose source
   is `executable` or `executable_pool`, `dictionaries_config`,
   `include_from`, an `incl` or `from_zk` substitution), or does not
   read as XML, the restore stops here, nothing changed, the dry run
   included: Logline never writes any of these, so someone else did.
   The same goes for the archive's `engine.env`: every command root runs
   (the helper, the nightly backup, an operations job) reads it into
   its environment, so a line that is not Logline's own (`LOGLINE_*`),
   the proxy's (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`), the CA
   bundle's (`SSL_CERT_FILE`, `SSL_CERT_DIR`), `TZ` or Go's
   (`GOMEMLIMIT`, `GOGC`, `GOMAXPROCS`), such as `LD_PRELOAD` or `PATH`,
   or a `LOGLINE_VECTOR_BINARY` naming another program than the
   installed Vector, stops the restore the same way (D417-15). If
   you made that configuration yourself, `--allow-executable-config`
   restores it; like `--allow-unsealed` it is on the command line alone,
   for root on the host. Outside a restore, commands take only those
   variables from `engine.env` whatever the file says; the engine's own
   service still gets every line.
3. **Asks** (unless `--yes`).
4. **Pre-restore copy**: the current files as `pre-restore-<time>.tar.gz`
   in the backups directory (the last three are kept), so a restore can be
   undone with another restore. (`logline upgrade` takes a complete
   backup the same way as `pre-upgrade-<time>.tar.gz`, keeping two;
   restore it like any other.)
5. **Stages** the files into `/etc/logline.restore` and
   `/var/lib/logline/engine.restore`, checking every hash again as it
   writes, and applies modes and owners from the manifest (only the
   platform's own accounts; anything else becomes root; no setuid).
   Then **reads the staged configuration** step 9 works from: the
   archive's `install.json` must read and the passwords in it open with
   its master key, or the restore stops here, nothing changed (before
   1.6 such a backup was swapped in and step 9 only warned).
6. **Restores the events table next to the live one**
   (`RESTORE TABLE logline.events AS logline.events_restore`) while the
   live one keeps serving. A failure here changes nothing. Where the
   backup or the host is a replica the scratch table is created first
   in the live table's form ("On a cluster" above).
7. **Stops** the engine and Vector.
8. **Swaps the staged directories in** and removes the old ones, keeping
   the live audit log (it is a record, so it is not rolled back) and the
   host's own cluster files. A failure here puts the old directories
   back, drops the staged table and starts the engine and Vector again.
   From the file swap on, the restore runs to the end even on Ctrl-C.
9. **Writes this version's configuration for this host**: the archive
   brought its release's `/etc/logline` back, so `config.xml`, the
   `logline_search` profile and limits in `users.xml`, `engine.env` and
   `install.json` are derived again the way `sudo logline tune` derives
   them, for this engine version and this host's RAM, keeping the
   restored passwords, a profile forced at install, the operator's
   `engine.local.env` and the store the archive names. On a cluster node,
   or from a cluster node's backup, the listen addresses and the
   accounts' networks are this host's own. An archive taken by an older
   release therefore leaves no older search profile or limits behind, and
   one taken on another host is sized for this one; `--dry-run` says so,
   naming the release that took the archive.
10. **Swaps the tables** with `EXCHANGE TABLES` and keeps the replaced one
    as `logline.events_pre_restore` (replacing an older one), so the events
    ingested since the backup are not lost yet; on a data node the live
    table takes the backup's partitions instead, and the other node
    follows.
11. **Restarts** ClickHouse (it starts on the users.xml and config.xml just
    written), then **brings the restored table to this version's schema**:
    a backup brings the events table back as the version that took it
    made it, so the skip indexes and codecs this version adds are put on
    it, as an upgrade does. The index build runs over the restored events
    in the background; searches are correct meanwhile, and doctor shows it
    under `events schema`.
12. **Restarts** the helper, Vector and the engine, and **runs doctor**.

Should the configuration step fail all the same (step 5 has read what
it reads), the restore says so and goes on;
`sudo logline tune` writes the search profile and limits again, and a
re-run of `sudo logline install` rewrites everything.

Searches after a restore see the backup's events. Those ingested since are
in `logline.events_pre_restore` until you drop it, which doctor reminds you
of; it takes as much disk as it did as the live table:

```bash
sudo logline restore --drop-replaced     # once you are happy with the restore
```

### On a new host

Install first (same version), copy both parts over, then restore:

```bash
sudo logline install --yes
sudo install -o root -g root -m 0600 logline-20261106T023512Z.tar.gz /var/lib/logline/backups/
sudo cp -a clickhouse-backups/logline-20261106T023512Z /var/lib/logline/clickhouse-backups/
sudo chown -R logline-clickhouse: /var/lib/logline/clickhouse-backups/logline-20261106T023512Z
sudo logline restore logline-20261106T023512Z
```

For an increment, copy every backup in its chain the same way, archive
and ClickHouse part each (`logline backup list` on the old host shows
what each rests on; the manifest's `chain` lists them all), or set the
backup target on the new host and let `--from-remote` fetch the chain.

The restored `/etc/logline` brings the old host's CA, certificate and
ClickHouse password with it. If the host name changed, re-run
`logline install --name <new name>` afterwards to reissue the certificate.

## From the UI

Settings, **Backups** (the `operations.run` capability:
administrators) runs the commands of this page through the root helper,
each as a job on the host ([SETTINGS.md](SETTINGS.md), "Steps through
the helper"): the page shows the command it runs and its output as it
comes, word for word, refusals included, and a closed tab or a restart
of the engine stops nothing; **Recent steps** (under History) lists
the last ones with who ran them, to follow one again. The page opens with a header that
says what it is for and links here, then, from the top:

- **What needs attention**: a backup that failed (or whose copy did,
  with the reason; softened once a check of the target has passed
  since), a target the nightly backup cannot use, no target at all,
  copies that are not encrypted, the newest copy made before the
  passphrase, and a host without the root helper. Each has its way out
  beside it: back up now, test again, choose a target, set a passphrase,
  seal.
- **The status row**: five tiles, each with its state in a word and an
  icon and, when something needs doing, the one button that does it.
  **Last backup** (the last that worked, or none yet, or the failure
  since with its reason); **Events** (whether the newest backup has the
  events table, a complete copy or the changes since the last one, or
  left it out, with the age of the last one that had it); **Target**
  (the place, and whether it is set, reachable from the nightly
  backup's sandbox at the last check and when, and sealed; the space
  there for a directory on this host); **Next backup** (the next
  nightly run, its window in your time and the host's time, and how
  many are kept); **Space here** (the free space of the disk the backups
  are on, as a bar with the 80% and 90% marks, and how many backups and
  their size).
- **Back up now**: `logline backup`, with options for files only
  (`--no-clickhouse`), a full copy (`--full`, which files only clears:
  they exclude each other) and this host only (`--local-only`), each
  with a tip saying what it does; on a host installed less than a day
  and a half ago, a files-only run before the nightly timer's first
  backup is not called stale; its numbered phases show as a progress bar
  and its output as it comes. **Seal at the target** (`logline backup
  seal`, with a passphrase set) copies the newest backup again,
  encrypted, with the ones it rests on. **Test the target** is `logline
  backup target test`, here and in the nightly backup's sandbox.
- **Where backups go**: the target there is now (place, kind, the last
  check, sealed or not), then the form to change it: the kind (a
  directory on the host, an S3-compatible bucket, another host over
  SFTP) and its fields. **Test** runs `logline backup target set ...
  --test`: every check `set` makes, the probe written, read back and
  removed, for a directory on this host again inside the nightly
  backup's sandbox, and nothing stored; a target off the host may be
  tested before the passphrase is set, and the form says that saving it
  needs one. **Save** runs `logline backup target set`. The secret key,
  the password or the private key goes to the helper, into a root-only
  file the command reads with its `--secret-key-file`, `--password-file`
  or `--key-file` and that is removed when it ends; the master-key store
  keeps it, and the page never shows it back. The first try at an SFTP
  host prints its key's fingerprint, which the page offers for the next
  try once it is checked on that host. **Keep backups on this host**
  (`target none`) and **Forget the target** (`target clear`, asked
  first) run the other subcommands.
- **Schedule and keeping**: the next run, then the time the nightly
  backup starts (host time; `logline backup schedule HH:MM`) and how
  many are kept (`logline backup keep N`).
- **Restore**: the two kinds of restore side by side, then the backups.
  **On this host**: each archive with when, complete or the changes
  since which one, its size, whether its copy reached the target and
  sealed, and when it was last verified ("when made" until it is
  verified again). **Verify** runs `logline backup verify <name>`. **At
  the target**: **List the backups at the target** runs `logline backup
  list --remote` (the credentials are root's) with what each copy
  holds, whether it is encrypted (when this host's record knows) and
  when it was last verified there; **Verify** runs `logline backup
  verify --remote <name>`, which reads the copy back from the target
  completely, opening it with the passphrase, and writes nothing.
  **Restore...** beside a backup, here or at the target, shows the exact
  commands for the host's shell (`sudo logline restore --dry-run
  [--from-remote] [--no-clickhouse] <name>`, then the same without
  `--dry-run`) to copy, and **Dry run from here** runs the dry run,
  whose words the page shows; once it passed, the page says what the
  restore replaces (the CLI's confirmation, in the same terms) and asks
  for the backup's name to be typed before it runs `logline restore
  --keep-system-config --yes` with the same options. The restore from
  the page brings back the events and the engine's data and leaves
  `/etc/logline` and the units as they are ("Two kinds of restore"
  above); the panel and the job's output end with the command that
  brings the system configuration back from the host's shell. The
  commands shown for the shell are the full restore. The helper refuses
  a restore that no dry run with the same name and options preceded
  within a day, and records it in its own log before it starts. The
  engine and Vector stop while it runs; the page waits for them and
  picks the job up again.
- **Seal and passphrase**: **Generate a passphrase** (`backup
  passphrase generate`), or a file the browser reads and sends (`backup
  passphrase set --from`, the file root's and removed after), with
  **Replace the passphrase** for `--replace` once one is set, and **Seal
  the newest backup at the target**. The passphrase is never shown on
  the page: `sudo cat /etc/logline/backup-passphrase` on the host shows
  it, to keep a copy apart from the host.
- **History**: the last 14 days as a strip (backed up, not copied,
  failed, no record), then the backups on this host and the last
  failure, newest first; older backups leave the list as the nightly run
  stops keeping them. Under it, **Recent steps**: the steps run from
this page.

## Audit

Both actions are written to the audit log and so to `index=_audit`:

| Event | Details |
|---|---|
| `backup.run` | name, archive, size, files, rows, whether the events table was included, duration, pruned names; with a backup target `copy` (the target), `copied`, `copy_objects` and `copy_bytes`, or `copy_error`; `via` is `timer` for the nightly run, `cli` otherwise; on failure `ok=false` and the error |
| `backup.target.set`, `backup.target.clear` | the target (`s3://bucket/prefix`) set or cleared; never the credentials |
| `backup.passphrase.generate`, `backup.passphrase.set` | the passphrase file written; never the passphrase |
| `backup.seal` | `backup seal` copied a backup and the ones it rests on to the target again, sealed: the target, the chain, the objects |
| `backup.restore` | the archive, whether the events table was restored, the pre-restore copy's name; `ok` and the error |
| `backup.drop_replaced` | `restore --drop-replaced` dropped `events_pre_restore` |
| `backup.keep` | `backup keep N` changed how many nightly backups the host keeps |
| `backup.schedule` | `backup schedule HH:MM` changed when the nightly backup starts |
| `backup.verify` | `backup verify` read a backup back: the name, `remote`, `ok` and the error |
| `ops.start`, `ops.<step>` | a step from the Backups page: its start by the engine, its end (`ops.backup`, `ops.restore`, `ops.backup-target-set`, ...) with the command, the exit status and the seconds; the command's own events above name the same account |

```
index=_audit event=backup.* | table _time, event, actor, via, ok, target, error
```

## Not yet

- `--to` for the ClickHouse part (it always stays on the `backups`
  disk; copy the directory yourself, or use a backup target).
- Multipart uploads for an object over 5 GB to an `s3` target, Azure
  Blob as a target kind, and copying the `pre-upgrade` backups.
- Encrypting the backups on the host itself (they sit beside the master
  key there, and ClickHouse reads its backups disk in the clear).
- A target with a passphrase that refuses new plain objects itself (the
  refusal is the restore's).
- The space left at an `s3` or `sftp` target (the page shows it for a
  directory on this host only), and a verification of a whole chain at
  the target in one step (`backup verify --remote` reads the backup and
  checks that the ones it rests on are there).
- A restore from the page runs on the node it is asked on; on a
  cluster it does what "On a cluster" above says, and whatever the
  other nodes need stays the operator's, from a shell. (A failed or late
  backup raises the built-in `backup-stale` alert, and a target the
  nightly backup cannot reach `backup-target-access`, [ALERTS.md](ALERTS.md).)
