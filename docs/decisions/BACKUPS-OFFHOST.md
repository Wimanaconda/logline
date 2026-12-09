# Backups off the host (#123): decisions for review

Written for the owner with the pull requests of the scaling track's first
issue: backups off the host by default, incremental, more targets.
Numbered D123-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[BACKUP.md](../BACKUP.md). The S3 target's own decisions (D99-n) stand
in [BACKUP-S3.md](BACKUP-S3.md).

## 1. One store interface, three kinds of target

**Built.** Everything the copy, the listing, the fetch and the retention
do goes through one small interface (put, head, get, delete, list) with
keys relative to the target's root. Three kinds implement it: `s3` (the
existing client), `path` (a directory on this host: a mounted share or
a second disk), `sftp` (a directory on another host). `logline backup
target set` infers the kind from the flags; everything downstream, from
`backup list --remote` to `restore --from-remote` and doctor's check, is
the same for all three.

**Why.** Not every operator has a bucket, and most who do not have a
NAS, a share or a second host. The layout under the root is identical
for every kind (`<name>.tar.gz`, `<name>/clickhouse/<path>`), so a
backup copied to a share and one copied to a bucket are the same thing
in a different place, and a future kind (Azure Blob) is one more
implementation, not a feature.

**Else.** Shelling out to `rclone` or `rsync`: every target for free,
and a dependency on a tool and its configuration outside the engine,
with no host-side verification of what arrived.

## 2. The SFTP client is the engine's own

**Built.** `internal/sftp`: SFTP version 3 over `golang.org/x/crypto/ssh`
(already a dependency for the configuration history's remote), about 500
lines: the handful of requests the copies need, pipelined so a part of
thousands of small files and an archive of gigabytes both move at the
link's speed, one connection shared by the copy's parallel workers. An
in-memory server (`internal/sftp/sftptest`) exercises it in the tests,
with a listing that pages and a rename that refuses to overwrite, as
OpenSSH's does.

**Why.** The repository's rule is no third-party Go dependencies beyond
`golang.org/x`; the usual SFTP library is one, and running the `sftp`
or `scp` binaries would need them installed, a known_hosts file to keep
and an output to parse. The protocol is small and stable, and speaking
it in-process gives verified writes (`.partial`, then size checked, then
renamed) and the pinned host key.

**Else.** Running commands over SSH (`cat >`, `sha256sum`) instead of
SFTP: simpler framing, but it needs a shell on the other side, which
rules out the chrooted `internal-sftp` accounts that are the right way
to give a backup host a door.

## 3. The host key is confirmed, not trusted on first use

**Built.** `set` for an `sftp` target connects, prints the fingerprint
of the key the host presents and stores nothing; run again with
`--host-key SHA256:...` matching, it pins that key in the target file.
Every later connection refuses any other key before authenticating.

**Why.** The copies carry every secret of the install. A client that
accepted whatever key the host showed the first night would hand them
to whoever answered. The confirmation costs one extra command and is
what `ssh` itself asks a person to do.

**Else.** Trust on first use, with the fingerprint logged: one command,
and the night the target is set is the night it matters.

## 4. A `path` target is checked against the install and its mount

**Built.** A path under `/var/lib/logline` or `/etc/logline` is refused;
a path on the same disk as the data is accepted with a warning. `set`
records whether the path is a mount point, and a copy later refuses
when it finds the directory a plain one again (the share unmounted),
rather than writing onto the disk under it.

**Why.** The failure of a `path` target is silent by nature: a share
that fell off leaves an empty directory that takes writes happily, and
the operator learns of it when the disk fills or the host is gone. The
checks turn that into doctor's warning the next morning.

**Else.** A plain directory with no checks, documented: the simplest
code, and the way a quiet disaster gets built in.

## 5. A complete copy weekly, an increment nightly, the chain in the manifest

**Built.** The nightly backup takes the events table as an increment on
the night before (`BACKUP TABLE ... SETTINGS base_backup = Disk('backups',
'<base>')`) when the newest backup in the directory has its part on the
disk, its archive verifies, and the complete copy its chain rests on is
younger than seven days; otherwise, and on `--full`, a complete copy.
The manifest records the base and the whole chain, root first. A
restore verifies each link's part against that link's own archive before
ClickHouse reads any of it, and names a missing link with `--from-remote`
as the way to fetch the chain; `--from-remote` fetches the chain;
doctor's archive check warns when a link's part is gone. `pre-restore`,
`pre-upgrade` and `--to` backups stay complete and independent.

**Why.** The complete copy of a terabyte table every night was the bulk
of the night's work and of the target's space; an increment is a day's
ingestion. Seven days bounds the chain, so a restore reads at most eight
parts and a damaged link costs at most a week of nights. The chain is
written into each manifest rather than read back from ClickHouse's
`.backup` files so the archive alone says what a restore needs, on a
host that has nothing else. ClickHouse reports a missing base late and
in its own words (`BACKUP_NOT_FOUND`), hence the check up front.

**Else.** A complete copy every night (what was): simplest, and the
cost that #123 exists to remove. Increments without a weekly complete
copy: the chain grows without bound and one damaged link loses
everything after it. Reading the chain from the `.backup` files at
restore time: works on the host, says nothing on a bare one.

## 6. Retention keeps what a kept backup rests on

**Built.** When the newest `N` are kept, a backup that any kept backup's
chain names is kept too, and the log says which backup it is kept for;
it goes once nothing rests on it. The same rule prunes the copies at the
target. With the default seven and a complete copy every seven days,
the disk holds at most two complete copies and the increments between.

**Why.** An increment without its chain is not a backup; a count that
removed the complete copy a kept increment rests on would be removing
the week's backups while reporting seven kept.

**Else.** Count chains instead of backups: simpler to reason about, but
`--backup-keep 7` would then mean seven weeks of nightly backups, a
different promise from the one the installer made.

## 7. Doctor warns, the install summary points, `backup target none` opts out

**Built.** A new `backup target` check warns while no target is set
("backups stay on this host alone; a lost disk or host takes them too")
with the `set` command and `logline backup target none` as the two ways
out; `none` writes `{"type":"none"}` to the target file and the check
reports the choice as its ok line; `clear` removes either. The install
summary's Backups line says which of the three states the host is in.
The target itself is set with `backup target set`, not an installer
flag.

**Why.** "Off the host by default" has to be a nag, not a default
value: there is no target the installer could choose for a host it knows
nothing about, and a wrong one (a directory on the same disk) would be
worse than none. The warning is the default; the opt-out exists so a
deliberate single-disk host (a homelab, a test box) can have a clean
doctor without lying about a target. `set` stays its own command
because it probes the store and, for `sftp`, has to be run twice to
confirm the host key; an installer flag could do neither honestly.

**Else.** Installer flags for every kind: ten flags that cannot probe
or confirm, and an install that fails on a typo in a bucket name.
Asking interactively: `install --yes` is how it is run.

## 8. With a target, the host keeps the current chain; the target keeps the count

**Built.** Once the night's copy worked, local retention keeps the
newest backup of the events table and everything back to its complete
copy (and any later files-only backups), and the target is pruned by
its own count: the newest `N` names under the prefix and the backups
they rest on, the chain read from each part's `.backup` file at the
target. When the copy failed or was skipped, the host keeps `N` as
without a target and removes from the target only what it removed from
itself; the next copy that works first copies whatever of the chain
the target lacks (the test host showed an increment at the target
resting on one that was never copied).

**Why.** This is the disk saving the issue promised: with a target the
host needs one copy of the table, not two. Counting at the target by
its own names makes the target's retention independent of what the
host still remembers, which after a reinstall is nothing. Falling back
to `N` on a failed copy means a target outage never costs a backup that
exists nowhere else.

**Else.** Pruning the target only by what the host pruned (what was):
simple, but the host would have to keep `N` to drive it, and the disk
saving is gone. Keeping one backup locally regardless of chains: an
increment alone does not restore.

## 9. The page reads an index root writes

**Built.** `/var/lib/logline/backup-index.json` (root-written, 0640,
the engine's group): the target's state and every backup on the host
with its size, kind, base, chain and whether its copy reached the
target, rewritten after every backup, `--from-remote` fetch and
`backup target` change. The engine serves it with the status file as
`GET /api/backups`, and the Storage page's Backups panel renders it.

**Why.** The backups directory and the target file are root's alone,
and should stay so (archives carry the master key). The engine cannot
list them; the root helper could, but every listing through it is a
privileged call for a page refresh. A file root writes when the facts
change is the same pattern as `backup-status.json`, costs nothing at
read time and keeps the helper's allowlist short.

**Else.** A `backups list` action in the helper: a root round trip per
page view, and the helper grows a reporting surface. Loosening the
backups directory's mode: the archives hold secrets.

## Moved out

Encrypted archives have their own issue, #140: a passphrase separate
from the master key (the archive carries that), the ClickHouse part's
thousands of files encrypted on the way to the target, and a restore
that asks for it. The failed-backup alert exists as the built-in
`backup-stale` alert, which fires on a failed or late backup.
