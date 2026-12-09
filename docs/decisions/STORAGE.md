# Growing the disk: decisions for review (#28)

Written for the owner before the merge of `logline storage`. Each decision
says what was built, why, and what else was possible; the one that was
open (2, the restart) was agreed in review, and the review's findings
on failure handling are decision 11. Numbered D28-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[INSTALL.md](../INSTALL.md), "Growing the disk".

Every ClickHouse rule below was checked against 26.8.34.13 in a container
before the code was written, and the integration test runs the steps on it.

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | The policy | `logline`: one JBOD volume named `default` holding ClickHouse's data disk and every added disk; least used first | proposed |
| 2 | A restart on add | ClickHouse restarts once per added disk (its systemd sandbox sees a new path only after a restart); a failed restart puts the previous configuration back | agreed (DESIGN.md said no downtime; one restart it is) |
| 3 | Removing a disk | drain and retire; ClickHouse never lets a disk leave a policy | proposed (differs from the issue) |
| 4 | Rebalancing | oldest parts first, until the disks are within 10% of each other, in the foreground, resumable | proposed |
| 5 | A disk must be its own volume | refused on ClickHouse's data filesystem unless `--force` | proposed |
| 6 | The forecast | bytes a day from the last three complete daily partitions against the space left; warn under 30 days, fail under 7 | proposed |
| 7 | Moving the data root | a documented procedure (stop, rsync, verify, bind mount, start, doctor), not a command | proposed |
| 8 | Files | `config.d/storage.xml`, a unit drop-in, `/etc/logline/storage.json` | proposed |
| 9 | Uninstall and purge | the drop-in goes; `--purge` removes the added disks' `clickhouse` directories, not the volumes | proposed |
| 10 | Restore | a restore needs the same disks added first | proposed (host test) |
| 11 | Failure handling (from review) | a failed restart puts the previous files back; a refused move fails the run; a drain reports empty only when nothing is left; one directory is never two disks; `doctor` checks the disks' directories and the policy | built (host test for the restart and the directories) |

## 1. The policy

ClickHouse moves a table from its default policy only to a policy that
contains the default policy's volume, by name: `default`. A policy can
never lose a volume or a disk once loaded, not even on a reload. So the
`logline` policy has exactly one volume, named `default`, with
ClickHouse's own data disk first and each added disk after it. Inside it
new parts go to the disk with the most free space (`least_used`). Hot and
cold tiers (DESIGN.md 8.1) would add volumes later; that is possible,
since adding is allowed, removing is not.

## 2. One restart per added disk (agreed)

DESIGN.md 8.1 says "no downtime". ClickHouse itself takes a new disk on
`SYSTEM RELOAD CONFIG`, without a restart (checked). But Logline runs it
under systemd with `ProtectSystem=strict` and an explicit
`ReadWritePaths`, and a unit's file namespace is set when it starts, so a
new path is read-only to ClickHouse until a restart. `add-disk` therefore
writes a drop-in and restarts ClickHouse once. That is a pause of seconds:
searches fail meanwhile, and Vector keeps events in its disk buffer and
retries.

Options:

- **Restart on add** (built).
- **Allow a parent ahead of time:** the installer adds `/mnt` (or a
  configurable path) to ClickHouse's `ReadWritePaths`, and disks mounted
  under it need no restart. That widens the sandbox for everything under
  that path.
- **Write the restart into a maintenance window:** `add-disk --later`
  writes the files and leaves the restart to the operator.

Recommended: keep the restart, and add `--later` if a site needs to pick
the moment.

**Agreed in review: the one restart stays.** Since the three files are
committed before it, `add-disk` keeps the previous `storage.xml`,
drop-in and `storage.json` and, if ClickHouse does not come back or
comes back without the disk, puts them back (removes them when there
were none), restarts ClickHouse on them and fails saying so; the
disk's empty `clickhouse` directory is left on the volume. If the
restart succeeded but the table did not move to the `logline` policy,
the disk stays configured, the error names `logline storage
use-policy`, which retries that one step, and `doctor` and `storage
list` report the disks that take no parts until it runs.

## 3. Removing a disk: drain and retire

ClickHouse refuses on reload a policy that has lost a disk it had
(checked: "shall contain disks of the old storage policy"). A disk can
never truly leave the events table's policy. `remove-disk` instead:

- gives the disk a `keep_free_space_bytes` larger than any disk, on a
  reload with no restart, so ClickHouse sees it as full and puts nothing
  new there (checked: a move to it fails with "Not enough space");
- moves its parts to the others.

The entry stays, with an empty directory. ClickHouse needs that directory
to start, retired or not: the check that it recreates a missing one was
made in a container without the unit's sandbox, and under
`ProtectSystem=strict` it cannot create it. So the volume can be
unmounted, but an empty directory goes in its place on the root
filesystem (INSTALL.md shows the two commands), and `doctor` warns while
it is missing. The drop-in lists each disk as `ReadWritePaths=-<path>`:
the `-` makes systemd skip a missing path rather than fail the unit's
namespace setup, so the failure to start, when there is one, is
ClickHouse's own and in its log. The issue says remove-disk "refuses
while data remains"; this one empties the disk first and says when it is
done.

## 4. Rebalancing

After `add-disk`, and on `rebalance`, parts move oldest first from the
fullest disk to the emptiest, one `MOVE PART` at a time, until the disks
are within 10% (`--spread`) of each other. `--max-gib` caps a run. Moving
the oldest first keeps today's busy partitions where they are. A part
that merged away while queued is skipped, and only that: ClickHouse's
"no such part" answer (`NO_SUCH_DATA_PART`). Any other refusal (the
target filled, the part locked by a merge) leaves the part where it is;
the run moves the rest, then fails counting the parts left and quoting
the first reason, so a drain never ends in "may be unmounted" with
parts still there. It runs in the foreground with a line per part;
Ctrl-C stops it and `rebalance` resumes it. `doctor` and the Health
page warn when the disks are more than 20% apart, and show moves
running.

`remove-disk` reports a disk empty only when `system.parts` has no part
on it, active or outdated (the old copy of a moved or merged part stays
for `old_parts_lifetime`, eight minutes by default, before ClickHouse
deletes it), and `system.moves` has nothing on its way there. Until
then it says what remains and exits non-zero; run again a few minutes
later.

*Alternative:* a background service doing the moves. It would need a
unit, a lock and progress reporting for what is, after an add, a single
run.

## 5. A disk must be its own volume

`add-disk` refuses a path on the same filesystem as ClickHouse's data,
because it adds no space and only splits the parts. `--force` allows it,
which is how the tests and a rehearsal run it; `storage.json` records
such a disk as forced so `doctor` does not expect a mount there. A path
that names ClickHouse's data directory or an added disk under another
name (a symlink, a bind mount), or contains or lies inside one, is
refused even with `--force`: paths are compared with symlinks resolved
and by device and inode, so one directory is never two disks.

`doctor` also checks each added disk's directory on the host: it must
exist (ClickHouse needs it to start, and cannot create it in its
sandbox), be owned and writable by ClickHouse's user and, for a live
disk, be a mounted volume. A missing live disk's directory fails, a
missing retired one warns; a live disk whose path is on the same
filesystem as its parent fails, since ClickHouse is then writing new
parts to the root filesystem while the parts on the volume are
unreachable. Each message carries the commands that fix it.

## 6. The forecast

The events table is partitioned by day. The bytes a day are the average
of the last three complete days' partitions, leaving out today's, which
is still growing. The space left is what ClickHouse may still use on the
disks it can write to (not retired). Days left is space over bytes a day:
a warning under 30 days, a failure under 7, nothing until a full day
exists. It shows in `doctor`, on the Health page and in `storage list`.

It assumes the next days look like the last three. A source added
yesterday makes it pessimistic for a few days, and merges make a day
smaller as they compact it. The default disk's free space is that of
the data directory's filesystem (`system.disks` reports it net of
ClickHouse's own reservations), which logs, Vector's disk buffer and
backups draw on too, so the forecast is an upper bound by that much;
`doctor` and `storage list` say how much of the free space is that
shared part. An added disk is the events table's alone, and one
directory is never counted twice (section 5).

## 7. Moving the data root

The issue asks for a documented way. INSTALL.md has it: stop, rsync, a
second rsync with `--checksum` that should send nothing, keep the old
copy, bind-mount the new one at `/var/lib/logline`, start, doctor, then
delete the old copy. Every path stays the same, so nothing is
reconfigured. A `logline storage move` command (DESIGN.md 8.1) can wrap
it later.

## 8. Files

| File | What |
|---|---|
| `/etc/logline/clickhouse/config.d/storage.xml` | the disks and the policy; re-running the installer rewrites `config.xml`, never this |
| `/etc/systemd/system/logline-clickhouse.service.d/disks.conf` | `ReadWritePaths=-<path>/clickhouse` for each added disk (the `-`: a missing path does not keep the unit from starting) |
| `/etc/logline/storage.json` | the disks added, in order, retired or not |

All three are under `/etc`, so backups carry them.

## 9. Uninstall and purge

`uninstall` now removes the drop-in directory with the unit files.
`--purge` also removes each added disk's `clickhouse` directory (it is
ClickHouse's data, as `/var/lib/logline` is), but not the mounted volume
or anything else on it.

## 10. Restore

A ClickHouse backup of the events table records its policy. Restoring it
on a fresh host means adding the same disks first, in the same order;
`storage.json` in the backup lists them. BACKUP.md says so. That needs the
host to confirm.

## 11. Failure handling, from the review

The review of this pull request asked for data safety first. What
changed, each described where it belongs above:

- a failed restart on `add-disk` puts the previous files back and
  restarts ClickHouse on them; a failed policy switch is retried with
  `storage use-policy` (section 2);
- the drop-in's `-` prefix, the empty directory a retired disk needs
  after unmounting, and `doctor`'s check of each disk's directory,
  owner and mount (sections 3 and 5);
- a path that names the data directory or an added disk under another
  name, or contains or lies inside one, is refused (section 5);
- only a vanished part is skipped; any other refused move fails the
  run, and a drain reports empty only when no part, active or outdated,
  and no move remains (section 4);
- the forecast names the shared part of the free space (section 6).

## For the owner to test

Make a second volume on the container recipe or the test host, as root:

```bash
truncate -s 5G /var/tmp/disk2.img
mkfs.ext4 -q /var/tmp/disk2.img
mkdir -p /mnt/data2 && mount -o loop /var/tmp/disk2.img /mnt/data2
```

1. **Add.** `sudo logline storage add-disk /mnt/data2`: ClickHouse
   restarts once and the events table moves to the `logline` policy.
   Parts move over until the disks are within 10%. `logline storage
   list` shows both disks with parts; `systemctl cat logline-clickhouse`
   shows the drop-in; `doctor` passes.
   - *A failed add.* Make the unit fail to start first:
     `printf '[Service]\nExecStartPre=/bin/false\n' >
     /etc/systemd/system/logline-clickhouse.service.d/fail.conf`, then
     `sudo logline storage add-disk /mnt/data3` (a second loop volume):
     it fails, saying the previous configuration is back but ClickHouse
     did not come back on it; `storage.json` and `storage.xml` do not
     mention data3, `disks.conf` is as before. Remove `fail.conf`,
     `systemctl daemon-reload`, restart ClickHouse: `doctor` passes and
     the table is unchanged. Then add `/mnt/data3` for real.
2. **Ingest continues.** During and after the add, events keep arriving
   (Vector buffered through the restart). New parts land on both disks.
3. **Refusals.** `add-disk /var/tmp` (same filesystem as the data) is
   refused; adding `/mnt/data2` twice is refused.
4. **Remove.** `sudo logline storage remove-disk data2`: parts move back
   with no restart, and `storage list` shows data2 retired and empty.
   `umount /mnt/data2`, then `systemctl restart logline-clickhouse`: it
   does not start (`journalctl -u logline-clickhouse` shows ClickHouse
   unable to create `/mnt/data2/clickhouse`, not a systemd namespace
   error), and `doctor` warns with the fix. `mkdir -p
   /mnt/data2/clickhouse && chown logline-clickhouse:
   /mnt/data2/clickhouse`, restart again: it starts, `doctor` passes, and
   new parts never land on data2.
   - *A live disk unmounted*, before retiring (or on a second volume):
     `systemctl stop logline-clickhouse`, `umount /mnt/data2`, start:
     ClickHouse does not start and `doctor` fails on the missing
     directory. `mkdir -p /mnt/data2/clickhouse && chown
     logline-clickhouse: /mnt/data2/clickhouse`, start: it runs and
     `doctor` fails on "not a mounted volume". Mount it back and restart:
     `doctor` passes.
5. **Forecast.** After three days of events, `doctor` shows "full in N
   days at X a day". On a small loop disk, filling it makes the check
   warn, then fail.
6. **Rebalance.** Fill one disk more than the other (for example add a
   second loop volume later), then `logline storage rebalance` evens them
   out; `--max-gib 1` stops after about a gigabyte.
7. **Backup and restore with two disks.** `logline backup`, then on a
   fresh host add the same disk, then `logline restore`: the events come
   back.
8. **Uninstall.** `logline uninstall` removes the drop-in;
   `--purge` removes `/mnt/data2/clickhouse` and leaves `/mnt/data2`.

### What already ran

- `gofmt -l .` empty, `go vet ./...`, `go test -count=1 ./...`:
  - the rendered XML and drop-in;
  - add-disk and remove-disk in a rehearsal (files, naming, refusals);
  - the disks check: a live disk's missing directory fails and a
    retired one's warns, each with its fix;
  - the rollback against a ClickHouse stand-in and a failing restart:
    the files go back (or away, for the first disk), ClickHouse is
    restarted once more, the directory stays, and a failed policy
    switch keeps the disk and names use-policy;
  - the move logic against a ClickHouse stand-in (rebalance stops
    within the spread, oldest first, a merged-away part skipped, a
    refused part left and counted in the error, drain, no disk left,
    and an outdated part keeping a drained disk from reading empty).
- `go test -tags integration ./...` with `LOGLINE_CH_CONTAINER` naming
  the ClickHouse 26.8.34.13 container:
  - the rendered configuration accepted on a restart;
  - the events table moved to the `logline` policy;
  - parts moved to the new disk;
  - retiring by reload, after which a move to the disk is refused for
    space and new inserts never land there;
  - draining moved every part back;
  - the forecast from three complete days.

  The container's configuration is put back afterwards.
- Not run: a systemd host, the unit drop-in and restart, the rollback
  of a failed restart, a real second volume, unmounting (and `doctor`
  on the missing directory and the unmounted path), restore with two
  disks.
