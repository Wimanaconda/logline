# Backups copied to an S3 bucket: decisions for review (#99)

Written for the owner with the pull request that copies every backup to an
S3-compatible bucket and restores from it. Numbered D99-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[BACKUP.md](../BACKUP.md) ("Copies off the host").

## 1. A mirror of the host's backup, not a second backup

**Built.** The copy is the backup as it is on the host: the archive, and
every file of the ClickHouse part, uploaded under the backup's name with
the manifest's SHA-256 as each upload's payload hash. ClickHouse's own
`BACKUP TABLE ... TO S3(...)` is not used.

**Why.** The manifest already carries a checksum of every file of both
parts, so the mirror can be verified object by object on the way up
(the store refuses a body that does not hash as declared) and on the way
back (each file is checked as it is written). A second ClickHouse backup
straight to the bucket would double the night's work, hand the bucket's
credentials to ClickHouse (and to its query log), and leave the engine
without checksums for what came back; a restore would have to trust the
store. ClickHouse's own backup format is the same on a disk and in a
bucket, so nothing is lost by copying the files ourselves.

**Else.** `BACKUP ... TO S3` with a named collection for the credentials:
less upload code, no host-side verification.

## 2. The copy follows the backup and never undoes it

**Built.** The upload starts after the archive has been written and read
back on the host. A copy that fails leaves the backup on the host
standing; the status file, the audit line, the command's exit code and
doctor's `backup` check all report the failure until a copy works.

**Why.** A bucket that is unreachable for a night should not cost the
night's backup. The operator learns of the failure in every place the
backup already reports, and the next backup, or `backup target test`,
shows whether it is fixed.

## 3. Standard library S3

**Built.** `internal/s3`: Signature Version 4 and the five calls the
copies need (put, head, get, delete, list), path-style URLs, about 300
lines. The signer is checked against the AWS documentation's test
vector, and the client against a signature-checking store (versitygw)
in the integration tests.

**Why.** The repository takes no third-party Go dependencies beyond
`golang.org/x`; the AWS SDK brings dozens. S3's REST surface for these
five calls is small and stable, and every compatible store speaks it.

**Else.** The AWS SDK, or MinIO's client library: multipart uploads and
every edge case for free, against the dependency rule.

## 4. One target, root-only, secret sealed

**Built.** One backup target per host, in `/etc/logline/backup-
target.json`, root 0600, the secret key sealed under the master key.
`logline backup target set` takes the secret from the environment or a
file, never the command line, and writes a probe object before storing
anything. There are no per-run `--s3` flags on `logline backup`.

**Why.** The nightly timer needs a stored target, and a stored secret
on this host is stored sealed, as every other secret is. A probe at
`set` catches a wrong key or a missing bucket when someone is there to
read the error. One target keeps the questions small; a second bucket
is a second host's job, or a bucket replication rule.

## 5. Restore fetches, then restores locally

**Built.** `logline restore --from-remote <name>` fetches the archive
into the backups directory and, once it verifies, the ClickHouse part
into the `backups` disk, checking every file against the manifest and
handing the tree to ClickHouse's user only when all of it matched. Then
the ordinary restore runs, with every check it already makes.

**Why.** One restore path, fully verified; ClickHouse never reads the
bucket, so the credentials stay with root and a restore on a host that
cannot reach the bucket from ClickHouse's sandbox still works. The cost
is the disk for the fetched part, which the host needs for the restore
anyway.
