# Configuration in git: design for review (#29)

Issue #29 asks for the design to be settled before code: the file layout
in the repository, what a partial restore means, and whether git is
shelled out to or written in-process. This document proposes an answer
to each, with the other choices the work depends on, so the owner can
agree or change them before anything is built. All four steps of the
order of work below are built ([../CONFIG-HISTORY.md](../CONFIG-HISTORY.md)
is the user-facing description). The
decisions are numbered (D29-n) and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md).

## What it is for

Every change to a tenant's configuration (inputs, sourcetypes,
dashboards, users, roles, later saved searches, alerts, lookups, macros
and settings) becomes a commit in a local git repository, with who made
it and the audit line's request id. That gives a history, a diff
between any two points and a restore of all or part of it, and the
repository can be mirrored to an external git server. It is version
history, not a backup: backups stay as they are, and they already carry
the repository because they take the whole data directory.

## How it fits the engine

**D29-1. The stores stay the source of truth; the repository mirrors
them.** The engine keeps reading `inputs.json`, `dashboards.json`,
`users.json`, `roles.json` and the rest as it does now. After a change
succeeds, the engine exports a normalized snapshot of the configuration
into a working tree and commits it. Git is never on the read path, and
a failure to commit cannot lose or block a change (D29-8). The other
way round, the repository's working tree becoming the store, would make
every read depend on git, and a half-written working tree would become
the engine's state. Moving the stores to SQLite later does not change
the repository: it is an export either way.

**D29-2. Every writer commits.** The server commits after a change from
the UI or API, and the CLI (`logline inputs ...`, `users ...`,
`roles ...`, `sourcetypes ...`) commits after its own. Both go through
one package (`internal/confgit`) holding a lock file in the data
directory, so two writers cannot interleave. A change made by editing a
JSON file by hand shows up in the next commit as an unattributed
"changed outside logline" commit, made when the engine notices the
file's timestamp change, as the auth store already does.

## The repository

**D29-3. Layout: one file per object, stable names, normalized JSON.**

```
config.git/                    bare repository, under the data directory
worktree (internal, not shown to users):
  README.md                    generated: what this repository is and is not
  inputs/<id>.json
  sourcetypes/<name>.json      custom, imported and changed library ones (#31)
  dashboards/<id>.json
  users/<name>.json
  roles/<name>.json            custom roles, and changes to built-in ones
  sso.json                     the SSO group mapping
  searches/<id>.json           later: saved searches, alerts, macros
  lookups/<name>.csv           later
  settings.json                later
```

Each file is the object as the API returns it, minus the fields in
D29-4, written with sorted keys, two-space indentation, LF line endings
and a final newline, so a change of one field is a one-line diff and
nothing moves between commits. A file is named after its object's id.
Inputs, dashboards, users and roles already restrict ids to lower-case
`a-z0-9._-`, which is safe everywhere. Sourcetype names also allow upper
case and `:` (`nginx:access`), and `:` is not a valid file name
character on Windows, while upper case would collide on the
case-insensitive file systems of Windows and macOS. So any character
outside `a-z0-9._-` is percent-encoded in the file name
(`nginx%3Aaccess.json`, `%57in%45vent%4Cog%3A...`). The encoding is
unambiguous and collision-free on every OS, and the real name stays
inside the file. Built-in sourcetypes and roles are not written unless a tenant
changed them: they come with the engine and would make every upgrade
look like a configuration change.

**D29-4. What is left out.** Secrets, and fields that change without
anyone changing the configuration:

| Object | Left out | Why |
|---|---|---|
| inputs | `token` (the HEC token) | secret; it stays in `inputs.json` and Vector's `secrets.json` |
| users | `password_hash`, `must_change_password`, `last_login` | secret, or activity rather than configuration |
| dashboards | `updated_at`, `updated_by` | the commit records both |
| roles, sso | `updated_at`, `updated_by` | the commit records both |
| (not exported) | `sessions/` (one document per login; `sessions.json` before #125), `tokens.json`, `history/`, `audit/`, `vector/` | secrets, activity, or generated |

**D29-5. A secret check refuses a commit that holds one.** Before every
commit the staged files are scanned for API tokens (`ll_...`), PHC
password hashes (`$argon2id$`), private keys (`-----BEGIN ... PRIVATE
KEY-----`), UUID-shaped values under a key named like `token`,
`secret`, `password` or `key`, and AWS-style access keys. A hit refuses
the commit, logs an error naming the file and the rule (never the
value), and raises a Health warning; the change itself stands (D29-8).
The exporter already leaves those fields out, so a hit means a new
field leaked through and needs a code fix.

**D29-6. Commit metadata ties the history to the audit log.**

```
Author:    jdoe <jdoe@logline>                (the actor; "cli" from the terminal)
Committer: logline <engine@logline>
Subject:   dashboard.update ops-overview
Body:      Request-Id: 7f2669a685156651
           Via: session
```

The subject is the audit event and its target, so the history reads
like the audit log and `index=_audit request_id=...` finds the same
change. One change is one commit. A restore is a commit with the
subject `config.restore <ref>` listing what it restored.

## The git question

**D29-7. Shell out to git** (recommended), rather than an in-process
implementation. Agreed 2026-11-08: shell out.

| | Shell out to `git` | In-process, on the git format |
|---|---|---|
| Code to own | small: run `git` with fixed arguments | about 1,500 lines: objects, trees, refs, a pack reader (an operator's `git gc` packs the objects), the push protocol over SSH |
| Host | needs `git` and `ssh` on the host | nothing extra |
| Dependencies | none in Go | `golang.org/x/crypto/ssh` for the push, already allowed |
| Push, gc, diff | git's own | ours, and the bugs in them are ours |
| Windows (the owner's machine) | git is installed with any GitHub workflow | works anywhere |
| Operators | stock git works on `config.git` and the remote | stock git works too: same format |

The no-dependencies rule is about the Go module graph; ClickHouse and
Vector are already programs the engine runs. Git is usually present on
Ubuntu Server but not on minimal or container images, so the installer
checks for it in preflight and installs `git` and `openssh-client`
with apt when they are missing (the first apt package the installer
installs, itself a small decision), and `doctor` checks them. The engine
runs git with a fixed environment (`GIT_CONFIG_NOSYSTEM=1`, `HOME` set
to the data directory, no hooks, `safe.directory` for the repository),
with arguments only, never through a shell, inside the unit's existing
sandbox (the data directory is already in `ReadWritePaths`).

If the owner prefers no host dependency, the in-process route is
workable. Its hard part is reading packs, since writing loose objects is
simple. Note it would also double the size of this feature's code.

## Restore

**D29-8. A failed commit never blocks or undoes a change.** The change
is already in the store and the audit log when the commit runs. A
failure (git missing, disk full, the secret check) is logged, raises a
Health warning, and the next successful commit picks the change up,
attributed to "several changes" with each audit request id listed. This
matches the issue's rule for the remote, applied to the local commit
too.

**D29-9. What a restore means.** Agreed 2026-11-08: accounts only with
`--users`.

- `logline config restore <ref>` (and the Configuration page) puts the
  whole configuration back as it was at `<ref>`: every object present
  then is written, every object added since is removed.
- `logline config restore <ref> <path>...` restores only those paths
  (`dashboards/ops.json`, or a whole kind: `dashboards/`). An object
  absent at `<ref>` is removed. This is the partial restore.
- Users are left out of a whole restore unless `--users` is given,
  because restoring accounts can lock people out. A restored account
  that no longer exists comes back disabled with a generated password,
  printed once, because the repository never had its hash.
- Secrets are never restored, because they were never committed. An
  input that still exists keeps its current HEC token, and an input that
  comes back gets a new token, printed once.
- A restore is validated through the stores first and is all or
  nothing. It is audited (`config.restore`) and committed.
- Restoring inputs or sourcetypes changes what Vector should run, so it
  ends with the same render, validate and diff as **Apply** on the
  Inputs page (#34). Vector restarts only on that confirmation.

## The remote

**D29-10. The remote is a push-only mirror.**

- `logline config remote set git@host:org/repo.git` generates an
  ed25519 deploy key (kept under the data directory, mode 0600, never
  committed) and prints the public half to add to the git server with
  write access.
- On first contact it shows the server's host key fingerprint, and the
  admin must confirm it (`--accept-host-key SHA256:...`). After that the
  key is pinned in a known-hosts file of its own.
- The engine pushes after each commit in the background, retrying with
  a backoff. It never force-pushes. If the remote has commits the local
  repository does not (someone else wrote to it), pushing stops and the
  Health page says so.
- Failures never block a change.
- Pulling configuration from the remote (configuration managed from
  git) is not part of this; it would make the remote a second source of
  truth.

## The Configuration page and the API

**D29-11.** An admin page (the `config.history` capability from #35):

- the history with author, time, subject and request id, filtered by
  kind or object;
- a diff between any commit and the one before it, or between any two;
- restore all or chosen paths, with a preview of what changes;
- the remote's state (last push, error).

API: `GET /api/config/log`, `GET /api/config/diff?from=&to=&path=`,
`POST /api/config/restore`, `GET/PUT /api/config/remote`. CLI:
`logline config log | diff <ref> [<ref>] | restore <ref> [path...] |
remote set|show|rm`.

## Order of work

1. Exporter, local commits from the server and the CLI, `config log`
   and `config diff`, the secret check, the initial commit of an
   existing installation ("import the configuration as it was"). Doctor
   and preflight checks for git.
2. Restore, whole and partial, with Apply for inputs.
3. The remote, with the deploy key and host key pinning.
4. The Configuration page.

Each is its own pull request. #35 (RBAC) should merge first: it adds
roles to the repository and the `config.history` capability the page
needs. #31 (sourcetype library) decides how an imported library
sourcetype is written (its library version goes into the file).

## Answered 2026-11-08

- **D29-7:** shell out to `git`.
- **D29-9:** accounts are in a whole restore only with `--users`.
- **D29-12:** yes, the installer may apt-install `git` and
  `openssh-client` when they are missing; `doctor` checks for them.

Everything else proposed above is agreed as written. Step 1 can start.

## Checked on the test host (2026-11-08)

- The Ubuntu 24.04 test host (the systemd container recipe, after
  `logline install`) has `git version 2.43.0` and
  `OpenSSH_9.6p1 Ubuntu-3ubuntu13.20`.
- As the engine's service user,
  `sudo -u logline env -i HOME=/var/lib/logline/engine git --version`
  runs and prints the same version.

A bare Ubuntu Server install still needs the preflight check and the
apt install of D29-12, since neither package is guaranteed there.

Already checked here: the proposed invocation (a bare repository with a
separate work tree, `GIT_CONFIG_NOSYSTEM`, no global config, no hooks,
the author and committer set from the environment) commits and logs as
D29-6 describes, with git 2.43.
