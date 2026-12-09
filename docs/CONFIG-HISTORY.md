# The configuration history

Every change to the tenant's configuration becomes a commit in a git
repository under the engine's data directory, `config.git`: who made it,
when, through what, and the audit line's request id. That gives a
history of inputs, sourcetypes, dashboards, users, roles and the SSO
settings, a diff between any two points, and a restore of all or part of
it. It is version history, not a backup: backups stay as they
are ([BACKUP.md](BACKUP.md)), and they already carry the repository
because they take the whole data directory. The design and its
decisions are in [decisions/CONFIG-GIT.md](decisions/CONFIG-GIT.md)
(#29).

## How it works

The JSON stores stay the source of truth. After a change succeeds, the
engine exports a normalized snapshot of the configuration and commits
it; the CLI (`logline inputs ...`, `sourcetypes ...`, `users ...`,
`roles ...`) does the same after its own changes. Both go through one
package, `internal/confgit`, which takes a lock file in the repository
so the two cannot interleave, and which shells out to the host's `git`
with a fixed environment (no system or user configuration, `HOME` in
the data directory, no hooks, arguments only). The engine checks the
stores once a minute as well, so a file edited by hand shows up as a
commit with the subject `changed outside logline`.

Git is never on the read path, and a commit that fails (git missing,
the disk full, the secret check below) never blocks or undoes a change:
the change is in the store and the audit log already. The failure is
logged once, `doctor` and the Health page's `config history` check
report it, and the next successful commit picks the change up, with the
subject `several changes (n)` and each change's event, actor and request
id listed in the body.

### What a commit looks like

```
commit 3f1c2a…
Author: jdoe <jdoe@logline>
Commit: logline <engine@logline>

    dashboard.update ops-overview

    Request-Id: 7f2669a685156651
    Via: session
```

The author is the account that made the change (`cli` from the
terminal, `logline` for the engine's own commits), the subject is the
audit event and its target, and the body carries the request id, so
`index=_audit request_id=7f2669a685156651` finds the same change. One
change is one commit. The first commit, `config.import <host>`, is the
configuration as it was when the engine first ran with this version.

### What is in the repository

```
README.md                 what the repository is and is not
inputs/<id>.json          data inputs, without their HEC tokens or a
                          connector input's secrets
sourcetypes/<name>.json   custom, imported and changed library sourcetypes
dashboards/<id>.json      dashboards
users/<name>.json         accounts, without password hashes or activity
roles/<name>.json         custom roles and changed built-in ones
sso.json                  the SSO group mapping, the providers without their
                          secrets, and the engine's public URL
retention.json            how long each index keeps its events (RETENTION.md)
searches/<id>.json        saved searches, schedules and alerts, with their
                          actions' modes, messages and limits, without
                          their webhook URLs (ALERTS.md)
mail.json                 the SMTP settings without the password; absent
                          when no server is set
egress.json               the outbound proxy (mode, URL, user name,
                          no_proxy) and the trusted CA bundle, without the
                          proxy's password (OUTBOUND.md); absent until set
agent-groups/<name>.json  the collection agents' groups, each with its place
                          in the order as "order" and the version of each
                          configuration it runs (AGENT.md)
agent-configs/<name>.json the agents' configurations, every version kept
agents/<id>.json          each agent as operators set it (name, tags, the
                          group it was moved to, a pin, stopped reading, a
                          revocation) and the last action asked of it: a
                          record, which a restore does not bring back
lookups/<name>.json       lookups: the description, the fields, the
                          definition and a URL lookup's source without its
                          header value (LOOKUPS.md)
lookups/<name>.csv        a file lookup's rows, when the table is 1 MiB or less
apps.json                 the installed apps with their versions, sources and
                          what each owns, as a record (APPS.md)
field-extractions/<id>.json  field extractions: sourcetype, method, regex,
                          columns, keys or paths, fields, CIM names,
                          roles, on or off (EXTRACTIONS.md)
macros/<id>.json          search macros, named name or name(n) for n
                          arguments (SEARCH.md)
detections/<id>.json      the Sigma rules of the Detections page: the text,
                          settings, notes and state, as a record
                          (DETECTIONS.md)
detections-mapping.json   the operator's rows of the logsource table, a record
inbox-settings.json       the alert inbox's settings, a record (INBOX.md)
resource-guard.json       resource protection's thresholds, actions,
                          minimum days and protected indexes, a record
                          (RESOURCE-PROTECTION.md)
inbox-views/<id>.json     the alert inbox's shared views, a record
destinations/<id>.json    the chat and paging destinations without their
                          URLs, tokens and keys, a record (NOTIFICATIONS.md)
intel-feeds/<id>.json     the threat intelligence feeds without their keys,
                          state or refreshes, a record (INTEL.md)
intel-lists/<id>.json     a list feed's indicators, 1 MiB or less, a record
intel-allowlist.json      the allowlist, a record
intel-settings.json       the matching settings, a record
vuln-decisions/<key>.json the Vulnerabilities page's accepted risks and
                          mitigations, a record (VULNERABILITIES.md)
vuln-settings.json        when the platform is checked and who hears of
                          new findings, a record
cluster.json              on a cluster, its nodes (names, roles, addresses,
                          shards, Keeper ids, drained or moving), the join
                          bundles waiting (without their tokens' hashes)
                          and a shard being removed, a record without the
                          interserver credential (CLUSTER.md)
firewall.json             who may connect to Logline's own listeners: each
                          scope's mode, entries, TLS minimum and connection
                          limit, and a scope turned off from the host;
                          without the version, the trial and who wrote
                          last (FIREWALL.md)
```

Each file is the object as the API returns it, written with sorted
keys, two-space indentation, LF line endings and a final newline, so a
change of one field is a one-line diff. File names percent-encode every
character outside `a-z`, `0-9`, `.`, `_` and `-`: the sourcetype
`nginx:access` is `sourcetypes/nginx%3Aaccess.json`, which is safe on
every file system and distinct from `Nginx:Access`. Built-in
sourcetypes, roles and dashboards are not written unless a tenant
changed them; they come with the engine.

Left out, by design: HEC tokens (`token`, and each token's `secret`),
password hashes, `must_change_password` and `last_login` on accounts,
`updated_at` and `updated_by` on dashboards, roles and the SSO mapping
(the commit records both), the SSO providers' `client_secret` and
`bind_password`, `updated` and `updated_by` on the agents' groups, a
lookup's size, hash and times and a URL lookup's header value and
fetch status, and
the files that are secrets, activity or generated: `sessions/`,
`tokens.json`, `history/`, `audit/`, `vector/`. The collection agents
themselves (`agents.json`, with a hash of each one's secret) and their
enrollment keys (`agent-keys.json`) are a registry, not configuration,
and are not in it. A lookup's rows are in it only for a file lookup of
1 MiB or less: a KV store lookup's rows are written by searches and a URL
lookup's by its fetches, so they are data, and a larger table would
weigh down a repository that lives on the data disk. Writing a KV store
row therefore commits nothing, while a small file lookup that a
scheduled `outputlookup` rewrites commits each time its rows change. The
backup target is root's file in `/etc/logline`, not the engine's, and
stays out.

### The secret check

Before every commit the files are scanned for API tokens (`ll_…`),
password hashes (`$argon2id$`), private keys, sealed secrets (`enc:v1:`),
AWS-style access keys, and UUID-shaped values under a key named like
`token`, `secret`, `password` or `key`, and an `egress.json` whose proxy
holds a password or credentials in its URL. A hit refuses the commit, logs
an error naming the file and the rule (never the value), and raises the
`config history` warning. The exporter already leaves those fields out,
so a hit means a new field leaked through and needs a code fix; the
change itself stands.

## Reading the history

```bash
logline config log                       # the last 20 commits
logline config log -n 100 --path dashboards/
logline config diff 3f1c2a               # that commit against the one before
logline config diff 3f1c2a 9b5f08 --path inputs/syslog.json
```

`--path` takes a kind (`dashboards/`) or one object
(`inputs/syslog.json`). Commits are named by hash, a unique prefix,
`HEAD`, `HEAD~2` or `main`. The same two reads are on the API for
accounts with the `config.history` capability (admins by default,
[AUTH.md](AUTH.md)):

- `GET /api/config/log?n=&path=` lists the commits, newest first, each
  with `sha`, `short`, `at`, `author`, `subject`, `request_id`, `via`
  and `files` (`A`, `M` or `D` with the path), plus the `status` below.
- `GET /api/config/diff?from=<commit>[&to=<commit>][&path=]` is the
  unified diff of one commit against its parent, or between two.

The repository is a plain bare repository, so stock git reads it too,
as root or as the engine's user:

```bash
sudo git --git-dir=/var/lib/logline/engine/config.git log --stat
sudo git --git-dir=/var/lib/logline/engine/config.git show HEAD:inputs/syslog.json
```

Do not write to it by hand: the next engine commit holds exactly what
the stores hold, so a hand-made commit is overwritten by the following
one (though it stays in the history).

## Restoring

```bash
logline config restore 3f1c2a --dry-run            # what would change
logline config restore 3f1c2a                      # everything but the accounts
logline config restore 3f1c2a --users              # the accounts too
logline config restore 3f1c2a dashboards/          # one kind
logline config restore 3f1c2a dashboards/ops.json inputs/syslog.json
```

A restore puts the configuration back as it was at a commit. Whole, it
writes every object present then and removes every object added since;
by path, it does that for the kinds (`dashboards/`, `lookups/`) or objects
(`dashboards/ops.json`, `lookups/hosts.json`, `sso.json`, `retention.json`, `mail.json`, `firewall.json`, `egress.json`) named and leaves the rest alone. A saved
search that comes back with a webhook action has that action dropped,
since the history never held the URL, and the warnings name it; the
email settings come back without the password, to be set again, and so
does the outbound proxy unless its URL and user name are those stored
now, whose password is then kept. An
agent group restored by itself goes back to the place in the order it
had then, among the groups as they are now. It
always starts with the plan, each file marked `A` (comes back), `M`
(changes) or `D` (is removed), and asks before writing unless `--yes` is
given; `--dry-run` stops at the plan. The restore goes through the
stores, so everything is validated as a change from the UI would be,
and it is all or nothing: the store files are kept aside and put back
should a write fail. It is audited as `config.restore` and committed
with the subject `config.restore <commit>` and the list of files in the
body, so the history shows the restore as one more change.

What the history never had, the restore cannot bring back, and it says
so:

- **Accounts** are left out of a whole restore unless `--users` is
  given, because restoring accounts can lock people out; a path under
  `users/` restores them explicitly. An account that still exists keeps
  its password, must-change flag and last login; one that comes back is
  disabled, with a generated password printed once, to be changed at
  first login. A restore that would leave no enabled local admin is
  refused, as is one that removes a role an account still holds (name
  the accounts in the same restore, or change them first).
- **HEC tokens**: an input that still exists keeps its tokens; one that
  comes back gets new secrets, printed once, which senders need.
- **The firewall's rules** come back last, so nothing else is written
  when they cannot be. From the Configuration page a restore that
  tightens the UI's rules goes through the same check of the caller's
  own address as a change (refused when they would refuse it) and the
  same three-minute trial ([FIREWALL.md](FIREWALL.md)); from the host,
  `logline config restore` writes them as they were. The peers files
  and the engine's cached copy are activity and never in the history.
- **SSO providers** keep their client secret and bind password when they
  still exist; a provider that comes back has neither and is disabled
  until an administrator sets its secret again.
- **Lookups** come back whole when the history has their rows: the
  table, the description and the definition. A KV store lookup, a URL
  lookup or a table over 1 MiB that still exists gets its description
  and definition back and keeps its rows; one that is gone cannot come
  back, and the warnings name it. A lookup added since is removed with
  its rows, which the plan lists before anything is written.
- **Detections** are a record: `detections/` shows each Sigma rule's
  text and settings as they changed, and a restore leaves the rules
  alone; a rule's saved search (`searches/sigma-<id>.json`) comes back
  with the searches.
- **The cluster's nodes** are a record: `cluster.json` shows each
  `cluster remove`, `drain`, `undrain` and `set-address` as a commit
  named after it (D318-6), and a restore leaves the membership alone,
  since the Keepers and every node's files would not follow a list put
  back. `cluster remove-shard` and `cluster bundle --cancel` are commits
  named after them too; a bundle made or used shows as a change outside
  logline, the bundles waiting being in `cluster.json` since 1.4.0.
- **Apps** are a record: `apps.json` shows when an app came and went, a
  restore leaves the installed apps alone, and an app's sourcetypes,
  dashboards and searches come back with their own kinds. Install the
  app again to have it own them.
- **Inputs and sourcetypes** change what Vector should run, so a restore
  that touches them ends with `run logline vector apply` on the command
  line, and `apply_needed` on the API, for the same render, validate
  and diff as Apply on the Inputs page; Vector reloads only then.

On the API, `POST /api/config/restore` takes `{"ref": "3f1c2a",
"paths": ["dashboards/"], "users": false, "dry_run": true}` and answers
with the plan (`changes`), `applied`, `apply_needed`, the generated
`new_passwords` and `new_tokens` (once), and `warnings`.

## The mirror

The repository can be mirrored to a git server of your own, so the
history survives the host:

```bash
logline config remote set git@github.com:example/logline-config.git
```

The first run generates an ed25519 deploy key under `config.git`
(`deploy_key`, mode 0600, never committed) and prints its public half:
add it to the repository on the git server with write access (GitHub
calls this a deploy key; Gitea and GitLab a deploy key too). It also
prints the server's host key fingerprints and stops, because a host
key must be confirmed before anything is sent: check one against what
the server publishes, then run the command again with
`--accept-host-key SHA256:...`. The key is pinned in a `known_hosts`
file of the repository's own and nothing else is trusted. The URL is
`git@host:org/repo.git`, `ssh://git@host[:port]/org/repo.git`, or an
absolute path on this host; HTTPS is not accepted, the mirror is pushed
with the key.

From then on the engine pushes `main` after every commit in the
background (on a cluster node the leader's engine does; each engine
commits into its own history, so after the leader changes the mirror
has to be emptied or made a parent of the new leader's history before
its push goes through: [CLUSTER.md](CLUSTER.md)). A push that fails
(the key is not on the server yet, the
network is down) is retried with a backoff from a minute to an hour,
and never blocks a change. It never force-pushes: when the remote has
commits this repository does not, pushing stops, the `config mirror`
check warns, and `logline config remote show` says why; make the
remote's branch a parent of this history (or empty it) and set the
remote again. Nothing is ever pulled from the mirror: this host is the
one source of truth, and a change made on the git server does not
reach the engine.

```bash
logline config remote show         # URL, deploy key, host key, last push
logline config remote rm           # forget the mirror; the deploy key is kept
```

The same through the API, under `config.history`: `GET`, `PUT`
(`{"url": ..., "accept_host_key": ...}`; without a confirmed host key
the answer is 409 with the keys the server presents) and `DELETE
/api/config/remote`. `remote-status.json` in the repository records
the last push and its error, and `logline support` carries it.
`config.git/git/config` is the git configuration the engine's own git
commands read (no other git does): it accepts a local mirror whatever
its owner and never runs a mirror's hooks.

## The Configuration page

**Settings, Configuration** (the `config.history` capability) is the
same history in the browser. It opens with what the history is, in
three numbered steps (a setting changes, it is recorded, you can go
back), and a row of tiles: how many changes are recorded and whether
the last one was, the latest change with a button to open it, and
whether a mirror keeps a copy elsewhere. Then **Changes** lists them as
a timeline, newest first and grouped by day: each says in words what
happened ("Changed dashboard ops", "Added user maria"), who did it and
how (in the web UI, with an API token, with `logline` on the host), its
version id and its audit event. *Show* narrows the list to a kind
(inputs, dashboards, users, the SSO settings, retention, the firewall...)
and *Find* to text (an object's name, an author, an id, a request id).

*See what changed* opens a change in place: its version, time, author
and request id with a link to the engine's log, its note, its files,
and **Compare**, which shows the diff against the version before it or,
with *Everything since*, every difference from that version up to now.
A file that was changed or removed offers *Undo this change* or *Bring
it back* (as of the version before), and every file *Use this version*
(as that change left it), which is how a deleted object comes back.
*Put everything back to this point* restores the whole configuration
as of that change; it leaves the accounts alone unless *Include user
accounts* is ticked. A restore always starts with the dry run: the page
lists what would come back, change or be removed, says when Vector's
configuration must be applied afterwards and when accounts or HEC
tokens would get new secrets, and only then offers the restore itself,
behind a confirmation. The result stays at the top of the list, with
the passwords and token secrets that are shown once, and the restore is
the newest change in it.

*Keep a copy on your git server* (the mirror) is `logline config remote`
as a form: the remote, the deploy key to copy to the git server, the
pinned server key and the state of the last push. Setting an SSH remote
first shows the keys the server presents, each with an *Accept* button;
the page pushes once a key is accepted, and says when that first push
failed because the deploy key is not on the server yet.

## When it fails

`config-git-status.json` next to the repository records the last
attempt: whether it worked, the head, how many commits there are, the
error and how many changes wait. `logline doctor` and the Health page
read it for the `config history` check, which warns when git is
missing, when the last commit failed, or when no commit has been made.
The engine's log has the details:

```bash
journalctl -u logline | grep 'configuration not committed'
```

Git and `ssh` are usually on an Ubuntu Server host; `logline install`
installs `git` and `openssh-client` with apt when they are missing (the
only apt packages it installs), and its preflight says which it found.
Without git the engine runs as before, with the check warning and
nothing versioned; install git and restart the engine, and the first
commit imports the configuration as it stands.

## Not yet

- Nothing of the knowledge objects: saved searches, alerts, lookups,
  macros and the settings the engine keeps (retention, email, SSO) are
  in.
