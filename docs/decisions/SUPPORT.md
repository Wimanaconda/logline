# Support cases from the UI: decisions for review (#284)

Written for the owner with the pull request that builds #284: Send
diagnostics, Report a bug and Write to the maintainers under Settings,
About, the panic banner and the Health page, and `logline
support-bundle --send`, each a case on logline.cloud attributed to the
host's license (logline-website#68 is the other side; the shared field
names are in the round's contracts). Each decision says what was built,
why, and what else was possible. Numbered D284-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[SELF-LOGGING.md](../SELF-LOGGING.md), "Sending a bundle".

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | The root helper builds the bundle | a `support-bundle` action, registered by the helper command; the archive lands under the engine's data directory, owned by the engine's user, mode 0600; the engine removes it after the send or after an hour | built |
| 2 | The engine uploads, never the browser | `POST /api/support/send` opens the case with JSON, `PUT`s the archive from the bundle's path to the signed address the service answers, and confirms it; the browser sends a token and the text | built |
| 3 | The preview is scoped by a token | `POST /api/support/prepare` answers a 32-hex token and the manifest; `GET /api/support/bundle/{token}/file?name=` reads one file for an hour; the token is spent by the send | built |
| 4 | Four parts, each optional | `config`, `stores`, `logs`, `doctor`; `bundle.json` always; the form has a checkbox per part, the CLI `--parts` | built |
| 5 | The host sends its license text, not a signature of its own | the `license` field is the file as issued, as the check-in sends it; without one the case is unattributed and the claim code comes back | built |
| 6 | The audit line never carries the text | `support.send` has the case id, the kind, the parts and the bytes; the subject and text live on the service | built |
| 7 | Case states come from the check-in | the lease answer's `cases` list is the one shown; the engine remembers which states moved against the list before and says so once | built |
| 8 | The endpoint is overridable the way the lease endpoint is | `LOGLINE_SUPPORT_SERVER`, `serve --support-server`, `support-bundle --server` | built |

## 1. The root helper builds the bundle

The engine runs as `logline` and cannot read `engine.env`, the units
or the journals; `logline support-bundle` has always asked for root
for the whole of it. The helper is the one root process, and it
already does small, allowlisted things for the engine (restart a unit,
write the limit overrides, install a license). The bundle is one more:
the engine sends the window and the parts, the helper builds the
archive under `/var/lib/logline/engine/support-bundles/`, gives the directory
and the file to the engine's user (mode 0700 and 0600), and answers
with the path and the manifest. The helper's deadline for this action
is ten minutes rather than the usual thirty seconds: doctor's checks,
five journals and four ClickHouse queries take a while on a loaded
host. The bundle code moved from `internal/install` to a package of
its own, `internal/support`, which the helper reaches through a
registration hook (`install.RegisterHelperAction`) so that `install`
does not import a package that imports it; the CLI builds through the
same code.

Else: the engine builds the bundle itself from what it can read (the
configuration and the journals would be missing on every installed
host, which is where bundles are wanted); the helper streams the
archive over its socket (a 64 MiB answer on a one-line protocol built
for "pong"); the engine's user joins `systemd-journal` and reads
`/etc/logline` (the sandbox exists so a compromised engine cannot read
the ClickHouse password).

## 2. The engine uploads, never the browser

The browser could download the archive and post it to logline.cloud
itself. Then the archive would cross the operator's workstation, the
license text would have to be handed to the browser to attribute the
case, and a CORS allowance for every Logline origin would be needed on
the service. The engine sends from the bundle's path with the license
it already holds, and the browser sends a JSON body of a few hundred
bytes. The progress bar shows that request's upload, then runs
indeterminate while the engine uploads; a 64 MiB bundle on a slow line
takes a minute or two with nothing to show for it but the bar moving,
which is the honest picture.

The service's route cannot take the archive (its host refuses bodies
over 4.5 MB), so the contract was revised on the day to three requests:
the case opens with JSON (`bundle_bytes` says how big), the answer
carries a signed storage address good for fifteen minutes, the engine
`PUT`s the archive there with the headers the service named, and a
`complete` request with the size, the SHA-256 and the opener's proof
(license and host, or the claim code) tells the service the object is
there. A failure after the first request leaves the case open without
its bundle: the engine says so as a `409` that names the case, the page
and the command print the link, and a second send attaches a bundle.
`bundle_bytes` goes with every kind that has a bundle (a bug report
with the box ticked too), and the engine does steps two and three
whenever the answer carries an upload address.

Else: the engine streams the archive through the route in chunks under
the host's limit (a resumable protocol for a once-a-year upload); the
engine holds the bundle and the service fetches it (the engine is not
reachable from the internet).

Else: the browser uploads directly with a short-lived signed URL from
the service (more machinery on both sides for a thing done a few times
a year); the engine reports its upload's progress through a second
endpoint the page polls (possible later if a minute of indeterminate
bar bothers anyone).

## 3. The preview is scoped by a token

A prepared bundle sits on the host for up to an hour, and the person
is meant to read any file of it before sending. The files are the
host's configuration with the secrets redacted, which is still not for
every account: the endpoints need `services.control`, like the Service
and License pages, and a file is reached through the token the prepare
answered, never by path. The token is 16 random bytes; it is spent by
the send and forgotten with the archive after an hour (a timer, and a
check on every lookup, so a stopped timer cannot leave the file). A
prepare whose bundle is never sent costs one archive for an hour.

Else: keep the archive until the next prepare (a bundle with the day's
journals lying under the data directory indefinitely); no preview
(the page already lists the files; the owner asked that the files be
readable, and "see exactly what goes out" is the point of the form).

## 4. Four parts, each optional

The issue names the stores, the logs and the configuration as the
things a cautious operator may leave out. Doctor's report, the facts,
the versions and ClickHouse's parts and error counters are the fourth
part; they name nothing from the operator's data and are what a bug
report needs first, but a person who wants to send a message with the
smallest possible attachment can untick them too. `bundle.json`
(the manifest, the redaction line, what was left out) is always in.
The grouping: `config` is what `logline install` wrote (and the
generated Vector configuration), `stores` is what the UI writes,
`logs` is the time-windowed material, `doctor` is the rest.

Else: a checkbox per file (thirty boxes; the parts are what people
reason about); only the three the issue names (the whole bundle or
nothing for the fourth).

## 5. The host sends its license text, not a signature of its own

*Superseded in 1.9.0: a case carries no license and no host; every case is proven by its claim code ([SELF-LOGGING.md](../SELF-LOGGING.md), "Sending a bundle").*

The check-in already attributes a host by sending the license file as
issued, which the service verifies against the signing key it holds,
plus the fingerprint. A case does the same, in a multipart field. A
host could instead sign the request with a key of its own, but no host
has one, and inventing a host identity for this alone adds a key to
rotate for the same guarantee the license text already gives: whoever
holds a valid license file speaks for that account's license, which is
the attribution the owner asked for. Without a license the host sends
neither field; the service holds the case unattributed and the claim
code it answers is shown with the sentence that says what to do with
it, on the page and in the sent list until the host is licensed.

## 6. The audit line never carries the text

`index=_audit` is read by every administrator and travels in backups;
a bug report may quote an error that quotes a path or a hostname, and a
message to the maintainers is the operator's to keep private. The
`support.send` line records who sent what kind of case, the case id,
the parts and the archive's size; `support.prepare` records the window,
the parts, the file count and the size. The subject is kept with the
sent list in the state store (so the About page can name the case) and
nowhere else on the host.

## 7. Case states come from the check-in

*Superseded in 1.9.0: there is no check-in; the states come from the conversation's sync ([SELF-LOGGING.md](../SELF-LOGGING.md), "The conversation").*

The lease answer lists the host's open cases with their states (PR
#287 built the storage). Nothing polls the service between check-ins:
a reply shows at the next daily check-in, or at once on **Check in
now** on the License page, which is how the License page already
works. To make a reply noticeable, the gate compares each check-in's
list with the one before and keeps the cases whose state moved (or
left the list, which means closed) until the next check-in; the About
page prints a line per change. The sent list the engine keeps (ids,
subjects, kinds, times, who sent, the claim code) is joined with the
service's states by id, so a case sent from the command line or before
a restore still appears with its state.

Else: a state check on every About page load (a request to the service
per page view; the daily beacon is the agreed traffic); the changes
kept until the person opens the About page (needs a per-account seen
mark; the check-in cadence is one day, which is enough).

## 8. The endpoint is overridable the way the lease endpoint is

*Superseded in 1.9.0 in part: the lease endpoint and `LOGLINE_LICENSE_SERVER` are gone; `LOGLINE_SUPPORT_SERVER` stays.*

`LOGLINE_SUPPORT_SERVER` (and `serve --support-server`,
`support-bundle --server`) point the engine at a test server, as
`LOGLINE_LICENSE_SERVER` does for the lease endpoint. The lab run in
the pull request used it against a stub implementing the contract;
nothing is gained by pointing a production host elsewhere, since the
case is useless anywhere but on logline.cloud.
