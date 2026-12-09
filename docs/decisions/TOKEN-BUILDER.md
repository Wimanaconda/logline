# API tokens for every account, made with a builder: decisions for review (#364)

Written with the pull request that builds
#364. The owner's
words (2026-11-18): any user should be allowed to make a token that
works under their own permission context, and be able to restrict it
when it is made, all through builder options in the UI; and a token
reads shared search results only when it allows it. The behavior is in
[AUTH.md](../AUTH.md), "API tokens", and [JOBS.md](../JOBS.md),
"Sharing a result". Rows D364-n are indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | The built-in `readonly` role holds `tokens.write` | all four built-in roles hold it; built-in capabilities move with the engine, so every existing readonly account has it at once; an account that grants `readonly` (`users.write` without everything) must now hold `tokens.write` too | built; the granting consequence is for review |
| 2 | `shared_results` on a token, with a default by the index list | stored at creation as it applies then; absent (the API left it out, or a token made before #364) it is on without an index list and off with one; listings fill in what applies | built |
| 3 | A token kept off shared results reads a shared job only as it would without the share | `readableJob` and `mayRead` skip the share for such a token: another account's shared job is 404, the owner's own job needs its indexes covered as an unshared one does; sessions unchanged | built |
| 4 | Every option is checked when the token is made | `ttl_hours` 0 to 87600 (ten years); a `search` token, or a saved-search token, whose capabilities leave out `search` is refused; the rest as before; each refusal a 400 with the reason | built |
| 5 | The builder reads the caller's capabilities from `GET /api/tokens` | the listing carries `capabilities`, the caller's with their descriptions, since `/api/roles` needs `users.write` | built |
| 6 | Presets, expiries and the summary | four presets plus Custom; expiries of a day to a year, never, or a date (the end of that local day); a summary of what it can and cannot do and an example request, both from the options as they stand | built; the preset expiries are for review |
| 7 | The index picker offers what the owner may read | the owner's patterns, the indexes the owner reached in the last week (`/api/datasources?hours=168`, absent in limited mode) and a pattern field checked as the API checks it | built |
| 8 | The token endpoints are in the OpenAPI document | `/api/tokens`, `/api/tokens/{id}` and `/api/auth/me` under a `tokens` tag that says they are the UI's endpoints and follow it, with `Token`, `TokenRequest` and `Access` schemas | built; for review |

## 1. readonly holds tokens.write

**Built.** The issue asks for every account to make its own tokens, and
names the change: `readonly` gains `tokens.write`. The capability lists
of the built-in roles are not stored (only an index list and a
description an admin changed are), so every readonly account on an
existing install holds it after the upgrade without a migration. The
roles still nest: `user` takes `readonly`'s list and adds to it.

What a readonly account can do through a token is what it can do
itself: `search`, `dashboards.read`, and `tokens.write`, which through a
token lists and revokes its own tokens and cannot make one (a token
never makes a token, and creation needs a browser session). Tests check
that a readonly account's full token cannot save a search, make a
dashboard, make a token or list accounts.

**For review: who may grant readonly.** An account with `users.write`
grants only roles whose capabilities it holds ("Nobody grants more than
they hold", AUTH.md). A custom helpdesk role of `search`,
`dashboards.read` and `users.write` could make readonly accounts before
this change and cannot now; it needs `tokens.write` as well. The test
role was given it. The alternative, leaving `tokens.write` out of the
no-escalation check, would let an account hand out a capability it does
not hold, which the rule exists to stop; so this is left as it falls
out, and said here.

## 2. shared_results and its default

**Built.** A token carries `shared_results`. Given at creation, it is
stored as given; left out, the default is worked out and stored, so a
later change of the default never moves a token made under it. A token
stored before the field existed has none, and reads by the same rule at
each use: on for a token without an index list, off for one with one.
The issue's reason for the default: an owner who narrowed the indexes
most likely wants the token kept to them, and a shared job's rows can
come from any index (D358-3). Every place that shows a token
(`GET /api/tokens`, `GET /api/auth/me` under the token, the creation
answer, `logline users tokens`) shows the value that applies, the
default filled in, without writing it back. The `token.create` audit
line carries it, with the expiry.

A token for one saved search reaches only that search's results, never
a job, so the setting does nothing for it; the tokens table leaves it
out for such a token, and the builder's summary does not mention it.

## 3. Enforcement

**Built.** Two checks know about shares: `readableJob` (which job a
caller may open) and `mayRead` (whether a done job's result is still
within the caller's indexes, with a share as the exception). A token
whose `shared_results` is off skips the share in both: another
account's job, shared or not, reads as 404, as an unshared one does;
its owner's own job, or any job for an owner with `searches.admin`,
opens as it would were it not shared, so its result is read when the
token's indexes cover the ones the job ran with and answers 403
otherwise. So an owner's token kept to `web` does not read the owner's
own shared job that ran over every index, which a session of the owner
would. Sessions are not affected. TestSharedJobs on ClickHouse covers
the four combinations and the owner's two tokens.

**Else.** Answering 403 rather than 404 for another account's shared
job would tell a token that the job exists and is shared; 404 is what
it would get without the share, which is the rule.

## 4. Validation

**Built.** Creation already checked the name, the scope, the index
patterns and their cover, the capabilities and the saved search. Added:
`ttl_hours` must be 0 (no expiry) to 87600, ten years (a negative one
was taken as no expiry, and a large one overflowed the duration); a
`search` token whose capability list leaves out `search` is refused, as
it could call nothing useful, and so is a saved-search token without
it, which could never fetch. A full token without `search` (a screen
that only lists dashboards) is fine. A body field of the wrong type
answers 400 from the decoder. Nothing refused is stored; a refusal of
the token's options is audited as a failed `token.create`, while a body
that does not decode, an expiry out of range or a saved search the
caller cannot see is answered before, as it was.

## 5. Capabilities for the builder

**Built.** The checklist explains each capability with the sentence
the Roles page uses, which lives in the engine. `/api/roles` needs
`users.write`, so the token listing carries the caller's own
capabilities with their descriptions, which is exactly the set a new
token may hold. **Else:** a second copy of the descriptions in the UI
would drift.

## 6. Presets, expiries, summary

**Built.** The presets fill the options and can be changed after; any
change after a preset marks it Custom. Search from scripts: `search`
scope, 90 days. A dashboard screen: `full` with `search` and
`dashboards.read`, a year. One saved search's results: the first saved
search with results, a year. Full API access: 30 days, and its card
says to keep it short-lived. The expiry choices are the issue's (a day,
a week, 30 or 90 days, a year, never) and a date, which ends at the end
of that day in the browser's time zone. The shared-results box follows
the default live (unticked once some indexes are picked) until the
owner ticks or unticks it, then stays. The summary lists what the token
can and cannot do from the options as they stand, and the example
request is a search job (`/api/v1/jobs` with `wait_s`), the dashboards
list for a screen, or the saved search's results. The new token is
shown once, with Copy buttons for it and for the example with it filled
in. **For review:** the preset expiries are a choice; none was given.

## 7. The index picker

**Built.** "Only these" offers the owner's own patterns, the indexes
the owner's searches can reach that held events in the last week (the
search page's data sources, so an index the owner may not read is not
there), and a field for a pattern. The field checks the pattern as the
API does (`a-z`, `0-9`, `_`, `-`, `*`, 63 characters) and that the
owner's patterns cover it, with the reason when not; the server checks
again. In limited mode (no license) the data sources answer 403 and
the picker offers the patterns and the field alone. *Superseded in
1.9.0: there is no limited mode, so the data sources always answer.*

## 8. OpenAPI

**Built.** The document described the versioned jobs API only, and
says the unversioned `/api` endpoints follow the UI. The issue asks for
the OpenAPI entry, so `/api/tokens` (list and make), `/api/tokens/{id}`
(revoke) and `/api/auth/me` are added under a `tokens` tag whose
description says they are the UI's endpoints and follow it, described
because a script needs to know what its token may do. **For review:**
whether they should move under `/api/v1` instead, which would be a
promise under [VERSIONING.md](../VERSIONING.md).
