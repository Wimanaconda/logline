# Search limits per role: decisions for review (#95)

Written for the owner with the pull request that lets a role carry its own
search limits. Numbered D95-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[SEARCH-LIMITS.md](../SEARCH-LIMITS.md) ("Per role") and
[AUTH.md](../AUTH.md) ("Roles and capabilities").

## 1. Limits live on the role

**Built.** A role definition takes `search_limits` with `concurrent`,
`jobs` and `max_events`, each optional. They are resolved into the
account's access on every request, beside its capabilities and
indexes, so a change reaches open sessions, tokens and queued jobs at
once. There is no per-account override.

**Why.** Roles are where an administrator already says what a kind of
account may do; "analysts may run four searches at once" belongs there,
and the resolution machinery (several roles, refresh on every request)
exists. A per-account field would be a second place to look.

**Else.** Limits on the account, as its index list can be. Possible
later if a role proves too coarse.

## 2. Three limits, not the profile

**Built.** The limits a role carries are the engine's own: running
searches at once, search jobs held, raw events per search. ClickHouse's
time, memory, rows-read and threads bounds are not per role.

**Why.** Those bounds are one ClickHouse settings profile on the one
search account; making them per role means a profile and an account
per role, or per-query settings that the profile's constraints forbid.
The engine's caps are per request and cheap to vary.

## 3. The most generous role wins

**Built.** An account with several roles takes the highest value of
each limit among the roles that set one.

**Why.** Its capabilities and indexes are the union of its roles'; a
role that grants more should not be undercut by another that grants
less.

## 4. Higher as well as lower

**Built.** A role's `max_events` may be above `LOGLINE_MAX_EVENTS` as
well as below it. The table-row and byte caps on a result still apply.

**Why.** The engine-wide cap is a default for everyone, and the point
of a per-role value is to give one kind of account more or less than
that.

## 5. The limiter stays dumb

**Built.** The search handed to the limiter carries its account's cap;
the limiter compares and refuses. The jobs manager takes the owner's
cap the same way. Neither knows about roles.

**Why.** `internal/limits` and `internal/jobs` have no reason to import
the auth store; the server resolves the principal once and passes
numbers down.
