# Tokens narrowed to some indexes: decisions for review (#97)

Written for the owner with the pull request that lets an API token read
some of its owner's indexes rather than all of them. Numbered D97-n and
indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md). The
behavior is in [AUTH.md](../AUTH.md) ("API tokens").

## 1. An index list, not a third scope

**Built.** A token keeps its scope, `search` or `full`, and takes an
optional list of index patterns beside it. The list narrows what the
token reads; it does not touch the capabilities the scope and the
owner's role give.

**Why.** The two scopes answer "which endpoints"; the list answers
"which data". They are independent, and most tokens that need
narrowing are search tokens for a job or a dashboard elsewhere that
should see one team's indexes. A third scope would have to name a
combination.

**Else.** Per-token capabilities, which the "Not yet" line now names
as the next finer step if someone needs it.

## 2. Within the owner's at creation, cut to the owner's at use

**Built.** Each pattern must be covered by what the owner may read
when the token is made (the same `IndexesCover` check that stops an
administrator granting more than they hold). At every request the
owner's access is resolved as always and then cut down to the token's
patterns; a pattern the owner no longer covers is dropped, and an owner
who lost every one leaves the token reading nothing.

**Why.** A token is the owner acting from elsewhere, so it can never
be wider than the owner is now, whatever it was when made. Checking at
creation gives the clear error at the one moment someone is there to
read it; cutting at use keeps a role change or a narrowed account
reaching tokens at once, as it already reaches sessions.

**Else.** Freezing the token's list as made and refusing the request
when the owner lost something: surprising, and a job would fail
outright rather than see less.

## 3. Patterns, not names

**Built.** The list takes the same patterns as a role or an account:
`web`, `app-*`, `*`, `_*`; an underscore pattern is needed to reach a
platform index, as everywhere else.

**Why.** One syntax to learn, one matcher (`IndexAllowed`), and a
token for `app-*` follows new application indexes as the owner's own
list does.
