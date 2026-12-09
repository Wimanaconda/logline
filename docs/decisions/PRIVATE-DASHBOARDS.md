# Private dashboards: decisions for review (#103)

Written for the owner with the pull request that gives `dashboards.share`
its feature. Numbered D103-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[DASHBOARDS.md](../DASHBOARDS.md) ("Private or shared").

## 1. Private or shared, nothing in between

**Built.** A dashboard has one flag, `private`. Private: its owner and
`dashboards.admin` see it, open it, change it, delete it and star it;
to everyone else it is not listed and its URL is 404. Shared: as every
dashboard was until now.

**Why.** Saved searches work this way (`shared`), and the roles were
designed with it: `user` keeps its own, `power` shares. Sharing with
chosen accounts or roles would need a grant list per dashboard, its UI
and its audit, for a question nobody has asked yet; the flag covers
the two cases that come up (a scratch dashboard of one's own, a team
dashboard) and leaves the list for later without changing the model
("Not yet").

**Else.** Per-dashboard grants (accounts, roles) from the start.

## 2. Sharing takes the capability; staying shared does not

**Built.** A `POST` or `PUT` with `private: false` needs
`dashboards.share`, unless the stored dashboard is already shared.
Making a dashboard private never needs it. The UI follows: a `user`
account's new dashboards, imports and copies are private and the box is
locked on; on a dashboard already shared the owner may toggle it.

**Why.** Every existing dashboard is shared and belongs to accounts of
the `user` role as often as not; requiring the capability to keep one
shared would hand every one of them a 403 on the next edit. Keeping the
stored state is what the owner asked for before the rule existed, and
taking a dashboard private is the safer direction, so it is free. The
same rule, from the same reasoning, is in the saved searches.

## 3. 404, not 403, for another account's private dashboard

**Built.** The list leaves them out and every call on the id (read,
change, delete, favorite) answers 404 as for a dashboard that does not
exist; the capability check (`dashboards.write` or `.admin` for `PUT`
and `DELETE`) still comes first, as on every route.

**Why.** A 403 confirms that the id exists and names a dashboard; ids
come from titles, so "ann-incident-2026-11" would tell a reader what Ann
is working on. The 404 says nothing.

## 4. Capability, not role

**Built.** `dashboards.share` is now a real capability, no longer
marked reserved, so a custom role may grant it alone; the built-in
roles are unchanged (`power` and `admin` hold it).

**Why.** That is what the reservation was for: the roles kept their
meaning while the feature was missing, and nothing in them moves now.
