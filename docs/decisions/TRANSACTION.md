# join, append and the commands around them: decisions for review (#119)

Written for the owner with the pull requests that finish #119: the options
`join`, `append` and `format` lacked, the subsearch limits per host and
role, `appendcols`, `appendpipe`, `union`, `multisearch`, `selfjoin` and
`transaction`. Each decision says what was built, why, and what else
was possible. Numbered D119-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[LOOKUPS.md](../LOOKUPS.md) and [TRANSACTION.md](../TRANSACTION.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | `transaction` runs in the engine | in-process over the events the query returned, under the event cap; not compiled to SQL | proposed |
| 2 | `transaction` reads events oldest first | the rules are stated in time order; `maxspan`, `maxevents` and the filters cut from the oldest event | proposed |
| 3 | `union` and `multisearch` first in a search run their datasets as searches | each dataset is a search of its own under the search's limits; the plan has no SQL of its own and there is no timeline | proposed |
| 4 | `selfjoin` pairs a result with the ones after it | a group of N results gives N-1 pairs with `max=1`; the last of a group is dropped | proposed |
| 5 | Subsearch limits are host limits a role may lower or raise | `LOGLINE_SUBSEARCH_ROWS`, `_TIMEOUT`, `_DEPTH` in engine.env; `subsearch_rows` and `subsearch_seconds` per role; `maxout` and `maxtime` only lower them | proposed |
| 6 | A subsearch in `eval` or `where` is read as search terms, then as an expression | the terms it gives are turned into an eval expression node by node, not spliced in as text | proposed |

## 1. `transaction` runs in the engine

`transaction` keeps state across events: the open transactions per
field values, which of them a `startswith` event ends, how many events
each holds, whether the values of an event without some fields agree
with a transaction's. ClickHouse can do part of that: grouping by the
fields and cutting at `maxpause` is a session window, built from
`lagInFrame` and a running sum over the gaps. It cannot do the rest in
one query without becoming a second implementation with different
corners: `startswith` ending another transaction, `maxevents`,
`connected=false` joining events that hold only some of the fields, and
the evicted transactions.

So it runs in the engine, with one set of rules (TRANSACTION.md), on
the events the query returned. The cost is the event cap: the query
returns the newest events up to the cap, and a search over more than
that groups only those. The result says so, as any in-process command
after an event search does. What else was possible: compile the plain
form (`transaction <fields> [maxpause=] [maxspan=]`, no filters) to a
session-window query, which would group every event in the range and
return only the transactions. That is worth doing if a measured search
needs it; it would be a second path to keep in step with this one, and
the corpus would check both.

## 2. `transaction` reads events oldest first

The events are grouped from the oldest to the newest, and every rule is
stated in that order: `maxpause` is the gap since a transaction's last
event, `startswith` begins one, `endswith` ends one. Events stream
newest first, and grouping in that order means reading `endswith` as a
beginning and `startswith` as an end. With fields and `maxpause` alone
both orders give the same transactions. `maxspan` and `maxevents` cut
greedily, so a run of events longer than `maxspan` is cut counting from
its oldest event here, and would be cut counting from its newest the
other way; where an event matches both filters, or events share a time,
the order decides too. This order is the one written down and tested.

## 3. `union` and `multisearch` first in a search

`| union [search ...] [search ...]` and `| multisearch [...] [...]` need
two scans of the events. Each dataset runs as a search of its own while
the search is planned, as subsearches do, and its rows are the input of
the engine's steps; the plan has no query of its own. A dataset is held
to the search's own limits (the event cap and the result row cap), not
the subsearch limits, since it is the search's input rather than a list
of values. When every dataset gives events, the rows are events, newest
first.

What else was possible: one `UNION ALL` query, with each dataset
compiled to SQL. That keeps the work in ClickHouse, but datasets can
end in commands that run in the engine, and their columns differ; the
`UNION ALL` would have to agree on one schema for all of them. The
datasets are bounded by the event cap either way. There is no timeline
above such a search's events, since no one query counts them.

## 4. `selfjoin` pairs a result with the ones after it

`selfjoin` joins results that share the values of the fields. Each
result is joined with the results after it in its group, up to `max` of
them (1 by default), each pair a result, the later result's values
replacing the earlier's unless `overwrite=false`. A group of two
results gives one result with both results' fields, the common use. The
last result of a group has no result after it and is dropped; a result
alone in its group is kept only with `keepsingle=true`. Pairing each
result with every other one in its group was the alternative; it gives
each pair twice.

## 5. Subsearch limits

The subsearch limits were constants (10,000 rows, 60 seconds, three
deep). They are host limits now, in engine.env with the other search
limits (`LOGLINE_SUBSEARCH_ROWS`, `LOGLINE_SUBSEARCH_TIMEOUT` in seconds,
`LOGLINE_SUBSEARCH_DEPTH`), the same in every tuning profile, shown on
Settings, Search limits. A role may set its own rows and seconds
(`subsearch_rows`, `subsearch_seconds`, at most 1,000,000 and 3,600),
which replace the host's for its members, higher or lower, as the other
role limits do; the depth stays the host's. `append`'s and
`appendcols`' `maxout` and `maxtime` and `union`'s apply only below the
account's limits.

## 6. Subsearches in eval and where

A subsearch in an expression gives search text (`return $a` gives the
value, `return host` gives `host="web-01"`), and the simplest reading is
to splice that text into the expression. That fails on ordinary values:
an unquoted `web-01` would be a subtraction, and `NOT ()` is not an
expression. So the planner parses what the subsearch gives as search
terms, as it does for a subsearch in a search, and turns those into an
expression node by node: a comparison per `field="value"`, a literal for
a bare value (a number when it reads as one), `LIKE` for a wildcard,
`false()` for no rows. The expression then compiles to SQL with the rest
of `eval` or `where`. Only those two commands read subsearches; in other
expressions the planner says it does not run them.
