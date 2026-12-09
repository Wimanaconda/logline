# transaction

`transaction` groups events into transactions and gives one event per
transaction: a login with the failures before it, a session's requests,
a job's start and end.

```
index=os | transaction user, src maxpause=30m
index=os | transaction user endswith=eval(action="success") maxpause=6h
index=web | transaction clientip startswith="uri=/login" endswith="uri=/logout" maxspan=1h
```

## Syntax

```
transaction [<field-list>] [maxspan=<span>] [maxpause=<span>] [maxevents=<n>]
            [startswith=<filter>] [endswith=<filter>] [keepevicted=<bool>]
            [mvlist=<bool> | mvlist="<field>,<field>"] [connected=<bool>]
```

| Option | Default | Meaning |
|---|---|---|
| fields | none | events with the same values in these fields form a transaction; with none, every event is in one stream, cut only by the other options |
| `maxspan` | none | the most time from a transaction's first event to its last: `30s`, `5m`, `2h`, `1d` (a number alone is seconds; `-1` is none) |
| `maxpause` | none | the most time between two events of a transaction |
| `maxevents` | 1000 | the most events in a transaction; 0 or less is no limit |
| `startswith` | none | an event that matches starts a new transaction, ending the open one it would have joined |
| `endswith` | none | an event that matches ends its transaction |
| `keepevicted` | false | keep the transactions that did not close (see below), with `closed_txn=0`; the closed ones get `closed_txn=1` |
| `mvlist` | false | `true` keeps every value of every field in the events' order, duplicates included; a quoted field list does so for those fields alone; otherwise a field's values are the distinct ones, sorted |
| `connected` | true | with several fields: an event that has none of the values the open transaction already has opens a new transaction (true) or joins it when nothing disagrees (false) |

A filter is a quoted search, `startswith="action=failure"`, matched as
the `search` command matches a result, or `eval(<expression>)`,
`endswith=eval(status>=500 AND bytes>0)`, which matches where the
expression is true.

## How events are grouped

The events are taken oldest first. For each event:

1. An event with none of the fields is in no transaction and is left
   out. (With no fields every event takes part.)
2. Open transactions that the event is too late for end: more than
   `maxpause` after their last event, or more than `maxspan` after
   their first.
3. The event joins the newest open transaction whose field values agree
   with its own: no field the event has holds a different value there,
   and, with `connected=true`, at least one holds the same value.
4. If the event matches `startswith`, or that transaction has
   `maxevents` events already, the transaction ends and the event
   starts a new one. With no transaction to join, it starts one.
5. If the event matches `endswith`, its transaction ends with it.

A transaction is closed when it began with a `startswith` event (or
there is no `startswith`) and ended with an `endswith` event (or there
is no `endswith`). The others are evicted and left out, unless
`keepevicted=true`.

## The transaction's event

| Field | Value |
|---|---|
| `_time` | the first event's |
| `_raw` | every event's raw text, oldest first, one per line |
| `duration` | seconds from the first event to the last |
| `eventcount` | the number of events |
| `closed_txn` | 1 or 0, with `keepevicted=true` only |
| every other field | its values across the events: one value stays one, several make a multivalue field (see `mvlist`); a field whose name starts with `_` takes the first event's value |

The transactions come out newest first by their first event, and they
are events: the event view and the field sidebar show them, and the
commands after `transaction` see them as events.

## Where it runs

`transaction` runs in the engine, after the query, on the events the
query returned ([COMPATIBILITY.md](COMPATIBILITY.md), "In-process
execution"). The query returns at most the event cap, the newest
events first ([SEARCH-LIMITS.md](SEARCH-LIMITS.md)), so a search over
more events than that groups only the newest ones, and the result says
it was limited. Narrow the search terms or the time range to group all
of them. Why it is not compiled to SQL:
[decisions/TRANSACTION.md](decisions/TRANSACTION.md).

## Not yet

- `delim`, `mvraw`, `nullstr`, `keeporphans`, `unifyends`,
  `maxopentxn`, `maxopenevents`.
- `startswith` and `endswith` as `(<search>)` in parentheses, without
  quotes.
