# Time and multi-select inputs: decisions for review (#104)

Written for the owner with the pull request that adds the two input types.
Numbered D104-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behavior is in
[DASHBOARDS.md](../DASHBOARDS.md) ("Inputs and tokens").

## 1. A multi-select's token is built from fixes, not a fixed form

**Built.** Five strings on the input (`prefix`, `suffix`,
`value_prefix`, `value_suffix`, `delimiter`, the last ` OR ` when
empty) wrap and join the chosen values; the token is the result, and
nothing chosen is the one value `*` in the same wrapping.

**Why.** There is no one right text for a list of values in SPL: a
term list wants `(host="a" OR host="b")`, an `IN` wants `"a", "b"`, a
`by` clause wants `a, b`. The same five knobs are what Splunk's own
multi-select carries (`prefix`, `suffix`, `valuePrefix`, `valueSuffix`,
`delimiter`), so a dashboard author coming from there finds what they
expect, and the empty case keeps the rule every input has: blank
matches everything.

**Else.** A fixed `(field=a OR field=b)` from a `field` setting: simpler
to set up, but useless for `IN`, `by` and a token standing for a clause.

## 2. A time input is followed by a range, never mentioned in a search

**Built.** A base search or a panel follows a time input by naming
`$id$` as its `earliest` and `latest`, picked as *Follows input* in its
range picker; the server refuses the token in a search, a range token
that is not a time input, and a range naming it at one end only.

**Why.** A time input's value is two time modifiers, not one piece of
text, and the ranges are already resolved per panel (its own, the
base's, the dashboard's). Letting a search say `earliest=$t$` would
mean splitting the value into text tokens (`$t.earliest$`) and running
the search with a range from its text, against the engine's rule that
the range is a request field. Following at the range level keeps the
engine's range check and the job sharing (panels on a base with the
same range share one job) exactly as they are.

**Else.** `$t.earliest$` and `$t.latest$` text tokens, as Splunk does;
dotted tokens would also need the token grammar widened.

## 3. The values travel as strings

**Built.** A multi-select's value is its chosen values separated by
commas, a time input's its two ends separated by a comma, in the URL
(`in.hosts=a,b`), in the values the UI keeps, and in a multi-select's
`default`.

**Why.** The inputs' values already live in the URL as `in.<id>=`, so a
link carries a dashboard's state; one string per input keeps that and
the drilldown that sets a token (a click on a slice sets one value). A
value with a comma in it is the cost; hostnames, services and status
codes have none.
