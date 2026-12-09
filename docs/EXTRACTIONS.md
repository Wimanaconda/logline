# Field extractions

A field extraction pulls fields out of events when they are searched: a
user name, an address, a status, an order number. Nothing is written to
the events, so an extraction applies to everything already stored, and
turning it off or deleting it takes the fields away again. Extractions
are made with the **field extractor**: point at values in a few sample
events and Logline writes the extraction, or name the columns of a
delimited event, tick the keys of key=value pairs or the paths of JSON or
XML, or write a regular expression by hand. Built under
#335; the decisions
are D335-1 to D335-9 in [review/DECISIONS.md](review/DECISIONS.md).

An extraction runs exactly as a sourcetype's own search-time `extract`
regex does ([INGESTION.md](INGESTION.md), "Sourcetypes"): the planner
turns it into SQL over that sourcetype's events, only when a search
shows events or names one of its fields, and a field an event already
has keeps its value where the extraction does not match.

## Where to find it

- **From a search.** Hover an event in the results and choose **Extract
  fields**. The extractor opens on that sourcetype with samples like it
  and the event first, ready to highlight in.
- **Settings, Field extractions** (`#fields`) lists every extraction by
  sourcetype, with **Extract fields** to start a new one.

Everyone who may search sees the list and can use the extractor to try
things; saving, changing, turning off and deleting need `fields.write`,
which power users and administrators hold ([AUTH.md](AUTH.md)).

## The extractor

Four steps, with a footer that says where things stand and moves on.

1. **Samples.** A sourcetype (the list offers those with events, with
   their counts of the last 24 hours), an index, optional search terms
   that narrow the samples to the kind of event wanted, a time range and
   how many (100 to 1,000). They are fetched as a search job. The step
   shows how many layouts of event the samples cover, as a strip. Lines
   can be pasted instead.
2. **Method.** Six cards; Logline looks at the samples first and marks
   the one that fits, saying what it found ("6 columns split by commas in
   96% of the samples", "9 keys: ts, level, user, ...").
   - **Highlight values**: no regex needed.
   - **Delimited columns**: comma, tab, pipe, semicolon, space or any
     other text; values in double quotes may hold the delimiter; the
     columns may start after fixed text (a syslog header).
   - **Key=value pairs**: `key=value` or `key: value`; a quoted value
     keeps its spaces.
   - **JSON paths**: of an event that is JSON or holds a JSON object in
     its text (`payload={...}`); `a.b`, `items[0].id`.
   - **XML paths**: elements and attributes, `Event/System/EventID`,
     `Event/System/Provider/@Name`, and sibling elements told apart by
     their `Name` attribute, as Windows events write their values:
     `Event/EventData/Data[@Name=TargetUserName]`.
   - **Write a regex**: with named groups, `(?<name>...)`.
3. **Fields.** The method's editor, then four panels that follow every
   change:
   - **What it runs**: the regex (or regexes) colored by part, each field
     in its own color, and the parts listed in plain words ("the text
     `for `", "the value of user: one or more letters, digits or
     underscores", "1 to 3 digits, then ..."), with the extraction as a
     sourcetype's `search_time` would hold it, to copy.
   - **Search-time cost**: see below.
   - **Each field**: its match rate over the samples, how many distinct
     values, the most common ones as bars, whether it is a number, and
     suggested CIM names.
   - **Preview**: the samples with every value marked inline in its
     field's color, filters by outcome (matched, partly matched, missed,
     wrong, left alone), a strip of the outcomes and a legend.
4. **Save.** A name and description, the sourcetype, on or off, who sees
   the fields (everyone, or the accounts of chosen roles), and CIM names
   per field with suggestions. After saving, the step runs **the test
   against the last hour**: a search job, with its progress, that counts
   how many of the sourcetype's events of the last hour got each field
   and how many distinct values, with a link to a search that tables
   them.

### Highlighting values

Select a value in the event at the top (with the mouse or a finger) and a box
asks for its name, suggesting one from the key or word before the value
and the value's shape (`user=` gives `user`, an address `src`, a 3-digit
number `status`). Select the next value and name it. Any event of the
preview works too, and **Work on it** brings an event up top.

From the examples Logline writes several regexes (D335-2) and ranks them
by how many samples each gets right, the best one chosen:

- what comes before each value: the nearest word, or two or three, with
  the punctuation between; the punctuation alone, with the text after
  the value; or the event's whole layout from its start. Numbers, ids and
  words that change from event to event (months, levels, HTTP methods)
  are generalized; where examples from events of different layouts have
  different words before the value, the regex takes either
  (`(?:for|user)`); a word far before the value is not anchored on;
- the value: a type the examples share (an IPv4 address, a number, a
  UUID, a MAC address, a timestamp), the characters they use, or
  everything up to the character that follows them.

A second example of a field, from an event the regex misses, teaches it
the range. Click a marked value to say **this value is wrong** or to keep
it as an example, and mark an event **Not this one** (should not match);
the next ranking puts the regexes that respect those marks first and says
when none does. Each alternative shows how many samples it gets right,
how many marks it goes against and how many values look odd.

A highlighted extraction is kept as its regex (method `highlight`, so the
list says how it was made); editing it later opens the regex.

### Search-time cost

Every search over the sourcetype's events that shows events or names a
field pays for the extraction on each event it reads. The panel says
what it costs (D335-6):

- the time per event of its regexes (and, for JSON, the parse), measured
  with the engine's RE2 over the samples (the fastest of the passes run
  in about 20ms, so a busy host does not inflate it), and what a search
  over a whole day of the sourcetype's events would spend on it, from its
  count of the last 24 hours; low, moderate or high;
- warnings in words for shapes that are slow in any RE2: a leading `.*`;
  no fixed text to look for (unless anchored at the start); three or
  more `.*`; a repeat count over 100; an alternation of more than 20
  choices; an unbounded repeat inside another; `(?s)` with `.*`; more
  than eight regexes in one extraction (a key=value extraction is one
  regex per key).

ClickHouse runs the same regexes with its own RE2, on every node that
holds the events, so the figure is an estimate.

## The list

Settings, Field extractions shows figures (extractions, fields, the
sourcetypes they cover, those limited to roles), chips by state, a
filter by text, sourcetype and method, and a card per sourcetype saying
where its definition comes from (built in, from the library, your own,
or events only) and the search-time fields its definition already gives.
Each extraction's row has:

- an on/off switch (turning off keeps it without applying it);
- its method, fields and their CIM names, roles, who changed it last;
- **Test**: the test against the last hour, in the row;
- **History**: every change in the configuration history with its diff
  (needs `config.history`);
- **Edit**: the extractor on it;
- **Delete**: first a preview of the fields that go, those still given by
  the sourcetype or another extraction, and the saved searches,
  detections and dashboards that name them; with any of those, it asks
  for the extraction's id to be typed.

## How they are kept and applied

Extractions are a layer of their own over the sourcetypes (D335-1): one
document on the engine's state, `field-extractions.json`, by sourcetype
name. A built-in sourcetype keeps its definition untouched, a library
copy can take the next version, and an app's sourcetype can be upgraded,
without losing an extraction made here. A sourcetype the host has no
definition of (one a HEC sender names) can have extractions too.

On every search, the extractions the searching account sees are added to
the sourcetypes' search-time halves (D335-5): the regexes after the
sourcetype's own (so where both give a field, the extraction's value
wins on the events it matches), the calculated fields beside the
sourcetype's. Each method compiles to the pieces a sourcetype writes by
hand:

| Method | Becomes |
|---|---|
| highlight, regex | the regex |
| delimited | one regex over the columns up to the last named one; with quotes, a calculation that takes them off |
| key=value | a regex per key: the key as a word of its own, the separator, then a quoted value or one up to a space, comma, semicolon or bracket; a calculation that takes the quotes off |
| JSON | a calculated field per path: `spath(replace(_raw, "^[^{]*\|[^}]*$", ""), "path")`, which reads the object from the first `{` to the last `}` |
| XML | a regex per path: the element's text, an attribute's value, or the element whose `Name` attribute is given, after the parent element opens |
| a CIM name | a calculated field `coalesce(field, name)`: the field's value where it has one, else what the name held (D335-7) |

An extraction limited to roles applies to the searches of accounts that
hold one of them (a saved search runs as its owner, so its owner's roles
count); the platform's own searches (the built-in alerts) and the
terminal's apply every enabled extraction (D335-8). On a cluster the
state store is shared, so every engine applies the same extractions, and
the SQL runs on the shards as any search-time field does.

Every change is audited (`extraction.create`, `.update`, `.enable`,
`.disable`, `.delete`) and committed to the configuration history as
`field-extractions/<id>.json` ([CONFIG-HISTORY.md](CONFIG-HISTORY.md)),
which `logline config restore <commit> field-extractions/` brings back.

## API

| Method and path | Needs | Purpose |
|---|---|---|
| `GET /api/extractions` | `search` | every extraction, the host's sourcetypes with their own search-time fields, the roles, `can_edit`, `can_history` |
| `GET /api/extractions/{id}` | `search` | one, with its `search_time`, its regexes explained and `used_by` |
| `POST /api/extractions` | `fields.write` | create: `{name, description, sourcetype, method, regex, delimited, kv, fields, roles, disabled}`; an empty id is made from the name; 201 |
| `PUT /api/extractions/{id}` | `fields.write` | replace; send `updated_at` as read, a stale one is 409 |
| `POST /api/extractions/{id}/enable`, `/disable` | `fields.write` | turn on or off |
| `DELETE /api/extractions/{id}` | `fields.write` | delete; `?dry_run=1` answers the preview: `fields`, `used_by`, `still_given` |
| `POST /api/extractions/detect` | `search` | `{samples}`: the delimiter, keys and JSON or XML paths found, and the method suggested |
| `POST /api/extractions/generate` | `search` | `{samples, fields: [{name, examples, wrong}], negatives}`: the ranked regexes with their scores |
| `POST /api/extractions/preview` | `search` | `{extraction, samples, labels, events_per_day}`: each sample's values and outcome, each field's figures and CIM suggestions, the `search_time`, the explanation and the cost |
| `POST /api/extractions/explain` | `search` | `{regex}`: its tokens and parts in words, its fields, or why RE2 refuses it |

Samples are up to 1,000 events of up to 32 KiB. Offsets into them
(`examples`, `wrong`, the preview's values) count UTF-16 code units, as
JavaScript does; the engine converts.

## The command line

```bash
logline extractions list [--sourcetype linux_secure] [--json]
logline extractions show sudo-commands               # fields, regexes in words, calculations
logline extractions add --file sudo.json             # an extraction as the API takes it
logline extractions set sudo-commands --file sudo.json
logline extractions enable|disable|rm sudo-commands
logline extractions detect --file samples.log        # delimiter, keys, paths
logline extractions generate --file samples.log --field user=alice --field src=10.0.0.5 [--wrong user=invalid] [--exclude 5]
logline extractions test sudo-commands --file samples.log
logline extractions test --file draft.json --samples samples.log
```

`generate` finds each `name=value` in the first sample line that has it
(the next one for a second example of the same field) and prints the
ranked regexes; `--exclude N` marks line N as one that must not match.
Changes from the command line are audited and committed like the page's.

## Not yet

- Field transforms that split one field's value further (an extraction
  over a field other than `_raw`).
- Extractions in apps: an app document cannot carry them yet.
- The workbench's trial of a sourcetype does not add the extractions
  made here; the extractor's own preview does.
- A cost figure from ClickHouse itself; the estimate is measured in the
  engine.
