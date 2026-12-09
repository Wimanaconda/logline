# The ceiling of one host (#127): decisions for review

Written for the owner with the pull request of the scaling track's issue on
measuring where one host gives. Numbered D127-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The recipe and the
measured run are in [BENCH.md](../BENCH.md), "The ceiling run"; the rows
in [INSTALL.md](../INSTALL.md), "Events per hour a host takes".

## 1. The figures in the docs come from the data

**Built.** `logline bench report` reads what a ceiling run leaves in each
step's directory (`step.json`, `run.jsonl`, `load.log`, `backup.json`,
`restarts.txt`) and writes three things: the sizing rows in the shape of
INSTALL.md's table, the details each row leaves out, and a verdict on
where the host gave. BENCH.md and INSTALL.md carry that output.

**Why.** A sizing table is a promise; a row typed from a reading of the
reports is a reading, and the next run cannot be compared with it. With
the report command the row is reproducible from the directories, and a
customer's own run writes a row in the same shape.

**Else.** A spreadsheet from the JSON reports: a step outside the
repository, a different shape every time.

## 2. The ceiling run is the 24-hour load in steps, judged by the same checklist

**Built.** `scripts/bench-ceiling.sh` runs `bench load` at one, four and
ten times the rate (`BENCH_STEPS` for more or fewer), each step for
`BENCH_STEP_DURATION` with `bench measure --every` recording the
pipeline, one `logline backup` halfway through each step, a settle
between steps, and `bench check` and `bench report` at the end. A step
*held* or *gave* by the 24-hour run's thresholds (the rate's share, lag
p95, parts, Vector's buffer, the searches) and by the trends across its
reports (lag growing, memory growing by half, a buffer growing, a
service at 90% of the host's cores, a restart).

**Why.** The question is not whether the pipeline breaks but where a
host should not be sized: above the ceiling the lag grows for the whole
step and the backlog drains after the load; the step below is the row.
The checklist is the one the 24-hour run is judged by, so a step that
held means what a day's row means. The backup halfway puts its cost to
the lag and the searches in the same reports, since a host backs up
every night under load.

**Else.** A single run at an ever-rising rate: one report's window
straddles two rates, and the backlog of one rate is counted against the
next.

## 3. A step's reports are clipped to its window and the generator's shortfall is named

**Built.** `step.json` records when the load started and ended; reports
outside it are left out, and the first and the last report (whose
windows straddle the start and the end) are not steady reports. The
generator's lines (`load.log`) say what it sent; when it sent under the
rate it was asked for, the report names the generator as what gave, not
the pipeline.

**Why.** On the test container at forty times the rate the generator is
the first thing to run out of a core, and a row that blamed ClickHouse
for it would size a host wrongly.

## 4. Measurements on a fixed cadence, the host's cores in every report

**Built.** `bench measure --every` sleeps until the next tick rather than
the interval after each measurement; each report carries the host's
core count, and a service's CPU reads as a range in percent of one core
against those cores.

**Why.** Sleeping after a measurement left the measurement's own seconds
uncounted between windows, enough to drop a thirty-second burst from one
of them; a CPU figure means nothing without the core count it is read
against.

## 5. Twenty-minute steps on the test container are published as what they are

**Built.** The rows measured on 2026-11-10 say the host was a systemd
container under Docker Desktop on a shared 16-core workstation and the
steps were twenty minutes. The 24-hour steps on a bare host, the issue's
sizing rows, are the owner's to run: a day per step on a host nobody
else uses.

**Why.** A workstation's cores and disk are shared with everything on
it, and twenty minutes shows where the pipeline gives but not whether it
holds a day. Publishing the row with its caveat is better than no row;
dressing it as a bare host's day would be a false promise.

## 6. The one-host ceiling is stated as a number

**Measured.** the host held 28,000 events a second (100.8 million an hour) with lag p95 under a second and gave at 56,000, where lag p95 reached 6.34 s and a search took 6.92 s; asked for 112,000 it indexed 69,000 to 86,000 a second of the 105,000 the generator managed to send. The website's sizing page is refit from the
same figures (logline-website #22).
