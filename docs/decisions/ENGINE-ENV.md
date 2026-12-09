# Settings of your own in engine.env (#366)

Written with the pull request that fixes
#366, found while
fixing #361. Every `logline install`, `upgrade`, `tune` and `restore`
wrote `/etc/logline/engine.env` anew from the installer's choices, so a
line an operator had added was lost without a word. The docs told
operators to put settings there (`LOGLINE_UPDATE_CHECK=off` since #357,
`LOGLINE_RELEASE_SERVER`, `LOGLINE_ACME_DIRECTORY`), and after the next
upgrade the update check came back on. The behavior is in
[INSTALL.md](../INSTALL.md), "Settings of your own". Rows D366-n are
indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md).

## Summary

| # | Decision | Built as | Status |
|---|---|---|---|
| 1 | The rewrite keeps the operator's lines | every line naming a variable the installer does not write, set or commented out, with its comment lines, at the end under a header; the installer says which it kept | built |
| 2 | The installer's variables stay the installer's | a hand edit of one is replaced, as before | built |
| 3 | `doctor` checks `engine.env` | lists the operator's settings; warns on an installer's line the next rewrite replaces | built |

## 1. Keep the operator's lines in engine.env

**Built.** The issue offered two ways: keep the lines the installer does
not own when it rewrites `engine.env`, or have the engine read a second
file the installer never writes (`engine.local.env`, which holds the
search-limit overrides) and send every doc there.

The second would mean every reader of `engine.env` reading two files:
the engine through systemd, but also the CLI (`ReadEnv` for the DSN and
passwords, the license file, the store), the helper's jobs (the release
server, the proxy variables) and the support bundle. And a search limit
in `engine.local.env` would reach the engine on a restart without a
tune, out of step with ClickHouse's profile. So the rewrite keeps the
lines instead: whoever reads `engine.env` reads them, as before.

Which lines are the operator's: a line whose variable the installer
does not own. The installer owns every variable the file it renders
sets, every search limit and the ACME variables (owned when ACME is off
too, so turning it off drops them). A line `#NAME=value` for a variable
it does not own is kept as well: a setting turned off is still the
operator's. The comment lines right above a kept line go with it, up to
a blank line or one of the installer's own comments; a comment on its
own is not kept, since nothing says whose it is (an older installer's
comments would pile up otherwise).

The kept lines go after the rendered file, under
`# Settings of your own: every install, upgrade and tune keeps the lines below.`
A second rewrite finds the same lines and writes the same file. The
installer prints `engine.env keeps N setting(s) of your own: ...`.

## 2. The installer's variables stay the installer's

**Built.** A hand edit of the address, a search limit or a path is
still replaced by the next rewrite. Keeping it would leave the file
saying one thing and `install.json`, the units and ClickHouse's
`users.xml` another: the search limits must match ClickHouse's profile,
and the address is recorded for the next re-run. Each has a way to
change it that writes every place at once (`install --addr`,
`engine.local.env` and `tune`, `store migrate`), and the header of the
file now says so.

## 3. The doctor's engine.env check

**Built.** `logline doctor` has an `engine.env` check (not the Health
page: the engine cannot read `install.json`, which only root may). It renders the file as the next
rewrite would for the install `install.json` records, with the
overrides in `engine.local.env`, and compares the installer's lines: a
value that differs, or an installer's variable the rewrite would not
write (an ACME line with ACME off), is a warning naming the line and
the value it will have. The passwords and the DSN are not compared:
they are encrypted anew on every rewrite. The check also lists the
operator's settings it found, which the next rewrite keeps.

A host whose RAM changed since the last tune may see a search limit
here as well as in the `tuned` check: the next rewrite replaces it all
the same.
