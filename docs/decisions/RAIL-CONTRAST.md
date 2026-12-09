# The search page's left panel, a contrast pass: decisions for review (#111)

Written for the owner with the pull request that gives the panel on the left
of the search page (Global Sources, Current Search, History) more
contrast and more air. Numbered D111-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). Stylesheet only:
`internal/server/ui/app.css`.

## 1. A size up and more padding, the same width

**Built.** Rows go from 12 to 12.5 px to 12.5 to 13.5 px with a line
height of 1.4, and from 2 to 3 px of padding to 3 to 5 px; the tabs,
the filter, the per-index blocks and the history entries gain 2 px
around them; a hovered row of the sources list takes the page
background like a field does. The panel stays 300 px wide and keeps
every behaviour (hide, filter, the popovers).

**Why.** The panel is read for long stretches while a search is being
written, unlike the page's captions, and the smallest sizes were
chosen for density when it listed fields alone; with the index tree,
sparklines and counts in it, air between rows is what makes it
scannable. Widening it would have taken the room from the results.

**Else.** A wider panel; a user setting for its density.

## 2. Headings in the text colour, the muted colour for figures

**Built.** The section headings (`In this result`, `All fields`, the
`Sourcetypes`, `Hosts` and `Sources` heads under an index) are in the
text colour at 11 to 11.5 px uppercase; their counts in parentheses,
and every figure in the panel, stay muted. The tab counts gain a
hairline border so they read as badges against the surface, and the
bars behind the field and source rows are a little stronger.

**Why.** Everything in the panel was muted but the values, so the
structure read as faint as the details; the heading is what the eye
finds first in a list, and the figure beside it is secondary. The
palette itself is unchanged, since the muted colour is used
everywhere else at its contrast.

**Else.** A brighter muted colour for the whole application; a
different surface colour for the panel.
