# The query box: decisions for review (#110)

Written for the owner with the pull request that makes the search page's
query box more prominent and lets it expand downward. Numbered D110-n
and indexed in [docs/review/DECISIONS.md](../review/DECISIONS.md). The
behaviour is in [SEARCH.md](../SEARCH.md)'s opening.

## 1. Taller and a size up, the controls beside it to match

**Built.** The box is 44 px tall at one line (was 36), set in 14 px mono
(was 13) with 11 px by 14 px of padding and an 8 px radius, with a
light shadow, a muted edge on hover and an accent ring when focused;
the time range, the custom range fields and the Search button are 44 px
too, the button a size up and wider.

**Why.** The query is what the page is about and the box looked like
one more control in a row of them; a search is written and reread here,
so the type is set at the size the result's events use, not the
captions'. The neighbours grow with it so the row stays one line.

**Else.** A box on its own row above the controls; a larger face still.

## 2. The dragged height is a floor the browser keeps

**Built.** The box grows with its content up to 220 px and shrinks back,
as before; it can also be dragged taller by the browser's own grip
(vertical only, up to 70% of the window). A dragged height becomes the
floor the box never shrinks under, kept in the browser's local storage
for the next visit; dragging it back to one line forgets it.

**Why.** The two wants pull apart: a box that follows the query is right
for a one-liner, and a box held open is right for someone writing a
long search in stages. Treating a drag as the floor, with growth still
automatic above it, gives both without a setting or a toggle to
explain; local storage is where the page already keeps the hidden
panel and the theme.

**Else.** An expand button that toggles between one and eight lines; a
height kept per search in the history; a server-side preference.
