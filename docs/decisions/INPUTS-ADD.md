# Adding inputs from the overview: decisions for review (#112)

Written for the owner with the pull request that puts an add button on
every section of the Inputs overview and makes New input the page's
prominent action. Numbered D112-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behaviour is in
[INGESTION.md](../INGESTION.md) ("The Inputs page").

## 1. An add per section, and the types without one listed at the end

**Built.** On the overview each type's section head carries `Add
<type> input`, which opens that type's form (`#inputs/<type>/new`, so
the page and the deep link do the same thing). The types that have no
input yet are not drawn as empty sections; they are listed in one row
at the end, "Not set up yet", each with the same button. Logline's own
`self-*` inputs have no add. A type's own page keeps its `New <type>
input` at the top right and no per-section button, since the page is
one section.

**Why.** An add beside the section is where the eye is when it decides
"another one of these". Drawing seven empty sections for the sake of
their buttons would push the inputs that exist down the page; a row at
the end gives every type an add without that. The filter box hides the
row, since it filters what exists.

**Else.** Empty sections for every type; a menu on New input listing
the types.

## 2. New input as the one full-size primary button

**Built.** New input is 38 px tall with a plus sign, in the accent
colour, and the only full-size button on the page; it reads `New
<type> input` on a type's page as before. Review and apply stays a
small primary button beside it: it appears only while a change waits
for Vector.

**Why.** The page has one standing action, adding an input, and it
was a small grey button among the status text. Two large primaries
would compete; Review and apply is a state's action, not the page's,
and its notice line already draws the eye when it matters.

**Else.** Both buttons full size; New input in the left navigation.
