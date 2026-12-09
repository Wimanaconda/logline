# Editing a panel from the view: decisions for review (#109)

Written for the owner with the pull request that gives every panel on a
dashboard's view its own edit button. Numbered D109-n and indexed in
[docs/review/DECISIONS.md](../review/DECISIONS.md). The behaviour is in
[DASHBOARDS.md](../DASHBOARDS.md) ("Using them").

## 1. The same dialog, saved at once

**Built.** The pencil in a panel's head opens the panel editor the
dashboard editor uses, unchanged: the search with its base, the
visualization and its settings, the range, the live preview. Its
button reads **Apply and save** on the view and does what the editor's
Apply followed by Save does: the dashboard is sent with the one panel
changed, with the version it was loaded at, so a dashboard someone
else changed since is refused and the dialog offers the saved copy;
on success the panel is rerun (a kept base job serves it when it can).

**Why.** The view has no Save button and no draft state, and adding
one for a single panel would mean a dashboard that looks changed but
is not, which the editor exists to hold. One dialog for both places
means one set of fields, hints and validations to keep right.

**Else.** A draft state on the view with its own Save; a lighter
dialog with the search alone.

## 2. For whoever could edit the dashboard, and nobody else

**Built.** The pencil shows on the view when the account could open
the editor (`can_edit`), and not on built-ins. Accounts that can only
view keep the arrow that opens the panel's search in the search page,
where they can take it further.

**Why.** A change from the view is a change to the dashboard, so it
takes what the editor takes. A try-it-here mode for viewers (a change
that lives in the page and is lost on reload) was considered and left
out: the search page already is that place, with history and Save
search, and a dashboard that two viewers see differently invites
confusion.

**Else.** A view-only change for everyone, marked unsaved; a copy on
first edit for viewers who can create dashboards.
