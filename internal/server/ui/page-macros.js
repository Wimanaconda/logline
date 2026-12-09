/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings, Macros (docs/SEARCH.md, "Macros"): named pieces of search
   text, replaced by their definition before a search runs, everywhere a
   search runs. Everyone who searches reads them and may try one; the
   macros.write capability adds, changes and deletes. Built from the
   settings kit (kit.js). Reads GET /api/macros; PUT and DELETE
   /api/macros/{id} change one (a delete of a macro in use asks again
   and goes with force), POST /api/macros/expand tries one. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtDate, ago, can } = L;
  const K = L;

  const plural = (n, w) => `${fmtNum(n)} ${w}${n === 1 ? "" : "s"}`;
  const call = (m) => "`" + m.name + ((m.args || []).length ? `(${m.args.join(", ")})` : "") + "`";
  const TIP = {
    name: "Lowercase letters, digits and underscores. A search calls it between backticks: `web_errors`.",
    args: "Names for the values a call passes, in order, separated by commas. web_errors(min) takes one: `web_errors(500)`.",
    def: "Any search text. Write $min$ where an argument's value goes. It may call other macros.",
    try: "Shows the search after every macro in it is replaced. Nothing runs.",
  };

  async function page(box, note) {
    const { ok, body } = await api("/api/macros");
    if (!ok) return L.failed(box, body.error);
    const v = { box, list: body.macros || [], write: can("macros.write"), reload: (n) => page(box, n) };
    v.msg = el("div", { class: "kit-callouts mc-msg" });
    v.say = (title, text, state) => { v.msg.replaceChildren(K.callout({ state: state || "error", title, text })); v.msg.scrollIntoView({ behavior: "smooth", block: "nearest" }); };
    if (typeof note === "string" && note) v.msg.replaceChildren(K.callout({ state: "ok", title: note }));
    v.tryBox = trySection(v);
    v.edit = v.write ? editSection(v) : null;
    box.replaceChildren(el("div", { class: "kit-page mc-page" },
      K.pageHeader({
        title: "Macros", icon: "terminal", docs: "SEARCH.md",
        lead: el("span", null, "A macro is a named piece of search text. Write ", el("code", { text: "`name`" }), " or ", el("code", { text: "`name(a, b)`" }),
          " in any search, alert or dashboard and it is replaced by its definition before the search runs. Use one for a filter you type often."),
        actions: [v.write ? K.button("Add a macro", { kind: "primary", icon: "plus", onClick: () => v.edit.fill(null) }) : null,
          K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => v.reload() })],
      }),
      v.msg,
      cards(v),
      listSection(v),
      v.edit ? v.edit.node : null,
      v.tryBox.node));
  }

  // ---- the status row ------------------------------------------------------------------
  function cards(v) {
    const list = v.list;
    const withArgs = list.filter((m) => (m.args || []).length).length;
    const newest = list.slice().sort((a, b) => new Date(b.updated_at) - new Date(a.updated_at))[0];
    return K.statusRow([
      list.length ? K.statusCard({ state: "ok", stateText: "In use", icon: "terminal", title: "Macros", value: plural(list.length, "macro"),
        detail: withArgs ? `${fmtNum(withArgs)} of them take arguments.` : "None takes arguments." })
        : K.statusCard({ state: "off", stateText: "None yet", icon: "terminal", title: "Macros", value: "None yet", detail: "Searches run as typed.",
          action: v.write ? { label: "Add one", onClick: () => v.edit.fill(null) } : null }),
      newest ? K.statusCard({ state: "info", stateText: "Changed", icon: "history", title: "Last change", value: cap(ago(newest.updated_at)),
        detail: el("span", null, el("code", { text: newest.id }), newest.updated_by ? ` by ${newest.updated_by}.` : ".") })
        : K.statusCard({ state: "off", stateText: "Never", icon: "history", title: "Last change", value: "Never", detail: "" }),
      v.write ? K.statusCard({ state: "ok", stateText: "Can edit", icon: "key", title: "Your access", value: "Add and change", detail: "Changes apply to every search at once." })
        : K.statusCard({ state: "off", stateText: "Read only", icon: "key", title: "Your access", value: "Use and try", detail: "Changing macros takes the macros.write capability." }),
    ]);
  }
  const cap = (t) => String(t).replace(/^./, (c) => c.toUpperCase());

  // ---- the list ----------------------------------------------------------------------------
  function listSection(v) {
    const list = v.list.slice().sort((a, b) => a.id.localeCompare(b.id));
    if (!list.length) return K.section({ id: "mc-list", title: "Your macros", icon: "file", status: { state: "off", text: "None" },
      children: [K.emptyState({ art: "empty", title: "No macros yet", text: "Add one for a filter you type often, then call it in any search between backticks.",
        action: v.write ? { label: "Add a macro", icon: "plus", onClick: () => v.edit.fill(null) } : null })] });
    const filter = K.input({ type: "search", placeholder: "Filter by name, text or description", "aria-label": "Filter the macros" });
    const rows = list.map((m) => {
      const def = el("pre", { class: "mc-def", text: m.definition });
      const long = m.definition.length > 160 || m.definition.split("\n").length > 3;
      if (long) def.classList.add("is-clipped");
      const more = long ? K.button("Show all", { kind: "ghost", size: "sm", onClick: () => { const c = def.classList.toggle("is-clipped"); more.lastChild.textContent = c ? "Show all" : "Show less"; } }) : null;
      const node = el("li", { class: "mc-item" },
        el("div", { class: "mc-item-head" },
          el("code", { class: "mc-name", text: call(m) }),
          (m.args || []).length ? K.chip("info", plural(m.args.length, "argument")) : null,
          el("span", { class: "kit-spacer" }),
          el("span", { class: "mc-when", title: fmtDate(m.updated_at), text: `${cap(ago(m.updated_at))}${m.updated_by ? ` by ${m.updated_by}` : ""}` })),
        m.description ? el("p", { class: "mc-desc", text: m.description }) : null,
        def,
        el("div", { class: "mc-item-actions" }, more,
          K.button("Try", { size: "sm", icon: "play", title: "Expand a call of it below", onClick: () => v.tryBox.load(call(m)) }),
          v.write ? K.button("Edit", { size: "sm", onClick: () => v.edit.fill(m) }) : null,
          v.write ? K.button("Delete", { size: "sm", kind: "ghost danger", icon: "trash", onClick: () => remove(v, m) }) : null));
      node.dataset.find = `${m.id} ${m.definition} ${m.description || ""}`.toLowerCase();
      return node;
    });
    const none = el("p", { class: "kit-muted", hidden: "", text: "No macro matches." });
    filter.addEventListener("input", () => {
      const q = filter.value.trim().toLowerCase();
      let shown = 0;
      for (const r of rows) { const hit = !q || r.dataset.find.includes(q); r.hidden = !hit; if (hit) shown++; }
      none.hidden = shown > 0;
    });
    return K.section({ id: "mc-list", title: "Your macros", icon: "file", status: { state: "info", text: plural(list.length, "macro") },
      intro: "Every macro of this host, with what it stands for. A change applies to every search, alert and dashboard at once.",
      children: [list.length > 5 ? el("div", { class: "mc-filter" }, filter) : null, el("ul", { class: "mc-list" }, ...rows), none] });
  }

  async function remove(v, m) {
    if (!confirm(`Delete the macro ${m.id}?`)) return;
    let r = await api(`/api/macros/${encodeURIComponent(m.id)}`, { method: "DELETE" });
    if (r.status === 409 && r.body.kind === "in_use") {
      if (!confirm(r.body.error.replace("; delete it with force to leave them failing", "") + ". Delete it anyway? They will fail until the macro is back.")) return;
      r = await api(`/api/macros/${encodeURIComponent(m.id)}?force=1`, { method: "DELETE" });
    }
    if (!r.ok) { v.say("Not deleted.", r.body.error); return; }
    v.reload(`Deleted ${m.id}.`);
  }

  // ---- add or change -------------------------------------------------------------------------
  function editSection(v) {
    const name = K.input({ placeholder: "web_errors", name: "name" });
    const args = K.input({ placeholder: "none, or min, host", name: "args" });
    const def = el("textarea", { rows: "4", spellcheck: "false", placeholder: "index=web status>=$min$", name: "definition" });
    const desc = K.input({ placeholder: "Optional: what it is for", name: "description" });
    let editing = null;
    const preview = el("p", { class: "kit-hint mc-preview" });
    const head = el("div");
    const argList = () => args.value.split(",").map((x) => x.trim()).filter(Boolean);
    const sync = () => {
      const n = name.value.trim().toLowerCase() || "name", a = argList();
      preview.replaceChildren("Call it as ", el("code", { text: "`" + n + (a.length ? `(${a.join(", ")})` : "") + "`" }),
        a.length ? el("span", null, "; in the text, ", ...a.flatMap((x, i) => [i ? ", " : "", el("code", { text: `$${x}$` })]), " stand", a.length === 1 ? "s" : "", " for ", a.length === 1 ? "its value." : "their values.") : ".");
    };
    [name, args].forEach((x) => x.addEventListener("input", sync));
    const fill = (m) => {
      editing = m;
      name.value = m ? m.name : ""; args.value = m ? (m.args || []).join(", ") : ""; def.value = m ? m.definition : ""; desc.value = m ? m.description || "" : "";
      name.disabled = !!m; args.disabled = !!m;
      head.replaceChildren(m ? K.callout({ state: "info", title: `Changing ${m.id}.`, text: "Its name and arguments stay; change the text or the description.", action: { label: "Add a new one instead", onClick: () => fill(null) } }) : "");
      title.textContent = m ? `Change ${m.id}` : "Add a macro";
      sync();
      node.scrollIntoView({ behavior: "smooth", block: "start" });
      setTimeout(() => (m ? def : name).focus({ preventScroll: true }), 350);
    };
    const save = K.button("Save macro", { kind: "primary", type: "submit", icon: "check" });
    const form = el("form", { class: "kit-form", autocomplete: "off" }, head,
      el("div", { class: "kit-grid" },
        K.field({ label: "Name", control: name, tip: TIP.name }),
        K.field({ label: "Arguments", control: args, tip: TIP.args, hint: "Optional, comma separated." })),
      K.field({ label: "Definition", control: def, tip: TIP.def, hint: preview }),
      K.field({ label: "Description", control: desc, hint: "Shown in this list." }),
      el("div", { class: "kit-actions" }, save, K.button("Clear", { kind: "ghost", onClick: () => fill(null) })));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const a = argList();
      const m = { name: name.value.trim().toLowerCase(), args: a, definition: def.value, description: desc.value, updated_at: editing ? editing.updated_at : undefined };
      const mid = a.length ? `${m.name}(${a.length})` : m.name;
      save.disabled = true;
      const r = await api(`/api/macros/${encodeURIComponent(mid)}`, { method: "PUT", body: m });
      save.disabled = false;
      if (!r.ok) { v.say("Not saved.", r.body.error + (r.body.kind === "conflict" ? " Reload the page to see the newer version." : "")); return; }
      v.reload(`${r.status === 201 ? "Created" : "Saved"} ${r.body.id}.`);
    });
    sync();
    const node = K.section({ id: "mc-edit", title: "Add a macro", icon: "plus",
      intro: "Give it a name, the arguments it takes if any, and the search text it stands for.", children: [form] });
    const title = node.querySelector(".kit-sec-title span:last-child");
    return { node, fill };
  }

  // ---- try one --------------------------------------------------------------------------------
  function trySection(v) {
    const q = K.input({ placeholder: "`web_errors(500)` | stats count by host", name: "try", "aria-label": "A search with a macro" });
    const out = el("div");
    const go = K.button("Expand", { kind: "primary", type: "submit", icon: "play" });
    const form = el("form", { class: "mc-try", autocomplete: "off" }, el("div", { class: "mc-try-row" }, q, go), out);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!q.value.trim()) { q.focus(); return; }
      const r = await api("/api/macros/expand", { body: { query: q.value } });
      out.replaceChildren(r.ok ? el("div", { class: "mc-out" }, el("div", { class: "kit-label", text: "Runs as" }), el("pre", { class: "mc-def", text: r.body.expanded }))
        : K.callout({ state: "error", title: "Cannot expand it.", text: r.body.error }));
    });
    const node = K.section({ id: "mc-try", title: "Try one", icon: "play",
      intro: el("span", null, "Type a search that calls a macro to see the search it becomes. ", K.tip(TIP.try, "About trying a macro")), children: [form] });
    const load = (text) => { q.value = text; node.scrollIntoView({ behavior: "smooth", block: "start" }); setTimeout(() => { q.focus({ preventScroll: true }); form.requestSubmit(); }, 300); };
    return { node, load };
  }

  window.LoglineMacros = { page };
})();
