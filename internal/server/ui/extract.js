/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Field extractions (docs/EXTRACTIONS.md): the list of every search-time
   extraction made with the field extractor, by sourcetype, and the
   extractor itself, a four-step flow: pick sample events (from a search,
   with filters, or pasted), choose a method (highlight values, a
   delimiter, key=value pairs, JSON or XML paths, or a regex written by
   hand), name the fields while a preview over the samples marks what
   matched, what was missed and what came out wrong, then save with a
   scope and test against the last hour. The regex is shown colored with
   each part said in words, with an estimate of what it costs a search.
   Loaded after app.js, which hands over its helpers as window.Logline and
   routes #fields here; a search's event opens it with "Extract fields".
   The styles are extract.css (fx-*) over the shared sv-* pieces. */
(function () {
  "use strict";
  const L = window.Logline;
  const { $, el, api, fmtNum, fmtTime, ago, docLink, failed } = L;
  const can = (c) => L.can(c);
  const root = () => $("page-fields");
  const enc = encodeURIComponent;
  const plural = (n, word, words) => `${fmtNum(n)} ${n === 1 ? word : (words || word + "s")}`;
  const pct = (x) => (x * 100 >= 99.95 || x === 0 ? Math.round(x * 100) : (x * 100).toFixed(1)) + "%";
  const debounce = (fn, ms) => { let t = 0; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; };
  let uid = 0;
  const nid = (p) => `fx-${p}-${++uid}`;

  // ---- icons and buttons (the sv- pieces) ---------------------------------------------
  const ICONS = {
    wand: ["M4 20L15 9", "M14 4.5V2.5", "M18.5 6.5l1.5-1.5", "M19.5 10h2", "M10 4.5l-1.2-1.2", "M18 13.8l1.2 1.2", { c: [16.5, 7.5, 1.6] }],
    highlight: ["M4 20h7", "M14.5 4.5l5 5L10 19H5v-5z", "M12.5 6.5l5 5"],
    columns: [{ r: [3.5, 4.5, 17, 15, 2] }, "M9.5 4.5v15", "M15 4.5v15"],
    kv: ["M4 7.5h5", "M4 16.5h5", "M11.5 6l1.5 1.5L11.5 9", "M11.5 15l1.5 1.5-1.5 1.5", "M15.5 7.5h4.5", "M15.5 16.5h4.5"],
    braces: ["M8.5 4H7a2 2 0 0 0-2 2v3.5L3.5 12 5 14.5V18a2 2 0 0 0 2 2h1.5", "M15.5 4H17a2 2 0 0 1 2 2v3.5l1.5 2.5-1.5 2.5V18a2 2 0 0 1-2 2h-1.5"],
    tag: ["M8 6L3 12l5 6", "M16 6l5 6-5 6", "M13.5 4.5l-3 15"],
    regex: ["M17 3.5v8", "M13.5 5.5l7 4", "M20.5 5.5l-7 4", { r: [3.5, 14.5, 6, 6, 1.5] }],
    search: [{ c: [11, 11, 6.5] }, "M20 20l-4.2-4.2"],
    plus: ["M12 5v14", "M5 12h14"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    alert: ["M12 3.5L2.5 20h19z", "M12 10v4.5", "M12 17.4v.1"],
    info: [{ c: [12, 12, 9] }, "M12 11v5.5", "M12 7.6v.1"],
    pencil: ["M4 20h4L19 9l-4-4L4 16z", "M13.5 6.5l4 4"],
    trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 13h10l1-13", "M9 7V4h6v3"],
    play: ["M8 5.5v13l10.5-6.5z"],
    history: ["M4 12a8 8 0 1 0 2.4-5.7", "M4 4.5V8h3.5", "M12 8v4.5l3 1.8"],
    copy: [{ r: [9, 9, 11, 11, 2] }, "M5 15V6a2 2 0 0 1 2-2h8"],
    back: ["M15 6l-6 6 6 6"],
    next: ["M9 6l6 6-6 6"],
    layers: ["M12 3l9 5-9 5-9-5z", "M3 13l9 5 9-5"],
    gauge: ["M4.5 17a8 8 0 1 1 15 0", "M12 13l4-4", { c: [12, 13, 1.2] }],
    users: [{ c: [9, 8, 3.5] }, "M2.5 20a6.5 6.5 0 0 1 13 0", "M16 4.6a3.5 3.5 0 0 1 0 6.8", "M18 14.2a6.5 6.5 0 0 1 3.5 5.8"],
    ban: [{ c: [12, 12, 8.5] }, "M6 6l12 12"],
    target: [{ c: [12, 12, 8.5] }, { c: [12, 12, 4.5] }, { c: [12, 12, 1] }],
    file: ["M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z", "M14 3v5h5"],
    power: ["M12 3.5v8", "M6.6 6.6a7.5 7.5 0 1 0 10.8 0"],
    link: ["M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1", "M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"],
    refresh: ["M20 11a8 8 0 0 0-14.6-4.5", "M4 4.5V8h3.5", "M4 13a8 8 0 0 0 14.6 4.5", "M20 19.5V16h-3.5"],
  };
  const NS = "http://www.w3.org/2000/svg";
  function icon(name, cls) {
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "sv-ic" + (cls ? " " + cls : ""));
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    for (const part of ICONS[name] || []) {
      let n;
      if (typeof part === "string") { n = document.createElementNS(NS, "path"); n.setAttribute("d", part); }
      else if (part.c) { n = document.createElementNS(NS, "circle"); ["cx", "cy", "r"].forEach((k, i) => n.setAttribute(k, part.c[i])); }
      else if (part.r) { n = document.createElementNS(NS, "rect"); ["x", "y", "width", "height", "rx"].forEach((k, i) => n.setAttribute(k, part.r[i])); }
      svg.append(n);
    }
    return svg;
  }
  function btn(text, opts = {}) {
    const cls = ["sv-btn", opts.kind || "", opts.size || ""].filter(Boolean).join(" ");
    const attrs = { class: cls, title: opts.title || null, "aria-label": opts.label || null };
    const kids = [opts.icon ? icon(opts.icon) : null, text ? el("span", { text }) : null];
    if (opts.href) return el("a", { ...attrs, href: opts.href }, ...kids);
    return el("button", { ...attrs, type: opts.type || "button", onclick: opts.onclick || null, disabled: opts.disabled ? "disabled" : null }, ...kids);
  }
  function banner(kind, title, ...text) {
    return el("div", { class: "sv-banner " + (kind || ""), role: kind === "bad" ? "alert" : "status" },
      icon(kind === "bad" || kind === "warn" ? "alert" : kind === "ok" ? "check" : "info"),
      el("div", { class: "sv-banner-text" }, title ? el("strong", { text: title }) : null, ...text));
  }
  // fill puts kids in box, leaving out the null and false ones a
  // condition gives.
  function fill(box, ...kids) { box.replaceChildren(...kids.filter((k) => k != null && k !== false)); }
  function spinner(text) { return el("div", { class: "sv-working" }, el("span", { class: "sv-spinner", "aria-hidden": "true" }), el("span", { text })); }
  function copyBtn(text, label) {
    const b = btn("", { icon: "copy", kind: "ghost", size: "sm", label: label || "Copy", title: "Copy" });
    b.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(text()); b.classList.add("done"); b.querySelector("span") || b.append(el("span", { text: "Copied" })); setTimeout(() => { b.classList.remove("done"); const s = b.querySelector("span"); if (s) s.remove(); }, 1300); } catch (err) { /* the browser refused; nothing to do */ }
    });
    return b;
  }

  // ---- vocabulary ------------------------------------------------------------------------
  const METHODS = {
    highlight: { title: "Highlight values", icon: "highlight", sub: "Select a value in an event and name it. Logline writes the regex, and learns from more examples and from what you mark wrong.", easy: true },
    delimited: { title: "Delimited columns", icon: "columns", sub: "Comma, tab, pipe or any separator: name the columns you want." },
    kv: { title: "Key=value pairs", icon: "kv", sub: "Pick the keys to keep from pairs like user=alice or status: 200." },
    json: { title: "JSON paths", icon: "braces", sub: "Choose the paths of a JSON event, or of a JSON object inside a line." },
    xml: { title: "XML paths", icon: "tag", sub: "Choose elements and attributes, such as a Windows event's Data fields." },
    regex: { title: "Write a regex", icon: "regex", sub: "Type a regular expression with named groups; it is colored and explained as you type." },
  };
  const METHOD_ORDER = ["highlight", "delimited", "kv", "json", "xml", "regex"];
  const methodChip = (m) => el("span", { class: "fx-method m-" + m }, icon((METHODS[m] || METHODS.regex).icon, "sm"), el("span", { text: (METHODS[m] || { title: m }).title }));
  const STATUS = {
    match: ["Matched", "ok"], partial: ["Partly matched", "warn"], miss: ["Missed", "quiet"], wrong: ["Wrong", "bad"],
    excluded: ["Left alone", "ok"], unwanted: ["Matched, should not", "bad"],
  };
  const COST = { low: ["Cheap", "ok"], medium: ["Moderate", "warn"], high: ["Expensive", "bad"] };
  const RANGES = [["-15m", "Last 15 minutes"], ["-60m", "Last hour"], ["-4h", "Last 4 hours"], ["-24h", "Last 24 hours"], ["-7d", "Last 7 days"], ["-30d", "Last 30 days"]];
  const SIZES = [100, 250, 500, 1000];
  const CIM_FIELDS = ["action", "app", "authentication_method", "bytes", "bytes_in", "bytes_out", "category", "command", "cve", "dest", "dest_port", "direction", "duration", "dvc",
    "file_hash", "file_name", "file_path", "http_content_type", "http_method", "http_referrer", "http_user_agent", "mac", "message_id", "object", "object_category", "os",
    "process", "process_id", "protocol", "reason", "recipient", "result", "rule", "severity", "signature", "signature_id", "site", "size", "src", "src_port", "src_user",
    "status", "subject", "transport", "uri_path", "url", "user", "vendor_product"];
  const colorOf = (i) => "fx-c" + ((i % 10) + 1);

  // ---- the page's state ---------------------------------------------------------------
  const st = { data: null, q: "", sourcetype: "", method: "", state: "", flash: null, sources: null, panel: null, test: {} };
  let wz = null; // the extractor while it is open
  const writer = () => !!(st.data && st.data.can_edit);

  // ---- routing -------------------------------------------------------------------------
  // #fields                     every extraction, by sourcetype
  // #fields/new[?st=&index=&q=] the extractor, from scratch or a search
  // #fields/<id>                the extractor on a saved one
  // #fields/<id>/history        the list with that one's history open
  function route(hash) {
    const h = (hash || location.hash).replace(/^#/, "");
    const [path, query] = h.split("?");
    const parts = path.split("/");
    const sub = decodeURIComponent(parts[1] || "");
    if (!sub) { wz = null; return showList(); }
    if (sub === "new") return openNew(new URLSearchParams(query || ""));
    if (parts[2] === "history") { wz = null; st.panel = { kind: "history", id: sub }; return showList(); }
    return openEdit(sub);
  }
  function teardown() {
    document.removeEventListener("keydown", onKey);
    closePop();
  }
  function onKey(e) {
    if (e.key !== "Escape") return;
    if (document.querySelector(".fx-pop")) { closePop(); return; }
    if (st.panel) { closePanel(); }
  }

  async function load() {
    const res = await api("/api/extractions");
    if (!res.ok) throw new Error(res.body.error || "the extractions did not load");
    st.data = res.body;
    return st.data;
  }
  // The sourcetypes with events, from the Global Sources rail's API:
  // each with its indexes and its events in the last 24 hours.
  async function loadSources() {
    if (st.sources && Date.now() - st.sources.at < 60000) return st.sources;
    const res = await api("/api/datasources?hours=24");
    const by = new Map();
    if (res.ok) {
      for (const ix of res.body.indexes || []) {
        for (const s of ix.sourcetypes || []) {
          const cur = by.get(s.name) || { name: s.name, count: 0, indexes: [] };
          cur.count += s.count; cur.indexes.push({ name: ix.name, count: s.count });
          by.set(s.name, cur);
        }
      }
    }
    for (const v of by.values()) v.indexes.sort((a, b) => b.count - a.count);
    st.sources = { at: Date.now(), list: [...by.values()].sort((a, b) => b.count - a.count), by };
    return st.sources;
  }

  // ---- the list ------------------------------------------------------------------------
  async function showList() {
    document.addEventListener("keydown", onKey);
    fill(root(), spinner("Loading the field extractions"));
    try { await Promise.all([load(), loadSources()]); } catch (err) { failed(root(), String(err.message || err)); return; }
    renderList();
    if (st.panel) renderPanel();
  }

  function flash(kind, title, ...text) {
    st.flash = title || text.length ? { kind, title, text } : null;
    const box = document.getElementById("fx-flash");
    if (box) fill(box, st.flash ? banner(st.flash.kind, st.flash.title, ...st.flash.text) : "");
  }

  function renderList() {
    const all = st.data.extractions || [];
    const on = all.filter((x) => !x.disabled).length;
    const fields = new Set(all.flatMap((x) => (x.fields || []).map((f) => x.sourcetype + "\0" + f.name)));
    const stCount = new Set(all.map((x) => x.sourcetype)).size;
    const head = el("div", { class: "sv-pagehead fx-head" },
      el("div", { class: "fx-title" },
        el("span", { class: "fx-mark" }, icon("wand")),
        el("div", null, el("h2", { text: "Field extractions" }),
          el("p", { class: "muted" }, "Fields pulled out of events when they are searched, so they apply to everything already stored. Point at values in a few events and Logline writes the extraction; it runs exactly as a sourcetype's own ",
            el("code", { text: "extract" }), " regex. ", docLink("EXTRACTIONS.md", "How extractions work"), "."))),
      el("div", { class: "sv-pagehead-actions" }, btn("Extract fields", { kind: "primary", icon: "wand", href: "#fields/new" })));
    const kpis = el("div", { class: "fx-kpis" },
      kpi("Extractions", fmtNum(all.length), all.length ? `${fmtNum(on)} on, ${fmtNum(all.length - on)} off` : "none yet", "layers"),
      kpi("Fields", fmtNum(fields.size), "given at search time", "tag"),
      kpi("Sourcetypes", fmtNum(stCount), "with an extraction", "file"),
      kpi("Limited to roles", fmtNum(all.filter((x) => (x.roles || []).length).length), "seen by some accounts only", "users"));
    const body = el("div", { id: "fx-listbody" });
    fill(root(), el("div", { class: "fx-list" }, head, all.length ? kpis : null, el("div", { id: "fx-flash", class: "sv-flash" }), body,
      el("div", { id: "fx-scrim", class: "fx-scrim", hidden: "hidden", onclick: () => closePanel() }),
      el("aside", { id: "fx-panel", class: "fx-panel", hidden: "hidden", role: "dialog", "aria-modal": "true" })));
    flash(st.flash ? st.flash.kind : "", ...(st.flash ? [st.flash.title, ...st.flash.text] : []));
    if (!all.length) { fill(body, emptyState()); return; }
    const q = el("input", { type: "search", value: st.q, placeholder: "Filter by name, field, sourcetype or regex", "aria-label": "Filter the extractions" });
    q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); drawGroups(); });
    const sts = [...new Set(all.map((x) => x.sourcetype))].sort();
    const stSel = el("select", { "aria-label": "Sourcetype" }, el("option", { value: "", text: "Every sourcetype" }), ...sts.map((s) => el("option", { value: s, text: s })));
    stSel.value = st.sourcetype;
    stSel.addEventListener("change", () => { st.sourcetype = stSel.value; drawGroups(); });
    const mSel = el("select", { "aria-label": "Method" }, el("option", { value: "", text: "Every method" }), ...METHOD_ORDER.map((m) => el("option", { value: m, text: METHODS[m].title })));
    mSel.value = st.method;
    mSel.addEventListener("change", () => { st.method = mSel.value; drawGroups(); });
    const chips = el("div", { class: "sv-chips", role: "group", "aria-label": "State" }, ...[["", "All", all.length], ["on", "On", on], ["off", "Off", all.length - on], ["roles", "Limited to roles", all.filter((x) => (x.roles || []).length).length]].map(([v, t, n]) =>
      el("button", { type: "button", class: "sv-chip", "aria-pressed": String(st.state === v), onclick: () => { st.state = v; renderList(); } }, el("span", { text: t }), el("b", { text: fmtNum(n) }))));
    fill(body, chips,
      el("div", { class: "sv-toolbar" }, el("label", { class: "sv-searchbox" }, icon("search"), q), stSel, mSel, el("span", { id: "fx-shown", class: "sv-shown muted" })),
      el("div", { id: "fx-groups" }));
    drawGroups();
  }
  function kpi(label, value, sub, ic) {
    return el("div", { class: "fx-kpi" }, el("div", { class: "lbl" }, icon(ic, "sm"), el("span", { text: label })), el("div", { class: "val", text: value }), el("div", { class: "sub muted", text: sub }));
  }
  function emptyState() {
    return el("div", { class: "sv-empty fx-empty" },
      el("div", { class: "sv-empty-icon" }, icon("wand")),
      el("h3", { text: "No field extractions yet" }),
      el("p", { class: "muted", text: "Open any event in a search and choose Extract fields, or start here: pick a sourcetype, select a value in an event and give it a name. No regular expressions needed." }),
      el("ol", { class: "fx-howto" },
        el("li", null, el("b", { text: "Pick samples" }), el("span", { class: "muted", text: " a few hundred events of one sourcetype" })),
        el("li", null, el("b", { text: "Choose a method" }), el("span", { class: "muted", text: " highlight, columns, key=value, JSON, XML or a regex" })),
        el("li", null, el("b", { text: "Name the fields" }), el("span", { class: "muted", text: " and watch them match across the samples" })),
        el("li", null, el("b", { text: "Save" }), el("span", { class: "muted", text: " and test it against the last hour" }))),
      el("div", { class: "sv-empty-actions" }, btn("Extract fields", { kind: "primary", icon: "wand", href: "#fields/new" }), btn("Open a search", { icon: "search", href: "#" })));
  }
  function matches(x) {
    if (st.sourcetype && x.sourcetype !== st.sourcetype) return false;
    if (st.method && x.method !== st.method) return false;
    if (st.state === "on" && x.disabled) return false;
    if (st.state === "off" && !x.disabled) return false;
    if (st.state === "roles" && !(x.roles || []).length) return false;
    if (!st.q) return true;
    return [x.id, x.name, x.description, x.sourcetype, x.regex, ...(x.fields || []).flatMap((f) => [f.name, f.cim, f.key, f.path])].join(" ").toLowerCase().includes(st.q);
  }
  function drawGroups() {
    const box = document.getElementById("fx-groups");
    if (!box) return;
    const all = st.data.extractions || [];
    const shown = all.filter(matches);
    document.getElementById("fx-shown").textContent = shown.length === all.length ? plural(all.length, "extraction") : `${fmtNum(shown.length)} of ${plural(all.length, "extraction")}`;
    if (!shown.length) { fill(box, el("div", { class: "sv-act-empty" }, icon("search"), "Nothing matches the filter.")); return; }
    const by = new Map();
    for (const x of shown) { if (!by.has(x.sourcetype)) by.set(x.sourcetype, []); by.get(x.sourcetype).push(x); }
    const stInfo = new Map((st.data.sourcetypes || []).map((s) => [s.name, s]));
    fill(box, ...[...by.entries()].map(([name, xs]) => {
      const info = stInfo.get(name);
      const src = st.sources && st.sources.by.get(name);
      const origin = info ? { builtin: "built in", library: "from the library", custom: "your own" }[info.origin] : "events only";
      const own = info && (info.own_extract || info.own_aliases || info.own_calculated) ? `; its own search-time fields: ${(info.own_fields || []).join(", ")}` : "";
      return el("section", { class: "fx-group" },
        el("div", { class: "fx-group-head" },
          el("div", { class: "fx-group-title" }, icon("file"), el("h3", { text: name }), el("span", { class: "sv-tag", text: origin }),
            src ? el("span", { class: "muted fx-small", text: `${fmtNum(src.count)} events in 24 h` }) : null),
          el("span", { class: "muted fx-small fx-own", text: `${plural(xs.length, "extraction")}${own}` }),
          writer() ? btn("Add", { size: "sm", icon: "plus", href: "#fields/new?st=" + enc(name), title: "A new extraction for " + name }) : null),
        el("div", { class: "fx-rows" }, ...xs.map(row)));
    }));
  }
  function row(x) {
    const sw = el("input", { type: "checkbox", role: "switch", "aria-label": (x.disabled ? "Turn on " : "Turn off ") + x.name });
    sw.checked = !x.disabled;
    if (!writer()) sw.disabled = true;
    sw.addEventListener("change", async () => {
      sw.disabled = true;
      const r = await api(`/api/extractions/${enc(x.id)}/${sw.checked ? "enable" : "disable"}`, { method: "POST" });
      if (!r.ok) { sw.checked = !sw.checked; flash("bad", "Not changed", r.body.error || "the change failed"); }
      else { Object.assign(x, r.body.extraction); flash("ok", `${x.name} is ${x.disabled ? "off" : "on"}`, x.disabled ? "Searches no longer get its fields." : "The next search gets its fields."); }
      sw.disabled = !writer();
      drawGroups();
    });
    const fields = el("div", { class: "fx-fieldchips" }, ...(x.fields || []).map((f, i) => fieldChip(f, i)));
    const actions = el("div", { class: "fx-row-actions" },
      btn("", { icon: "play", kind: "ghost", size: "sm", label: "Test " + x.name + " against the last hour", title: "Test against the last hour", onclick: () => openTest(x) }),
      btn("", { icon: "history", kind: "ghost", size: "sm", label: "History of " + x.name, title: "History", href: `#fields/${enc(x.id)}/history` }),
      btn(writer() ? "Edit" : "Open", { icon: writer() ? "pencil" : "search", size: "sm", href: "#fields/" + enc(x.id) }),
      writer() ? el("button", { type: "button", class: "sv-icon-btn", title: "Delete", "aria-label": "Delete " + x.name, onclick: () => openDelete(x) }, icon("trash")) : null);
    const r = el("article", { class: "fx-row" + (x.disabled ? " off" : "") },
      el("label", { class: "sv-switch fx-sw" }, sw, el("span", { class: "track" })),
      el("div", { class: "fx-row-main" },
        el("div", { class: "fx-row-name" }, el("a", { href: "#fields/" + enc(x.id), text: x.name }), methodChip(x.method),
          (x.roles || []).length ? el("span", { class: "sv-tag", title: "Applied to the searches of these roles only" }, icon("users", "sm"), el("span", { text: x.roles.join(", ") })) : null,
          x.disabled ? el("span", { class: "sv-pill quiet", text: "off" }) : null),
        x.description ? el("div", { class: "sv-sub", text: x.description }) : null,
        fields),
      el("div", { class: "fx-row-meta muted" }, el("span", { text: x.updated_by ? `${x.updated_by}, ` : "" }), el("time", { datetime: x.updated_at, title: fmtTime(x.updated_at), text: ago(x.updated_at) })),
      actions,
      el("div", { class: "fx-row-test", id: "fx-test-" + x.id }));
    if (st.test[x.id]) r.querySelector(".fx-row-test").replaceChildren(st.test[x.id]);
    return r;
  }
  function fieldChip(f, i) {
    return el("span", { class: "fx-fchip " + colorOf(i), title: f.cim ? `${f.name}, also searchable as ${f.cim}` : f.name },
      el("i", { class: "sw" }), el("span", { text: f.name }), f.cim ? el("span", { class: "cim" }, icon("link", "sm"), el("span", { text: f.cim })) : null);
  }

  // ---- side panel: history -------------------------------------------------------------
  function closePanel() {
    st.panel = null;
    const p = document.getElementById("fx-panel"), s = document.getElementById("fx-scrim");
    if (p) { p.hidden = true; fill(p); }
    if (s) s.hidden = true;
    if (/^#fields\/[^/]+\/history/.test(location.hash)) history.replaceState(null, "", "#fields");
  }
  function openPanel(title, ...kids) {
    const p = document.getElementById("fx-panel"), s = document.getElementById("fx-scrim");
    if (!p) return null;
    const close = el("button", { type: "button", class: "sv-icon-btn fx-close", "aria-label": "Close", onclick: () => closePanel() }, icon("x"));
    fill(p, el("div", { class: "fx-panel-head" }, el("h3", { text: title }), close), el("div", { class: "fx-panel-body" }, ...kids));
    p.setAttribute("aria-label", title);
    p.hidden = false; s.hidden = false;
    close.focus();
    return p.querySelector(".fx-panel-body");
  }
  async function renderPanel() {
    if (!st.panel || st.panel.kind !== "history") return;
    const x = (st.data.extractions || []).find((e) => e.id === st.panel.id);
    const body = openPanel(x ? `History: ${x.name}` : "History");
    if (!body) return;
    if (!x) { fill(body, banner("warn", "Not found", "There is no extraction " + st.panel.id + "; it may have been deleted.")); return; }
    const facts = el("dl", { class: "sv-dl" },
      el("dt", { text: "Made" }), el("dd", { text: `${fmtTime(x.created_at).slice(0, 16)}${x.created_by ? " by " + x.created_by : ""}` }),
      el("dt", { text: "Last changed" }), el("dd", { text: `${fmtTime(x.updated_at).slice(0, 16)}${x.updated_by ? " by " + x.updated_by : ""}` }),
      el("dt", { text: "Kept as" }), el("dd", null, el("code", { text: `field-extractions/${x.id}.json` })));
    fill(body, facts);
    if (!st.data.can_history) {
      body.append(el("p", { class: "muted", text: "Every change is a commit in the configuration history; reading it needs the config.history capability (administrators)." }));
      return;
    }
    body.append(spinner("Reading the configuration history"));
    const path = `field-extractions/${encName(x.id)}.json`;
    const r = await api(`/api/config/log?n=50&path=${enc(path)}`);
    body.lastChild.remove();
    if (!r.ok) { body.append(banner("bad", "The history did not load", r.body.error || "")); return; }
    const commits = r.body.commits || [];
    if (!commits.length) { body.append(el("p", { class: "muted", text: "No commit names it yet: the history commits a change within a few seconds." })); return; }
    const diff = el("div", { class: "fx-diff" });
    const list = el("ol", { class: "fx-commits" }, ...commits.map((c, i) => {
      const b = el("button", { type: "button", class: "fx-commit" + (i === 0 ? " on" : "") },
        el("span", { class: "fx-commit-subj", text: c.subject }),
        el("span", { class: "muted fx-small", text: `${c.author || ""}, ${ago(c.at)} (${c.short})` }));
      b.addEventListener("click", () => { list.querySelectorAll(".fx-commit").forEach((n) => n.classList.remove("on")); b.classList.add("on"); showDiff(c, path, diff); });
      return el("li", null, b);
    }));
    body.append(el("h4", { class: "fx-sub", text: "Changes" }), list, diff);
    showDiff(commits[0], path, diff);
  }
  // encName is the configuration history's file name encoding.
  const encName = (s) => s.replace(/[^a-z0-9._-]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase().padStart(2, "0"));
  async function showDiff(c, path, box) {
    fill(box, spinner("Reading the change"));
    const r = await api(`/api/config/diff?from=${enc(c.sha)}&path=${enc(path)}`);
    if (!r.ok) { fill(box, banner("bad", "", r.body.error || "the diff did not load")); return; }
    const text = r.body.diff || "";
    const pre = el("pre", { class: "fx-diff-pre" }, ...text.split("\n").filter((l) => !/^(diff --git|index |--- |\+\+\+ )/.test(l)).map((l) =>
      el("span", { class: l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : l.startsWith("@@") ? "hunk" : "", text: l + "\n" })));
    fill(box, el("p", { class: "muted fx-small", text: `${c.subject}${c.request_id ? "; request " + c.request_id : ""}` }), pre);
  }

  // ---- delete: preview, then confirm --------------------------------------------------
  async function openDelete(x) {
    const body = openPanel(`Delete ${x.name}`, spinner("Working out what goes with it"));
    if (!body) return;
    const r = await api(`/api/extractions/${enc(x.id)}?dry_run=1`, { method: "DELETE" });
    if (!r.ok) { fill(body, banner("bad", "The preview did not run", r.body.error || "")); return; }
    const p = r.body;
    const still = p.still_given || {};
    const gone = (p.fields || []).filter((f) => !still[f]);
    const users = p.used_by || [];
    const parts = [
      el("p", { class: "sv-lead" }, "Searches stop getting these fields from ", el("b", { text: x.sourcetype }), " events at once. The events themselves do not change, and the extraction stays in the configuration history, from where it can be restored."),
      el("h4", { class: "fx-sub", text: "Fields that go" }),
      gone.length ? el("div", { class: "fx-fieldchips" }, ...gone.map((f, i) => fieldChip({ name: f }, i))) : el("p", { class: "muted", text: "None: each is still given by something else." }),
    ];
    if (Object.keys(still).length) {
      parts.push(el("h4", { class: "fx-sub", text: "Still given by something else" }),
        el("ul", { class: "fx-plain" }, ...Object.entries(still).map(([f, by]) => el("li", null, el("code", { text: f }), " by ", by.join(", ")))));
    }
    parts.push(el("h4", { class: "fx-sub", text: "Searches that name these fields" }));
    if (users.length) {
      const href = (u) => u.kind === "dashboard" ? "#dashboards/" + enc(u.id) : u.kind === "detection" ? "#detections" : "#saved/" + enc(u.id);
      parts.push(el("ul", { class: "fx-users" }, ...users.map((u) => el("li", null, el("span", { class: "sv-tag", text: u.kind }), el("a", { href: href(u), text: u.title || u.id }),
        el("span", { class: "muted fx-small", text: " uses " + u.fields.join(", ") })))),
      banner("warn", "These may lose the fields", "They keep running; on the events nothing else gives these fields to (an index-time field, another extraction), the fields come out empty until the search changes or the extraction comes back."));
    } else {
      parts.push(el("p", { class: "muted", text: "No saved search, detection or dashboard names them." }));
    }
    const confirmIn = el("input", { type: "text", spellcheck: "false", autocomplete: "off", placeholder: x.id, "aria-label": "Type the extraction's id to confirm" });
    const go = btn(`Delete ${x.name}`, { kind: "primary danger-fill", icon: "trash", disabled: users.length > 0 });
    const msg = el("p", { class: "sv-save-msg" });
    if (users.length) confirmIn.addEventListener("input", () => { go.disabled = confirmIn.value.trim() !== x.id; });
    go.addEventListener("click", async () => {
      go.disabled = true;
      const d = await api(`/api/extractions/${enc(x.id)}`, { method: "DELETE" });
      if (!d.ok) { msg.textContent = d.body.error || "the delete failed"; go.disabled = false; return; }
      closePanel();
      st.flash = { kind: "ok", title: `${x.name} is deleted`, text: ["The next search no longer gets its fields. It can be restored from the configuration history."] };
      showList();
    });
    parts.push(el("div", { class: "fx-confirm" },
      users.length ? el("label", { class: "sv-field" }, el("span", { class: "sv-label" }, "To delete it anyway, type ", el("code", { text: x.id })), confirmIn) : null,
      el("div", { class: "fx-confirm-actions" }, btn("Cancel", { kind: "ghost", onclick: () => closePanel() }), go), msg));
    fill(body, ...parts);
    if (users.length) confirmIn.focus();
  }

  // ---- test against the last hour: a search job with progress ------------------------
  function testQuery(x) {
    const names = [];
    for (const f of x.fields || []) { names.push(f.name); if (f.cim) names.push(f.cim); }
    const aggs = ["count AS events"];
    names.forEach((n, i) => aggs.push(`count(${n}) AS f${i}`, `dc(${n}) AS d${i}`));
    return { q: `sourcetype=${JSON.stringify(x.sourcetype)} | stats ${aggs.join(", ")}`, names };
  }
  function openTest(x) {
    const box = document.getElementById("fx-test-" + x.id);
    const out = el("div", { class: "fx-test" });
    st.test[x.id] = out;
    if (box) fill(box, out);
    runTest(x, out, () => { delete st.test[x.id]; out.remove(); });
  }
  // runTest runs the test search as a job and draws its progress, then
  // each field's share of the hour's events.
  async function runTest(x, out, onClose) {
    const { q, names } = testQuery(x);
    const close = onClose ? el("button", { type: "button", class: "sv-icon-btn fx-close", "aria-label": "Close the test", onclick: onClose }, icon("x")) : null;
    const headTxt = el("span", { class: "fx-test-title" }, icon("play", "sm"), el("b", { text: "Test against the last hour" }));
    const bar = el("i", { class: "fill" });
    const prog = el("div", { class: "fx-progress", role: "progressbar", "aria-label": "Test progress" }, bar);
    const line = el("span", { class: "muted fx-small", text: "Queued" });
    fill(out, el("div", { class: "fx-test-head" }, headTxt, close), prog, line);
    if (x.disabled) { out.append(banner("warn", "It is off", "Turn it on to see its fields in a search; the test runs with what searches get now.")); }
    const sub = await api("/api/v1/jobs", { body: { query: q, earliest: "-60m", latest: "now", limit: 10, wait_s: 1, ttl_s: 300 } });
    if (!sub.ok) { out.append(banner("bad", "The test did not start", sub.body.error || "")); return; }
    let job = sub.body.job;
    const started = Date.now();
    while (!["done", "failed", "cancelled"].includes(job.state)) {
      const p = job.progress;
      const frac = p && p.total_rows ? Math.min(1, p.read_rows / p.total_rows) : 0;
      bar.style.width = Math.max(4, frac * 100) + "%";
      prog.classList.toggle("indet", !frac);
      line.textContent = job.state === "queued" ? "Queued: waiting for a search slot" : `Running for ${Math.round((Date.now() - started) / 1000)} s${p ? `: ${fmtNum(p.read_rows)} rows read${p.total_rows ? ` of about ${fmtNum(p.total_rows)}` : ""}` : ""}`;
      const r = await api(`/api/v1/jobs/${enc(job.id)}?wait=2`);
      if (!r.ok) { out.append(banner("bad", "", r.body.error || "the test was lost")); return; }
      job = r.body.job;
      if (!out.isConnected) return;
    }
    prog.classList.remove("indet");
    bar.style.width = "100%";
    if (job.state !== "done") { line.textContent = ""; out.append(banner("bad", "The test search failed", (job.error && job.error.error) || job.state)); return; }
    const res = await api(`/api/v1/jobs/${enc(job.id)}/results?offset=0&count=10`);
    const rowv = res.ok && res.body.rows && res.body.rows[0];
    if (!rowv) { line.textContent = ""; out.append(banner("bad", "", "The test returned nothing.")); return; }
    const events = Number(rowv.events) || 0;
    line.textContent = `${plural(events, "event")} of ${x.sourcetype} in the last hour, read in ${Math.max(1, Math.round((Date.now() - started) / 1000))} s.`;
    prog.classList.add("done");
    if (!events) { out.append(banner("warn", "No events in the last hour", `Nothing of ${x.sourcetype} arrived in the last hour, so there is nothing to test on. Try the samples in the extractor instead.`)); return; }
    const list = el("ul", { class: "fx-cover" }, ...names.map((n, i) => {
      const c = Number(rowv["f" + i]) || 0, d = Number(rowv["d" + i]) || 0;
      const fill = el("i", { class: "fill " + colorOf(i) });
      fill.style.width = Math.max(1, (c / events) * 100) + "%";
      return el("li", null, el("code", { text: n }), el("span", { class: "bar" }, fill), el("b", { text: pct(c / events) }), el("span", { class: "muted fx-small", text: `${fmtNum(c)} events, ${plural(d, "distinct value")}` }));
    }));
    const fieldsList = names.filter((n, i) => names.indexOf(n) === i).join(" ");
    out.append(list, el("div", { class: "fx-test-actions" },
      btn("Search these fields", { size: "sm", icon: "search", href: "#" + new URLSearchParams({ q: `sourcetype=${JSON.stringify(x.sourcetype)} | table _time host ${fieldsList}`, earliest: "-60m", latest: "now" }).toString() }),
      btn("Run again", { size: "sm", kind: "ghost", icon: "refresh", onclick: () => runTest(x, out, onClose) })));
  }

  // ---- the extractor --------------------------------------------------------------------
  function freshWizard() {
    return {
      mode: "new", id: "", orig: null, step: 1, maxStep: 1,
      src: { sourcetype: "", index: "", filter: "", range: "-24h", size: 250, paste: "", from: "search" },
      samples: [], meta: [], seed: null, loading: false, loadErr: "", eventsPerDay: 0, detect: null,
      method: "", regex: "", delimited: { delimiter: ",", quoted: false, after: "" }, kvSep: "=",
      fields: [], // structured methods: [{name, column|key|path, cim, on}]
      hl: { fields: [], negatives: new Set(), alts: [], chosen: 0, note: "", focus: 0, genErr: "" },
      preview: null, previewErr: "", filter: "all", shown: 60, busy: false, pending: 0,
      save: { name: "", description: "", roles: [], everyone: true, disabled: false },
      saved: null, saveErr: "",
    };
  }
  async function openNew(params) {
    document.addEventListener("keydown", onKey);
    wz = freshWizard();
    try { await Promise.all([st.data ? null : load(), loadSources()]); } catch (err) { failed(root(), String(err.message || err)); return; }
    const seed = L.takeExtractSeed ? L.takeExtractSeed() : null;
    if (seed) {
      wz.seed = seed;
      wz.src.sourcetype = seed.sourcetype || "";
      wz.src.index = seed.index || "";
    }
    if (params.get("st")) wz.src.sourcetype = params.get("st");
    if (params.get("index")) wz.src.index = params.get("index");
    if (params.get("q")) wz.src.filter = params.get("q");
    renderWizard();
    if (wz.src.sourcetype) loadSamples(seed ? 3 : 1);
  }
  async function openEdit(id) {
    document.addEventListener("keydown", onKey);
    fill(root(), spinner("Loading the extraction"));
    try { await Promise.all([load(), loadSources()]); } catch (err) { failed(root(), String(err.message || err)); return; }
    const x = (st.data.extractions || []).find((e) => e.id === id);
    if (!x) { fill(root(), banner("warn", "Not found", "There is no extraction " + id + ". ", el("a", { href: "#fields", text: "Back to the list" }))); return; }
    wz = freshWizard();
    wz.mode = "edit"; wz.id = x.id; wz.orig = x;
    wz.src.sourcetype = x.sourcetype;
    wz.method = x.method === "highlight" ? "regex" : x.method;
    if (x.method === "highlight") wz.fromHighlight = true;
    wz.regex = x.regex || "";
    if (x.delimited) wz.delimited = Object.assign({ delimiter: ",", quoted: false, after: "" }, x.delimited);
    if (x.kv) wz.kvSep = x.kv.separator || "=";
    wz.fields = (x.fields || []).map((f) => Object.assign({ on: true }, f));
    wz.save = { name: x.name, description: x.description || "", roles: (x.roles || []).slice(), everyone: !(x.roles || []).length, disabled: !!x.disabled };
    wz.maxStep = 4;
    renderWizard();
    loadSamples(3);
  }

  const STEPS = [[1, "Samples", "Events to work on"], [2, "Method", "How to read them"], [3, "Fields", "Name and preview"], [4, "Save", "Scope and test"]];
  function goStep(n) {
    if (n > wz.maxStep) return;
    wz.step = n;
    renderWizard();
    const h = root().querySelector(".fx-step-body h3");
    if (h) h.focus({ preventScroll: true });
    window.scrollTo({ top: 0, behavior: "auto" });
  }

  function renderWizard() {
    if (!wz) return;
    closePop();
    const title = wz.mode === "edit" ? wz.orig.name : "Extract fields";
    const crumbs = el("nav", { class: "sv-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#fields", text: "Field extractions" }), el("span", { text: "/" }), el("span", { "aria-current": "page", text: title }));
    const stepper = el("ol", { class: "fx-stepper" }, ...STEPS.map(([n, label, sub]) => {
      const state = n === wz.step ? "cur" : n < wz.step || n <= wz.maxStep ? "done" : "todo";
      const b = el("button", { type: "button", class: "fx-stepbtn " + state, disabled: n > wz.maxStep ? "disabled" : null, "aria-current": n === wz.step ? "step" : null, onclick: () => goStep(n) },
        el("span", { class: "sv-step" }, n < wz.step ? icon("check", "sm") : String(n)), el("span", { class: "fx-steptext" }, el("b", { text: label }), el("span", { class: "muted", text: sub })));
      return el("li", null, b);
    }));
    const head = el("div", { class: "fx-wiz-head" },
      el("div", { class: "fx-title" }, el("span", { class: "fx-mark" }, icon("wand")),
        el("div", null, el("h2", { text: title }),
          el("p", { class: "muted" }, wz.src.sourcetype ? el("span", null, "For ", el("b", { text: wz.src.sourcetype }), " events. ") : "",
            wz.mode === "edit" ? "Changes apply to the next search once saved." : "Nothing is saved until the last step."))),
      wz.mode === "edit" ? el("div", { class: "sv-pagehead-actions" },
        btn("Test", { icon: "play", onclick: () => { goStep(4); } }),
        btn("History", { icon: "history", href: `#fields/${enc(wz.id)}/history` })) : null);
    const body = el("div", { class: "fx-step-body" });
    const foot = footer();
    fill(root(), el("div", { class: "fx-wiz" }, crumbs, head, stepper, body, foot,
      el("div", { id: "fx-scrim", class: "fx-scrim", hidden: "hidden", onclick: () => closePanel() }),
      el("aside", { id: "fx-panel", class: "fx-panel", hidden: "hidden", role: "dialog", "aria-modal": "true" })));
    if (wz.step === 1) stepSamples(body);
    else if (wz.step === 2) stepMethod(body);
    else if (wz.step === 3) stepFields(body);
    else stepSave(body);
  }
  function footer() {
    const back = wz.step > 1 ? btn("Back", { icon: "back", kind: "ghost", onclick: () => goStep(wz.step - 1) }) : btn("Cancel", { kind: "ghost", href: "#fields" });
    let next = null, note = "";
    if (wz.step === 1) {
      next = btn("Choose a method", { kind: "primary", icon: "next", disabled: !wz.samples.length, onclick: () => { wz.maxStep = Math.max(wz.maxStep, 2); goStep(2); } });
      note = wz.samples.length ? `${plural(wz.samples.length, "sample event")} ready` : "Load some events first";
    } else if (wz.step === 2) {
      next = btn("Name the fields", { kind: "primary", icon: "next", disabled: !wz.method, onclick: () => { wz.maxStep = Math.max(wz.maxStep, 3); goStep(3); } });
      note = wz.method ? METHODS[wz.method].title : "Pick a method";
    } else if (wz.step === 3) {
      const ready = readyToSave();
      next = btn("Review and save", { kind: "primary", icon: "next", disabled: !ready, onclick: () => { wz.maxStep = 4; goStep(4); } });
      note = ready ? summaryNote() : (wz.method === "highlight" ? "Select a value in an event and name it" : wz.method === "regex" ? "Write a regex with a named group" : "Name at least one field");
    }
    const kids = [back, !note ? null : el("span", { class: "sv-save-state" + (wz.step === 3 && readyToSave() ? " dirty" : "") }, el("span", { class: "dot" }), el("span", { id: "fx-footnote", text: note })), el("span", { class: "spacer" }), next];
    return el("div", { class: "sv-savebar fx-foot" }, el("div", { class: "sv-savebar-in" }, ...kids.filter(Boolean)));
  }
  function refreshFooter() {
    const f = root().querySelector(".fx-foot");
    if (f) f.replaceWith(footer());
  }
  function summaryNote() {
    const p = wz.preview;
    if (!p) return "Previewing";
    return `Matches ${fmtNum(p.matched)} of ${plural(p.total, "sample")}`;
  }

  // ---- step 1: samples -----------------------------------------------------------------
  function stepSamples(body) {
    const s = wz.src;
    const sources = (st.sources && st.sources.list) || [];
    const known = new Set(sources.map((x) => x.name));
    for (const d of (st.data && st.data.sourcetypes) || []) if (!known.has(d.name)) { sources.push({ name: d.name, count: 0, indexes: [] }); known.add(d.name); }
    const listId = nid("sts");
    const stIn = el("input", { type: "text", list: listId, value: s.sourcetype, placeholder: "linux_secure", spellcheck: "false", autocomplete: "off", "aria-describedby": listId + "-h" });
    const dl = el("datalist", { id: listId }, ...sources.map((x) => el("option", { value: x.name, label: x.count ? `${fmtNum(x.count)} events in 24 h` : "no events in 24 h" })));
    const ixSel = el("select");
    const fillIx = () => {
      const src = st.sources.by.get(stIn.value.trim());
      const ixs = src ? src.indexes : [];
      fill(ixSel, el("option", { value: "", text: ixs.length ? "Every index it is in" : "Every index" }), ...ixs.map((i) => el("option", { value: i.name, text: `${i.name} (${fmtNum(i.count)})` })));
      ixSel.value = ixs.some((i) => i.name === s.index) ? s.index : "";
    };
    fillIx();
    stIn.addEventListener("input", () => { s.sourcetype = stIn.value.trim(); fillIx(); });
    ixSel.addEventListener("change", () => { s.index = ixSel.value; });
    const filt = el("input", { type: "text", value: s.filter, placeholder: "sudo OR sshd, host=web-*, NOT healthcheck", spellcheck: "false", class: "mono" });
    filt.addEventListener("input", () => { s.filter = filt.value; });
    const range = el("select", null, ...RANGES.map(([v, t]) => el("option", { value: v, text: t })));
    range.value = s.range;
    range.addEventListener("change", () => { s.range = range.value; });
    const size = el("select", null, ...SIZES.map((n) => el("option", { value: String(n), text: `${n} events` })));
    size.value = String(s.size);
    size.addEventListener("change", () => { s.size = Number(size.value); });
    const loadBtn = btn(wz.samples.length && s.from === "search" ? "Load again" : "Load samples", { kind: "primary", icon: "refresh", onclick: () => { if (!s.sourcetype) { stIn.focus(); stIn.closest(".sv-field").classList.add("invalid"); return; } s.from = "search"; loadSamples(1); } });
    const fromSearch = el("form", { class: "sv-form fx-src", autocomplete: "off", onsubmit: (e) => { e.preventDefault(); loadBtn.click(); } },
      el("div", { class: "sv-grid" },
        el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "Sourcetype" }), stIn, dl, el("span", { class: "sv-hint", id: listId + "-h", text: "The extraction applies to this sourcetype's events." })),
        el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "Index" }), ixSel, el("span", { class: "sv-hint", text: "Where to take the samples from." })),
        el("label", { class: "sv-field span" }, el("span", { class: "sv-label", text: "Only events that match (optional)" }), filt, el("span", { class: "sv-hint", text: "Search terms that narrow the samples to the kind of event you want fields from." })),
        el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "From" }), range),
        el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "How many" }), size)),
      el("div", { class: "fx-row-btns" }, loadBtn));
    const paste = el("textarea", { rows: "6", class: "mono", placeholder: "One event per line", spellcheck: "false" });
    paste.value = s.paste;
    paste.addEventListener("input", () => { s.paste = paste.value; });
    const usePaste = btn("Use these lines", { icon: "file", onclick: () => {
      const lines = paste.value.split(/\r?\n/).filter((l) => l.trim() !== "").slice(0, 1000);
      if (!lines.length) return;
      s.from = "paste";
      setSamples(lines, lines.map(() => ({})));
      if (!s.sourcetype) { stIn.focus(); }
      renderWizard();
    } });
    const pasteBox = el("details", { class: "fx-paste", open: s.from === "paste" ? "" : null }, el("summary", null, icon("file", "sm"), el("span", { text: "Or paste sample lines" })),
      el("div", { class: "sv-form" }, paste, el("p", { class: "sv-hint", text: "Up to 1,000 lines. A sourcetype above is still needed to save." }), el("div", { class: "fx-row-btns" }, usePaste)));
    const status = el("div", { id: "fx-samples-status" });
    body.append(el("section", { class: "sv-card sv-section" },
      el("div", { class: "sv-section-head" }, el("span", { class: "sv-step", text: "1" }), el("div", null, el("h3", { tabindex: "-1", text: "Pick sample events" }),
        el("p", { class: "muted", text: "A few hundred events of one sourcetype. The more kinds of event they cover, the better the extraction fits." }))),
      fromSearch, pasteBox), status);
    drawSamplesStatus();
  }
  function setSamples(lines, meta) {
    wz.samples = lines; wz.meta = meta;
    wz.hl = { fields: [], negatives: new Set(), alts: [], chosen: 0, note: "", focus: 0, genErr: "" };
    wz.preview = null; wz.detect = null;
    detect();
  }
  async function loadSamples(jumpTo) {
    const s = wz.src;
    wz.loading = true; wz.loadErr = "";
    drawSamplesStatus();
    const terms = [s.index ? `index=${JSON.stringify(s.index)}` : "", `sourcetype=${JSON.stringify(s.sourcetype)}`, s.filter.trim()].filter(Boolean).join(" ");
    const q = `${terms} | head ${s.size} | fields _time host _raw`;
    const src = st.sources && st.sources.by.get(s.sourcetype);
    wz.eventsPerDay = src ? src.count : 0;
    try {
      const sub = await api("/api/v1/jobs", { body: { query: q, earliest: s.range, latest: "now", limit: s.size, wait_s: 5, ttl_s: 300 } });
      if (!sub.ok) throw new Error(sub.body.error || "the search did not start");
      let job = sub.body.job;
      while (!["done", "failed", "cancelled"].includes(job.state)) {
        wz.progress = job.progress;
        drawSamplesStatus();
        const r = await api(`/api/v1/jobs/${enc(job.id)}?wait=2`);
        if (!r.ok) throw new Error(r.body.error || "the search was lost");
        job = r.body.job;
      }
      if (job.state !== "done") throw new Error((job.error && job.error.error) || "the search " + job.state);
      const res = await api(`/api/v1/jobs/${enc(job.id)}/results?offset=0&count=${s.size}`);
      if (!res.ok) throw new Error(res.body.error || "the results did not load");
      const rows = (res.body.rows || []).filter((r) => typeof r._raw === "string" && r._raw.length <= 32768);
      let lines = rows.map((r) => r._raw), meta = rows.map((r) => ({ time: r._time, host: r.host }));
      if (wz.seed && wz.seed.raw) {
        const i = lines.indexOf(wz.seed.raw);
        if (i >= 0) { lines.splice(i, 1); meta.splice(i, 1); }
        lines.unshift(wz.seed.raw); meta.unshift({ time: wz.seed.time, host: wz.seed.host, seed: true });
        lines = lines.slice(0, 1000); meta = meta.slice(0, 1000);
      }
      wz.loading = false;
      if (!lines.length) { wz.loadErr = "No events matched: widen the time range or the filter, or paste lines instead."; drawSamplesStatus(); return; }
      setSamples(lines, meta);
      await wz.detecting;
      if (wz.mode === "edit") { wz.maxStep = 4; wz.step = Math.max(wz.step, jumpTo || 3); renderWizard(); schedulePreview(); return; }
      if (jumpTo === 3) {
        // From a search's event: straight to highlighting it, unless the
        // events are plainly structured.
        const sug = (wz.detect && wz.detect.suggested) || "highlight";
        wz.method = sug;
        prepareMethod();
        wz.maxStep = 3; wz.step = sug === "highlight" ? 3 : 2;
        renderWizard();
        if (wz.step === 3) schedulePreview();
        return;
      }
      if (wz.step === 1) renderWizard(); else drawSamplesStatus();
    } catch (err) {
      wz.loading = false; wz.loadErr = String(err.message || err);
      drawSamplesStatus();
    }
  }
  function layoutOf(raw) { return raw.replace(/[A-Za-z0-9]+/g, "a").replace(/\s+/g, " ").slice(0, 80); }
  function drawSamplesStatus() {
    const box = document.getElementById("fx-samples-status");
    if (!box) { refreshFooter(); return; }
    if (wz.loading) {
      const p = wz.progress;
      fill(box, el("div", { class: "sv-card" }, spinner(p ? `Searching: ${fmtNum(p.read_rows)} rows read${p.total_rows ? ` of about ${fmtNum(p.total_rows)}` : ""}` : "Searching for sample events")));
      return;
    }
    if (wz.loadErr) { fill(box, banner("bad", "No samples", wz.loadErr)); refreshFooter(); return; }
    if (!wz.samples.length) { fill(box); refreshFooter(); return; }
    const layouts = new Map();
    wz.samples.forEach((s) => { const k = layoutOf(s); layouts.set(k, (layouts.get(k) || 0) + 1); });
    const kinds = [...layouts.values()].sort((a, b) => b - a);
    const strip = el("div", { class: "fx-mixbar", title: "Each band is one layout of event" }, ...kinds.slice(0, 24).map((n, i) => { const b = el("i", { class: colorOf(i) }); b.style.flexGrow = String(n); return b; }));
    const list = el("ol", { class: "fx-samples" }, ...wz.samples.slice(0, 8).map((s, i) => el("li", { class: wz.meta[i] && wz.meta[i].seed ? "seed" : "" },
      wz.meta[i] && wz.meta[i].seed ? el("span", { class: "sv-pill ok", text: "from your search" }) : null, el("code", { text: s }))));
    fill(box, el("section", { class: "sv-card" },
      el("div", { class: "sv-card-head" }, icon("check"), el("h3", { text: `${plural(wz.samples.length, "sample event")} loaded` }),
        el("span", { class: "muted fx-small", text: `${plural(layouts.size, "layout")}${wz.src.from === "paste" ? ", pasted" : ""}` })),
      strip, list, wz.samples.length > 8 ? el("p", { class: "muted fx-small", text: `and ${fmtNum(wz.samples.length - 8)} more` }) : null));
    refreshFooter();
  }
  async function detect() {
    const p = api("/api/extractions/detect", { body: { samples: wz.samples } }).then((r) => { if (wz && r.ok) wz.detect = r.body; });
    wz.detecting = p;
    return p;
  }

  // ---- step 2: method ----------------------------------------------------------------
  function detectWords(m) {
    const d = wz.detect || {};
    if (m === "delimited" && d.delimited) {
      const name = { ",": "commas", "\t": "tabs", "|": "pipes", ";": "semicolons", " ": "spaces" }[d.delimited.delimiter] || d.delimited.delimiter;
      return `${d.delimited.columns} columns split by ${name} in ${pct(d.delimited.consistency)} of the samples`;
    }
    if (m === "kv" && d.kv && d.kv.keys.length) return `${plural(d.kv.keys.length, "key")}: ${d.kv.keys.slice(0, 4).map((k) => k.key).join(", ")}${d.kv.keys.length > 4 ? ", ..." : ""}`;
    if (m === "json" && d.json) return `${plural(d.json.paths.length, "path")} in ${fmtNum(d.json.count)} events${d.json.embedded ? ", inside other text" : ""}`;
    if (m === "xml" && d.xml) return `${plural(d.xml.paths.length, "path")} in ${fmtNum(d.xml.count)} events`;
    if (m === "highlight") return "Works on any event";
    if (m === "regex") return "For when you know regular expressions";
    return "";
  }
  function stepMethod(body) {
    const sug = (wz.detect && wz.detect.suggested) || "highlight";
    const name = nid("method");
    const cards = el("div", { class: "fx-methods", role: "radiogroup", "aria-label": "Method" }, ...METHOD_ORDER.map((m) => {
      const M = METHODS[m];
      const found = detectWords(m);
      const weak = (m === "delimited" && !(wz.detect && wz.detect.delimited)) || (m === "kv" && !(wz.detect && wz.detect.kv)) || (m === "json" && !(wz.detect && wz.detect.json)) || (m === "xml" && !(wz.detect && wz.detect.xml));
      const input = el("input", { type: "radio", name, value: m });
      input.checked = wz.method === m;
      input.addEventListener("change", () => { const changed = wz.method !== m; wz.method = m; if (changed) prepareMethod(); wz.maxStep = Math.max(wz.maxStep, 3); renderWizard(); });
      return el("label", { class: "fx-mcard m-" + m + (weak ? " weak" : "") },
        input,
        el("span", { class: "fx-mface" },
          el("span", { class: "fx-micon" }, icon(M.icon)),
          el("span", { class: "fx-mtext" },
            el("span", { class: "fx-mtitle" }, el("b", { text: M.title }), m === sug ? el("span", { class: "sv-pill ok", text: "Suggested" }) : null, M.easy ? el("span", { class: "sv-pill quiet", text: "No regex needed" }) : null),
            el("span", { class: "muted", text: M.sub }),
            (found || weak) ? el("span", { class: "fx-found" + (weak ? " none" : "") }, icon(weak ? "info" : "target", "sm"), el("span", { text: weak ? "Not found in these samples" : found })) : null)));
    }));
    body.append(el("section", { class: "sv-card sv-section" },
      el("div", { class: "sv-section-head" }, el("span", { class: "sv-step", text: "2" }), el("div", null, el("h3", { tabindex: "-1", text: "Choose how to read the events" }),
        el("p", { class: "muted", text: "Logline looked at the samples; the suggested way fits them best. Every way ends as an extraction searches apply the same way." }))),
      cards));
  }
  // prepareMethod fills the fields a structured method starts with.
  function prepareMethod() {
    const d = wz.detect || {};
    if (wz.mode === "edit" && wz.orig && (wz.orig.method === wz.method || (wz.orig.method === "highlight" && wz.method === "regex"))) return;
    wz.fields = [];
    if (wz.method === "delimited" && d.delimited) {
      wz.delimited = { delimiter: d.delimited.delimiter, quoted: !!d.delimited.quoted, after: d.delimited.after || "" };
    }
    if (wz.method === "kv" && d.kv) {
      wz.kvSep = d.kv.separator;
      wz.fields = d.kv.keys.slice(0, 40).map((k) => ({ name: k.field, key: k.key, on: k.count * 2 >= wz.samples.length, count: k.count, examples: k.examples }));
    }
    if ((wz.method === "json" || wz.method === "xml") && d[wz.method]) {
      wz.fields = d[wz.method].paths.slice(0, 60).map((p) => ({ name: p.field, path: p.path, on: false, count: p.count, examples: p.examples }));
      wz.fields.slice(0, 6).forEach((f) => { f.on = true; });
    }
    if (wz.method === "regex" && !wz.regex && wz.hl.alts.length) wz.regex = wz.hl.alts[wz.hl.chosen].regex;
  }

  // ---- step 3: fields --------------------------------------------------------------------
  function stepFields(body) {
    const editor = el("section", { class: "sv-card sv-section fx-editor" });
    const head = el("div", { class: "sv-section-head" }, el("span", { class: "sv-step", text: "3" }), el("div", null,
      el("h3", { tabindex: "-1", text: { highlight: "Select values and name them", delimited: "Name the columns", kv: "Pick the keys", json: "Pick the JSON paths", xml: "Pick the XML paths", regex: "Write the regex" }[wz.method] || "Fields" }),
      el("p", { class: "muted", text: {
        highlight: "Select a value with the mouse, in the event below or in any event of the preview, and give it a name. Select another value of the same field in a different event to teach Logline its range; mark what comes out wrong and it writes a better regex.",
        delimited: "Each column of the samples is a candidate. Name the ones to keep; leave the rest blank.",
        kv: "The keys found in the samples, with how many events have each. Tick the ones to keep and rename them if you like.",
        json: "Every path with a value in the samples. Tick the ones to keep.",
        xml: "Every element and attribute with a value. Tick the ones to keep.",
        regex: "Put (?<name>...) around each value to keep. The preview runs as you type.",
      }[wz.method] || "" })),
      el("span", { class: "spacer" }), methodSwitch());
    editor.append(head);
    // In the page first: the editors draw by id.
    body.append(editor,
      el("div", { class: "fx-twocol" }, el("section", { class: "sv-card fx-rx", id: "fx-rx" }), el("section", { class: "sv-card fx-cost", id: "fx-cost" })),
      el("section", { class: "fx-stats", id: "fx-stats", "aria-label": "Fields across the samples" }),
      el("section", { class: "sv-card fx-preview", id: "fx-preview" }));
    if (wz.method === "highlight") highlightEditor(editor);
    else if (wz.method === "delimited") delimitedEditor(editor);
    else if (wz.method === "kv" || wz.method === "json" || wz.method === "xml") pathsEditor(editor);
    else regexEditor(editor);
    drawResults();
    if (!wz.preview && !wz.previewErr) schedulePreview();
  }
  function methodSwitch() {
    const sel = el("select", { class: "fx-mswitch", "aria-label": "Method" }, ...METHOD_ORDER.map((m) => el("option", { value: m, text: METHODS[m].title })));
    sel.value = wz.method;
    sel.addEventListener("change", () => {
      const from = wz.method;
      wz.method = sel.value;
      // From any method to a regex keeps what it compiled to.
      if (wz.method === "regex" && wz.preview && wz.preview.search_time && (wz.preview.search_time.extract || []).length === 1) wz.regex = wz.preview.search_time.extract[0];
      if (from !== wz.method) prepareMethod();
      wz.preview = null; wz.previewErr = "";
      renderWizard();
    });
    return el("label", { class: "fx-mswitch-wrap" }, el("span", { class: "muted fx-small", text: "Method" }), sel);
  }

  // The extraction as it stands, for the preview and the save.
  function current() {
    const x = { sourcetype: wz.src.sourcetype || "preview", method: wz.method === "regex" && wz.fromHighlight ? "highlight" : wz.method };
    if (wz.method === "highlight") {
      const alt = wz.hl.alts[wz.hl.chosen];
      x.regex = alt ? alt.regex : "";
      x.fields = wz.hl.fields.map((f) => ({ name: f.name, cim: f.cim || "" }));
    } else if (wz.method === "regex") {
      x.regex = wz.regex;
      x.fields = wz.fields.map((f) => ({ name: f.name, cim: f.cim || "" }));
    } else if (wz.method === "delimited") {
      x.delimited = Object.assign({}, wz.delimited);
      x.fields = wz.fields.filter((f) => f.on && f.name).map((f) => ({ name: f.name, column: f.column, cim: f.cim || "" }));
    } else if (wz.method === "kv") {
      x.kv = { separator: wz.kvSep };
      x.fields = wz.fields.filter((f) => f.on && f.name).map((f) => ({ name: f.name, key: f.key, cim: f.cim || "" }));
    } else {
      x.fields = wz.fields.filter((f) => f.on && f.name).map((f) => ({ name: f.name, path: f.path, cim: f.cim || "" }));
    }
    return x;
  }
  function readyToSave() {
    if (!wz.preview || wz.previewErr) return false;
    return (wz.preview.fields || []).length > 0;
  }
  function labels() {
    if (wz.method !== "highlight") return null;
    return {
      fields: wz.hl.fields.map((f) => ({ name: f.name, examples: f.examples, wrong: f.wrong })),
      negatives: [...wz.hl.negatives],
    };
  }

  // The preview, after the generator when highlighting.
  const schedulePreview = debounce(() => runPreview(), 280);
  async function runPreview() {
    if (!wz || !wz.samples.length) return;
    const ticket = ++wz.pending;
    // Nothing named yet: the step's own hint says what to do.
    const draft = wz.method === "highlight" ? null : current();
    if (draft && (wz.method === "regex" ? !draft.regex.trim() : !draft.fields.length)) {
      wz.preview = null; wz.previewErr = ""; wz.busy = false; drawResults(); return;
    }
    wz.busy = true; drawBusy();
    if (wz.method === "highlight") {
      if (!wz.hl.fields.length) { wz.preview = null; wz.previewErr = ""; wz.busy = false; drawResults(); return; }
      const g = await api("/api/extractions/generate", { body: { samples: wz.samples, fields: wz.hl.fields.map((f) => ({ name: f.name, examples: f.examples, wrong: f.wrong })), negatives: [...wz.hl.negatives] } });
      if (ticket !== wz.pending) return;
      if (!g.ok) { wz.hl.genErr = g.body.error || "no regex could be written"; wz.preview = null; wz.previewErr = wz.hl.genErr; wz.busy = false; drawResults(); drawAlts(); return; }
      const prev = wz.hl.alts[wz.hl.chosen];
      wz.hl.alts = g.body.alternatives || [];
      wz.hl.note = g.body.note || ""; wz.hl.genErr = "";
      // Keep the alternative chosen by hand while it is still offered.
      const keep = wz.hl.pinned && prev ? wz.hl.alts.findIndex((a) => a.regex === prev.regex) : -1;
      wz.hl.chosen = keep >= 0 ? keep : 0;
      if (keep < 0) wz.hl.pinned = false;
      drawAlts();
    }
    const x = current();
    const r = await api("/api/extractions/preview", { body: { extraction: x, samples: wz.samples, labels: labels(), events_per_day: wz.eventsPerDay } });
    if (ticket !== wz.pending) return;
    wz.busy = false;
    if (!r.ok) { wz.preview = null; wz.previewErr = r.body.error || "the preview failed"; }
    else {
      wz.preview = r.body; wz.previewErr = "";
      // A regex's fields are its groups: keep the CIM names given.
      if (wz.method === "regex") {
        const cim = new Map(wz.fields.map((f) => [f.name, f.cim]));
        wz.fields = (r.body.fields || []).map((f) => ({ name: f.name, cim: cim.get(f.name) || "" }));
      }
    }
    drawResults();
  }
  function drawBusy() {
    const p = document.getElementById("fx-preview");
    if (p) p.classList.toggle("busy", !!wz.busy);
    const n = document.getElementById("fx-footnote");
    if (n && wz.busy) n.textContent = "Previewing";
  }

  // ---- highlight -------------------------------------------------------------------------
  function highlightEditor(editor) {
    const nav = el("div", { class: "fx-focusnav" });
    const pre = el("pre", { class: "fx-raw fx-focus", "data-event": String(wz.hl.focus), tabindex: "0", "aria-label": "Sample event: select a value with the mouse to name it" });
    const fieldsBox = el("div", { class: "fx-hlfields", id: "fx-hlfields" });
    const alts = el("div", { class: "fx-alts", id: "fx-alts" });
    editor.append(el("div", { class: "fx-focusbox" }, nav, pre), fieldsBox, alts);
    drawFocus();
    drawHLFields();
    drawAlts();
  }
  function drawFocus() {
    const box = root().querySelector(".fx-focusbox");
    if (!box) return;
    const i = wz.hl.focus;
    const prev = btn("", { icon: "back", kind: "ghost", size: "sm", label: "Previous event", disabled: i === 0, onclick: () => { wz.hl.focus = Math.max(0, i - 1); drawFocus(); } });
    const next = btn("", { icon: "next", kind: "ghost", size: "sm", label: "Next event", disabled: i >= wz.samples.length - 1, onclick: () => { wz.hl.focus = Math.min(wz.samples.length - 1, i + 1); drawFocus(); } });
    const m = wz.meta[i] || {};
    const unmatched = btn("Next unmatched", { size: "sm", kind: "ghost", icon: "target", title: "Jump to the next event the extraction misses", onclick: () => {
      const evs = (wz.preview && wz.preview.events) || [];
      for (let k = 1; k <= wz.samples.length; k++) { const j = (i + k) % wz.samples.length; if (evs[j] && (evs[j].status === "miss" || evs[j].status === "partial")) { wz.hl.focus = j; drawFocus(); return; } }
    } });
    box.querySelector(".fx-focusnav").replaceChildren(prev, el("span", { class: "fx-focuslabel" }, el("b", { text: `Event ${fmtNum(i + 1)}` }), el("span", { class: "muted", text: ` of ${fmtNum(wz.samples.length)}` }),
      m.seed ? el("span", { class: "sv-pill ok", text: "from your search" }) : null, m.host ? el("span", { class: "muted fx-small", text: " " + m.host }) : null), next, el("span", { class: "spacer" }), ...(wz.preview ? [unmatched] : []));
    const pre = box.querySelector(".fx-focus");
    pre.dataset.event = String(i);
    fill(pre, ...markup(wz.samples[i], hitsFor(i), i));
  }
  // hitsFor is what to mark in event i: the preview's hits, or the
  // examples while there is no preview yet.
  function hitsFor(i) {
    const ev = wz.preview && wz.preview.events && wz.preview.events[i];
    if (ev) return ev.hits;
    const out = [];
    if (wz.method === "highlight") for (const f of wz.hl.fields) for (const e of f.examples) if (e.event === i) out.push({ field: f.name, start: e.start, end: e.end, value: wz.samples[i].slice(e.start, e.end), status: "ok" });
    return out;
  }
  function fieldIndex(name) {
    const list = wz.method === "highlight" ? wz.hl.fields : (wz.preview ? wz.preview.fields : wz.fields);
    const i = list.findIndex((f) => f.name === name);
    return i < 0 ? 0 : i;
  }
  // markup splits raw into text and marked values.
  function markup(raw, hits, ev) {
    const hs = (hits || []).filter((h) => h.start >= 0 && h.end >= h.start).sort((a, b) => a.start - b.start || (a.status === "expected") - (b.status === "expected"));
    const out = [];
    let at = 0;
    for (const h of hs) {
      if (h.start < at) continue; // an overlap: the first wins
      if (h.start > at) out.push(document.createTextNode(raw.slice(at, h.start)));
      const ex = isExample(h, ev);
      const m = el("mark", { class: `fx-hit ${colorOf(fieldIndex(h.field))} s-${h.status}${ex ? " ex" : ""}`, "data-field": h.field, "data-start": String(h.start), "data-end": String(h.end),
        title: `${h.field} = ${h.value}${h.status === "expected" ? " (expected here, not extracted)" : h.status === "wrong" ? " (wrong)" : ex ? " (your example)" : ""}` }, raw.slice(h.start, h.end) || String.fromCharCode(0x200b));
      out.push(m);
      at = Math.max(at, h.end);
    }
    if (at < raw.length) out.push(document.createTextNode(raw.slice(at)));
    return out;
  }
  // isExample says a mark in event ev is one of its field's examples.
  function isExample(h, ev) {
    if (wz.method !== "highlight") return false;
    const f = wz.hl.fields.find((x) => x.name === h.field);
    return !!f && f.examples.some((e) => e.event === ev && e.start === h.start && e.end === h.end);
  }
  function drawHLFields() {
    const box = document.getElementById("fx-hlfields");
    if (!box) return;
    if (!wz.hl.fields.length) {
      fill(box, el("div", { class: "fx-hint" }, icon("highlight"), el("span", null, el("b", { text: "Select a value above " }), "with the mouse (or a finger) and name it. Then select the next value.")));
      return;
    }
    fill(box, ...wz.hl.fields.map((f, i) => {
      const exs = f.examples.length, wr = f.wrong.length;
      return el("div", { class: "fx-hlf " + colorOf(i) },
        el("i", { class: "sw" }),
        el("code", { class: "fx-hlname", text: f.name }),
        el("span", { class: "muted fx-small", text: `${plural(exs, "example")}${wr ? `, ${wr} marked wrong` : ""}` }),
        el("button", { type: "button", class: "sv-icon-btn", title: "Rename " + f.name, "aria-label": "Rename " + f.name, onclick: (e) => renameField(f, e.currentTarget) }, icon("pencil", "sm")),
        el("button", { type: "button", class: "sv-icon-btn", title: "Remove " + f.name, "aria-label": "Remove " + f.name, onclick: () => { wz.hl.fields = wz.hl.fields.filter((x) => x !== f); afterLabels(); } }, icon("x", "sm")));
    }), wz.hl.negatives.size ? el("span", { class: "fx-hlneg muted fx-small" }, icon("ban", "sm"), `${plural(wz.hl.negatives.size, "event")} marked "should not match"`,
      el("button", { type: "button", class: "linkish", text: "Clear", onclick: () => { wz.hl.negatives.clear(); afterLabels(); } })) : null);
  }
  function renameField(f, anchor) {
    pop(anchor, (close) => {
      const input = el("input", { type: "text", value: f.name, spellcheck: "false", "aria-label": "New name", class: "mono" });
      const err = el("p", { class: "sv-err" });
      const form = el("form", { class: "fx-popform", onsubmit: (e) => {
        e.preventDefault();
        const n = input.value.trim();
        const bad = nameProblem(n, f.name);
        if (bad) { err.textContent = bad; return; }
        for (const g of wz.hl.fields) if (g === f) g.name = n;
        close(); afterLabels();
      } }, el("label", { class: "sv-label", text: "Rename the field" }), input, err, el("div", { class: "fx-popbtns" }, btn("Rename", { kind: "primary", size: "sm", type: "submit" })));
      setTimeout(() => input.select(), 0);
      return form;
    });
  }
  function nameProblem(n, self) {
    if (!/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(n)) return "A letter, then letters, digits and underscores.";
    if (["host", "source", "sourcetype", "index", "linecount", "punct"].includes(n)) return n + " is one every event has.";
    const list = wz.method === "highlight" ? wz.hl.fields : wz.fields;
    if (n !== self && list.some((f) => f.name === n && f.on !== false)) return "There is a field of that name.";
    return "";
  }
  function afterLabels() {
    wz.hl.pinned = false;
    drawHLFields(); drawFocus(); schedulePreview(); refreshFooter();
  }
  // Suggestions for a selected value's name: the key before it, the
  // word before it, its shape.
  function suggestNames(raw, start, end) {
    const before = raw.slice(Math.max(0, start - 60), start), val = raw.slice(start, end);
    const out = [];
    const key = before.match(/([A-Za-z_][\w.-]{0,40})["']?\s*[=:]\s*["']?$/);
    if (key) out.push(key[1].replace(/[^A-Za-z0-9_]+/g, "_").replace(/^_+|_+$/g, ""));
    const word = before.match(/([A-Za-z][\w-]{1,30})\s+$/);
    const WORDS = { from: "src", to: "dest", for: "user", user: "user", port: "src_port", by: "user", on: "dest", host: "dest", pid: "pid", id: "id", status: "status", code: "status" };
    if (word && WORDS[word[1].toLowerCase()]) out.push(WORDS[word[1].toLowerCase()]);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(val)) out.push("src", "dest", "ip");
    else if (/^(GET|POST|PUT|DELETE|HEAD|PATCH|OPTIONS)$/.test(val)) out.push("http_method");
    else if (/^[1-5]\d\d$/.test(val)) out.push("status");
    else if (/^\d+$/.test(val)) out.push("count", "id");
    else if (/^https?:\/\//.test(val)) out.push("url");
    else if (/^\//.test(val)) out.push("uri_path", "path");
    else if (/@/.test(val)) out.push("email");
    if (word && !WORDS[word[1].toLowerCase()] && /^[A-Za-z]/.test(word[1]) && word[1].length > 2) out.push(word[1].toLowerCase().replace(/-/g, "_"));
    const taken = new Set(wz.hl.fields.map((f) => f.name));
    return [...new Set(out.filter((n) => /^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(n) && !taken.has(n) && !["host", "source", "sourcetype", "index"].includes(n)))].slice(0, 4);
  }
  // A selection inside a pre with data-event: its offsets in the text.
  function selectionIn(pre) {
    const sel = window.getSelection();
    if (!sel || sel.rangeCount === 0 || sel.isCollapsed) return null;
    const r = sel.getRangeAt(0);
    if (!pre.contains(r.startContainer) || !pre.contains(r.endContainer)) return null;
    const off = (node, o) => {
      let n = 0;
      const w = document.createTreeWalker(pre, NodeFilter.SHOW_TEXT);
      for (let t = w.nextNode(); t; t = w.nextNode()) { if (t === node) return n + o; n += t.textContent.length; }
      // The container is an element: count the text before its child o.
      const before = document.createRange();
      before.setStart(pre, 0); before.setEnd(node, o);
      return before.toString().length;
    };
    let s = off(r.startContainer, r.startOffset), e = off(r.endContainer, r.endOffset);
    const raw = wz.samples[Number(pre.dataset.event)];
    // Trim white space at the ends of what was selected.
    while (s < e && /\s/.test(raw[s])) s++;
    while (e > s && /\s/.test(raw[e - 1])) e--;
    if (e <= s) return null;
    return { event: Number(pre.dataset.event), start: s, end: e, rect: r.getBoundingClientRect() };
  }
  function onSelect(e) {
    if (!wz || wz.step !== 3 || wz.method !== "highlight") return;
    const pre = e.target.closest && e.target.closest("pre[data-event]");
    if (!pre) return;
    const s = selectionIn(pre);
    if (!s) return;
    namePopover(s);
  }
  function namePopover(s) {
    const raw = wz.samples[s.event], val = raw.slice(s.start, s.end);
    pop(s.rect, (close) => {
      const input = el("input", { type: "text", spellcheck: "false", autocomplete: "off", placeholder: "field_name", class: "mono", "aria-label": "Field name" });
      const err = el("p", { class: "sv-err" });
      const add = (name) => {
        const existing = wz.hl.fields.find((f) => f.name === name);
        if (existing) {
          existing.examples = existing.examples.filter((x) => x.event !== s.event);
          existing.examples.push({ event: s.event, start: s.start, end: s.end });
          existing.wrong = existing.wrong.filter((x) => x.event !== s.event || x.start !== s.start);
        } else {
          const bad = nameProblem(name);
          if (bad) { err.textContent = bad; return false; }
          // Another field's example in the same place gives way.
          wz.hl.fields.push({ name, examples: [{ event: s.event, start: s.start, end: s.end }], wrong: [] });
        }
        for (const f of wz.hl.fields) if (f.name !== name) f.examples = f.examples.filter((x) => !(x.event === s.event && x.start < s.end && s.start < x.end));
        wz.hl.fields = wz.hl.fields.filter((f) => f.examples.length);
        window.getSelection().removeAllRanges();
        close(); afterLabels();
        return true;
      };
      const sugg = suggestNames(raw, s.start, s.end);
      const others = wz.hl.fields.map((f, i) => el("button", { type: "button", class: "fx-chipbtn " + colorOf(i), onclick: () => add(f.name) }, el("i", { class: "sw" }), el("span", { text: "Another " + f.name })));
      const form = el("form", { class: "fx-popform", onsubmit: (ev) => { ev.preventDefault(); add(input.value.trim()); } },
        el("div", { class: "fx-popval" }, el("span", { class: "muted fx-small", text: "Value" }), el("code", { text: val.length > 80 ? val.slice(0, 80) + "..." : val })),
        el("label", { class: "sv-label", text: "Name this field" }), input, err,
        sugg.length ? el("div", { class: "fx-suggest" }, el("span", { class: "muted fx-small", text: "Suggested" }), ...sugg.map((n) => el("button", { type: "button", class: "fx-chipbtn", onclick: () => { input.value = n; input.focus(); } }, el("span", { text: n })))) : null,
        others.length ? el("div", { class: "fx-suggest" }, el("span", { class: "muted fx-small", text: "Or an example of" }), ...others) : null,
        el("div", { class: "fx-popbtns" }, btn("Cancel", { kind: "ghost", size: "sm", onclick: () => close() }), btn("Add field", { kind: "primary", size: "sm", type: "submit", icon: "plus" })));
      setTimeout(() => input.focus(), 0);
      return form;
    });
  }
  // A marked value clicked in highlight mode: mark it wrong, remove the
  // example, or make it the example.
  function onMarkClick(e) {
    const m = e.target.closest && e.target.closest("mark.fx-hit");
    if (!m || !wz || wz.step !== 3) return;
    const pre = m.closest("pre[data-event]");
    if (!pre || !window.getSelection().isCollapsed) return;
    const ev = Number(pre.dataset.event), start = Number(m.dataset.start), end = Number(m.dataset.end), field = m.dataset.field;
    const raw = wz.samples[ev];
    pop(m.getBoundingClientRect(), (close) => {
      const items = [el("div", { class: "fx-popval" }, el("span", { class: "muted fx-small", text: field }), el("code", { text: raw.slice(start, end) || "(empty)" }))];
      if (wz.method === "highlight") {
        const f = wz.hl.fields.find((x) => x.name === field);
        const isEx = f && f.examples.some((x) => x.event === ev && x.start === start && x.end === end);
        if (isEx) items.push(menuItem("x", "Remove this example", "The field learns from its other examples.", () => { f.examples = f.examples.filter((x) => !(x.event === ev && x.start === start)); wz.hl.fields = wz.hl.fields.filter((g) => g.examples.length); close(); afterLabels(); }));
        else if (f) {
          items.push(menuItem("ban", "This value is wrong", "Logline looks for a regex that does not give it.", () => { f.wrong.push({ event: ev, start, end }); close(); afterLabels(); }));
          items.push(menuItem("check", "It is right: keep it as an example", "", () => { f.examples.push({ event: ev, start, end }); close(); afterLabels(); }));
        }
      } else {
        items.push(el("p", { class: "muted fx-small", text: "Switch to Highlight values to teach the extraction with examples, or change the regex." }));
      }
      return el("div", { class: "fx-popmenu" }, ...items);
    });
  }
  function menuItem(ic, title, sub, onclick) {
    return el("button", { type: "button", class: "sv-menu-item", onclick }, icon(ic), el("span", null, el("b", { text: title }), sub ? el("span", { class: "sv-sub", text: sub }) : null));
  }
  function drawAlts() {
    const box = document.getElementById("fx-alts");
    if (!box) return;
    const h = wz.hl;
    if (h.genErr) { fill(box, banner("warn", "No regex fits yet", h.genErr)); return; }
    if (!h.alts.length) { fill(box); return; }
    const name = nid("alt");
    const shown = h.showAll || h.chosen >= 3 ? h.alts.length : Math.min(3, h.alts.length);
    const more = h.alts.length > shown ? el("button", { type: "button", class: "linkish fx-altmore", text: `Show ${h.alts.length - shown} more ways`, onclick: () => { h.showAll = true; drawAlts(); } })
      : h.showAll && h.alts.length > 3 ? el("button", { type: "button", class: "linkish fx-altmore", text: "Show fewer", onclick: () => { h.showAll = false; drawAlts(); } }) : null;
    fill(box, el("div", { class: "fx-alts-head" }, el("h4", { text: "Ways to write it" }), el("span", { class: "muted fx-small", text: "Ranked by how many samples each gets right" }), el("span", { class: "spacer" }), more),
      h.note ? banner("warn", "", h.note) : null,
      el("div", { class: "fx-altlist", role: "radiogroup", "aria-label": "Alternatives" }, ...h.alts.slice(0, shown).map((a, i) => {
        const input = el("input", { type: "radio", name, value: String(i) });
        input.checked = i === h.chosen;
        input.addEventListener("change", () => { h.chosen = i; h.pinned = true; schedulePreview(); drawAlts(); });
        const s = a.score;
        const right = s.samples ? s.correct / s.samples : 0;
        const fill = el("i", { class: "fill" }); fill.style.width = Math.max(2, right * 100) + "%";
        return el("label", { class: "fx-alt" + (i === h.chosen ? " on" : "") }, input,
          el("span", { class: "fx-alt-body" },
            el("span", { class: "fx-alt-top" }, el("code", { class: "fx-alt-re" }, ...rxTokensFor(a.regex)), i === 0 ? el("span", { class: "sv-pill ok", text: "Best" }) : null),
            el("span", { class: "fx-alt-meta" }, el("span", { class: "fx-meter" }, fill),
              el("span", { text: `Right on ${fmtNum(s.correct)} of ${fmtNum(s.samples)}` }),
              s.violations ? el("span", { class: "sv-pill bad", text: `${s.violations} against your marks` }) : null,
              s.odd ? el("span", { class: "sv-pill warn", text: `${s.odd} odd values` }) : null),
            el("span", { class: "muted fx-small", text: a.how })));
      })));
  }
  // rxTokensFor colors a regex without asking the server: a light pass
  // for the alternatives list (the regex card has the full explanation).
  function rxTokensFor(re) {
    const out = [];
    const rx = /\(\?P?<([A-Za-z_]\w*)>|\(\?:|\(\?[a-z]+\)|\\[dDwWsSbB]|\\.|\[(?:\\.|[^\]])*\]|[()|]|[*+?](?:\?)?|\{\d+(?:,\d*)?\}\??|[\^$]|\.|[^\\()[\]|*+?{^$.]+/g;
    let m;
    const fields = [];
    while ((m = rx.exec(re))) {
      const t = m[0];
      let kind = "literal";
      if (m[1]) { kind = "group"; fields.push(m[1]); }
      else if (t === "(?:" || t === "(" || t === ")") kind = "group";
      else if (/^\(\?[a-z]+\)$/.test(t)) kind = "flag";
      else if (/^\\[bB]$/.test(t) || t === "^" || t === "$") kind = "anchor";
      else if (/^\\[dDwWsS]$/.test(t)) kind = "escape";
      else if (t[0] === "[") kind = "class";
      else if (/^[*+?{]/.test(t)) kind = "quant";
      else if (t === "|") kind = "alt";
      else if (t === ".") kind = "any";
      const cls = "rx rx-" + kind + (kind === "group" && m[1] ? " " + colorOf(fieldIndex(m[1])) : "");
      out.push(el("span", { class: cls, text: t }));
    }
    return out;
  }

  // ---- delimited ----------------------------------------------------------------------
  function delimitedEditor(editor) {
    const d = wz.delimited;
    const DELIMS = [[",", "Comma"], ["\t", "Tab"], ["|", "Pipe"], [";", "Semicolon"], [" ", "Space"], ["other", "Other"]];
    const name = nid("delim");
    const isStd = DELIMS.some(([v]) => v === d.delimiter);
    const other = el("input", { type: "text", value: isStd ? "" : d.delimiter, placeholder: "||", class: "mono fx-other", "aria-label": "Another delimiter", maxlength: "16" });
    const seg = el("div", { class: "sv-seg", role: "radiogroup", "aria-label": "Delimiter" }, ...DELIMS.map(([v, t]) => {
      const input = el("input", { type: "radio", name, value: v });
      input.checked = v === "other" ? !isStd : v === d.delimiter;
      input.addEventListener("change", () => { if (v === "other") { other.focus(); if (other.value) { d.delimiter = other.value; changed(); } return; } d.delimiter = v; other.value = ""; changed(); });
      return el("label", { class: "sv-seg-opt" }, input, el("span", { class: "sv-seg-face", text: t }));
    }));
    other.addEventListener("input", () => { if (other.value) { d.delimiter = other.value; seg.querySelector('input[value="other"]').checked = true; changed(); } });
    const quoted = el("input", { type: "checkbox" }); quoted.checked = d.quoted;
    quoted.addEventListener("change", () => { d.quoted = quoted.checked; changed(); });
    const after = el("input", { type: "text", value: d.after, placeholder: "app: ", class: "mono", spellcheck: "false" });
    after.addEventListener("input", () => { d.after = after.value; changed(); });
    const table = el("div", { class: "fx-coltable", id: "fx-coltable" });
    editor.append(el("div", { class: "sv-form fx-delimform" },
      el("div", { class: "sv-field" }, el("span", { class: "sv-label", text: "Delimiter" }), el("div", { class: "fx-inline" }, seg, other)),
      el("div", { class: "sv-grid" },
        el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "The columns start after (optional)" }), after, el("span", { class: "sv-hint", text: "Fixed text before the columns, such as a syslog header ending in \"app: \"." })),
        el("div", { class: "sv-field sv-switch-field" }, el("label", { class: "sv-switch big" }, quoted, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "Values may be in double quotes" }), el("span", { class: "sv-hint", text: "A quoted value may hold the delimiter; the quotes are left out." }))))),
      table));
    function changed() { drawColumns(); schedulePreview(); }
    drawColumns();
  }
  function splitCols(raw, d) {
    if (d.after) { const i = raw.indexOf(d.after); if (i < 0) return null; raw = raw.slice(i + d.after.length); }
    if (!d.quoted) return raw.split(d.delimiter);
    const out = [];
    let s = raw;
    for (;;) {
      if (s.startsWith('"')) { const j = s.indexOf('"', 1); if (j >= 0) { out.push(s.slice(1, j)); s = s.slice(j + 1); const k = s.indexOf(d.delimiter); if (k < 0) return out; s = s.slice(k + d.delimiter.length); continue; } }
      const k = s.indexOf(d.delimiter);
      if (k < 0) { out.push(s); return out; }
      out.push(s.slice(0, k)); s = s.slice(k + d.delimiter.length);
    }
  }
  function drawColumns() {
    const box = document.getElementById("fx-coltable");
    if (!box) return;
    const d = wz.delimited;
    if (!d.delimiter) { fill(box); return; }
    const rows = wz.samples.slice(0, 6).map((r) => splitCols(r, d)).filter(Boolean);
    const n = Math.min(64, Math.max(0, ...rows.map((r) => r.length)));
    if (!n) { fill(box, banner("warn", "", "None of the first samples splits this way.")); return; }
    const byCol = new Map(wz.fields.map((f) => [f.column, f]));
    const header = wz.detect && wz.detect.delimited && wz.detect.delimited.names;
    const useHeader = header && header.length ? btn("Name them from the first row", { size: "sm", kind: "ghost", icon: "pencil", onclick: () => {
      wz.fields = header.map((h, i) => ({ name: h, column: i + 1, on: true })).filter((f) => !nameProblem(f.name, f.name));
      drawColumns(); schedulePreview(); refreshFooter();
    } }) : null;
    const inputs = [];
    for (let c = 1; c <= n; c++) {
      const f = byCol.get(c);
      const input = el("input", { type: "text", value: f ? f.name : "", placeholder: `column ${c}`, spellcheck: "false", class: "mono", "aria-label": `Name of column ${c}` });
      input.addEventListener("input", debounce(() => {
        const v = input.value.trim();
        wz.fields = wz.fields.filter((x) => x.column !== c);
        if (v) wz.fields.push({ name: v, column: c, on: true, cim: f ? f.cim : "" });
        wz.fields.sort((a, b) => a.column - b.column);
        const bad = v ? nameProblem(v, v) : "";
        input.classList.toggle("bad", !!bad); input.title = bad || "";
        schedulePreview(); refreshFooter();
      }, 250));
      inputs.push(input);
    }
    const idx = (c) => el("th", { class: (byCol.get(c) ? colorOf(fieldIndex(byCol.get(c).name)) : "") + " fx-colhead" }, el("span", { class: "muted fx-small", text: "#" + c }), inputs[c - 1]);
    const thead = el("thead", null, el("tr", null, ...Array.from({ length: n }, (_, k) => idx(k + 1))));
    const tbody = el("tbody", null, ...rows.map((r) => el("tr", null, ...Array.from({ length: n }, (_, k) => el("td", { text: r[k] == null ? "" : r[k], title: r[k] || "" })))));
    fill(box, el("div", { class: "fx-colbar" }, el("span", { class: "muted fx-small", text: `${n} columns in the first samples. Name a column to keep it.` }), useHeader),
      el("div", { class: "sv-tablewrap flat fx-colwrap" }, el("table", { class: "sv-table fx-cols" }, thead, tbody)));
  }

  // ---- key=value, JSON and XML ------------------------------------------------------------
  function pathsEditor(editor) {
    const isKV = wz.method === "kv";
    const top = el("div", { class: "fx-pathtools" });
    if (isKV) {
      const name = nid("sep");
      const seg = el("div", { class: "sv-seg", role: "radiogroup", "aria-label": "Separator" }, ...[["=", "key=value"], [":", "key: value"]].map(([v, t]) => {
        const input = el("input", { type: "radio", name, value: v }); input.checked = wz.kvSep === v;
        input.addEventListener("change", () => { wz.kvSep = v; schedulePreview(); });
        return el("label", { class: "sv-seg-opt" }, input, el("span", { class: "sv-seg-face mono", text: t }));
      }));
      top.append(el("span", { class: "sv-label", text: "Written as" }), seg);
    }
    const q = el("input", { type: "search", placeholder: isKV ? "Filter the keys" : "Filter the paths", "aria-label": "Filter" });
    const all = btn("All", { size: "sm", kind: "ghost", onclick: () => { visible().forEach((f) => { f.on = true; }); draw(); schedulePreview(); } });
    const none = btn("None", { size: "sm", kind: "ghost", onclick: () => { visible().forEach((f) => { f.on = false; }); draw(); schedulePreview(); } });
    const addOwn = btn(isKV ? "Add a key" : "Add a path", { size: "sm", icon: "plus", onclick: () => {
      const p = isKV ? { name: "", key: "", on: true, own: true } : { name: "", path: "", on: true, own: true };
      wz.fields.push(p); draw();
      const last = editor.querySelector(".fx-pathrow:last-child input.own"); if (last) last.focus();
    } });
    top.append(el("label", { class: "sv-searchbox fx-pathq" }, icon("search"), q), all, none, addOwn);
    const list = el("div", { class: "fx-pathlist", role: "list" });
    editor.append(top, list);
    const visible = () => wz.fields.filter((f) => !q.value || [f.key, f.path, f.name].join(" ").toLowerCase().includes(q.value.toLowerCase()));
    q.addEventListener("input", () => draw());
    function draw() {
      if (!wz.fields.length) { fill(list, el("div", { class: "sv-act-empty" }, icon("info"), isKV ? "No key=value pairs were found in the samples. Add a key by hand, or choose another method." : "No paths with values were found. Add one by hand, or choose another method.")); return; }
      const n = wz.samples.length;
      fill(list, el("div", { class: "fx-pathrow head", role: "presentation" }, el("span"), el("span", { text: isKV ? "Key" : "Path" }), el("span", { text: "Field name" }), el("span", { text: "In samples" }), el("span", { text: "Values seen" })),
        ...visible().map((f) => {
          const cb = el("input", { type: "checkbox", "aria-label": "Keep " + (f.key || f.path || "this one") });
          cb.checked = !!f.on;
          cb.addEventListener("change", () => { f.on = cb.checked; rowEl.classList.toggle("off", !f.on); schedulePreview(); refreshFooter(); });
          const src = f.own ? el("input", { type: "text", class: "mono own", value: f.key || f.path || "", placeholder: isKV ? "key" : (wz.method === "json" ? "a.b[0].c" : "Event/System/EventID"), "aria-label": isKV ? "Key" : "Path" }) : el("code", { class: "fx-path", text: f.key || f.path, title: f.key || f.path });
          if (f.own) src.addEventListener("input", debounce(() => { if (isKV) f.key = src.value.trim(); else f.path = src.value.trim(); if (!f.name || f.autoname) { f.name = (src.value.split(/[./@[\]=]/).filter(Boolean).pop() || "").replace(/[^A-Za-z0-9_]/g, "_"); f.autoname = true; nameIn.value = f.name; } schedulePreview(); }, 300));
          const nameIn = el("input", { type: "text", class: "mono", value: f.name, spellcheck: "false", "aria-label": "Field name for " + (f.key || f.path || "this one") });
          nameIn.addEventListener("input", debounce(() => { f.name = nameIn.value.trim(); f.autoname = false; const bad = f.name ? nameProblem(f.name, f.name) : ""; nameIn.classList.toggle("bad", !!bad); nameIn.title = bad; schedulePreview(); }, 250));
          const share = f.count != null && n ? f.count / n : null;
          const fill = el("i", { class: "fill" }); if (share != null) fill.style.width = Math.max(2, share * 100) + "%";
          const rowEl = el("div", { class: "fx-pathrow" + (f.on ? "" : " off"), role: "listitem" }, cb, src, nameIn,
            share != null ? el("span", { class: "fx-share" }, el("span", { class: "fx-meter" }, fill), el("span", { class: "muted fx-small", text: pct(share) })) : el("span", { class: "muted fx-small", text: "yours" }),
            el("span", { class: "fx-vals" }, ...(f.examples || []).slice(0, 3).map((v) => el("code", { text: v.length > 40 ? v.slice(0, 40) + "..." : v, title: v }))));
          return rowEl;
        }));
    }
    draw();
  }

  // ---- regex by hand -----------------------------------------------------------------------
  function regexEditor(editor) {
    const ta = el("textarea", { class: "mono fx-rxin", rows: "3", spellcheck: "false", autocomplete: "off", "aria-label": "Regular expression", placeholder: "user=(?<user>\\S+) from (?<src>\\d+\\.\\d+\\.\\d+\\.\\d+)" });
    ta.value = wz.regex;
    const colored = el("pre", { class: "fx-rxcolor", "aria-hidden": "true" });
    const paint = () => { fill(colored, ...rxTokensFor(ta.value), document.createTextNode("\n")); };
    ta.addEventListener("input", () => { wz.regex = ta.value; paint(); schedulePreview(); refreshFooter(); });
    ta.addEventListener("scroll", () => { colored.scrollTop = ta.scrollTop; });
    const insert = (text, wrap) => {
      const s = ta.selectionStart, e = ta.selectionEnd, sel = ta.value.slice(s, e);
      const out = wrap ? wrap(sel) : text;
      ta.setRangeText(out, s, e, "end");
      ta.dispatchEvent(new Event("input")); ta.focus();
    };
    const PALETTE = [
      ["Named group", "(?<name>...)", "Around the selection, or a new one", () => insert("", (sel) => `(?<field>${sel || "\\S+"})`)],
      ["Digits", "\\d+", "One or more digits", () => insert("\\d+")],
      ["Word", "\\w+", "Letters, digits, underscores", () => insert("\\w+")],
      ["Until a space", "\\S+", "Everything up to the next space", () => insert("\\S+")],
      ["IPv4 address", "\\d{1,3}(?:\\.\\d{1,3}){3}", "Four numbers with dots", () => insert("\\d{1,3}(?:\\.\\d{1,3}){3}")],
      ["Quoted text", "\"[^\"]*\"", "Text between double quotes", () => insert("\"(?<field>[^\"]*)\"")],
      ["Up to the next...", ".*?", "As little as possible", () => insert(".*?")],
      ["Word boundary", "\\b", "Where a word starts or ends", () => insert("\\b")],
    ];
    const pal = el("div", { class: "fx-palette", role: "toolbar", "aria-label": "Insert" }, ...PALETTE.map(([t, code, sub, fn]) => el("button", { type: "button", class: "fx-palbtn", title: sub, onclick: fn }, el("code", { text: code }), el("span", { text: t }))));
    editor.append(el("div", { class: "fx-rxedit" }, colored, ta), pal,
      wz.fromHighlight ? el("p", { class: "muted fx-small", text: "Made by highlighting values; editing it here keeps it as is." }) : "");
    paint();
  }

  // ---- results: the regex, the cost, the fields, the preview ----------------------------
  function drawResults() {
    if (!wz || wz.step !== 3) return;
    drawRegexCard(); drawCost(); drawStats(); drawPreview(); drawBusy(); refreshFooter();
    if (wz.method === "highlight") drawFocus();
  }
  function drawRegexCard() {
    const box = document.getElementById("fx-rx");
    if (!box) return;
    const p = wz.preview;
    const head = el("div", { class: "sv-card-head" }, icon("regex"), el("h3", { text: "What it runs" }));
    if (!p) { fill(box, head, el("p", { class: "muted", text: wz.previewErr ? "" : "The regex appears here once there is a field." })); return; }
    const st2 = p.search_time || {};
    const parts = [];
    (p.explain || []).forEach((ex, i) => {
      const code = el("pre", { class: "fx-rxshow" }, ...ex.tokens.map((t) => el("span", { class: "rx rx-" + t.kind + (t.field ? " in " + colorOf(fieldIndex(t.field)) : "") + (t.kind === "group" && t.field ? " g" : ""), text: t.text })));
      const words = el("ol", { class: "fx-words" }, ...ex.parts.map((pt) => el("li", { class: pt.field ? colorOf(fieldIndex(pt.field)) + " f" : "" },
        el("code", { text: pt.text.length > 60 ? pt.text.slice(0, 60) + "..." : pt.text }), el("span", { text: pt.words }))));
      parts.push(el("div", { class: "fx-rxblock" }, el("div", { class: "fx-rxtop" }, (p.explain.length > 1 ? el("span", { class: "muted fx-small", text: `Regex ${i + 1} of ${p.explain.length}` }) : null), el("span", { class: "spacer" }), copyBtn(() => ex.regex, "Copy the regex")),
        code, el("details", { class: "fx-explain", open: p.explain.length === 1 ? "" : null }, el("summary", { text: "In plain words" }), words)));
    });
    const calc = Object.entries(st2.calculated || {});
    if (calc.length) parts.push(el("div", { class: "fx-calc" }, el("span", { class: "muted fx-small", text: "Calculated when searched" }),
      el("ul", { class: "fx-plain" }, ...calc.map(([f, e]) => el("li", null, el("code", { text: f }), " = ", el("code", { text: e }))))));
    const json = JSON.stringify({ search_time: st2 }, null, 2);
    parts.push(el("details", { class: "fx-asjson" }, el("summary", { text: "As a sourcetype's search_time" }), el("pre", { class: "sv-code", text: json }), copyBtn(() => json, "Copy as JSON")));
    fill(box, head, ...parts);
  }
  function drawCost() {
    const box = document.getElementById("fx-cost");
    if (!box) return;
    const p = wz.preview;
    const head = el("div", { class: "sv-card-head" }, icon("gauge"), el("h3", { text: "Search-time cost" }));
    if (!p) { fill(box, head, el("p", { class: "muted", text: "Estimated once the preview runs." })); return; }
    const c = p.cost;
    const [label, kind] = COST[c.level] || [c.level, "quiet"];
    const dial = el("div", { class: "fx-dial l-" + c.level }, el("i"), el("i"), el("i"));
    fill(box, head,
      el("div", { class: "fx-costtop" }, dial, el("div", null, el("span", { class: "sv-pill " + kind, text: label }),
        el("div", { class: "fx-costnum" }, el("b", { text: c.ns_per_event >= 1000 ? (c.ns_per_event / 1000).toFixed(1) + " " + String.fromCharCode(181) + "s" : Math.round(c.ns_per_event) + " ns" }), el("span", { class: "muted", text: " per event" })))),
      el("p", { class: "fx-costwords", text: c.words }),
      (c.warnings || []).length ? el("ul", { class: "fx-warns" }, ...c.warnings.map((w) => el("li", null, icon("alert", "sm"), el("span", { text: w.text })))) : el("p", { class: "fx-okline" }, icon("check", "sm"), el("span", { text: "Nothing in its shape makes it slow." })));
  }
  function drawStats() {
    const box = document.getElementById("fx-stats");
    if (!box) return;
    const p = wz.preview;
    if (!p) { fill(box); return; }
    fill(box, ...(p.fields || []).map((f, i) => {
      const rate = f.rate;
      const fill = el("i", { class: "fill" }); fill.style.width = Math.max(1, rate * 100) + "%";
      const max = Math.max(1, ...(f.top || []).map((v) => v.count));
      const sugg = f.suggest || [];
      const fieldObj = (wz.method === "highlight" ? wz.hl.fields : wz.fields).find((x) => x.name === f.name);
      const cim = fieldObj && fieldObj.cim;
      const cimRow = cim ? el("div", { class: "fx-cimrow" }, icon("link", "sm"), el("span", null, "Also searchable as ", el("code", { text: cim })), el("button", { type: "button", class: "linkish", text: "Remove", onclick: () => { fieldObj.cim = ""; schedulePreview(); } }))
        : sugg.length && fieldObj ? el("div", { class: "fx-cimrow" }, el("span", { class: "muted fx-small", text: "CIM name?" }),
          ...sugg.map((s) => el("button", { type: "button", class: "fx-chipbtn", title: `${s.why}; in ${(s.models || []).join(", ") || "the CIM"}`, onclick: () => { fieldObj.cim = s.field; schedulePreview(); } }, icon("link", "sm"), el("span", { text: s.field })))) : null;
      return el("article", { class: "fx-stat " + colorOf(i) },
        el("div", { class: "fx-stat-head" }, el("i", { class: "sw" }), el("code", { text: f.name }), f.numeric ? el("span", { class: "sv-tag", text: "number" }) : null, el("span", { class: "spacer" }), el("b", { class: "fx-rate", text: pct(rate) })),
        el("div", { class: "fx-meter big" }, fill),
        el("div", { class: "muted fx-small" }, `${fmtNum(f.matched)} of ${fmtNum(p.total)} events, ${plural(f.distinct, "distinct value")}${f.empty ? `, ${fmtNum(f.empty)} empty` : ""}`),
        el("ul", { class: "fx-top" }, ...(f.top || []).slice(0, 6).map((v) => {
          const b = el("i"); b.style.width = Math.max(2, (v.count / max) * 100) + "%";
          return el("li", { title: `${v.value}: ${fmtNum(v.count)}` }, el("span", { class: "v", text: v.value === "" ? "(empty)" : v.value }), el("span", { class: "b" }, b), el("span", { class: "n", text: fmtNum(v.count) }));
        })),
        cimRow);
    }));
  }
  function drawPreview() {
    const box = document.getElementById("fx-preview");
    if (!box) return;
    const p = wz.preview;
    const head = el("div", { class: "sv-card-head" }, icon("layers"), el("h3", { text: "Preview" }));
    if (wz.previewErr) { fill(box, head, banner("bad", wz.method === "regex" ? "The regex cannot run" : "Not ready", wz.previewErr)); return; }
    if (!p) {
      fill(box, head, el("p", { class: "muted", text: wz.method === "highlight" ? "Select a value in the event above to start." : "Name a field to see it across the samples." }),
        el("div", { class: "fx-events" }, ...wz.samples.slice(0, 20).map((s, i) => eventRow(i, s, null))));
      return;
    }
    const c = p.counts || {};
    const order = ["match", "partial", "wrong", "miss", "unwanted", "excluded"];
    const chips = el("div", { class: "sv-chips fx-filter", role: "group", "aria-label": "Show" },
      el("button", { type: "button", class: "sv-chip", "aria-pressed": String(wz.filter === "all"), onclick: () => { wz.filter = "all"; wz.shown = 60; drawPreview(); } }, el("span", { text: "All" }), el("b", { text: fmtNum(p.total) })),
      ...order.filter((k) => c[k]).map((k) => el("button", { type: "button", class: "sv-chip fx-st-" + k, "aria-pressed": String(wz.filter === k), onclick: () => { wz.filter = k; wz.shown = 60; drawPreview(); } },
        el("span", { class: "dot" }), el("span", { text: STATUS[k][0] }), el("b", { text: fmtNum(c[k]) }))));
    const bar = el("div", { class: "fx-mixbar status", role: "img", "aria-label": order.filter((k) => c[k]).map((k) => `${STATUS[k][0]} ${c[k]}`).join(", ") },
      ...order.filter((k) => c[k]).map((k) => { const i = el("i", { class: "fx-st-" + k, title: `${STATUS[k][0]}: ${fmtNum(c[k])}` }); i.style.flexGrow = String(c[k]); return i; }));
    const idx = p.events.map((e, i) => i).filter((i) => wz.filter === "all" || p.events[i].status === wz.filter);
    const list = el("div", { class: "fx-events" }, ...idx.slice(0, wz.shown).map((i) => eventRow(i, wz.samples[i], p.events[i])));
    const more = idx.length > wz.shown ? el("button", { type: "button", class: "sv-btn sm fx-more", onclick: () => { wz.shown += 100; drawPreview(); } }, el("span", { text: `Show ${fmtNum(Math.min(100, idx.length - wz.shown))} more of ${fmtNum(idx.length - wz.shown)}` })) : null;
    fill(box, el("div", { class: "fx-prevhead" }, head, el("span", { class: "fx-prevsum" }, el("b", { text: pct(p.total ? p.matched / p.total : 0) }), el("span", { class: "muted", text: ` of the samples matched (${fmtNum(p.matched)} of ${fmtNum(p.total)})` }))),
      bar, chips, legend(), list, more);
  }
  function legend() {
    return el("div", { class: "fx-legend muted fx-small" },
      el("span", null, el("mark", { class: "fx-hit fx-c1 s-ok", text: "value" }), " extracted"),
      wz.method === "highlight" ? el("span", null, el("mark", { class: "fx-hit fx-c1 s-ok ex", text: "value" }), " your example") : null,
      el("span", null, el("mark", { class: "fx-hit fx-c1 s-wrong", text: "value" }), " wrong"),
      el("span", null, el("mark", { class: "fx-hit fx-c1 s-expected", text: "value" }), " expected, missed"),
      wz.method === "highlight" ? el("span", { text: "Click a value to mark it; select text to add one." }) : null);
  }
  function eventRow(i, raw, ev) {
    const status = ev ? ev.status : "";
    const hits = ev ? ev.hits : hitsFor(i);
    const pre = el("pre", { class: "fx-raw", "data-event": String(i) }, ...markup(raw, hits, i));
    const neg = wz.method === "highlight" && wz.hl.negatives.has(i);
    const tools = el("div", { class: "fx-evtools" },
      wz.method === "highlight" ? el("button", { type: "button", class: "fx-tool" + (neg ? " on" : ""), "aria-pressed": String(neg), title: neg ? "It should match after all" : "This event should not match", onclick: () => { if (neg) wz.hl.negatives.delete(i); else wz.hl.negatives.add(i); afterLabels(); } }, icon("ban", "sm"), el("span", { text: neg ? "Should not match" : "Not this one" })) : null,
      wz.method === "highlight" ? el("button", { type: "button", class: "fx-tool", title: "Show this event above, to select in it", onclick: () => { wz.hl.focus = i; drawFocus(); root().querySelector(".fx-focusbox").scrollIntoView({ block: "center" }); } }, icon("target", "sm"), el("span", { text: "Work on it" })) : null);
    return el("div", { class: "fx-ev" + (status ? " fx-st-" + status : "") },
      el("div", { class: "fx-evside" }, el("span", { class: "fx-evn muted", text: String(i + 1) }), status ? el("span", { class: "fx-evst", title: STATUS[status][0] }, el("i", { class: "dot" }), el("span", { class: "sr", text: STATUS[status][0] })) : null),
      el("div", { class: "fx-evmain" }, pre, tools));
  }

  // ---- popovers --------------------------------------------------------------------------
  let popEl = null;
  function closePop() { if (popEl) { popEl.remove(); popEl = null; } }
  function pop(anchor, build) {
    closePop();
    const rect = anchor.getBoundingClientRect ? anchor.getBoundingClientRect() : anchor;
    const box = el("div", { class: "fx-pop", role: "dialog", "aria-label": "Field" });
    box.append(build(closePop));
    document.body.append(box);
    const w = box.offsetWidth, h = box.offsetHeight;
    const left = Math.max(8, Math.min(window.innerWidth - w - 8, rect.left + rect.width / 2 - w / 2));
    let top = rect.bottom + 8;
    if (top + h > window.innerHeight - 8) top = Math.max(8, rect.top - h - 8);
    box.style.left = left + window.scrollX + "px";
    box.style.top = top + window.scrollY + "px";
    popEl = box;
    setTimeout(() => document.addEventListener("mousedown", outside, { once: true }), 0);
    function outside(e) { if (popEl && !popEl.contains(e.target)) closePop(); else if (popEl) document.addEventListener("mousedown", outside, { once: true }); }
  }

  // ---- step 4: save ----------------------------------------------------------------------
  function stepSave(body) {
    const s = wz.save;
    const x = current();
    if (!s.name && wz.mode === "new") s.name = `${wz.src.sourcetype}: ${(x.fields || []).map((f) => f.name).join(", ")}`.slice(0, 120);
    const name = el("input", { type: "text", value: s.name, maxlength: "120" });
    name.addEventListener("input", () => { s.name = name.value; });
    const desc = el("textarea", { rows: "2", placeholder: "What the fields are for, where the format is documented" });
    desc.value = s.description;
    desc.addEventListener("input", () => { s.description = desc.value; });
    const stIn = el("input", { type: "text", value: wz.src.sourcetype, class: "mono", spellcheck: "false" });
    stIn.addEventListener("input", () => { wz.src.sourcetype = stIn.value.trim(); });
    const roles = (st.data && st.data.roles) || [];
    const rname = nid("scope");
    const everyone = el("input", { type: "radio", name: rname, value: "all" }); everyone.checked = s.everyone;
    const some = el("input", { type: "radio", name: rname, value: "some" }); some.checked = !s.everyone;
    const roleBox = el("div", { class: "sv-seg chips fx-roles" + (s.everyone ? " disabled" : "") }, ...roles.map((r) => {
      const cb = el("input", { type: "checkbox", value: r }); cb.checked = s.roles.includes(r); cb.disabled = s.everyone;
      cb.addEventListener("change", () => { s.roles = cb.checked ? [...new Set([...s.roles, r])] : s.roles.filter((x2) => x2 !== r); });
      return el("label", { class: "sv-seg-opt" }, cb, el("span", { class: "sv-seg-face" }, icon("users", "sm"), el("span", { text: r })));
    }));
    const scopeChange = () => { s.everyone = everyone.checked; roleBox.classList.toggle("disabled", s.everyone); roleBox.querySelectorAll("input").forEach((i) => { i.disabled = s.everyone; }); };
    everyone.addEventListener("change", scopeChange); some.addEventListener("change", scopeChange);
    const on = el("input", { type: "checkbox" }); on.checked = !s.disabled;
    on.addEventListener("change", () => { s.disabled = !on.checked; });
    // CIM names per field, with the preview's suggestions.
    const fieldsSrc = wz.method === "highlight" ? wz.hl.fields : wz.fields.filter((f) => f.on !== false);
    const statOf = (n) => ((wz.preview && wz.preview.fields) || []).find((f) => f.name === n) || {};
    const cimList = nid("cim");
    const cimRows = el("div", { class: "fx-cimtable" }, el("datalist", { id: cimList }, ...CIM_FIELDS.map((f) => el("option", { value: f }))),
      ...fieldsSrc.filter((f) => f.name).map((f, i) => {
        const input = el("input", { type: "text", class: "mono", value: f.cim || "", list: cimList, placeholder: "none", "aria-label": `CIM name for ${f.name}` });
        input.addEventListener("input", () => { f.cim = input.value.trim(); });
        const sug = (statOf(f.name).suggest || []);
        return el("div", { class: "fx-cimline " + colorOf(i) }, el("i", { class: "sw" }), el("code", { text: f.name }), el("span", { class: "muted", text: "also as" }), input,
          el("span", { class: "fx-cimsug" }, ...sug.map((sg) => el("button", { type: "button", class: "fx-chipbtn", title: sg.why, onclick: () => { input.value = sg.field; f.cim = sg.field; } }, el("span", { text: sg.field })))));
      }));
    const msg = el("div", { class: "fx-savemsg" });
    const saveBtn = btn(wz.mode === "edit" ? "Save changes" : "Save the extraction", { kind: "primary", icon: "check" });
    const canSave = writer();
    if (!canSave) saveBtn.disabled = true;
    saveBtn.addEventListener("click", () => save(saveBtn, msg));
    const p = wz.preview;
    const summary = p ? el("ul", { class: "fx-summary" },
      el("li", null, icon("layers", "sm"), el("span", null, el("b", { text: plural((p.fields || []).length, "field") }), ": ", (p.fields || []).map((f) => f.name).join(", "))),
      el("li", null, icon("target", "sm"), el("span", null, "Matches ", el("b", { text: `${fmtNum(p.matched)} of ${fmtNum(p.total)}` }), " samples")),
      el("li", null, icon("gauge", "sm"), el("span", null, "Cost: ", el("b", { text: (COST[p.cost.level] || [p.cost.level])[0].toLowerCase() }))),
      el("li", null, icon(METHODS[wz.method].icon, "sm"), el("span", { text: METHODS[wz.method].title }))) : el("p", { class: "muted", text: "Go back a step to preview it first." });
    body.append(el("div", { class: "fx-savecols" },
      el("section", { class: "sv-card sv-section" },
        el("div", { class: "sv-section-head" }, el("span", { class: "sv-step", text: "4" }), el("div", null, el("h3", { tabindex: "-1", text: "Name it and choose who sees it" }),
          el("p", { class: "muted", text: "It applies to the next search of these events. Nothing is written to the events: turning it off or deleting it takes the fields away again." }))),
        el("div", { class: "sv-form" },
          el("div", { class: "sv-grid" },
            el("label", { class: "sv-field span" }, el("span", { class: "sv-label", text: "Name" }), name),
            el("label", { class: "sv-field span" }, el("span", { class: "sv-label", text: "Description (optional)" }), desc),
            el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "Sourcetype" }), stIn, el("span", { class: "sv-hint", text: "The events it applies to." })),
            el("div", { class: "sv-field sv-switch-field" }, el("label", { class: "sv-switch big" }, on, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "On" }), el("span", { class: "sv-hint", text: "Off keeps it without applying it." }))))),
          el("div", { class: "sv-sub-block" }, el("span", { class: "sv-label", text: "Who sees the fields" }),
            el("div", { class: "sv-seg cards fx-scope" },
              el("label", { class: "sv-seg-opt" }, everyone, el("span", { class: "sv-seg-face" }, el("span", { class: "sv-seg-title", text: "Everyone who searches" }), el("span", { class: "sv-seg-sub", text: "Every account's searches get the fields." }))),
              el("label", { class: "sv-seg-opt" }, some, el("span", { class: "sv-seg-face" }, el("span", { class: "sv-seg-title", text: "Only some roles" }), el("span", { class: "sv-seg-sub", text: "Searches of accounts in these roles get them; the platform's own alerts always do." })))),
            roleBox),
          el("div", { class: "sv-sub-block" }, el("span", { class: "sv-label", text: "Common Information Model names" }),
            el("p", { class: "sv-hint", text: "A CIM name makes the field searchable under the shared name too, so dashboards and detections written for the model find it." }), cimRows))),
      el("aside", { class: "fx-saveside" },
        el("section", { class: "sv-card" }, el("div", { class: "sv-card-head" }, icon("check"), el("h3", { text: "Summary" })), summary,
          canSave ? null : banner("warn", "Read only", "Saving needs the fields.write capability (power users and administrators)."),
          el("div", { class: "fx-saveact" }, saveBtn), msg),
        el("section", { class: "sv-card", id: "fx-savetest" }, el("div", { class: "sv-card-head" }, icon("play"), el("h3", { text: "Test against the last hour" })),
          el("p", { class: "muted", text: wz.mode === "edit" && !wz.saved ? "Runs a search over the last hour with the extraction as saved." : "Runs after saving: a search over the last hour, counting how many events get each field." }),
          wz.mode === "edit" ? btn("Test what is saved", { icon: "play", size: "sm", onclick: () => runTest(wz.orig, document.getElementById("fx-testout")) }) : null,
          el("div", { id: "fx-testout" })))));
    if (wz.saved) showSaved(msg);
  }
  async function save(button, msg) {
    const s = wz.save;
    const x = current();
    x.name = s.name.trim(); x.description = s.description.trim(); x.sourcetype = wz.src.sourcetype;
    x.roles = s.everyone ? [] : s.roles; x.disabled = s.disabled;
    if (!x.sourcetype || x.sourcetype === "preview") { fill(msg, banner("bad", "", "Give the sourcetype the extraction applies to.")); return; }
    if (!s.everyone && !s.roles.length) { fill(msg, banner("bad", "", "Pick at least one role, or let everyone see the fields.")); return; }
    button.disabled = true;
    let r;
    if (wz.mode === "edit") r = await api(`/api/extractions/${enc(wz.id)}`, { method: "PUT", body: Object.assign({ updated_at: wz.orig.updated_at }, x) });
    else r = await api("/api/extractions", { body: x });
    button.disabled = false;
    if (!r.ok) {
      fill(msg, banner("bad", r.status === 409 ? "Changed elsewhere" : "Not saved", r.body.error || "the save failed"));
      return;
    }
    wz.saved = r.body.extraction;
    wz.orig = wz.saved; wz.id = wz.saved.id; wz.mode = "edit";
    try { await load(); } catch (err) { st.data = null; }
    history.replaceState(null, "", "#fields/" + enc(wz.saved.id));
    renderWizard();
  }
  function showSaved(msg) {
    const x = wz.saved;
    fill(msg, banner("ok", "Saved", `${x.name} applies to the next search of ${x.sourcetype} events. `, el("a", { href: "#fields", text: "Back to the field extractions" })));
    const out = document.getElementById("fx-testout");
    if (out && !out.childElementCount) runTest(x, out);
  }

  // ---- wiring --------------------------------------------------------------------------
  document.addEventListener("mouseup", (e) => { if (root() && !root().hidden && root().contains(e.target)) setTimeout(() => onSelect(e), 0); });
  // On a touch screen the selection settles after the finger lifts.
  document.addEventListener("touchend", (e) => { if (root() && !root().hidden && root().contains(e.target)) setTimeout(() => onSelect(e), 350); });
  document.addEventListener("keyup", (e) => { if (e.shiftKey && root() && !root().hidden && e.target.closest && e.target.closest("pre[data-event]")) onSelect(e); });
  document.addEventListener("click", (e) => { if (root() && !root().hidden && root().contains(e.target)) onMarkClick(e); });

  window.LoglineFields = { route, teardown };
})();
