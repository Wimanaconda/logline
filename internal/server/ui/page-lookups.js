/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings > Lookups (docs/LOOKUPS.md, "Settings, Lookups"), built from
   the settings kit (kit.js). Three views under one hash:

     #settings/lookups               the lookups as cards, the GeoIP database (geoip.js)
     #settings/lookups/new           the guided "New lookup" flow (?source=, ?replace=, ?name=)
     #settings/lookups/open/<name>   one lookup's table editor, Try it, definition, source

   The table editor keeps its unsaved changes in memory (drafts) while
   the user looks at other pages, and saves them as one edit against
   the hash it read: PATCH for cells and rows, a guarded PUT (hash) for
   column changes, so two people never overwrite each other unseen.
   Try it asks GET /api/lookups/{name}/try, the engine's own matcher. */
(function () {
  "use strict";
  const L = window.Logline;
  const K = L; // the kit's helpers (kit.js) are on window.Logline
  const { $, el, api, can, ago, fmtNum, fmtBytes, fmtDate, failed } = L;

  const NAME_RE = /^[a-z0-9_][a-z0-9_-]{0,62}$/;
  const FIELD_RE = /^[^\s"',|=[\]()]{1,200}$/;
  // A table this small is edited whole in the browser (search, sort and
  // columns over every row); a larger one a page at a time.
  const FULL_ROWS = 20000, FULL_BYTES = 8 << 20;
  const SERVER_PAGE = 100;
  const enc = encodeURIComponent;
  const plural = (n, noun, many) => `${fmtNum(n)} ${n === 1 ? noun : many || noun + "s"}`;
  const coll = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
  const writable = () => can("lookups.write");
  const HOME = "#settings/lookups";
  const openHash = (name) => `${HOME}/open/${enc(name)}`;
  const searchHash = (q) => "#" + new URLSearchParams({ q, earliest: "-24h", latest: "now" }).toString();
  const evalQuote = (v) => '"' + String(v).replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';

  let limits = { bytes: 50 << 20, rows: 500000, fields: 100 };
  let box = null, gen = 0, flash = null;
  // Unsaved table edits by lookup name, kept while the tab is open.
  const drafts = new Map();
  window.addEventListener("beforeunload", (e) => {
    for (const m of drafts.values()) if (changes(m).dirty) { e.preventDefault(); e.returnValue = ""; return; }
  });

  const KINDS = {
    file: { icon: "table", word: "File", text: "A table uploaded, pasted or written whole by a search." },
    kv: { icon: "database", word: "KV store", text: "Rows with keys, added and changed one at a time by searches and the API." },
    url: { icon: "globe", word: "From a URL", text: "Fetched from an address on a schedule; each fetch replaces the rows." },
  };
  const kindOf = (m) => (m.kind === "kv" ? "kv" : m.kind === "url" ? "url" : "file");

  const TIP = {
    lookup: "A lookup is a table a search can join to its events: a search finds the row whose key column matches a field of each event and adds that row's other columns to it.",
    used: "Found in the saved searches you can see and in the sourcetypes' automatic lookups. A search typed by hand, a dashboard panel or a macro may use a lookup too.",
    automatic: "An automatic lookup is set on a sourcetype: its columns show on that sourcetype's events in every search, without typing | lookup.",
    kv: "Each row has a key in _key. Searches add and change rows with outputlookup, other tools with the row API.",
    url: "Fetched again on its schedule. Edits made here last until the next fetch replaces the rows.",
    header: "When the first line holds the column names, switch this on. When the file starts with data, switch it off and name the columns below.",
    delim: "How the values on a line are separated. Cells copied from a spreadsheet are separated by tabs.",
    name: "What searches call the table: | lookup <name> ... Lower-case letters, digits, _ and -.",
    desc: "A line saying what the table holds, shown on its card.",
    caseIns: "web-01 matches WEB-01 too.",
    matchType: "Exact: the event's value equals the cell. Wildcard: the cell may hold * for any text (*.example.com). Network: the cell holds a network such as 10.0.0.0/8 and any address inside it matches.",
    maxMatches: "How many matching rows give values. With more than 1, a column takes every match's value (a multivalue field), in table order.",
    minMatches: "When fewer rows than this match, the outputs take the default value instead.",
    timeField: "Makes the lookup time-based: a row matches only when its time is at or before the event's time, the closest first. Leave it off for a plain table.",
    timeFormat: "How the time column is written, as strptime (%Y-%m-%d %H:%M:%S). Empty when it holds epoch seconds.",
    offsets: "How far before the event a row's time may be, in seconds. 0 and empty for no bound.",
    urlFormat: "CSV or a JSON array of objects. Tell by the response looks at the content type and the first character.",
    urlHeader: "One header sent with each request, for a source that wants a token (Authorization). The value is sealed on this host and never shown again.",
    every: "How often the list is fetched again. On demand fetches it only when you press Fetch now.",
    keyField: "The column the search matches on, usually the one holding hosts, users or addresses.",
  };

  // ---- routing ---------------------------------------------------------------------
  // go shows a view with a note for its top; the same hash draws again.
  function go(hash, note) {
    flash = note || null;
    if (location.hash === hash) render();
    else location.hash = hash;
  }

  // render draws the view the hash names. note and open are for old
  // callers: a note to show, a lookup to open.
  async function render(note, open) {
    if (note) flash = note;
    if (open) { go(openHash(open), flash); return; }
    box = $("lookups-body");
    const g = ++gen;
    const rest = location.hash.replace(/^#settings\/lookups\/?/, "");
    const [path, query] = rest.split("?");
    const n = flash;
    flash = null;
    if (path.startsWith("open/")) return editorPage(decodeURIComponent(path.slice(5)), n, g);
    if (path === "new") return newPage(new URLSearchParams(query || ""), g);
    return listPage(n, g, path === "geoip");
  }
  const stale = (g) => g !== gen || !box || !box.isConnected;

  function pageWrap(...kids) {
    return el("div", { class: "kit-page lk-page" }, ...kids.filter((k) => k != null && k !== false));
  }
  const noteCallout = (n) => (n ? K.callout(typeof n === "string" ? { state: "ok", title: n } : n) : null);

  // ---- the list ---------------------------------------------------------------------
  async function listPage(note, g, geoOpen) {
    const [res, geo] = await Promise.all([api("/api/lookups"), api("/api/geoip")]);
    if (stale(g)) return;
    if (!res.ok) return failed(box, res.body.error);
    const all = res.body.lookups || [];
    limits = Object.assign(limits, res.body.limits || {});
    const w = writable();
    const msg = el("div", { class: "lk-msg" });
    const say = (text, state) => { msg.replaceChildren(K.callout({ state: state || "error", title: text })); msg.scrollIntoView({ block: "nearest" }); };
    const geoDB = geo.ok ? geo.body.database : null;
    const newBtn = w ? K.button("New lookup", { kind: "primary", size: "lg", icon: "plus", onClick: () => go(`${HOME}/new`) }) : null;

    const geoBox = el("div", { class: "lk-geo", id: "geoip" });
    if (window.LoglineGeoIP) window.LoglineGeoIP.render(geoBox);
    const geoSec = K.section({ id: "lk-geoip", title: "GeoIP database", icon: "globe", collapsible: true, open: geoOpen,
      status: geoDB ? { state: "ok", text: "Loaded" } : { state: "off", text: "Not loaded" },
      intro: el("span", null, "The city database ", el("code", { text: "iplocation" }), " reads to add a city, country and map position to an IP address. You download it yourself, under its license, and load it here."),
      children: [geoBox] });

    box.replaceChildren(pageWrap(
      K.pageHeader({ title: "Lookups", icon: "table", docs: "LOOKUPS.md",
        lead: "Tables that add context to your events: hosts and who owns them, networks and their sites, users and their teams. A search matches a field of each event to a row and adds the row's other columns. Make one here, edit its rows, and try a value to see what it returns.",
        actions: [newBtn, K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => render() })] }),
      noteCallout(note), msg,
      attention(all),
      all.length ? statusCards(all, geoDB, geoSec) : null,
      K.howSteps([
        { icon: "table", title: "Make a table", text: "Upload a CSV, paste rows from a spreadsheet, or name columns and fill them in." },
        { icon: "search", title: "Match a field", text: el("span", null, el("code", { text: "| lookup hosts host" }), " finds the row whose host column equals the event's host.") },
        { icon: "plus", title: "Get its columns", text: "The row's other columns (owner, site, team) are added to the event." },
      ], { label: "How a lookup works" }),
      listSection(all, w, say),
      geoSec));
  }

  // attention: the URL lookups whose last fetch failed.
  function attention(all) {
    const bad = all.filter((m) => m.kind === "url" && m.source && m.source.last_error);
    if (!bad.length) return null;
    return el("div", { class: "kit-callouts" }, ...bad.slice(0, 3).map((m) => K.callout({ state: "warn", title: `The last fetch of ${m.name} failed.`,
      text: `${m.source.last_error}. It keeps the rows it had${m.source.last_ok ? " from " + ago(m.source.last_ok) : ""}.`, action: { label: "Open it", href: openHash(m.name) } })));
  }

  function statusCards(all, geoDB, geoSec) {
    const rows = all.reduce((n, m) => n + (m.rows || 0), 0), bytes = all.reduce((n, m) => n + (m.bytes || 0), 0);
    const by = { file: 0, kv: 0, url: 0 };
    all.forEach((m) => by[kindOf(m)]++);
    const kinds = [by.file && plural(by.file, "file"), by.kv && plural(by.kv, "KV store"), by.url && `${fmtNum(by.url)} from a URL`].filter(Boolean).join(", ");
    const used = all.filter((m) => (m.used_by || []).length).length;
    const auto = all.filter((m) => (m.used_by || []).some((u) => u.kind === "sourcetype")).length;
    const urls = all.filter((m) => m.kind === "url"), failing = urls.filter((m) => m.source && m.source.last_error).length;
    const openGeo = () => { geoSec.setOpen && geoSec.setOpen(true); geoSec.scrollIntoView({ behavior: "smooth", block: "start" }); };
    return K.statusRow([
      K.statusCard({ state: "ok", stateText: "Ready", icon: "table", title: "Lookups", value: fmtNum(all.length), detail: `${kinds}. ${plural(rows, "row")} in all, ${fmtBytes(bytes)}.` }),
      K.statusCard({ state: used ? "ok" : "off", stateText: used ? "In use" : "None found", icon: "search", title: "Used by searches",
        value: `${fmtNum(used)} of ${fmtNum(all.length)}`, detail: el("span", null, "Named by a saved search or applied by a sourcetype. ", K.tip(TIP.used, "Where use is found")) }),
      K.statusCard({ state: auto ? "info" : "off", stateText: auto ? "Automatic" : "None", icon: "sparkle", title: "Automatic", value: fmtNum(auto),
        detail: el("span", null, "Added to a sourcetype's events without typing | lookup. ", K.tip(TIP.automatic, "About automatic lookups")),
        action: can("inputs.read") ? { kind: "link", label: "Sourcetypes", href: "#settings/sourcetypes" } : null }),
      urls.length ? K.statusCard({ state: failing ? "error" : "ok", stateText: failing ? "Failing" : "Fetching", icon: "globe", title: "From a URL", value: failing ? `${fmtNum(failing)} failing` : `${fmtNum(urls.length)} fetched`,
        detail: failing ? "A failed fetch keeps the rows it had. Open it to see why." : "Every fetch worked the last time it ran." })
        : K.statusCard({ state: "off", stateText: "None", icon: "globe", title: "From a URL", value: "None", detail: "A threat list or an asset export, fetched on a schedule.",
          action: writable() ? { kind: "link", label: "Add one", href: `${HOME}/new?source=url` } : null }),
      K.statusCard({ state: geoDB ? "ok" : "off", stateText: geoDB ? "Loaded" : "Not loaded", icon: "globe", title: "GeoIP",
        value: geoDB ? (geoDB.title || "Loaded") : "None", detail: geoDB ? `${geoDB.date ? "Dated " + geoDB.date + ". " : ""}iplocation reads it.` : "iplocation needs one to place addresses on a map.",
        action: { kind: "link", label: geoDB ? "See it" : "Load one", onClick: openGeo } }),
    ]);
  }

  function listSection(all, w, say) {
    const sec = K.section({ id: "lk-list", title: "Your lookups", icon: "layers", status: { state: all.length ? "ok" : "off", text: plural(all.length, "table") },
      intro: el("span", null, "Each card is one table. Open it to see and edit its rows, try a value, and copy the search that uses it. ", K.tip(TIP.lookup, "What a lookup is")) });
    if (!all.length) {
      sec.body.append(K.emptyState({ art: "empty", title: "No lookups yet",
        text: w ? "A lookup is a small table, such as hosts and their owners. Upload a CSV, paste rows from a spreadsheet, or start with empty columns and fill them in." : "A lookup is a small table, such as hosts and their owners. Someone with the lookups.write permission can make one.",
        action: w ? { label: "Make the first one", icon: "plus", onClick: () => go(`${HOME}/new`) } : null }));
      return sec;
    }
    const q = K.input({ type: "search", placeholder: "Filter by name, column or description", "aria-label": "Filter the lookups" });
    const kind = K.select({ attrs: { "aria-label": "Show" }, options: [["", "Every kind"], ["file", "Files"], ["kv", "KV store"], ["url", "From a URL"], ["auto", "Automatic"], ["unused", "Not used by a saved search"]] });
    const sort = K.select({ attrs: { "aria-label": "Sort by" }, options: [["name", "By name"], ["updated", "Changed last"], ["rows", "Most rows"], ["bytes", "Largest"]] });
    const grid = el("div", { class: "lk-cards" });
    const count = el("p", { class: "kit-hint lk-count", role: "status" });
    const draw = () => {
      const t = q.value.trim().toLowerCase(), k = kind.value;
      let list = all.filter((m) => !t || m.name.includes(t) || (m.description || "").toLowerCase().includes(t) || m.fields.some((f) => f.toLowerCase().includes(t)));
      if (k === "auto") list = list.filter((m) => (m.used_by || []).some((u) => u.kind === "sourcetype"));
      else if (k === "unused") list = list.filter((m) => !(m.used_by || []).length);
      else if (k) list = list.filter((m) => kindOf(m) === k);
      const s = sort.value;
      list = list.slice().sort((a, b) => s === "updated" ? new Date(b.updated_at) - new Date(a.updated_at) : s === "rows" ? b.rows - a.rows : s === "bytes" ? b.bytes - a.bytes : a.name.localeCompare(b.name));
      grid.replaceChildren(...list.map((m) => lookupCard(m, w, say)));
      count.textContent = list.length === all.length ? "" : `Showing ${fmtNum(list.length)} of ${plural(all.length, "lookup")}.`;
      if (!list.length) grid.append(el("p", { class: "kit-muted", text: "No lookup matches the filter." }));
    };
    q.addEventListener("input", draw);
    kind.addEventListener("change", draw);
    sort.addEventListener("change", draw);
    sec.body.append(el("div", { class: "lk-toolbar" }, el("span", { class: "lk-search" }, K.icon("search"), q), kind, sort), count, grid);
    draw();
    return sec;
  }

  function usedLinks(uses, max) {
    const link = (u) => u.kind === "sourcetype"
      ? el("a", { class: "lk-use is-auto", href: "#settings/sourcetypes", title: "Applied automatically to this sourcetype's events" }, K.icon("sparkle", "sm"), el("span", { text: u.title }))
      : el("a", { class: "lk-use", href: "#saved/" + enc(u.id), title: `A saved search; ${u.command} names it` }, K.icon("search", "sm"), el("span", { text: u.title }));
    const shown = uses.slice(0, max || uses.length);
    return [...shown.map(link), uses.length > shown.length ? el("span", { class: "kit-hint", text: `and ${fmtNum(uses.length - shown.length)} more` }) : null];
  }

  function lookupCard(m, w, say) {
    const k = KINDS[kindOf(m)];
    const uses = m.used_by || [];
    const auto = uses.some((u) => u.kind === "sourcetype");
    const failing = m.kind === "url" && m.source && m.source.last_error;
    const draft = drafts.get(m.name);
    const href = openHash(m.name);
    const cols = m.fields.filter((f) => f !== "_key");
    const stat = (label, value) => el("div", null, el("dt", { text: label }), el("dd", { text: value }));
    const acts = [K.button("Open", { icon: "table", size: "sm", kind: "primary", href, label: `Open ${m.name}` }),
      K.button("CSV", { icon: "download", size: "sm", kind: "ghost", href: `/api/lookups/${enc(m.name)}?download=1`, label: `Download ${m.name} as CSV` })];
    if (w) acts.push(K.button("Delete", { icon: "trash", size: "sm", kind: "ghost danger", label: `Delete ${m.name}`, onClick: () => removeLookup(m, () => render(`Deleted ${m.name}.`), say) }));
    return el("article", { class: "lk-card" + (failing ? " is-error" : "") },
      el("div", { class: "lk-card-top" },
        el("span", { class: "lk-card-icon", title: k.word }, K.icon(k.icon)),
        el("div", { class: "lk-card-name" }, el("h4", null, el("a", { href, text: m.name })), el("span", { class: "kit-hint", text: k.word })),
        el("div", { class: "lk-card-chips" }, auto ? K.chip("info", "Automatic") : null, failing ? K.chip("error", "Fetch failed") : null,
          draft && changes(draft).dirty ? K.chip("warn", "Unsaved edits") : null)),
      m.description ? el("p", { class: "lk-card-desc", text: m.description }) : el("p", { class: "lk-card-desc kit-muted", text: k.text }),
      el("dl", { class: "lk-stats" }, stat("Rows", fmtNum(m.rows)), stat("Columns", fmtNum(cols.length)), stat("Size", fmtBytes(m.bytes)), stat("Changed", ago(m.updated_at))),
      el("ul", { class: "lk-cols", "aria-label": "Columns" }, ...cols.slice(0, 6).map((f) => el("li", { text: f })), cols.length > 6 ? el("li", { class: "is-more", text: `+${cols.length - 6}` }) : null),
      el("div", { class: "lk-used" }, el("span", { class: "lk-used-label", text: "Used by" }),
        ...(uses.length ? usedLinks(uses, 2) : [el("span", { class: "kit-hint", text: "no saved search or sourcetype yet" })])),
      el("div", { class: "lk-card-actions" }, ...acts));
  }

  async function removeLookup(m, after, say) {
    const uses = m.used_by || [];
    const usedText = uses.length ? ` It is used by ${uses.map((u) => u.title).slice(0, 5).join(", ")}${uses.length > 5 ? " and more" : ""}: their searches fail${uses.some((u) => u.kind === "sourcetype") ? " (an automatic lookup is skipped)" : ""} until it is made again.` : " Searches that use it fail until it is made again.";
    if (!confirm(`Delete the lookup ${m.name} and its ${plural(m.rows, "row")}?${usedText} This cannot be undone; download it first to keep a copy.`)) return;
    const r = await api("/api/lookups/" + enc(m.name), { method: "DELETE" });
    if (!r.ok) { say(r.body.error); return; }
    drafts.delete(m.name);
    after();
  }

  // ---- reading text into a table ------------------------------------------------------------
  // parseDelimited reads CSV-like text: quotes around a value keep
  // separators and new lines in it, "" is a quote; a quote inside an
  // unquoted value is kept as it is (the engine reads files so too).
  function parseDelimited(text, delim) {
    text = text.replace(/^﻿/, "");
    const out = [];
    let row = [], f = "", q = false;
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (q) {
        if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; }
        else f += c;
        continue;
      }
      if (c === '"' && f === "") q = true;
      else if (c === delim) { row.push(f); f = ""; }
      else if (c === "\r" || c === "\n") {
        row.push(f); out.push(row); row = []; f = "";
        if (c === "\r" && text[i + 1] === "\n") i++;
      } else f += c;
    }
    if (f !== "" || row.length) { row.push(f); out.push(row); }
    return out.filter((r) => !(r.length === 1 && r[0] === ""));
  }
  // guessDelim picks the separator the first line uses most: a tab
  // (cells copied from a spreadsheet), a comma, a semicolon or a pipe.
  function guessDelim(text) {
    const line = (text.replace(/^﻿/, "").split(/\r?\n/).find((x) => x.trim()) || "").replace(/"[^"]*"/g, "");
    let best = ",", n = 0;
    for (const d of ["\t", ",", ";", "|"]) {
      const c = line.split(d).length - 1;
      if (c > n) { best = d; n = c; }
    }
    return best;
  }
  const quoteCSV = (v) => (/[",\r\n]/.test(v) || /^\s/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v);
  const toCSV = (header, rows) => [header, ...rows].map((r) => r.map((v) => quoteCSV(v == null ? "" : String(v))).join(",")).join("\n") + "\n";
  // A first line of values (a number, an address, a date) is data, not
  // column names.
  const looksLikeValue = (s) => /^-?[\d.,:/ -]+$/.test(s) || /^\d{1,3}(\.\d{1,3}){3}/.test(s) || s.includes("@") || (s.includes(":") && /^[0-9a-f:]+$/i.test(s));
  function guessHeader(records) {
    if (!records.length) return true;
    const h = records[0].map((s) => s.trim());
    return h.every((x) => FIELD_RE.test(x)) && new Set(h).size === h.length && !h.some(looksLikeValue);
  }
  // jsonRows reads a JSON array of objects as the engine does: the
  // columns in the order they first appear, every value as text.
  function jsonRows(text) {
    let data;
    try { data = JSON.parse(text.replace(/^﻿/, "")); } catch (e) { return { error: "The file is not JSON: " + e.message }; }
    if (!Array.isArray(data)) return { error: "The JSON must be an array of objects, one per row." };
    const fields = [], at = {};
    const rows = [];
    for (let i = 0; i < data.length; i++) {
      const o = data[i];
      if (!o || typeof o !== "object" || Array.isArray(o)) return { error: `Row ${i + 1} is not a JSON object.` };
      const row = {};
      for (const [k0, v] of Object.entries(o)) {
        const k = k0.trim();
        if (!(k in at)) { at[k] = fields.length; fields.push(k); }
        row[k] = v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v);
      }
      rows.push(row);
    }
    return { data, fields, rows: rows.map((r) => fields.map((f) => r[f] == null ? "" : r[f])) };
  }

  // shape checks a parsed table: the column names and each row, as the
  // engine will; problems name the line they are on.
  function shape(names, rows, lineOf) {
    const errors = [], rowErr = new Map();
    const seen = new Set();
    names.forEach((n, i) => {
      if (!n) errors.push(`Column ${i + 1} has no name.`);
      else if (!FIELD_RE.test(n)) errors.push(`Column ${i + 1}, "${n}", is not a column name: no spaces, quotes, commas, pipes, = or brackets.`);
      else if (seen.has(n)) errors.push(`Two columns are called ${n}.`);
      seen.add(n);
    });
    if (names.length > limits.fields) errors.push(`It has ${fmtNum(names.length)} columns; a lookup may have ${fmtNum(limits.fields)}.`);
    rows.forEach((r, i) => {
      if (r.length > names.length) {
        const extra = r.slice(names.length).filter((v) => v !== "").map((v) => `"${v.length > 40 ? v.slice(0, 40) + "..." : v}"`);
        const m = `Line ${fmtNum(lineOf(i))} has ${fmtNum(r.length)} values for ${plural(names.length, "column")}${extra.length ? ` (more than the columns: ${extra.slice(0, 3).join(", ")})` : ""}.`;
        rowErr.set(i, m);
        if (rowErr.size <= 3) errors.push(m);
      }
    });
    if (rowErr.size > 3) errors.push(`And ${fmtNum(rowErr.size - 3)} more lines with too many values.`);
    if (rows.length > limits.rows) errors.push(`It has ${fmtNum(rows.length)} rows; a lookup may have ${fmtNum(limits.rows)}.`);
    return { errors, rowErr };
  }

  // A preview of the first rows, the ones with a problem marked.
  function previewTable(names, rows, opts = {}) {
    const max = opts.max || 8;
    const rowErr = opts.rowErr || new Map();
    const pick = [];
    for (let i = 0; i < rows.length && pick.length < max; i++) pick.push(i);
    for (const i of rowErr.keys()) if (!pick.includes(i) && pick.length < max + 5) pick.push(i);
    pick.sort((a, b) => a - b);
    const head = el("tr", null, el("th", { class: "lk-rownum", scope: "col" }, el("span", { class: "kit-sr", text: "Line" })),
      ...names.map((n, i) => el("th", { scope: "col" }, opts.headInputs ? opts.headInputs[i] : el("span", { text: n }))));
    const body = el("tbody");
    for (const i of pick) {
      const r = rows[i], bad = rowErr.get(i);
      body.append(el("tr", { class: bad ? "is-bad" : null },
        el("td", { class: "lk-rownum", text: opts.lineOf ? fmtNum(opts.lineOf(i)) : fmtNum(i + 1) }),
        ...names.map((_, j) => el("td", { text: r[j] == null ? "" : r[j] }))));
      if (bad) body.append(el("tr", { class: "lk-rowerr" }, el("td", { colspan: String(names.length + 1) }, K.icon("error", "sm"), el("span", { text: bad }))));
    }
    const more = rows.length - pick.length;
    return el("div", { class: "lk-preview" },
      el("div", { class: "lk-tablewrap" }, el("table", { class: "lk-table is-preview" }, el("thead", null, head), body)),
      more > 0 ? el("p", { class: "kit-hint", text: `and ${plural(more, "more row")}.` }) : null,
      !rows.length ? el("p", { class: "kit-hint", text: "No rows yet: the table starts empty." }) : null);
  }

  // ---- New lookup: the guided flow --------------------------------------------------------
  const SOURCES = [
    { value: "upload", label: "Upload a file", hint: "A CSV, or a JSON array of objects. Drag it in or pick it.", icon: "upload" },
    { value: "paste", label: "Paste rows", hint: "Copy cells from a spreadsheet, or type CSV lines.", icon: "copy" },
    { value: "empty", label: "Start empty", hint: "Name the columns now; add the rows in the editor.", icon: "table" },
    { value: "kv", label: "KV store", hint: "Rows with keys that searches and the API add one at a time.", icon: "database" },
    { value: "url", label: "From a URL", hint: "A list fetched on a schedule, such as a threat feed.", icon: "globe" },
  ];
  const EVERY = [[0, "On demand only"], [900, "Every 15 minutes"], [3600, "Every hour"], [21600, "Every 6 hours"], [86400, "Every day"]];
  const everyText = (s) => (EVERY.find(([v]) => v === s) || [0, `every ${fmtNum(s)} seconds`])[1].toLowerCase();

  async function newPage(params, g) {
    const res = await api("/api/lookups");
    if (stale(g)) return;
    if (!res.ok) return failed(box, res.body.error);
    const all = res.body.lookups || [];
    limits = Object.assign(limits, res.body.limits || {});
    const byName = new Map(all.map((m) => [m.name, m]));
    const back = K.button("All lookups", { icon: "list", kind: "ghost", href: HOME });
    if (!writable()) {
      box.replaceChildren(pageWrap(K.pageHeader({ title: "New lookup", icon: "plus", docs: "LOOKUPS.md", actions: [back] }),
        K.callout({ state: "info", title: "You can look, not add.", text: "Making, replacing and deleting lookups needs the lookups.write permission (the power and admin roles)." })));
      return;
    }
    const replacing = byName.get(params.get("replace") || "") || null;
    const sources = replacing ? SOURCES.filter((s) => s.value === "upload" || s.value === "paste") : SOURCES;
    const st = {
      source: sources.some((s) => s.value === params.get("source")) ? params.get("source") : "upload",
      file: null, records: null, json: null, header: true, names: [], delim: "auto", parseError: "", busy: false, check: null,
    };

    // Step 1: where the rows come from.
    const pick = K.segmented({ name: "lk-source", label: "Where the rows come from", value: st.source, options: sources,
      onChange: (v) => { st.source = v; st.check = null; drawSource(); refresh(); } });
    pick.classList.add("lk-sources");

    // Step 2's controls, made once so a redraw keeps what was typed.
    const fileIn = el("input", { type: "file", accept: ".csv,.tsv,.txt,.json,text/csv,application/json", class: "kit-sr", id: "lk-file" });
    const drop = el("label", { class: "lk-drop", for: "lk-file" },
      el("span", { class: "lk-drop-icon" }, K.icon("upload")),
      el("strong", { text: "Drop a CSV or JSON file here" }),
      el("span", { class: "kit-hint", text: `or click to pick one. Up to ${fmtBytes(limits.bytes)}, ${fmtNum(limits.rows)} rows and ${fmtNum(limits.fields)} columns.` }),
      el("span", { class: "lk-drop-file", role: "status" }), fileIn);
    const takeFile = async (f) => {
      if (!f) return;
      st.file = f;
      drop.querySelector(".lk-drop-file").textContent = `${f.name}, ${fmtBytes(f.size)}`;
      if (f.size > limits.bytes) { st.records = null; st.json = null; st.parseError = `${f.name} is ${fmtBytes(f.size)}; a lookup may be ${fmtBytes(limits.bytes)}.`; refresh(); return; }
      const text = await f.text();
      if (!nameIn.value) nameIn.value = f.name.replace(/\.(csv|tsv|txt|json)$/i, "").toLowerCase().replace(/[^a-z0-9_-]+/g, "_").replace(/^-+/, "").slice(0, 63);
      readText(text, /\.json$/i.test(f.name) || /^\s*\[/.test(text));
    };
    fileIn.addEventListener("change", () => takeFile(fileIn.files[0]));
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("is-over"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("is-over"));
    drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("is-over"); takeFile(e.dataTransfer.files[0]); });

    const pasteBox = el("textarea", { rows: "8", spellcheck: "false", placeholder: "host,owner,site\nweb-01,platform,ams\ndb-01,data,fra" });
    let pasteTimer = null;
    pasteBox.addEventListener("input", () => { clearTimeout(pasteTimer); pasteTimer = setTimeout(() => readText(pasteBox.value, false), 250); });
    const delimSel = K.select({ value: "auto", options: [["auto", "Tell by the text"], [",", "Commas"], ["\t", "Tabs"], [";", "Semicolons"], ["|", "Pipes"]],
      onChange: (v) => { st.delim = v; if (st.source === "paste") readText(pasteBox.value, false); else if (st.file) takeFile(st.file); } });
    const headerT = K.toggle({ label: "The first line names the columns", desc: "Switch off when the file starts with data.", checked: true,
      onChange: (on) => { st.header = on; st.names = []; st.check = null; drawPreview(); refresh(); } });

    const colChecker = (v, list) => (!FIELD_RE.test(v) ? `${v} is not a column name: no spaces, quotes, commas, pipes, = or brackets.` : v === "_key" && st.source === "kv" ? "_key is added by itself." : list.length >= limits.fields ? `At most ${limits.fields} columns.` : "");
    const colsField = K.chipField({ placeholder: "host, owner, site", label: "Columns", addText: "Add", validate: colChecker, onChange: () => { st.check = null; refresh(); } });

    // From a URL: the source's settings (prefilled when it changes one).
    const prev = byName.get(params.get("name") || "");
    const src = (prev && prev.source) || {};
    const uURL = K.input({ type: "url", placeholder: "https://feeds.example/threats.csv", value: src.url || null });
    const uFormat = K.select({ value: src.format || "", options: [["", "Tell by the response"], ["csv", "CSV"], ["json", "JSON array of objects"]] });
    const uEvery = K.select({ value: String(src.every_s != null ? src.every_s : 3600), options: EVERY.map(([v, t]) => [String(v), t]) });
    const uHeader = K.input({ placeholder: "Authorization", value: src.header || null });
    const uValue = K.input({ type: "password", placeholder: src.value_set ? "kept as it is; type to change it" : "its value, kept sealed", autocomplete: "new-password" });
    [uURL, uHeader, uValue].forEach((i) => i.addEventListener("input", () => refresh()));

    const sourceBox = el("div", { class: "lk-source-box" });
    const previewBox = el("div", { class: "lk-previewbox" });
    const problems = el("div", { class: "lk-problems" });

    // Step 3: the name.
    const nameIn = K.input({ value: replacing ? replacing.name : params.get("name") || null, placeholder: "hosts", maxlength: "63", disabled: replacing ? "" : null });
    const descIn = K.input({ placeholder: "Who owns each host", maxlength: "2000", value: replacing ? null : (prev && prev.description) || null });
    const nameHint = el("span", { class: "kit-mono" });
    const nameField = K.field({ label: "Name", tip: TIP.name, hint: nameHint, control: nameIn });
    const nameNote = el("div");
    nameIn.addEventListener("input", () => { st.check = null; refresh(); });

    // Step 4: check and create.
    const out = el("div", { class: "lk-review" });
    const goBtn = K.button("Check it", { kind: "primary", size: "lg", icon: "check" });
    goBtn.addEventListener("click", () => (st.check ? create() : check()));

    function readText(text, json) {
      st.check = null;
      st.parseError = "";
      st.json = null;
      st.records = null;
      st.names = [];
      if (json) {
        const j = jsonRows(text);
        if (j.error) st.parseError = j.error;
        else st.json = j;
      } else if (text.trim()) {
        const d = st.delim === "auto" ? guessDelim(text) : st.delim;
        st.usedDelim = d;
        st.records = parseDelimited(text, d);
        st.header = guessHeader(st.records);
        headerT.querySelector("input").checked = st.header;
      }
      drawPreview();
      refresh();
    }

    // table: the column names and rows the flow would store now.
    function table() {
      if (st.source === "empty" || st.source === "kv") return { names: colsField.values, rows: [] };
      if (st.json) return { names: st.json.fields, rows: st.json.rows, lineOf: (i) => i + 1 };
      if (!st.records || !st.records.length) return null;
      const width = Math.max(...st.records.map((r) => r.length));
      const first = st.header ? st.records[0].map((s) => s.trim()) : Array.from({ length: width }, (_, i) => `column${i + 1}`);
      const names = first.map((n, i) => (st.names[i] != null ? st.names[i] : n));
      const rows = st.header ? st.records.slice(1) : st.records;
      return { names, rows, lineOf: (i) => i + (st.header ? 2 : 1) };
    }

    function drawSource() {
      const s = st.source;
      const parts = [];
      if (s === "upload") parts.push(drop, el("div", { class: "kit-grid lk-opts" }, K.field({ label: "Separated by", tip: TIP.delim, control: delimSel }), el("div", { class: "lk-toggle-cell" }, headerT, K.tip(TIP.header, "About the first line"))));
      if (s === "paste") parts.push(K.field({ label: "Rows", hint: "One row a line. The first line may name the columns.", control: pasteBox, wide: true }),
        el("div", { class: "kit-grid lk-opts" }, K.field({ label: "Separated by", tip: TIP.delim, control: delimSel }), el("div", { class: "lk-toggle-cell" }, headerT, K.tip(TIP.header, "About the first line"))));
      if (s === "empty") parts.push(K.groupField({ label: "Columns", hint: "Type a name and press Enter; several may be separated by commas. The first is usually the one searches match on.", control: colsField }));
      if (s === "kv") parts.push(K.callout({ state: "info", title: "A KV store lookup", text: "starts empty. Each row gets a key in _key; searches add rows with | outputlookup append=true and change them with key_field=_key, other tools with the row API." }),
        K.groupField({ label: "Columns", hint: "_key is added first by itself.", control: colsField }));
      if (s === "url") parts.push(el("div", { class: "kit-grid two" },
        K.field({ label: "Address", hint: "HTTP or HTTPS. Not this host, nor a link-local address.", control: uURL, wide: true }),
        K.field({ label: "Format", tip: TIP.urlFormat, control: uFormat }),
        K.field({ label: "Fetch again", tip: TIP.every, control: uEvery }),
        K.field({ label: "Header", tip: TIP.urlHeader, hint: "Optional.", control: uHeader }),
        K.field({ label: "Header value", hint: "Optional; sealed with this host's key.", control: uValue })));
      sourceBox.replaceChildren(...parts);
      drawPreview();
    }

    function drawPreview() {
      const t = table();
      const s = st.source;
      if (s === "url" || s === "kv" || s === "empty" || !t) { previewBox.replaceChildren(); return; }
      const sh = shape(t.names, t.rows, t.lineOf);
      // The column names may be changed here (not a JSON file's).
      const heads = st.json ? null : t.names.map((n, i) => {
        const inp = el("input", { class: "lk-head-input", value: n, "aria-label": `Name of column ${i + 1}`, spellcheck: "false" });
        inp.addEventListener("input", () => { st.names[i] = inp.value.trim(); st.check = null; inp.classList.toggle("is-bad", !FIELD_RE.test(inp.value.trim())); refresh(); });
        inp.classList.toggle("is-bad", !FIELD_RE.test(n));
        return inp;
      });
      previewBox.replaceChildren(
        el("h5", { class: "kit-sub" }, K.icon("table", "sm"), el("span", { text: `Preview: ${plural(t.rows.length, "row")}, ${plural(t.names.length, "column")}` })),
        !st.json && !st.header ? K.callout({ state: "info", title: "The first line is read as data,", text: "so the columns are called column1, column2 and so on. Give them names in the table's head." }) : "",
        previewTable(t.names, t.rows, { headInputs: heads, rowErr: sh.rowErr, lineOf: t.lineOf }),
        heads ? el("p", { class: "kit-hint", text: "Click a column's name to change it." }) : "");
    }

    // ready says whether each step is done, and what is in the way.
    function ready() {
      const s = st.source;
      const name = nameIn.value.trim().toLowerCase().replace(/\.csv$/, "");
      const nameOK = NAME_RE.test(name);
      let rowsOK = false, why = [];
      if (s === "url") { rowsOK = /^https?:\/\/\S+$/i.test(uURL.value.trim()); if (!rowsOK && uURL.value.trim()) why.push("The address must start with http:// or https://."); }
      else if (s === "kv" || s === "empty") { rowsOK = colsField.values.length > 0; why = rowsOK ? shape(colsField.values, [], (i) => i).errors : []; rowsOK = rowsOK && !why.length; }
      else {
        if (st.parseError) why.push(st.parseError);
        const t = table();
        if (t) { const sh = shape(t.names, t.rows, t.lineOf); why.push(...sh.errors); rowsOK = !why.length && t.names.length > 0; }
      }
      return { name, nameOK, rowsOK, why };
    }

    const stepsList = el("ol", { class: "lk-steps" });
    const stepNode = (n, title, body) => {
      const num = el("span", { class: "lk-step-num", text: String(n) });
      const sr = el("span", { class: "kit-sr" });
      const li = el("li", { class: "lk-step" }, el("div", { class: "lk-step-rail", "aria-hidden": "true" }, num),
        el("div", { class: "lk-step-body" }, el("h4", { class: "lk-step-title" }, el("span", { text: title }), sr), body));
      li.set = (state) => {
        li.className = "lk-step is-" + state;
        num.replaceChildren(state === "done" ? K.icon("check", "sm") : String(n));
        sr.textContent = state === "done" ? " (done)" : state === "todo" ? " (after the step above)" : "";
      };
      return li;
    };
    const s1 = stepNode(1, replacing ? "Where do the new rows come from?" : "Where do the rows come from?", pick);
    const s2 = stepNode(2, "Add the rows", el("div", null, sourceBox, previewBox, problems));
    const s3 = stepNode(3, replacing ? "The lookup it replaces" : "Name it", el("div", null,
      el("div", { class: "kit-grid two" }, nameField, K.field({ label: "Description", tip: TIP.desc, hint: replacing ? "Optional; empty keeps the one it has." : "Optional.", control: descIn })), nameNote));
    const s4 = stepNode(4, "Check and create", el("div", null, out, el("div", { class: "kit-actions" }, goBtn)));
    stepsList.append(s1, s2, s3, s4);

    function refresh() {
      const r = ready();
      s1.set("done");
      s2.set(r.rowsOK ? "done" : "now");
      s3.set(!r.rowsOK ? "todo" : r.nameOK ? "done" : "now");
      s4.set(r.rowsOK && r.nameOK ? "now" : "todo");
      problems.replaceChildren(...(r.why.length ? [K.callout({ state: "error", title: "Fix this first:", text: r.why.join(" ") + (st.source === "upload" || st.source === "paste" ? " Change the text or the file, or rename the columns in the preview's head." : "") })] : []));
      const t0 = table();
      nameHint.textContent = `Searches use it: | lookup ${r.nameOK ? r.name : "<name>"} ${(t0 && t0.names.find((n) => n && n !== "_key")) || "<column>"}`;
      nameField.setError(nameIn.value.trim() && !r.nameOK ? "1 to 63 of a-z, 0-9, _ and -, starting with a letter, a digit or _." : "");
      const existing = !replacing && byName.get(r.name);
      nameNote.replaceChildren(...(existing && st.source !== "url" ? [K.callout({ state: "warn", title: `A lookup called ${r.name} exists.`, text: `Creating replaces its ${plural(existing.rows, "row")}${existing.kind === "url" ? " until its next fetch" : ""}. Choose another name to keep both.` })]
        : existing && st.source === "url" ? [K.callout({ state: "info", title: `This changes where ${r.name} is fetched from.`, text: "It is fetched again now; if that fails, it keeps what it has." })] : []));
      if (!st.check) out.replaceChildren(r.rowsOK && r.nameOK ? summaryLine(r) : el("p", { class: "kit-hint", text: "Once the rows and the name are in, check what will be stored." }));
      const direct = st.source === "kv" || st.source === "url";
      const label = st.check ? (st.check.exists ? "Replace the rows" : "Create the lookup") : direct ? (st.source === "url" ? "Fetch and create" : "Create the lookup") : "Check it";
      goBtn.querySelector("span").textContent = label;
      goBtn.disabled = !(r.rowsOK && r.nameOK) || st.busy || !!(st.check && st.check.definition);
    }

    function summaryLine(r) {
      const s = st.source;
      if (s === "url") return el("p", { class: "lk-sentence" }, "Fetch ", el("code", { text: uURL.value.trim() }), ` ${everyText(Number(uEvery.value))}${uFormat.value ? ", as " + uFormat.value.toUpperCase() : ""}, and keep it as `, el("strong", { text: r.name }), ".");
      if (s === "kv") return el("p", { class: "lk-sentence" }, "Make an empty KV store lookup ", el("strong", { text: r.name }), ` with the columns _key, ${colsField.values.join(", ")}.`);
      const t = table();
      return el("p", { class: "lk-sentence" }, replacing ? "Replace the rows of " : "Make ", el("strong", { text: r.name }), ` with ${plural(t.rows.length, "row")} and ${plural(t.names.length, "column")}: ${t.names.join(", ")}.`);
    }

    // body is what PUT /api/lookups/{name} takes for this flow.
    function body() {
      const desc = descIn.value.trim();
      const s = st.source;
      if (s === "kv") return { kind: "kv", fields: colsField.values, description: desc };
      if (s === "url") {
        const b = { kind: "url", url: uURL.value.trim(), format: uFormat.value, every_s: Number(uEvery.value), header: uHeader.value.trim(), description: desc };
        if (uValue.value) b.value = uValue.value;
        return b;
      }
      if (st.json) return { rows: st.json.data, description: desc };
      const t = table();
      return { csv: toCSV(t.names, t.rows.map((r) => t.names.map((_, j) => r[j] == null ? "" : r[j]))), description: desc };
    }
    const target = () => "/api/lookups/" + enc(ready().name);

    async function check() {
      if (st.source === "kv" || st.source === "url") return create();
      st.busy = true; refresh();
      out.replaceChildren(el("p", { class: "kit-hint", text: "Checking..." }));
      const c = await api(target() + "?check=1", { method: "PUT", body: body() });
      st.busy = false;
      if (!c.ok) { out.replaceChildren(K.callout({ state: "error", title: "The engine refused it:", text: c.body.error })); refresh(); return; }
      st.check = c.body.check;
      const k = st.check;
      const lines = [summaryLine(ready())];
      if (k.exists) {
        lines.push(el("p", { text: `It replaces ${plural(k.old_rows, "row")} now in ${ready().name}.` }));
        if (k.added && k.added.length) lines.push(el("p", null, "New columns: ", el("strong", { text: k.added.join(", ") }), "."));
        if (k.removed && k.removed.length) lines.push(K.callout({ state: "warn", title: `Columns that go: ${k.removed.join(", ")}.`, text: "Searches that name them get no values from this lookup." }));
      }
      if (k.definition) lines.push(K.callout({ state: "error", title: "The lookup's matching rules do not fit these columns:", text: `${k.definition}. Change them first, on the lookup's page under How it matches.`, action: { label: "Open it", href: openHash(ready().name) } }));
      lines.push(el("h5", { class: "kit-sub" }, K.icon("check", "sm"), el("span", { text: "As the engine read it" })),
        previewTable(k.fields, k.preview || [], { max: 10 }), k.rows > (k.preview || []).length ? el("p", { class: "kit-hint", text: `The first ${fmtNum((k.preview || []).length)} of ${plural(k.rows, "row")}.` }) : null);
      out.replaceChildren(...lines.filter(Boolean));
      refresh();
      goBtn.focus();
    }

    async function create() {
      st.busy = true; refresh();
      if (st.source === "url") out.replaceChildren(el("p", { class: "kit-hint", text: "Fetching it..." }));
      const r = await api(target(), { method: "PUT", body: body() });
      st.busy = false;
      if (!r.ok) { st.check = null; refresh(); out.replaceChildren(K.callout({ state: "error", title: "Not stored:", text: r.body.error })); return; }
      const m = r.body.lookup;
      drafts.delete(m.name);
      const what = st.source === "kv" ? `Created ${m.name}, a KV store lookup.` : st.source === "url" ? `${r.status === 201 ? "Created" : "Changed"} ${m.name} from its address: ${plural(m.rows, "row")}.`
        : `${r.status === 201 ? "Created" : "Replaced the rows of"} ${m.name}: ${plural(m.rows, "row")}.`;
      go(openHash(m.name), what);
    }

    box.replaceChildren(pageWrap(
      K.pageHeader({ title: replacing ? `Replace the rows of ${replacing.name}` : "New lookup", icon: replacing ? "upload" : "plus", docs: "LOOKUPS.md",
        lead: replacing ? "Upload or paste the new rows. You see what changes before anything is stored; the description and the matching rules stay."
          : "Four short steps: where the rows come from, the rows themselves, a name, and a check before anything is stored.",
        actions: [back] }),
      K.section({ id: "lk-new", title: replacing ? "New rows" : "Make a lookup", icon: replacing ? "upload" : "sparkle", children: [stepsList] })));
    drawSource();
    refresh();
  }

  // ---- one lookup: the table editor --------------------------------------------------------------
  function newModel(meta, fields, rows, full, offset) {
    const cols = fields.map((f, i) => ({ id: "c" + i, name: f, orig: f }));
    const rs = rows.map((r, i) => {
      const vals = {};
      cols.forEach((c, j) => { vals[c.id] = r[j] == null ? "" : r[j]; });
      return { id: i, orig: offset + i, vals, was: Object.assign({}, vals), del: false };
    });
    return { name: meta.name, kind: kindOf(meta), hash: meta.hash, full, offset, total: meta.rows, cols, origOrder: fields.slice(), rows: rs,
      undo: [], nextCol: cols.length, nextRow: rs.length, view: { q: "", sort: null, dir: 1, page: 0, size: full ? 50 : SERVER_PAGE }, conflict: false };
  }

  // changes counts what is unsaved; columns says a whole replace is needed.
  function changes(m) {
    let cells = 0, added = 0, deleted = 0;
    for (const r of m.rows) {
      if (r.orig === null) { if (!r.del) added++; continue; }
      if (r.del) { deleted++; continue; }
      for (const c of m.cols) if (c.orig !== null && r.vals[c.id] !== r.was[c.id]) cells++;
    }
    const addedCols = m.cols.filter((c) => c.orig === null).length;
    const removedCols = m.origOrder.filter((f) => !m.cols.some((c) => c.orig === f)).length;
    const renamed = m.cols.filter((c) => c.orig !== null && c.name !== c.orig).length;
    const columns = m.cols.length !== m.origOrder.length || m.cols.some((c, i) => c.orig !== m.origOrder[i] || c.name !== c.orig);
    const moved = columns && !addedCols && !removedCols && !renamed;
    return { cells, added, deleted, addedCols, removedCols, renamed, moved, columns, dirty: columns || cells > 0 || added > 0 || deleted > 0 };
  }
  function changeWords(c) {
    const w = [];
    if (c.cells) w.push(plural(c.cells, "cell") + " changed");
    if (c.added) w.push(plural(c.added, "row") + " added");
    if (c.deleted) w.push(plural(c.deleted, "row") + " to delete");
    if (c.addedCols) w.push(plural(c.addedCols, "column") + " added");
    if (c.removedCols) w.push(plural(c.removedCols, "column") + " to delete");
    if (c.renamed) w.push(plural(c.renamed, "column") + " renamed");
    if (c.moved) w.push("columns moved");
    return w.join(", ");
  }
  // The table as the editor holds it now, in the stored order.
  function modelTable(m) {
    const live = m.rows.filter((r) => !r.del).sort((a, b) => (a.orig === null) - (b.orig === null) || (a.orig - b.orig) || (a.id - b.id));
    return { names: m.cols.map((c) => c.name), rows: live.map((r) => m.cols.map((c) => r.vals[c.id] == null ? "" : r.vals[c.id])) };
  }
  function downloadText(name, text) {
    const a = el("a", { href: URL.createObjectURL(new Blob([text], { type: "text/csv" })), download: name });
    document.body.append(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }

  async function editorPage(name, note, g, offset) {
    const [r, lr] = await Promise.all([api(`/api/lookups/${enc(name)}?offset=${offset || 0}&limit=${SERVER_PAGE}`), api("/api/lookups")]);
    if (stale(g)) return;
    if (!r.ok) {
      box.replaceChildren(pageWrap(K.pageHeader({ title: name, icon: "table", actions: [K.button("All lookups", { icon: "list", kind: "ghost", href: HOME })] }),
        K.callout({ state: "error", title: r.status === 404 ? `There is no lookup called ${name}.` : "The lookup could not be read.", text: r.body.error, action: { label: "All lookups", href: HOME } })));
      return;
    }
    if (lr.ok) limits = Object.assign(limits, lr.body.limits || {});
    const meta = r.body.lookup;
    const listed = lr.ok ? (lr.body.lookups || []).find((x) => x.name === name) : null;
    const uses = (listed && listed.used_by) || [];
    const full = meta.rows <= FULL_ROWS && meta.bytes <= FULL_BYTES;
    let m = drafts.get(name);
    let restored = false;
    if (m && (m.full !== full || (!full && m.offset !== (offset || 0)))) m = null;
    if (m) { restored = true; if (m.hash !== meta.hash) m.conflict = true; }
    else if (full && meta.rows > (r.body.rows || []).length) {
      // The whole table, as stored: the hash was read first, so rows newer
      // than it are refused on save rather than overwritten.
      const res = await fetch(`/api/lookups/${enc(name)}?download=1`, { headers: { "X-Logline-Client": "web" } });
      if (stale(g)) return;
      if (!res.ok) return failed(box, `The lookup could not be read (${res.status}).`);
      const rec = parseDelimited(await res.text(), ",");
      if (stale(g)) return;
      m = newModel(meta, meta.fields, rec.slice(1).map((x) => meta.fields.map((_, i) => x[i] == null ? "" : x[i])), true, 0);
    } else m = newModel(meta, meta.fields, r.body.rows || [], full, offset || 0);
    editorView(m, meta, uses, note, restored);
  }

  function editorView(m, meta, uses, note, restored) {
    const w = writable();
    const k = KINDS[m.kind];
    const kv = m.kind === "kv";
    const isKey = (c) => kv && c.orig === "_key";
    const msg = el("div", { class: "lk-msg" });
    const say = (text, state, extra) => { msg.replaceChildren(K.callout(Object.assign({ state: state || "error", title: text }, extra || {}))); msg.scrollIntoView({ block: "nearest", behavior: "smooth" }); };
    const reload = (n) => { go(openHash(m.name), n); };
    const keepDraft = () => { if (changes(m).dirty) drafts.set(m.name, m); else drafts.delete(m.name); };

    // ---- the header and the facts
    const acts = [K.button("All lookups", { icon: "list", kind: "ghost", href: HOME }),
      K.button("CSV", { icon: "download", kind: "ghost", href: `/api/lookups/${enc(m.name)}?download=1`, label: "Download as CSV", title: "Download the saved table as CSV" }),
      K.button("JSON", { icon: "download", kind: "ghost", href: `/api/lookups/${enc(m.name)}?download=1&format=json`, label: "Download as JSON", title: "Download the saved table as JSON" })];
    if (w) acts.push(K.button("Replace from a file", { icon: "upload", kind: "ghost", onClick: () => {
      if (changes(m).dirty && !confirm("Replacing from a file drops your unsaved edits here. Go on?")) return;
      drafts.delete(m.name);
      go(`${HOME}/new?replace=${enc(m.name)}`);
    } }), K.button("Delete", { icon: "trash", kind: "ghost danger", onClick: () => removeLookup(Object.assign({}, meta, { used_by: uses }), () => go(HOME, `Deleted ${m.name}.`), say) }));

    const pre = [];
    if (restored && changes(m).dirty && !m.conflict) pre.push({ state: "info", title: "Your unsaved edits are still here.", text: "Save them, or Discard to go back to the saved table." });
    if (kv) pre.push({ state: "info", title: "A KV store lookup.", text: el("span", null, "Each row has a key in ", el("code", { text: "_key" }), "; new rows get one when saved. Searches change rows with ", el("code", { text: `| outputlookup append=true ${m.name}` }), " and ", el("code", { text: "key_field=_key" }), ", other tools with ", el("code", { text: `POST /api/lookups/${m.name}/rows` }), " and ", el("code", { text: `PUT|PATCH|DELETE /api/lookups/${m.name}/rows/<key>` }), ".") });
    if (m.kind === "url") pre.push({ state: "warn", title: "Fetched from an address.", text: "Edits made here last until the next fetch replaces the rows." });
    if (meta.written_from) pre.push({ state: "info", title: `Written from ${meta.written_from.join(", ")}`, text: "by outputlookup. Every account that can search reads lookups, so these rows are visible to all of them." });
    if (!m.full) pre.push({ state: "info", title: `A large table: ${plural(meta.rows, "row")}, ${fmtBytes(meta.bytes)}.`, text: `It opens ${fmtNum(SERVER_PAGE)} rows at a time: filter and sort work within the page, and you save before moving to another. To change its columns, download it, edit it and replace it from the file.` });

    const conflictBox = el("div", { class: "lk-msg" });
    const drawConflict = () => conflictBox.replaceChildren(...(m.conflict ? [K.callout({ state: "error", title: "Someone changed this lookup since you opened it.",
      text: "Your edits were not saved and are kept here. Download your version to keep it, then load the new one and make the edits again.",
      action: el("div", { class: "kit-actions lk-inline-actions" },
        K.button("Download my version", { icon: "download", size: "sm", onClick: () => { const t = modelTable(m); downloadText(`${m.name}-my-edits.csv`, toCSV(t.names, t.rows)); } }),
        K.button("Load the new version", { icon: "refresh", size: "sm", kind: "primary", onClick: () => { drafts.delete(m.name); reload("Loaded the newest version. Your edits were dropped."); } })) })] : []));
    drawConflict();

    const used = uses.length;
    const facts = K.statusRow([
      K.statusCard({ state: "ok", stateText: k.word, icon: k.icon, title: "Rows", value: fmtNum(meta.rows),
        extra: K.meter({ used: meta.bytes, total: limits.bytes, format: fmtBytes, label: "Size", text: `${fmtBytes(meta.bytes)} of the ${fmtBytes(limits.bytes)} a lookup may hold` }) }),
      K.statusCard({ state: "info", stateText: "Columns", icon: "list", title: "Columns", value: fmtNum(meta.fields.length), detail: meta.fields.join(", ") }),
      K.statusCard({ state: "ok", stateText: "Saved", icon: "clock", title: "Changed", value: ago(meta.updated_at), detail: `${fmtDate ? fmtDate(meta.updated_at) : meta.updated_at}${meta.updated_by ? " by " + meta.updated_by : ""}.` }),
      K.statusCard({ state: used ? "ok" : "off", stateText: used ? "In use" : "Not found", icon: "search", title: "Used by", value: used ? plural(used, "place") : "None found",
        detail: used ? el("span", { class: "lk-used" }, ...usedLinks(uses, 3)) : el("span", null, "No saved search or sourcetype names it. ", K.tip(TIP.used, "Where use is found")) }),
    ]);

    // ---- the rows
    const rowsSec = K.section({ id: "lk-rows", title: "Rows", icon: "table",
      status: { state: "ok", text: plural(meta.rows, "row") },
      intro: w ? "Click a cell to change it, or move with the arrow keys and press Enter. Nothing is stored until you save; Undo steps back one change at a time." : "Filter, sort and page through the rows. Changing them needs the lookups.write permission." });
    const q = K.input({ type: "search", placeholder: m.full ? "Filter every row" : "Filter this page", "aria-label": "Filter the rows", value: m.view.q || null });
    const size = K.select({ attrs: { "aria-label": "Rows a page" }, value: String(m.view.size), options: [["25", "25 a page"], ["50", "50 a page"], ["100", "100 a page"], ["250", "250 a page"]] });
    const thead = el("thead"), tbody = el("tbody");
    const tableEl = el("table", { class: "lk-table is-grid" + (w ? " is-editable" : "") }, el("caption", { class: "kit-sr", text: `The rows of ${m.name}` }), thead, tbody);
    const pager = el("div", { class: "lk-pager" });
    const shown = el("p", { class: "kit-hint lk-shown", role: "status" });
    const colPanel = el("div", { class: "lk-colpanel", hidden: "" });
    const addRowBtn = w ? K.button("Add a row", { icon: "plus", size: "sm", onClick: () => addRow() }) : null;
    const colBtn = w ? K.button("Columns", { icon: "sliders", size: "sm", kind: "ghost", title: m.full ? "Add, rename, move and delete columns" : "Columns change on a small table only", onClick: () => toggleCols() }) : null;
    if (colBtn) colBtn.setAttribute("aria-expanded", "false");
    rowsSec.body.append(el("div", { class: "lk-toolbar" }, el("span", { class: "lk-search" }, K.icon("search"), q), size, el("span", { class: "kit-spacer" }), colBtn, addRowBtn),
      colPanel, el("div", { class: "lk-tablewrap lk-gridwrap" }, tableEl), el("div", { class: "lk-foot" }, shown, pager));

    // The unsaved-changes bar.
    const barText = el("span", { class: "lk-bar-text", role: "status", "aria-live": "polite" });
    const undoBtn = K.button("Undo", { icon: "restore", size: "sm", kind: "ghost", title: "Undo the last change (Ctrl+Z)", onClick: () => undo() });
    const discardBtn = K.button("Discard", { icon: "x", size: "sm", kind: "ghost", onClick: () => discard() });
    const saveBtn = K.button("Save changes", { icon: "check", size: "sm", kind: "primary", onClick: () => save() });
    const bar = el("div", { class: "lk-bar", role: "region", "aria-label": "Unsaved changes", hidden: "" },
      el("span", { class: "lk-bar-icon" }, K.icon("edit")), el("div", { class: "lk-bar-words" }, el("strong", { text: "Unsaved changes" }), barText),
      el("div", { class: "lk-bar-actions" }, undoBtn, discardBtn, saveBtn));

    const viewIdx = () => {
      const t = m.view.q.trim().toLowerCase();
      let idx = [];
      m.rows.forEach((r, i) => { if (r.orig !== null && (!t || m.cols.some((c) => String(r.vals[c.id]).toLowerCase().includes(t)))) idx.push(i); });
      if (m.view.sort) {
        const c = m.view.sort, d = m.view.dir;
        idx.sort((a, b) => coll.compare(m.rows[a].vals[c] || "", m.rows[b].vals[c] || "") * d || a - b);
      }
      // New rows stay at the end, whatever the filter, so they are found.
      m.rows.forEach((r, i) => { if (r.orig === null) idx.push(i); });
      return idx;
    };

    function drawHead() {
      const tr = el("tr", null, el("th", { class: "lk-rownum", scope: "col" }, el("span", { text: "#" })));
      for (const c of m.cols) {
        const sorted = m.view.sort === c.id;
        const btn = el("button", { type: "button", class: "lk-sort", title: "Sort by " + c.name }, el("span", { text: c.name }),
          isKey(c) ? el("em", { class: "lk-keytag", title: "Each row's key", text: "key" }) : null,
          K.icon(sorted && m.view.dir < 0 ? "arrow-down" : "arrow-up", "sm lk-sort-ic" + (sorted ? " is-on" : "")));
        btn.addEventListener("click", () => {
          if (!sorted) { m.view.sort = c.id; m.view.dir = 1; } else if (m.view.dir > 0) m.view.dir = -1; else m.view.sort = null;
          m.view.page = 0; drawHead(); drawBody();
        });
        tr.append(el("th", { scope: "col", "aria-sort": sorted ? (m.view.dir > 0 ? "ascending" : "descending") : "none", class: (c.orig === null ? "is-new " : "") + (c.orig !== null && c.name !== c.orig ? "is-changed" : "") },
          btn));
      }
      if (w) tr.append(el("th", { class: "lk-rowact", scope: "col" }, el("span", { class: "kit-sr", text: "Delete" })));
      thead.replaceChildren(tr);
    }

    function cellNode(r, ri, c) {
      const v = r.vals[c.id] == null ? "" : r.vals[c.id];
      const changed = r.orig !== null && c.orig !== null && v !== r.was[c.id];
      const cls = "lk-td" + (changed ? " is-changed" : "") + (v === "" ? " is-empty" : "");
      if (!w || r.del || isKey(c)) {
        const shownV = isKey(c) && v === "" ? "new key on save" : v;
        return el("td", { class: cls + (isKey(c) ? " is-key" : "") }, el("span", { class: "lk-cell-text", text: shownV }));
      }
      const b = el("button", { type: "button", class: "lk-cell", "data-r": String(ri), "data-c": c.id, "aria-label": `${c.name}, row ${r.orig !== null ? r.orig + 1 : "new"}: ${v || "empty"}`, title: changed ? `Was: ${r.was[c.id] || "(empty)"}` : null },
        el("span", { text: v }));
      return el("td", { class: cls }, b);
    }

    function drawBody(focus) {
      const idx = viewIdx();
      const pages = Math.max(1, Math.ceil(idx.length / m.view.size));
      if (m.view.page >= pages) m.view.page = pages - 1;
      const from = m.view.page * m.view.size;
      const slice = idx.slice(from, from + m.view.size);
      tbody.replaceChildren(...slice.map((ri) => {
        const r = m.rows[ri];
        const tr = el("tr", { class: (r.del ? "is-deleted " : "") + (r.orig === null ? "is-new" : "") },
          el("td", { class: "lk-rownum", text: r.orig === null ? "new" : fmtNum(r.orig + 1) }), ...m.cols.map((c) => cellNode(r, ri, c)));
        if (w) {
          const del = el("button", { type: "button", class: "lk-rowdel", "aria-pressed": String(r.del), "aria-label": r.del ? `Keep row ${r.orig !== null ? r.orig + 1 : "new"}` : `Delete row ${r.orig !== null ? r.orig + 1 : "new"}`, title: r.del ? "Keep this row" : "Delete this row" },
            K.icon(r.del ? "restore" : "trash", "sm"));
          del.addEventListener("click", () => toggleDelete(ri));
          tr.append(el("td", { class: "lk-rowact" }, del));
        }
        return tr;
      }));
      if (!slice.length) tbody.append(el("tr", null, el("td", { colspan: String(m.cols.length + 2), class: "lk-none" },
        m.rows.length ? `No row holds "${m.view.q}".` : w ? "No rows yet. Add a row to start." : "No rows yet.")));
      // Where the view is.
      const totalShown = idx.length;
      const all = m.full ? m.rows.filter((r) => r.orig !== null).length : m.total;
      if (!totalShown) shown.textContent = "";
      else if (m.full) shown.textContent = `Rows ${fmtNum(from + 1)} to ${fmtNum(from + slice.length)} of ${fmtNum(totalShown)}` + (m.view.q ? ` matching (from ${fmtNum(all)})` : "") + ".";
      else if (m.view.q) shown.textContent = `${plural(totalShown, "row")} matching among rows ${fmtNum(m.offset + 1)} to ${fmtNum(m.offset + m.rows.length)} of ${fmtNum(m.total)}.`;
      else shown.textContent = `Rows ${fmtNum(m.offset + from + 1)} to ${fmtNum(m.offset + from + slice.length)} of ${fmtNum(m.total)}.`;
      drawPager(pages);
      if (focus) {
        const n = tbody.querySelector(`.lk-cell[data-r="${focus.r}"][data-c="${focus.c}"]`);
        if (n) n.focus();
      }
    }

    function drawPager(pages) {
      const btn = (label, icon, page, disabled) => { const b = K.button(label, { icon, size: "sm", kind: "ghost", disabled }); b.addEventListener("click", () => { m.view.page = page; drawBody(); }); return b; };
      const parts = [];
      if (pages > 1) parts.push(btn("First", null, 0, m.view.page === 0), btn("Earlier", null, m.view.page - 1, m.view.page === 0),
        el("span", { class: "kit-hint", text: `Page ${fmtNum(m.view.page + 1)} of ${fmtNum(pages)}` }),
        btn("Later", null, m.view.page + 1, m.view.page >= pages - 1), btn("Last", null, pages - 1, m.view.page >= pages - 1));
      if (!m.full) {
        // Server pages of a large table: moving needs a clean editor.
        const dirty = changes(m).dirty;
        const sp = (label, off, disabled) => { const b = K.button(label, { size: "sm", disabled: disabled || dirty, title: dirty ? "Save or discard your changes first" : null }); b.addEventListener("click", () => { gen++; editorPage(m.name, null, gen, off); }); return b; };
        if (pages > 1) parts.push(el("span", { class: "lk-pager-sep" }));
        parts.push(sp(`Earlier ${fmtNum(SERVER_PAGE)}`, Math.max(0, m.offset - SERVER_PAGE), m.offset === 0),
          sp(`Next ${fmtNum(SERVER_PAGE)}`, m.offset + SERVER_PAGE, m.offset + SERVER_PAGE >= m.total));
      }
      pager.replaceChildren(...parts);
    }

    function drawBar() {
      const c = changes(m);
      bar.hidden = !c.dirty && !m.undo.length;
      bar.classList.toggle("is-clean", !c.dirty);
      barText.textContent = c.dirty ? changeWords(c) + "." : "Back to the saved table.";
      undoBtn.disabled = !m.undo.length;
      discardBtn.disabled = !c.dirty;
      saveBtn.disabled = !c.dirty || m.conflict;
      keepDraft();
      if (!m.full) drawPager(Math.max(1, Math.ceil(viewIdx().length / m.view.size)));
    }
    const changed = (focus) => { drawHead(); drawBody(focus); drawBar(); if (!colPanel.hidden) drawCols(); };

    // ---- changes, each with its way back
    function push(undoFn) { m.undo.push(undoFn); if (m.undo.length > 500) m.undo.shift(); }
    function setCell(ri, cid, v) {
      const r = m.rows[ri], old = r.vals[cid];
      if (old === v) return false;
      r.vals[cid] = v;
      push(() => { r.vals[cid] = old; return { r: ri, c: cid }; });
      return true;
    }
    function toggleDelete(ri) {
      const r = m.rows[ri];
      r.del = !r.del;
      push(() => { r.del = !r.del; return null; });
      changed();
    }
    function addRow() {
      const vals = {};
      m.cols.forEach((c) => { vals[c.id] = ""; });
      const r = { id: m.nextRow++, orig: null, vals, was: null, del: false };
      m.rows.push(r);
      const ri = m.rows.length - 1;
      push(() => { m.rows.splice(m.rows.indexOf(r), 1); return null; });
      m.view.page = Math.max(0, Math.ceil(viewIdx().length / m.view.size) - 1);
      const first = m.cols.find((c) => !isKey(c));
      changed(first ? { r: ri, c: first.id } : null);
    }
    function undo() {
      const fn = m.undo.pop();
      if (!fn) return;
      const at = fn();
      changed(at || null);
    }
    function discard() {
      if (!confirm(`Drop your unsaved changes to ${m.name}?`)) return;
      drafts.delete(m.name);
      reload("Your changes were dropped.");
    }

    // ---- editing a cell in place
    function startEdit(btn, initial) {
      const ri = Number(btn.dataset.r), cid = btn.dataset.c;
      const r = m.rows[ri], c = m.cols.find((x) => x.id === cid);
      const td = btn.parentNode;
      const inp = el("input", { class: "lk-cell-input", value: initial != null ? initial : r.vals[cid], "aria-label": `${c.name}, row ${r.orig !== null ? r.orig + 1 : "new"}`, spellcheck: "false" });
      td.replaceChildren(inp);
      td.classList.add("is-editing");
      inp.focus();
      if (initial == null) inp.select();
      else inp.setSelectionRange(inp.value.length, inp.value.length);
      let done = false;
      const finish = (keep, move) => {
        if (done) return;
        done = true;
        const did = keep ? setCell(ri, cid, inp.value) : false;
        const target = move ? neighbour(ri, cid, move) : { r: ri, c: cid };
        if (did) changed(target); else drawBody(target);
      };
      inp.addEventListener("keydown", (e) => {
        if (e.key === "Enter") { e.preventDefault(); finish(true, e.shiftKey ? "up" : "down"); }
        else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); finish(false); }
        else if (e.key === "Tab") { e.preventDefault(); finish(true, e.shiftKey ? "left" : "right"); }
      });
      inp.addEventListener("blur", () => finish(true));
    }
    // neighbour is the cell beside one in the view, or the same one.
    function neighbour(ri, cid, dir) {
      const idx = viewIdx(), from = m.view.page * m.view.size;
      const slice = idx.slice(from, from + m.view.size);
      const edCols = m.cols.filter((c) => !isKey(c)).map((c) => c.id);
      let p = slice.indexOf(ri), ci = edCols.indexOf(cid);
      if (dir === "down") p = Math.min(slice.length - 1, p + 1);
      if (dir === "up") p = Math.max(0, p - 1);
      if (dir === "right") { if (ci < edCols.length - 1) ci++; else if (p < slice.length - 1) { ci = 0; p++; } }
      if (dir === "left") { if (ci > 0) ci--; else if (p > 0) { ci = edCols.length - 1; p--; } }
      return { r: slice[p], c: edCols[ci] };
    }
    tbody.addEventListener("click", (e) => { const b = e.target.closest(".lk-cell"); if (b && !m.rows[Number(b.dataset.r)].del) startEdit(b); });
    tbody.addEventListener("keydown", (e) => {
      const b = e.target.closest(".lk-cell");
      if (!b) return;
      const at = { r: Number(b.dataset.r), c: b.dataset.c };
      const dirs = { ArrowDown: "down", ArrowUp: "up", ArrowLeft: "left", ArrowRight: "right" };
      if (dirs[e.key]) {
        e.preventDefault();
        const t = neighbour(at.r, at.c, dirs[e.key]);
        const n = tbody.querySelector(`.lk-cell[data-r="${t.r}"][data-c="${t.c}"]`);
        if (n) n.focus();
      } else if (e.key === "F2" || e.key === "Enter") { e.preventDefault(); startEdit(b); }
      else if (e.key === "Delete" || e.key === "Backspace") { e.preventDefault(); if (setCell(at.r, at.c, "")) changed(at); }
      else if (e.key.length === 1 && !e.ctrlKey && !e.metaKey && !e.altKey) { e.preventDefault(); startEdit(b, e.key); }
    });

    // ---- the columns panel
    function toggleCols() {
      colPanel.hidden = !colPanel.hidden;
      colBtn.setAttribute("aria-expanded", String(!colPanel.hidden));
      if (!colPanel.hidden) drawCols();
    }
    function drawCols() {
      if (!m.full) {
        colPanel.replaceChildren(K.callout({ state: "info", title: "Columns change on a smaller table only.", text: `This one has ${plural(m.total, "row")}: download it, change the columns, and replace it from the file.` }));
        return;
      }
      const err = el("p", { class: "kit-err", hidden: "" }, K.icon("error", "sm"), el("span"));
      const fail = (t) => { err.hidden = !t; err.lastChild.textContent = t || ""; };
      const nameOK = (n, self) => (!FIELD_RE.test(n) ? `${n || "An empty name"} is not a column name: no spaces, quotes, commas, pipes, = or brackets.` : m.cols.some((c) => c !== self && c.name === n) ? `There is a column called ${n} already.` : "");
      const list = el("ol", { class: "lk-collist" }, ...m.cols.map((c, i) => {
        const locked = isKey(c);
        const inp = el("input", { class: "kit-input", value: c.name, "aria-label": `Name of column ${i + 1}`, disabled: locked ? "" : null, spellcheck: "false" });
        inp.addEventListener("change", () => {
          const n = inp.value.trim();
          const why = nameOK(n, c);
          if (why) { fail(why); inp.value = c.name; return; }
          fail("");
          const old = c.name;
          if (old === n) return;
          c.name = n;
          push(() => { c.name = old; return null; });
          changed();
        });
        const move = (d) => {
          const j = i + d;
          if (j < 0 || j >= m.cols.length || (kv && j === 0)) return;
          [m.cols[i], m.cols[j]] = [m.cols[j], m.cols[i]];
          push(() => { const a = m.cols.indexOf(c), b = a - d; [m.cols[a], m.cols[b]] = [m.cols[b], m.cols[a]]; return null; });
          changed();
        };
        const rm = () => {
          if (m.cols.length === 1) { fail("A lookup keeps at least one column."); return; }
          const at = m.cols.indexOf(c);
          m.cols.splice(at, 1);
          if (m.view.sort === c.id) m.view.sort = null;
          push(() => { m.cols.splice(at, 0, c); return null; });
          changed();
        };
        const ib = (icon, label, fn, off) => { const b = el("button", { type: "button", class: "lk-iconbtn", "aria-label": label, title: label, disabled: off ? "" : null }, K.icon(icon, "sm")); b.addEventListener("click", fn); return b; };
        return el("li", { class: c.orig === null ? "is-new" : c.name !== c.orig ? "is-changed" : null },
          el("span", { class: "lk-colnum", text: String(i + 1) }), inp,
          c.orig === null ? K.chip("info", "New") : c.name !== c.orig ? el("span", { class: "kit-hint", text: `was ${c.orig}` }) : null,
          el("span", { class: "kit-spacer" }),
          ib("arrow-up", `Move ${c.name} up, to the left in the table`, () => move(-1), locked || i === 0 || (kv && i === 1)),
          ib("arrow-down", `Move ${c.name} down, to the right in the table`, () => move(1), locked || i === m.cols.length - 1),
          ib("trash", `Delete the column ${c.name}`, rm, locked));
      }));
      const add = K.input({ placeholder: "new column name", "aria-label": "New column name" });
      const addCol = () => {
        const n = add.value.trim();
        const why = nameOK(n, null) || (m.cols.length >= limits.fields ? `A lookup may have ${limits.fields} columns.` : "");
        if (why) { fail(why); return; }
        fail("");
        const c = { id: "c" + m.nextCol++, name: n, orig: null };
        m.cols.push(c);
        m.rows.forEach((r) => { r.vals[c.id] = ""; });
        push(() => { m.cols.splice(m.cols.indexOf(c), 1); return null; });
        add.value = "";
        changed();
        colPanel.querySelector(".lk-coladd .kit-input").focus();
      };
      add.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); addCol(); } });
      colPanel.replaceChildren(
        el("div", { class: "lk-colpanel-head" }, el("strong", { text: "Columns" }), el("span", { class: "kit-hint", text: "Rename, move or delete a column, or add one. Column changes save the whole table at once." })),
        list, el("div", { class: "lk-coladd" }, add, K.button("Add column", { icon: "plus", size: "sm", onClick: addCol })), err);
    }

    // ---- saving
    async function save() {
      const c = changes(m);
      if (!c.dirty) return;
      saveBtn.disabled = true;
      barText.textContent = "Saving...";
      let res;
      if (c.columns) {
        const t = modelTable(m);
        const csv = toCSV(t.names, t.rows);
        if (csv.length > limits.bytes) { say(`The table would be ${fmtBytes(csv.length)}; a lookup may be ${fmtBytes(limits.bytes)}.`); drawBar(); return; }
        res = await api("/api/lookups/" + enc(m.name), { method: "PUT", body: { csv, hash: m.hash } });
      } else {
        const edit = { hash: m.hash, set: [], delete: [], add: [] };
        for (const r of m.rows) {
          if (r.orig === null) {
            if (r.del) continue;
            const row = {};
            for (const col of m.cols) row[col.name] = r.vals[col.id] || "";
            edit.add.push(row);
          } else if (r.del) edit.delete.push(r.orig);
          else for (const col of m.cols) if (r.vals[col.id] !== r.was[col.id]) edit.set.push({ row: r.orig, field: col.name, value: r.vals[col.id] });
        }
        res = await api("/api/lookups/" + enc(m.name), { method: "PATCH", body: edit });
      }
      if (res.status === 409) { m.conflict = true; drawConflict(); drawBar(); conflictBox.scrollIntoView({ block: "nearest", behavior: "smooth" }); return; }
      if (!res.ok) { say("Not saved: " + res.body.error); drawBar(); return; }
      drafts.delete(m.name);
      reload(`Saved ${m.name}: ${changeWords(c)}. It has ${plural(res.body.lookup.rows, "row")} now.`);
    }

    // Ctrl+Z steps back, outside a box being typed in.
    const page = pageWrap(
      K.pageHeader({ title: m.name, icon: k.icon, docs: "LOOKUPS.md", lead: meta.description || k.text, actions: acts }),
      noteCallout(note), msg, conflictBox,
      pre.length ? el("div", { class: "kit-callouts" }, ...pre.map((x) => K.callout(x))) : null,
      facts, rowsSec, bar,
      trySection(m, meta, uses),
      definitionSection(meta, w, say, reload),
      m.kind === "url" && meta.source ? sourceSection(meta, w, reload) : null);
    page.addEventListener("keydown", (e) => {
      if ((e.ctrlKey || e.metaKey) && !e.shiftKey && e.key.toLowerCase() === "z" && !e.target.closest("input, textarea, select") && m.undo.length) { e.preventDefault(); undo(); }
    });
    box.replaceChildren(page);
    q.addEventListener("input", () => { m.view.q = q.value; m.view.page = 0; drawBody(); });
    size.addEventListener("change", () => { m.view.size = Number(size.value); m.view.page = 0; drawBody(); });
    changed();
  }

  // ---- Try it: a value in, the row out, and the search that does it
  function trySection(m, meta, uses) {
    const keys = meta.fields.filter((f) => f !== "_key");
    const firstKey = keys[0] || meta.fields[0];
    const field = K.select({ options: meta.fields, value: firstKey });
    const value = K.input({ placeholder: "a value, such as web-01" });
    const result = el("div", { class: "lk-try-result", "aria-live": "polite" });
    const cmds = el("div", { class: "lk-try-cmds" });
    const go1 = K.button("Look it up", { icon: "search", kind: "primary" });
    const outputs = (f) => meta.fields.filter((x) => x !== f && x !== "_key");
    const lineFor = (f) => `| lookup ${meta.name} ${f}${outputs(f).length ? " OUTPUT " + outputs(f).join(", ") : ""}`;
    const drawCmds = () => {
      const f = field.value, v = value.value.trim();
      const demo = `| makeresults | eval ${f}=${evalQuote(v || "web-01")} ${lineFor(f)}`;
      cmds.replaceChildren(
        el("h5", { class: "kit-sub" }, K.icon("terminal", "sm"), el("span", { text: "Use it in a search" })),
        el("p", { class: "kit-hint", text: `Add this to a search whose events have a ${f} field. When the field has another name in the events, write ${f} AS that name.` }),
        K.commandBox(`index=main ${lineFor(f)}`, { label: "A search that uses the lookup" }),
        el("p", { class: "kit-hint", text: "The same lookup with the value above, as a search you can run:" }),
        K.commandBox(demo, { label: "A search that tries the value" }),
        el("div", { class: "kit-actions" }, K.button("Run it on the search page", { icon: "play", size: "sm", href: searchHash(demo) }),
          K.button("See every row", { icon: "table", size: "sm", kind: "ghost", href: searchHash(`| inputlookup ${meta.name}`) })));
    };
    field.addEventListener("change", () => { drawCmds(); result.replaceChildren(); });
    value.addEventListener("input", drawCmds);
    const run = async () => {
      const f = field.value, v = value.value;
      if (!v.trim()) { value.focus(); return; }
      go1.disabled = true;
      const r = await api(`/api/lookups/${enc(meta.name)}/try?field=${enc(f)}&value=${enc(v)}`);
      go1.disabled = false;
      if (!r.ok) { result.replaceChildren(K.callout({ state: "error", title: "The try failed:", text: r.body.error })); return; }
      const rows = r.body.rows || [];
      if (!rows.length) {
        result.replaceChildren(K.callout({ state: "off", title: `No row has ${f} = ${v}.`,
          text: meta.definition ? `The lookup matches by its rules: ${definitionText(meta.definition)}` : "Keys match exactly and in the same case. A search gets no values from the lookup for this event." }));
        return;
      }
      result.replaceChildren(el("p", { class: "lk-try-head" }, K.chip("ok", rows.length === 1 ? "1 row matches" : `${fmtNum(rows.length)} rows match`),
        el("span", { class: "kit-hint", text: rows.length > 1 ? " A search gets every match's value in each column." : " A search adds these columns to the event:" })),
      ...rows.map((row) => el("div", { class: "lk-try-row" }, K.kvGrid(r.body.fields.map((name, i) => [name, el("span", { class: name === f ? "lk-try-key" : null, text: row[i] === "" ? "(empty)" : row[i] })])))));
    };
    go1.addEventListener("click", run);
    value.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); run(); } });
    drawCmds();
    const hint = drafts.has(meta.name) ? "It reads the saved table: save your changes to try them." : "It reads the saved table, with its matching rules, as a search would. Nothing is written.";
    return K.section({ id: "lk-try", title: "Try it", icon: "play", intro: "Type a value to see the row a search would get, and copy the search that does it.",
      children: [el("div", { class: "lk-try-form" }, K.field({ label: "Match on", tip: TIP.keyField, control: field }), K.field({ label: "Value", control: value }), el("div", { class: "lk-try-go" }, go1)),
        el("p", { class: "kit-hint lk-try-hint", text: hint }), result, cmds,
        uses.length ? el("div", { class: "lk-try-used" }, el("h5", { class: "kit-sub" }, K.icon("search", "sm"), el("span", { text: "Where it is used now" })), el("div", { class: "lk-used is-list" }, ...usedLinks(uses))) : null] });
  }

  // ---- how `lookup` matches the table (docs/LOOKUPS.md, "Definitions")
  function definitionText(d) {
    if (!d) return "exact keys, in the same case, the first matching row.";
    const parts = [d.case_insensitive ? "keys in any case" : "keys in the same case"];
    for (const [f, t] of Object.entries(d.match_type || {})) parts.push(`${f} ${t === "CIDR" ? "by network (CIDR)" : "by wildcard"}`);
    parts.push(d.max_matches > 1 ? `up to ${d.max_matches} matching rows` : "the first matching row");
    if (d.min_matches) parts.push(`"${d.default_match || ""}" when fewer than ${d.min_matches} match`);
    if (d.time_field) parts.push(`time-based on ${d.time_field}${d.time_format ? " (" + d.time_format + ")" : ""}` +
      (d.min_offset_secs || d.max_offset_secs ? `, ${d.min_offset_secs || 0} to ${d.max_offset_secs ? d.max_offset_secs + " s" : "any time"} before the event` : ""));
    return parts.join("; ") + ".";
  }

  function definitionSection(meta, w, say, reload) {
    const d = meta.definition;
    const sec = K.section({ id: "lk-def", title: "How it matches", icon: "sliders", collapsible: true, open: false,
      status: d ? { state: "info", text: "Custom rules" } : { state: "off", text: "Exact" },
      intro: "Matching: " + definitionText(d) });
    if (!w) return sec;
    const num = (v, min, max, unit) => K.numberUnit({ value: v || null, min, max, unit });
    const ci = K.toggle({ label: "Keys match in any case", desc: "web-01 matches WEB-01.", checked: !!(d && d.case_insensitive) });
    const types = {};
    const typeFields = meta.fields.map((f) => {
      types[f] = K.select({ value: (d && d.match_type && d.match_type[f]) || "", options: [["", "Exact"], ["WILDCARD", "Wildcard (*)"], ["CIDR", "Network (CIDR)"]] });
      return K.field({ label: f, control: types[f] });
    });
    const maxM = num(d && d.max_matches, 1, 1000, "rows"), minM = num(d && d.min_matches, 0, 1000, "rows");
    const def = K.input({ placeholder: "unknown", value: (d && d.default_match) || null });
    const tf = K.select({ value: (d && d.time_field) || "", options: [["", "None: not time-based"], ...meta.fields.map((f) => [f, f])] });
    const tfmt = K.input({ placeholder: "%Y-%m-%d %H:%M:%S, or empty for epoch seconds", value: (d && d.time_format) || null });
    const minO = num(d && d.min_offset_secs, 0, 1e9, "s"), maxO = num(d && d.max_offset_secs, 0, 1e9, "s");
    const timed = el("details", { class: "lk-more", open: d && d.time_field ? "" : null }, el("summary", null, K.icon("clock", "sm"), el("span", { text: "Time-based matching" })),
      el("div", { class: "kit-grid" }, K.field({ label: "Time column", tip: TIP.timeField, control: tf }), K.field({ label: "Time format", tip: TIP.timeFormat, control: tfmt }),
        K.field({ label: "At least this long before", tip: TIP.offsets, control: minO }), K.field({ label: "At most this long before", tip: TIP.offsets, control: maxO })));
    const put = async (definition) => {
      const r = await api("/api/lookups/" + enc(meta.name), { method: "PUT", body: { definition } });
      if (!r.ok) { say("The matching rules were not saved: " + r.body.error); return; }
      reload(definition ? `Saved how ${meta.name} matches.` : `${meta.name} matches exact keys again.`);
    };
    const save = K.button("Save the rules", { icon: "check", kind: "primary", onClick: () => {
      const match_type = {};
      for (const [f, s] of Object.entries(types)) if (s.value) match_type[f] = s.value;
      const t = tf.value;
      put({ case_insensitive: ci.control.checked, match_type, max_matches: Number(maxM.control.value) || 0, min_matches: Number(minM.control.value) || 0,
        default_match: def.value, time_field: t, time_format: t ? tfmt.value : "", min_offset_secs: t ? Number(minO.control.value) || 0 : 0, max_offset_secs: t ? Number(maxO.control.value) || 0 : 0 });
    } });
    const plain = K.button("Back to exact matching", { icon: "restore", kind: "ghost", onClick: () => put(null) });
    sec.body.append(el("div", { class: "kit-form" },
      ci,
      el("h5", { class: "kit-sub" }, K.icon("filter", "sm"), el("span", { text: "How each column matches" }), K.tip(TIP.matchType, "About matching")),
      el("div", { class: "kit-grid" }, ...typeFields),
      el("h5", { class: "kit-sub" }, K.icon("layers", "sm"), el("span", { text: "How many rows" })),
      el("div", { class: "kit-grid" }, K.field({ label: "Most matching rows", tip: TIP.maxMatches, hint: "Empty for 1.", control: maxM }), K.field({ label: "Fewest matching rows", tip: TIP.minMatches, hint: "Empty for none.", control: minM }),
        K.field({ label: "Default value", hint: "Given when fewer rows match.", control: def })),
      timed,
      el("div", { class: "kit-actions" }, save, plain)));
    return sec;
  }

  // ---- where a URL lookup comes from (docs/LOOKUPS.md, "Lookups from a URL")
  function sourceSection(meta, w, reload) {
    const s = meta.source;
    const sec = K.section({ id: "lk-source", title: "Fetched from", icon: "globe",
      status: s.last_error ? { state: "error", text: "Last fetch failed" } : { state: "ok", text: "Working" },
      intro: "Each fetch replaces the rows; a fetch that fails keeps what the lookup had." });
    sec.body.append(K.kvGrid([["Address", el("code", { class: "kit-mono", text: s.url })], ["How often", everyText(s.every_s || 0)], ["Format", s.format ? s.format.toUpperCase() : "Told by the response"],
      s.header ? ["Header", `${s.header}${s.value_set ? " (its value is sealed)" : ""}`] : null,
      ["Last fetch", s.last_fetch ? ago(s.last_fetch) : "never"]]),
    s.last_error ? K.callout({ state: "error", title: `The last fetch, ${ago(s.last_fetch)}, failed:`, text: `${s.last_error}. It keeps what it had${s.last_ok ? " from " + ago(s.last_ok) : ""}.` })
      : K.callout({ state: "ok", title: `Fetched ${ago(s.last_ok)}:`, text: `${plural(s.last_rows || 0, "row")}, ${fmtBytes(s.last_bytes || 0)}.` }));
    if (w) {
      const now = K.button("Fetch now", { icon: "refresh", kind: "primary" });
      now.addEventListener("click", async () => {
        now.disabled = true;
        const r = await api(`/api/lookups/${enc(meta.name)}/fetch`, { method: "POST" });
        if (r.ok) drafts.delete(meta.name);
        reload(r.ok ? `Fetched ${meta.name}: ${plural(r.body.lookup.rows, "row")}.` : { state: "error", title: "The fetch failed:", text: r.body.error });
      });
      sec.body.append(el("div", { class: "kit-actions" }, now, K.button("Change the address", { icon: "edit", kind: "ghost", href: `${HOME}/new?source=url&name=${enc(meta.name)}` })));
    }
    return sec;
  }

  window.LoglineLookups = { render };
})();
