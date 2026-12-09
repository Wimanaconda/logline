/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The Summaries page (docs/SUMMARIES.md): the summaries as a list with
   their state, what they cover, their lag, size, rows and use; a
   summary's page with its coverage drawn over time, its backfill's
   progress, its search and what reads it; making one from a search (or
   from a dashboard panel's "Speed this up", whose dialog is here too)
   with a live check and an estimate of the speedup; and the actions,
   each previewed where it drops something: backfill, pause, resume,
   rebuild, delete. Loaded after app.js, which hands over its helpers as
   window.Logline and routes #summaries here. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtTime, ago, fmtBytes, can, docLink } = L;
  const enc = encodeURIComponent;
  const root = () => document.getElementById("page-summaries");
  const isSet = (t) => t && !String(t).startsWith("0001-");
  const put = (node, ...kids) => node.replaceChildren(...kids.filter((k) => k != null && k !== false));
  const plural = (n, word, words) => `${fmtNum(n)} ${n === 1 ? word : (words || word + "s")}`;

  // ---- icons ----------------------------------------------------------------------
  const ICONS = {
    layers: ["M12 3l9 5-9 5-9-5z", "M3 13l9 5 9-5", "M3 17.5l9 5 9-5"],
    bolt: ["M13 2.5L4.5 13.5H11l-1 8 8.5-11H12z"],
    clock: [{ c: [12, 12, 9] }, "M12 7.5V12l3 2"],
    db: ["M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z", "M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6", "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
    pause: [{ r: [6.5, 5, 3.5, 14, 1] }, { r: [14, 5, 3.5, 14, 1] }],
    play: ["M8 5.5v13l10.5-6.5z"],
    refresh: ["M20 11a8 8 0 0 0-14.6-4.5L4 8", "M4 4v4h4", "M4 13a8 8 0 0 0 14.6 4.5L20 16", "M20 20v-4h-4"],
    trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 13h10l1-13", "M9 7V4h6v3"],
    plus: ["M12 5v14", "M5 12h14"],
    search: [{ c: [11, 11, 6.5] }, "M20 20l-4.2-4.2"],
    back: ["M15 6l-6 6 6 6"],
    chevron: ["M9 6l6 6-6 6"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    alert: ["M12 3.5L2.5 20h19z", "M12 10v4.5", "M12 17.4v.1"],
    info: [{ c: [12, 12, 9] }, "M12 11v5.5", "M12 7.6v.1"],
    history: ["M3.5 12a8.5 8.5 0 1 0 2.5-6", "M3.5 4v4h4", "M12 8v4.5l3 1.5"],
    users: [{ c: [9, 8, 3.5] }, "M2.5 20a6.5 6.5 0 0 1 13 0", "M16 4.5a3.5 3.5 0 0 1 0 7", "M18 14a6.5 6.5 0 0 1 3.5 6"],
    lock: [{ r: [5, 11, 14, 10, 2] }, "M8 11V8a4 4 0 0 1 8 0v3"],
    edit: ["M4 20h4L19 9l-4-4L4 16z", "M13.5 6.5l4 4"],
    external: ["M14 4h6v6", "M20 4l-9 9", "M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"],
    dashboard: [{ r: [3.5, 3.5, 7, 9, 1.5] }, { r: [13.5, 3.5, 7, 5, 1.5] }, { r: [13.5, 11.5, 7, 9, 1.5] }, { r: [3.5, 15.5, 7, 5, 1.5] }],
    saved: ["M6 3.5h12v17l-6-4-6 4z"],
    gauge: ["M4 15a8 8 0 1 1 16 0", "M12 15l4-5"],
    more: [{ c: [5, 12, 1.2] }, { c: [12, 12, 1.2] }, { c: [19, 12, 1.2] }],
    copy: [{ r: [9, 9, 11, 11, 2] }, "M5 15V6a2 2 0 0 1 2-2h8"],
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
  const btn = (label, ic, onclick, cls, title) => el("button", { type: "button", class: "sv-btn kit-btn" + (cls ? " " + cls : ""), onclick, title: title || null }, ic ? icon(ic) : null, label ? el("span", { text: label }) : null);

  // ---- words ----------------------------------------------------------------------
  const STATUS = {
    live: { label: "Live", cls: "st-live", hint: "A materialized view fills it as events arrive." },
    "rolling up": { label: "Rolling up", cls: "st-roll", hint: "Each bucket is filled once it closes." },
    backfilling: { label: "Backfilling", cls: "st-fill", hint: "Filling the past, newest day first." },
    finishing: { label: "Finishing", cls: "st-fill", hint: "The past is filled; the newest buckets fill once they close." },
    starting: { label: "Starting", cls: "st-start", hint: "Its materialized view begins with the next bucket." },
    paused: { label: "Paused", cls: "st-pause", hint: "Not filling; searches read what it holds." },
    stale: { label: "Needs a rebuild", cls: "st-stale", hint: "Its search compiles differently now (a field changed); searches read the events until it is rebuilt." },
    failed: { label: "Failed", cls: "st-fail", hint: "" },
  };
  const statusPill = (v) => {
    const s = STATUS[v.status] || { label: v.status, cls: "" };
    return el("span", { class: "sm-status " + s.cls, title: s.hint }, el("span", { class: "dot" }), s.label);
  };
  const fmtLag = (s) => {
    if (!s) return "none";
    if (s < 90) return `${Math.round(s)} s`;
    if (s < 5400) return `${Math.round(s / 60)} min`;
    if (s < 172800) return `${(s / 3600).toFixed(s < 36000 ? 1 : 0)} h`;
    return `${Math.round(s / 86400)} days`;
  };
  const dayCount = (ms) => ms / 86400000;
  const reachText = (v) => {
    if (!v.covered_from) return "nothing yet";
    const days = dayCount(Date.now() - Date.parse(v.covered_from));
    if (days < 0) return "starts " + fmtTime(v.covered_from).slice(11, 16);
    return days < 1 ? `${Math.max(1, Math.round(days * 24))} hours` : `${days < 10 ? days.toFixed(1) : Math.round(days)} days`;
  };
  const shortQuery = (q) => q.length > 140 ? q.slice(0, 137) + "..." : q;
  // The words of the tips on the New summary page.
  const TIP = {
    bucket: "Each row of the summary covers one bucket of time. Shorter buckets serve more timechart spans, and keep more rows.",
    backfill: "Fills the past now, newest day first, so the days next to now serve searches first. Searches use each day as soon as it is filled.",
    keep: "Buckets older than this are dropped. A search over older times reads the events for them.",
    late: "Events that arrive this late are still added to buckets a roll-up or a backfill already filled. Longer reads more on each step; a live view counts the rest as they arrive.",
    name: "Letters, digits, _ . and -, starting with a letter. A search names it with | from summary=<name>.",
    share: "Shared, the searches of everyone who may read all of its indexes read it too. Each reader is still checked against its indexes.",
    rollup: "A live view (a materialized view) fills as events are inserted. A roll-up fills each bucket once it has closed: needed when the search uses a lookup or the like, and it lags by a bucket.",
  };
  const statesText = (sm) => (sm.states || []).length;

  // ---- the coverage bar -------------------------------------------------------------
  // What a summary holds drawn over the time from how far it is asked to
  // reach (or what it covers) to now: whole buckets filled, the parts a
  // backfill waits on striped, what is still to fill outlined.
  function coverage(v, opts = {}) {
    const now = Date.now();
    const ranges = (v.covered || []).map((r) => ({ from: Date.parse(r.from), to: r.to && isSet(r.to) ? Date.parse(r.to) : now }));
    const b = v.backfill;
    let start = ranges.length ? Math.min(...ranges.map((r) => r.from)) : now - 86400000;
    if (isSet(v.backfill_from)) start = Math.min(start, Date.parse(v.backfill_from));
    if (b && b.state === "running") start = Math.min(start, Date.parse(b.from));
    const end = Math.max(now, ...ranges.map((r) => r.to));
    const span = Math.max(1, end - start);
    const pos = (t) => Math.max(0, Math.min(100, ((t - start) / span) * 100));
    const seg = (from, to, cls, title) => el("span", { class: "sm-seg " + cls, title, style: `left:${pos(from).toFixed(3)}%;width:${Math.max(0.4, pos(to) - pos(from)).toFixed(3)}%` });
    const bar = el("div", { class: "sm-cov" + (opts.small ? " small" : ""), role: "img",
      "aria-label": `Covers ${reachText(v)}` + (b && b.state === "running" ? `, backfill ${Math.round(v.progress * 100)}% done` : "") });
    if (b && b.state === "running") {
      bar.append(seg(Date.parse(b.from), Date.parse(b.next), "todo", "still to fill"));
      for (const w of b.waiting || []) bar.append(seg(Date.parse(w.from), Date.parse(w.to), "wait", "waits for its buckets to close"));
    }
    for (const r of ranges) {
      const future = r.from > now;
      bar.append(seg(r.from, Math.max(r.to, r.from + span / 400), future ? "soon" : "fill", future ? "its materialized view starts here" : `${fmtTime(new Date(r.from).toISOString()).slice(0, 16)} to ${r.to >= now - 60000 ? "now" : fmtTime(new Date(r.to).toISOString()).slice(0, 16)}`));
    }
    bar.append(el("span", { class: "sm-now", style: `left:${pos(now).toFixed(3)}%`, title: "now" }));
    if (opts.small) return bar;
    const label = (t) => fmtTime(new Date(t).toISOString()).slice(0, 10);
    return el("div", { class: "sm-covbox" }, bar,
      el("div", { class: "sm-covaxis muted" }, el("span", { text: label(start) }), el("span", { text: label(start + span / 2) }), el("span", { text: "now" })),
      el("div", { class: "sm-legend muted" },
        el("span", null, el("i", { class: "sm-key fill" }), "Filled"),
        b && b.state === "running" ? el("span", null, el("i", { class: "sm-key todo" }), "To backfill") : null,
        b && (b.waiting || []).length ? el("span", null, el("i", { class: "sm-key wait" }), "Waiting for its buckets to close") : null,
        el("span", null, el("i", { class: "sm-key gap" }), "Read from the events")));
  }
  function progressBar(v) {
    const pct = Math.round((v.progress || 0) * 100);
    return el("div", { class: "sm-progress", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(pct), title: `${pct}% filled` },
      el("span", { style: `width:${pct}%` }));
  }

  // ---- state ----------------------------------------------------------------------
  let timer = null;
  let listState = { filter: "all", q: "", sort: "name", desc: false };
  function teardown() {
    clearTimeout(timer); timer = null;
    closeDialog();
  }
  function poll(fn, ms) {
    clearTimeout(timer);
    timer = setTimeout(() => { if (location.hash.startsWith("#summaries")) fn(); }, ms);
  }

  function route(hash) {
    teardown();
    const h = (hash || location.hash).replace(/^#/, "");
    const [path, qs] = h.split("?");
    const parts = path.split("/");
    const params = new URLSearchParams(qs || "");
    if (parts[1] === "new") return renderNew(params);
    if (parts[1]) return renderDetail(decodeURIComponent(parts[1]));
    return renderList();
  }

  function loading(text) {
    put(root(), el("div", { class: "sv-loading muted sm-loading" }, el("span", { class: "sv-spinner" }), text || "Loading"));
  }

  // ---- the kit's pieces, with this page's icons --------------------------------------
  // The settings kit (kit.js) draws the header, the status row and the
  // sections; where the kit's icon set has no icon for this page, this
  // file's own goes in.
  const K = L;
  const own = (name) => (ICONS[name] ? icon(name) : K.icon(name));
  function sec(o) {
    const s = K.section(Object.assign({}, o, { icon: null }));
    if (o.icon) {
      const h = s.querySelector(".kit-sec-title");
      (h.querySelector(".kit-sec-toggle") || h).prepend(el("span", { class: "kit-sec-icon" }, own(o.icon)));
    }
    return s;
  }
  function head(o, ic) {
    const h = K.pageHeader(o);
    h.prepend(el("div", { class: "kit-head-icon" }, own(ic || "layers")));
    return h;
  }
  function card(o) {
    const c = K.statusCard(Object.assign({}, o, { icon: null }));
    if (o.icon) c.querySelector(".kit-card-icon").replaceChildren(own(o.icon));
    return c;
  }
  const page = (...kids) => el("div", { class: "kit-page sm-kit" }, ...kids.filter((k) => k != null && k !== false));
  const howLink = () => K.button("How they work", { icon: "book", href: "https://logline.cloud/docs/summaries", external: true });
  // How a summary works, drawn: many events, kept as a few rows per
  // bucket, read by searches and panels over long ranges.
  function explainer() {
    const dots = el("div", { class: "sm-x-dots", "aria-hidden": "true" }, ...Array.from({ length: 48 }, () => el("i")));
    const rows = el("div", { class: "sm-x-rows", "aria-hidden": "true" }, ...[62, 80, 45, 95, 70, 55].map((h) => { const b = el("i"); b.style.setProperty("height", h + "%"); return b; }));
    const step = (art, title, text) => el("div", { class: "sm-x-step" }, art, el("b", { text: title }), el("span", { class: "kit-hint", text }));
    const arrow = (text) => el("div", { class: "sm-x-arrow", "aria-hidden": "true" }, el("span", { class: "sm-x-line" }), el("span", { class: "sm-x-label", text }));
    return el("figure", { class: "sm-x" },
      el("div", { class: "sm-x-flow" },
        step(dots, "Millions of events", "What a stats or timechart search reads today."),
        arrow("kept per bucket"),
        step(rows, "A few rows a bucket", "Counts, sums and the like, per 5 minutes or an hour."),
        arrow("read instead"),
        step(el("div", { class: "sm-x-reader", "aria-hidden": "true" }, icon("dashboard")), "Fast panels and searches", "Ninety days in thousands of rows; the events fill any gap.")),
      el("figcaption", { class: "kit-sr", text: "A summary keeps a search's results per time bucket, so a search over a long range reads a few rows per bucket instead of every event." }));
  }

  // ---- the list ----------------------------------------------------------------------
  async function renderList(quiet) {
    if (!quiet) loading("Loading the summaries");
    const res = await api("/api/summaries?users=1");
    if (!location.hash.startsWith("#summaries") || /^#summaries\/./.test(location.hash)) return;
    if (!res.ok) { put(root(), page(K.callout({ state: "error", title: "The summaries did not load.", text: res.body.error || "" }))); return; }
    const data = res.body;
    const all = data.summaries || [];
    const header = head({ title: "Summaries",
      lead: "Stats and timechart searches kept per time bucket, so a dashboard over ninety days reads thousands of rows instead of millions of events. A search that matches one reads it on its own, with the events for the times it does not cover.",
      actions: [howLink(), data.can_write ? K.button("New summary", { kind: "primary", icon: "plus", href: "#summaries/new" }) : null] });
    if (!all.length) {
      put(root(), page(header, empty(data)));
      return;
    }
    const totals = all.reduce((t, v) => {
      t.rows += v.rows || 0; t.bytes += v.bytes || 0; t.hits += v.hits || 0;
      if (isSet(v.last_used) && (!t.last || v.last_used > t.last)) t.last = v.last_used;
      if (v.status === "live" || v.status === "rolling up") t.healthy++;
      if (v.status === "backfilling" || v.status === "finishing") t.filling++;
      if (v.status === "stale" || v.status === "failed" || v.error || v.refused) t.attention++;
      if (v.covered_from) t.reach = Math.max(t.reach, Date.now() - Date.parse(v.covered_from));
      t.users += (v.used_by || []).length;
      return t;
    }, { rows: 0, bytes: 0, hits: 0, last: "", healthy: 0, filling: 0, attention: 0, reach: 0, users: 0 });
    const counts = { all: all.length, live: 0, filling: 0, paused: 0, attention: 0, mine: 0 };
    const me = L.me();
    for (const v of all) {
      if (v.status === "live" || v.status === "rolling up" || v.status === "starting") counts.live++;
      if (v.status === "backfilling" || v.status === "finishing") counts.filling++;
      if (v.status === "paused") counts.paused++;
      if (v.status === "stale" || v.status === "failed" || v.error || v.refused) counts.attention++;
      if (me && v.owner === me.name) counts.mine++;
    }
    const match = {
      all: () => true, live: (v) => v.status === "live" || v.status === "rolling up" || v.status === "starting", filling: (v) => v.status === "backfilling" || v.status === "finishing",
      paused: (v) => v.status === "paused", attention: (v) => v.status === "stale" || v.status === "failed" || !!v.error || !!v.refused, mine: (v) => me && v.owner === me.name,
    };
    const showOnly = (key) => { listState.filter = key; draw(); const s = document.getElementById("sm-list"); if (s) s.scrollIntoView({ behavior: "smooth", block: "start" }); };
    const cards = K.statusRow([
      card({ state: "ok", stateText: `${totals.healthy} live`, icon: "layers", title: "Summaries", value: fmtNum(all.length),
        detail: `${totals.healthy} filling live${totals.filling ? `, ${totals.filling} backfilling` : ""}${counts.paused ? `, ${counts.paused} paused` : ""}.` }),
      card({ state: "info", stateText: "On disk", icon: "db", title: "Rows kept", value: fmtNum(totals.rows), detail: fmtBytes(totals.bytes) + " on disk, across every summary." }),
      card({ state: totals.hits ? "ok" : "off", stateText: totals.hits ? "In use" : "Not used yet", icon: "bolt", title: "Searches served", value: fmtNum(totals.hits),
        detail: totals.last ? `Last ${ago(totals.last)}; ${plural(totals.users, "dashboard panel or saved search", "dashboard panels and saved searches")} read them.` : "No search has read one yet." }),
      card({ state: totals.reach ? "info" : "off", stateText: "Reach", icon: "history", title: "Longest reach", value: totals.reach ? `${Math.round(dayCount(totals.reach))} days` : "None",
        detail: "How far back the longest one covers. Backfill one to reach further." }),
      totals.attention ? card({ state: "error", stateText: "Needs a look", icon: "alert", title: "Needs attention", value: fmtNum(totals.attention), detail: "Stale or failed: searches read the events instead.",
        action: { label: "Show them", onClick: () => showOnly("attention") } })
        : card({ state: "ok", stateText: "All healthy", icon: "check", title: "Needs attention", value: "None", detail: "No summary is stale, failed or stopped." }),
    ]);
    const chips = el("div", { class: "sv-chips", role: "group", "aria-label": "Show" });
    const chip = (key, label, cls) => el("button", { type: "button", class: "sv-chip" + (cls ? " " + cls : ""), "aria-pressed": listState.filter === key ? "true" : "false",
      onclick: () => { listState.filter = key; draw(); } }, cls ? el("span", { class: "dot" }) : null, label, el("b", { text: fmtNum(counts[key]) }));
    const fillChips = () => put(chips, chip("all", "All"), chip("live", "Filling live", "sm-c-live"), counts.filling ? chip("filling", "Backfilling", "sm-c-fill") : null,
      counts.paused ? chip("paused", "Paused", "sm-c-pause") : null, counts.attention ? chip("attention", "Needs attention", "st-fail") : null,
      el("span", { class: "sv-chips-sep", "aria-hidden": "true" }), chip("mine", "Mine"));
    const q = K.input({ type: "search", placeholder: "Filter by name, search or index", "aria-label": "Filter the summaries", value: listState.q });
    q.addEventListener("input", () => { listState.q = q.value; draw(); });
    const sortSel = K.select({ attrs: { "aria-label": "Sort by" }, value: listState.sort, options: [["name", "Name"], ["hits", "Most used"], ["rows", "Most rows"], ["reach", "Longest reach"], ["lag", "Most behind"], ["updated", "Recently changed"]].map(([v, t]) => [v, "Sort: " + t]) });
    sortSel.addEventListener("change", () => { listState.sort = sortSel.value; listState.desc = sortSel.value !== "name"; draw(); });
    const shown = el("span", { class: "sv-shown muted" });
    const toolbar = el("div", { class: "sm-toolbar" }, el("div", { class: "sm-searchbox" }, icon("search"), q), sortSel, shown);
    const tbody = el("tbody");
    const th = (label, cls) => el("th", { class: cls || null, scope: "col", text: label });
    const table = el("div", { class: "sv-listbox sm-list" }, el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table" },
      el("thead", null, el("tr", null, th("Summary", "c-title"), th("Status", "c-status"), th("Coverage", "c-cov"), th("Lag", "c-lag"), th("Size", "c-size num"), th("Use", "c-use num"), th("", "c-act"))), tbody)));
    const keyOf = {
      name: (v) => v.name.toLowerCase(), hits: (v) => v.hits || 0, rows: (v) => v.rows || 0, lag: (v) => v.lag_s || 0, updated: (v) => v.updated || "",
      reach: (v) => v.covered_from ? Date.now() - Date.parse(v.covered_from) : 0,
    };
    function draw() {
      fillChips();
      const needle = listState.q.trim().toLowerCase();
      let rows = all.filter(match[listState.filter] || match.all).filter((v) => !needle || [v.name, v.query, v.description, (v.indexes || []).join(" "), v.owner].join(" ").toLowerCase().includes(needle));
      const k = keyOf[listState.sort] || keyOf.name;
      rows.sort((a, b) => (k(a) < k(b) ? -1 : k(a) > k(b) ? 1 : 0) * (listState.desc ? -1 : 1));
      shown.textContent = rows.length === all.length ? plural(all.length, "summary", "summaries") : `${fmtNum(rows.length)} of ${fmtNum(all.length)}`;
      if (!rows.length) { put(tbody, el("tr", null, el("td", { colspan: "7", class: "muted sm-none", text: "No summary matches." }))); return; }
      put(tbody, ...rows.map(row));
    }
    function row(v) {
      const open = () => { location.hash = "#summaries/" + enc(v.id); };
      const tr = el("tr", { class: "sv-row", tabindex: "0", onclick: (e) => { if (!e.target.closest("button, a")) open(); }, onkeydown: (e) => { if (e.key === "Enter" && e.target === tr) open(); } });
      const used = (v.used_by || []).length;
      tr.append(
        el("td", { class: "c-title" },
          el("div", { class: "sv-name" }, el("a", { href: "#summaries/" + enc(v.id), text: v.name }),
            el("span", { class: "sv-tag", title: "bucket and kind" }, `${v.span} · ${v.kind}`),
            v.shared ? el("span", { class: "sv-tag", title: "shared with everyone who reads its indexes" }, icon("users"), "shared") : null),
          el("div", { class: "sv-sub mono", title: v.query, text: shortQuery(v.query) })),
        el("td", { class: "c-status", "data-label": "Status" }, statusPill(v),
          v.status === "backfilling" ? el("div", { class: "sm-mini" }, progressBar(v), el("span", { class: "muted", text: Math.round(v.progress * 100) + "%" })) : null),
        el("td", { class: "c-cov", "data-label": "Coverage" }, coverage(v, { small: true }), el("div", { class: "sv-sub", text: reachText(v) + (v.mode === "view" ? ", to now" : "") })),
        el("td", { class: "c-lag", "data-label": "Lag" }, el("span", { class: v.lag_s > 7200 ? "sm-warn" : "", text: v.mode === "view" && v.status !== "paused" ? "live" : fmtLag(v.lag_s) })),
        el("td", { class: "c-size num", "data-label": "Size" }, el("div", { text: fmtNum(v.rows || 0) + " rows" }), el("div", { class: "sv-sub", text: fmtBytes(v.bytes || 0) })),
        el("td", { class: "c-use num", "data-label": "Use" }, el("div", { text: plural(v.hits || 0, "search", "searches") }),
          el("div", { class: "sv-sub", text: (isSet(v.last_used) ? ago(v.last_used) : "not used yet") + (used ? ` · ${used} reader${used === 1 ? "" : "s"}` : "") })),
        el("td", { class: "c-act" }, v.can_edit ? rowMenu(v) : null));
      return tr;
    }
    draw();
    put(root(), page(header, cards,
      sec({ id: "sm-list", title: "Your summaries", icon: "layers", status: counts.attention ? { state: "error", text: `${counts.attention} need${counts.attention === 1 ? "s" : ""} attention` } : { state: "ok", text: plural(all.length, "summary", "summaries") },
        intro: "Each row shows its state, what it covers (the bar runs from how far back it reaches to now), how far behind it is, its size and how often searches read it.",
        children: [chips, toolbar, table] }),
      sec({ id: "sm-how", title: "How a summary works", icon: "info", collapsible: true, open: false,
        intro: "Why a long-range panel gets fast, and what a search still reads from the events.", children: [explainer()] })));
    if (all.some((v) => v.status === "backfilling" || v.status === "finishing" || v.status === "starting")) poll(() => renderList(true), 5000);
  }

  function empty(data) {
    const step = (n, title, text) => el("li", null, el("span", { class: "sm-stepn", text: String(n) }), el("div", null, el("b", { text: title }), el("p", { class: "kit-hint", text })));
    return sec({ id: "sm-start", title: "Get started", icon: "bolt", status: { state: "off", text: "None yet" },
      intro: "A summary keeps a stats or timechart search's results per time bucket. Searches and dashboard panels over long ranges then read the summary instead of every event.",
      children: [explainer(),
        el("ol", { class: "sm-steps" },
          step(1, "Pick a search", "One that ends with stats or timechart and names its indexes, such as index=web status>=500 | timechart count by host."),
          step(2, "Choose a bucket", "5 minutes or an hour; a search's span must be a whole number of them."),
          step(3, "Backfill", "Fill the past, newest day first; new events are added as they arrive.")),
        el("div", { class: "kit-actions sm-empty-actions" },
          data.can_write ? K.button("New summary", { kind: "primary", size: "lg", icon: "plus", href: "#summaries/new" }) : null,
          K.button("Speed up a dashboard panel", { href: "#dashboards" }))] });
  }

  // The actions of a row's menu.
  function rowMenu(v) {
    const menu = el("div", { class: "sv-menu sm-rowmenu", role: "menu", hidden: "" });
    const item = (ic, title, sub, fn, danger) => el("button", { type: "button", class: "sv-menu-item" + (danger ? " sm-danger" : ""), role: "menuitem", onclick: (e) => { e.stopPropagation(); menu.hidden = true; fn(); } },
      icon(ic), el("span", null, el("span", { text: title }), sub ? el("span", { class: "sv-sub", text: sub }) : null));
    put(menu,
      item("search", "Search it", "| from summary=" + v.name, () => openSearch(v)),
      item("history", "Backfill", "fill further back", () => backfillDialog(v)),
      v.status === "paused" ? item("play", "Resume", "fill again from where it stopped", () => act(v, "resume")) : item("pause", "Pause", "stop filling; searches go on reading it", () => act(v, "pause")),
      item("refresh", "Rebuild", "empty it and fill it again", () => confirmDialog(v, "rebuild")),
      item("trash", "Delete", "drop its table", () => confirmDialog(v, "delete"), true));
    const b = el("button", { type: "button", class: "sv-icon-btn", title: "Actions", "aria-haspopup": "true", "aria-label": "Actions for " + v.name,
      onclick: (e) => { e.stopPropagation(); const open = menu.hidden; document.querySelectorAll(".sm-rowmenu").forEach((m) => { m.hidden = true; }); menu.hidden = !open; if (open) { const f = menu.querySelector("button"); if (f) f.focus(); } } }, icon("more"));
    menu.addEventListener("keydown", (e) => { if (e.key === "Escape") { menu.hidden = true; b.focus(); } });
    document.addEventListener("click", () => { menu.hidden = true; }, { once: true });
    return el("div", { class: "sv-menu-wrap sm-menuwrap" }, b, menu);
  }
  function openSearch(v, span) {
    const q = new URLSearchParams();
    q.set("q", "| from summary=" + v.name + (span ? " span=" + span : ""));
    q.set("earliest", v.covered_from ? "-" + Math.max(1, Math.ceil(dayCount(Date.now() - Date.parse(v.covered_from)))) + "d" : "-24h");
    q.set("latest", "now");
    location.hash = "#" + q.toString();
  }
  async function act(v, action, body) {
    const res = await api(`/api/summaries/${enc(v.id)}/${action}`, { method: "POST", body: body || {} });
    if (!res.ok) { toast(res.body.error || action + " failed", true); return null; }
    toast({ pause: "Paused " + v.name, resume: "Resumed " + v.name, backfill: "Backfilling " + v.name }[action] || "Done");
    route(location.hash);
    return res.body.summary;
  }
  function toast(text, bad) {
    const t = el("div", { class: "sm-toast" + (bad ? " bad" : ""), role: "status" }, icon(bad ? "alert" : "check"), el("span", { text }));
    document.body.append(t);
    setTimeout(() => t.remove(), bad ? 6000 : 3200);
  }

  // ---- one summary ---------------------------------------------------------------
  async function renderDetail(id, quiet) {
    if (!quiet) loading("Loading the summary");
    const res = await api("/api/summaries/" + enc(id));
    if (location.hash !== "#summaries/" + enc(id) && location.hash !== "#summaries/" + id) return;
    if (!res.ok) {
      put(root(), page(crumbs(id), K.callout({ state: "error", title: "The summary did not load.", text: res.body.error || "" })));
      return;
    }
    const v = res.body.summary;
    const b = v.backfill;
    const running = b && b.state === "running";
    const facts = el("span", { class: "sm-facts-line" }, statusPill(v),
      el("span", { class: "sv-meta" }, icon(v.mode === "view" ? "bolt" : "clock"), v.mode === "view" ? "Materialized view" : "Roll-up" + (v.mode_why ? ": " + v.mode_why : "")),
      el("span", { class: "sv-meta" }, icon(v.shared ? "users" : "lock"), v.shared ? "Shared with readers of its indexes" : "Only " + v.owner),
      el("span", { class: "sv-meta" }, icon("db"), "Indexes " + (v.indexes || []).join(", ")));
    const header = head({ title: v.name,
      lead: [el("span", { class: "sm-eyebrow", text: `Summary · ${v.span} buckets · ${v.kind}` }), facts, v.description ? el("span", { class: "sm-desc", text: v.description }) : null],
      actions: [
        btn("Search it", "search", () => openSearch(v), "", "| from summary=" + v.name),
        v.can_edit ? btn("Backfill", "history", () => backfillDialog(v)) : null,
        v.can_edit ? (v.status === "paused" ? btn("Resume", "play", () => act(v, "resume")) : btn("Pause", "pause", () => act(v, "pause"))) : null,
        v.can_edit ? btn("Rebuild", "refresh", () => confirmDialog(v, "rebuild")) : null,
        v.can_edit ? btn("", "edit", () => editDialog(v), "sv-icon-only", "Edit the name, description, sharing and retention") : null,
        v.can_edit ? btn("", "trash", () => confirmDialog(v, "delete"), "sv-icon-only danger", "Delete") : null] });
    header.querySelectorAll(".sv-icon-only").forEach((n) => n.setAttribute("aria-label", n.title));
    const notes = [];
    const rebuild = { label: "Rebuild", icon: "refresh", onClick: () => confirmDialog(v, "rebuild") };
    if (v.status === "stale") notes.push(K.callout({ state: "warn", title: "Its search compiles differently now.",
      text: "A field it uses changed since it was filled, so searches read the events, not this summary. Rebuild it to fill it the new way.", action: v.can_edit ? rebuild : null }));
    if (v.refused) notes.push(K.callout({ state: "error", title: "Its fills are stopped.",
      text: ["Its search names indexes its readers were not checked for, so it is paused until its owner or an administrator rebuilds it. ", el("span", { class: "sv-errtext", text: v.refused })], action: v.can_edit ? rebuild : null }));
    if (v.owner_problem) notes.push(K.callout({ state: "warn", title: "Its owner can no longer have it act as them.",
      text: ["It keeps filling for its readers, who are checked against its indexes themselves; a rebuild waits for an owner who may. ", el("span", { class: "sv-errtext", text: v.owner_problem.message })] }));
    if (v.error) notes.push(K.callout({ state: "error", title: "The last fill failed.", text: ["It is tried again on the next tick. ", el("span", { class: "sv-errtext", text: v.error })] }));
    if (b && b.state === "failed") notes.push(K.callout({ state: "error", title: "The backfill failed.", text: ["What it filled stays; start it again to go on. ", el("span", { class: "sv-errtext", text: b.error || "" })],
      action: v.can_edit ? { label: "Backfill", icon: "history", onClick: () => backfillDialog(v) } : null }));
    const paused = v.status === "paused";
    const cards = K.statusRow([
      card({ state: v.covered_from ? "ok" : "off", stateText: running ? `${Math.round(v.progress * 100)}% filled` : v.covered_from ? "Covered" : "Nothing yet", icon: "history", title: "Reaches back",
        value: reachText(v), detail: v.covered_from ? "From " + fmtTime(v.covered_from).slice(0, 16) + "." : "", extra: running ? progressBar(v) : null,
        action: v.can_edit && !running ? { label: "Backfill further", onClick: () => backfillDialog(v) } : null }),
      card({ state: paused ? "warn" : v.lag_s > 7200 ? "warn" : "ok", stateText: paused ? "Paused" : v.mode === "view" ? "Live" : "Rolling up", icon: "clock", title: "Lag",
        value: v.mode === "view" && !paused ? "Live" : fmtLag(v.lag_s), detail: paused ? "Not filling while paused." : v.mode === "view" ? "Filled as events arrive." : "Behind the newest closed bucket.",
        action: paused && v.can_edit ? { label: "Resume", icon: "play", onClick: () => act(v, "resume") } : null }),
      card({ state: "info", stateText: "On disk", icon: "db", title: "Rows", value: fmtNum(v.rows || 0), detail: fmtBytes(v.bytes || 0) + " on disk." }),
      card({ state: v.hits ? "ok" : "off", stateText: v.hits ? "In use" : "Not used yet", icon: "bolt", title: "Searches served", value: fmtNum(v.hits || 0),
        detail: isSet(v.last_used) ? "Last " + ago(v.last_used) + "." : "No search has read it yet." }),
      card({ state: "info", stateText: v.retention_days ? "Trimmed" : "Kept", icon: "saved", title: "Retention", value: v.retention_days ? `${v.retention_days} days` : "Kept",
        detail: (v.retention_days ? "Buckets older than that go. " : "Buckets are kept as long as the summary. ") + lateText(v) + ": " + lateSub(v) + "." }),
    ]);
    // Coverage and the backfill.
    const covSec = sec({ id: "sm-cov", title: "Coverage", icon: "history", status: statusPill(v),
      actions: running && v.can_edit ? [K.button("Cancel the backfill", { kind: "ghost", size: "sm", onClick: async () => {
        const r = await api(`/api/summaries/${enc(v.id)}/backfill`, { method: "DELETE" });
        if (!r.ok) toast(r.body.error, true); else { toast("Backfill cancelled; what it filled stays"); renderDetail(v.id, true); }
      } })] : null,
      intro: "What it holds, drawn from how far back it reaches to now. A search reads the summary for the whole buckets it covers and the events for the rest; the two are merged, so the answer is the one the events give.",
      children: [coverage(v),
        running ? el("div", { class: "sm-fill" },
          el("div", { class: "sm-fill-head" }, el("b", { text: v.status === "paused" ? `Backfill paused with the summary: ${Math.round(v.progress * 100)}%` : v.status === "finishing" ? "Finishing: the newest buckets fill once they close" : `Backfilling: ${Math.round(v.progress * 100)}%` }),
            el("span", { class: "muted", text: `${fmtTime(b.from).slice(0, 10)} to ${fmtTime(b.to).slice(0, 16)} · step ${fmtNum(b.done)} of about ${fmtNum(b.steps + (b.waiting || []).length)} · started ${ago(b.started)} by ${b.actor}` })),
          progressBar(v),
          (b.waiting || []).length ? el("p", { class: "kit-hint", text: "The newest part waits until its buckets have closed (a couple of minutes after the bucket ends), so no event still on its way is missed." }) : null) : null,
        b && b.state === "done" ? el("p", { class: "kit-hint sm-done", text: `Backfilled ${fmtTime(b.from).slice(0, 10)} to ${fmtTime(b.to).slice(0, 16)}, finished ${ago(b.ended)}.` }) : null] });
    // The search.
    const fromCmd = "| from summary=" + v.name;
    const searchSec = sec({ id: "sm-search", title: "Its search", icon: "search",
      actions: [K.button("Open in search", { kind: "ghost", size: "sm", icon: "external", href: "#" + new URLSearchParams({ q: v.query, earliest: "-7d", latest: "now" }).toString() })],
      intro: "The search it keeps, and the searches that read it.",
      children: [el("pre", { class: "sv-code", text: v.query }),
        K.kvGrid([
          ["Kept", `${(v.states || []).length} aggregate state${(v.states || []).length === 1 ? "" : "s"} per ${v.span} bucket${(v.by || []).length ? " and " + v.by.join(", ") : ""}`],
          ["Filled by", v.mode === "view" ? "A materialized view, as events are inserted; the past by backfills" : "A roll-up of each bucket once it closes" + (v.mode_why ? ` (${v.mode_why})` : "")],
          ["Read it", el("span", { class: "sm-cmd" }, el("code", { text: fromCmd }), el("button", { type: "button", class: "sm-copy", title: "Copy", "aria-label": "Copy the command", onclick: () => { navigator.clipboard && navigator.clipboard.writeText(fromCmd); toast("Copied"); } }, icon("copy")))],
          ["Matches", `The same search with ${v.kind === "timechart" ? "a span that is a whole number of " + v.span + " buckets" : "stats over any range"}, by ${(v.by || []).join(", ") || "nothing"}, with any of its aggregates`]])] });
    // What reads it.
    const users = v.used_by || [];
    const usersSec = sec({ id: "sm-users", title: "Read by", icon: "users", status: users.length ? { state: "ok", text: String(users.length) } : { state: "off", text: "None yet" },
      children: [users.length ? el("ul", { class: "sm-users" }, ...users.map((u) => el("li", null,
        el("span", { class: "sm-user-icon" }, icon(u.kind === "dashboard" ? "dashboard" : "saved")),
        el("div", null, el("a", { href: u.kind === "dashboard" ? "#dashboards/" + enc(u.id) : "#saved/" + enc(u.id), text: u.title }),
          el("div", { class: "kit-hint", text: u.kind === "dashboard" ? "panel " + (u.panel || "") : "saved search" })))))
        : K.emptyState({ art: "target", title: "Nothing names it yet", text: "No dashboard panel or saved search matches it yet. Any search of the same shape reads it all the same." })] });
    const metaSec = sec({ id: "sm-meta", title: "Details", icon: "info", children: [K.kvGrid([
      ["Owner", v.owner], ["Made", `${fmtTime(v.created).slice(0, 16)} by ${v.created_by}${v.from ? " from " + v.from : ""}`],
      ["Changed", `${fmtTime(v.updated).slice(0, 16)}${v.updated_by ? " by " + v.updated_by : ""}`], ["Rebuilt", v.rebuilds ? plural(v.rebuilds, "time") : "Never"],
      ["Table", el("code", { text: v.table })], ["Id", el("code", { text: v.id })]])] });
    put(root(), page(crumbs(v.name), header, notes.length ? el("div", { class: "kit-callouts" }, ...notes) : null, cards,
      el("div", { class: "sm-cols" }, el("div", { class: "sm-col" }, covSec, searchSec), el("div", { class: "sm-col" }, usersSec, metaSec))));
    if (running || v.status === "starting") poll(() => renderDetail(id, true), 4000);
  }
  function crumbs(name) {
    return el("nav", { class: "sv-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#summaries" }, icon("back"), "Summaries"), el("span", { text: "/" }), el("span", { text: name }));
  }

  // ---- making one ----------------------------------------------------------------
  const SPANS = ["1m", "5m", "10m", "15m", "30m", "1h", "2h", "1d"];
  const SPAN_WORDS = { "1m": "1 minute", "5m": "5 minutes", "10m": "10 minutes", "15m": "15 minutes", "30m": "30 minutes", "1h": "1 hour", "2h": "2 hours", "1d": "1 day" };
  const REACH = [[0, "None"], [7, "7 days"], [30, "30 days"], [90, "90 days"], [180, "180 days"], [365, "1 year"]];
  const KEEP = [[30, "30 days"], [90, "90 days"], [180, "180 days"], [400, "400 days"], [0, "Keep"]];
  // How far back the buckets a roll-up or a backfill filled take events
  // that arrive late, in minutes (look_back_minutes; 60 when unset).
  const LATE = [[0, "None"], [15, "15 min"], [60, "1 hour"], [360, "6 hours"], [1440, "1 day"]];
  const lookBack = (v) => (v.look_back_minutes === undefined || v.look_back_minutes === null ? 60 : v.look_back_minutes);
  function lateText(v) {
    const m = lookBack(v);
    if (!m) return "Not added";
    const named = LATE.find(([x]) => x === m);
    return "Up to " + (named ? named[1] : m + " min") + " late";
  }
  function lateSub(v) {
    if (!lookBack(v)) return "a bucket is read once when it is filled";
    return v.mode === "view" ? "into the backfilled buckets; the view counts the rest as they arrive" : "added to the buckets rolled up and backfilled";
  }
  const slug = (s) => (s || "").toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "").replace(/^([^a-z])/, "s_$1").slice(0, 48) || "summary";
  function seg(name, options, value, onchange, cls) {
    const box = el("div", { class: "sv-seg" + (cls ? " " + cls : ""), role: "radiogroup" });
    for (const [v, label, sub] of options) {
      const input = el("input", { type: "radio", name, value: String(v) });
      input.checked = String(v) === String(value);
      input.addEventListener("change", () => onchange(v));
      box.append(el("label", { class: "sv-seg-opt" }, input, el("span", { class: "sv-seg-face" }, label, sub ? el("span", { class: "sv-seg-sub", text: sub }) : null)));
    }
    return box;
  }

  function renderNew(params) {
    if (!can("summaries.write") && !can("summaries.admin")) {
      put(root(), page(crumbs("New summary"), K.callout({ state: "warn", title: "Making a summary needs the summaries.write capability." })));
      return;
    }
    const f = { query: params.get("q") || "", span: params.get("span") || "", name: params.get("name") || "", description: "", shared: false,
      backfill: Number(params.get("days") || 30), retention: 400, late: 60, rollup: false, from: params.get("from") || "", earliest: params.get("earliest") || "-30d", latest: params.get("latest") || "now" };
    let check = null, estimate = null, checking = 0, spanTouched = !!f.span;
    const form = el("form", { class: "sv-form", novalidate: "" });
    const query = el("textarea", { class: "mono", rows: "3", spellcheck: "false", placeholder: "index=web status>=500 | timechart count by host", "aria-label": "The summary's search" });
    query.value = f.query;
    const ed = window.LoglineEditor ? window.LoglineEditor.attach(query) : { el: query };
    const checkBox = el("div", { class: "sm-check", "aria-live": "polite" });
    const spanBox = el("div");
    const nameIn = K.input({ value: f.name, placeholder: "web_errors_5m", maxlength: "64" });
    const descIn = K.input({ placeholder: "What it is for (optional)", maxlength: "300" });
    const nameErr = el("p", { class: "sv-err", hidden: "" });
    const estBox = el("div", { class: "sm-est" });
    const saveMsg = el("span", { class: "sv-save-msg" });
    const saveBtn = el("button", { type: "submit", class: "sv-btn primary" }, icon("layers"), el("span", { text: "Make summary" }));
    let debounce = null;
    const runCheck = (withEstimate) => {
      clearTimeout(debounce);
      debounce = setTimeout(async () => {
        const n = ++checking;
        put(checkBox, el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), "Checking the search"));
        const r = await api("/api/summaries/check", { body: { query: query.value, span: spanTouched ? f.span : "", earliest: f.earliest, latest: f.latest, estimate: !!withEstimate } });
        if (n !== checking) return;
        check = r.ok ? r.body : { ok: false, problem: r.body.error };
        if (check.ok && !spanTouched) f.span = check.span;
        if (check.ok && !nameIn.value) nameIn.placeholder = slug((check.summary_query || "").replace(/\|.*$/, "").replace(/index=/g, "")) + "_" + f.span;
        if (withEstimate) estimate = check.estimate || { error: check.estimate_error };
        drawCheck(); drawSpan(); drawEstimate();
      }, withEstimate ? 0 : 450);
    };
    function drawCheck() {
      if (!query.value.trim()) { put(checkBox, el("p", { class: "sv-hint", text: "Write or paste a search that ends with stats or timechart and names its indexes." })); return; }
      if (!check) return;
      if (!check.ok) { put(checkBox, el("div", { class: "sm-verdict bad" }, icon("alert"), el("div", null, el("b", { text: "This search cannot be summarized. " }), el("span", { text: check.problem || "" })))); saveBtn.disabled = true; return; }
      saveBtn.disabled = false;
      const changed = check.summary_query && check.summary_query.trim() !== query.value.trim();
      put(checkBox,
        el("div", { class: "sm-verdict ok" }, icon("check"), el("div", null,
          el("b", { text: "Ready to summarize. " }),
          el("span", { text: `Keeps ${check.states} aggregate state${check.states === 1 ? "" : "s"} per bucket${(check.by || []).length ? " and " + check.by.join(", ") : ""}, from ${(check.indexes || []).join(", ")}.` }))),
        el("div", { class: "sm-facts" },
          el("span", { class: "sv-chip static" }, icon("layers"), check.kind),
          el("span", { class: "sv-chip static" }, icon(check.mode === "view" ? "bolt" : "clock"), check.mode === "view" ? "filled live by a materialized view" : "rolled up as buckets close"),
          check.mode !== "view" ? el("span", { class: "sv-hint", text: "A roll-up because " + check.mode_why + "." }) : null),
        changed ? el("div", { class: "sm-trim" }, el("p", { class: "sv-hint", text: "The summary keeps the search up to its first stats or timechart; what comes after runs on every read:" }),
          el("pre", { class: "sv-code small", text: check.summary_query + (check.after ? "\n" + check.after : "") }),
          el("button", { type: "button", class: "linkish", text: "Use the summarized part", onclick: () => { query.value = check.summary_query; query.dispatchEvent(new Event("input")); } })) : null,
        (check.existing || []).length ? el("div", { class: "sv-banner" }, icon("info"), el("div", { class: "sv-banner-text" }, "Already read from ",
          ...check.existing.map((x, i) => [i ? ", " : "", el("a", { href: "#summaries/" + enc(x.id), text: x.name })]).flat(), ". Another one at a different span can still help longer ranges.")) : null);
    }
    function drawSpan() {
      const rec = check && check.ok ? check.span : "";
      put(spanBox, seg("sm-span", SPANS.map((s) => [s, SPAN_WORDS[s], s === rec ? "suggested" : ""]), f.span || rec || "1h", (v) => { f.span = v; spanTouched = true; runCheck(false); }, "chips"),
        el("p", { class: "kit-hint", text: "A timechart reads it when its span is a whole number of these buckets; stats reads it over any range." }));
    }
    function drawEstimate() {
      if (!check || !check.ok) { put(estBox, el("p", { class: "sv-hint", text: "The estimate measures the last day: the events the search reads and the rows the summary would keep." })); return; }
      if (!estimate) {
        put(estBox, el("p", { class: "kit-hint", text: "Measure the last day to see how much less a search over the range would read." }),
          btn("Estimate the speedup", "gauge", () => { put(estBox, el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), "Measuring the last day")); runCheck(true); }));
        return;
      }
      put(estBox, estimateView(estimate, check));
    }
    query.addEventListener("input", () => { check = null; estimate = null; runCheck(false); });
    const section = (n, title, sub, ...body) => sec({ id: "sm-new-" + n, title: `${n}. ${title}`, icon: ["search", "clock", "history", "edit"][n - 1], intro: sub || null, children: [el("div", { class: "kit-form" }, ...body)] });
    // A row of chips with its label, tip and hint, as the kit's field.
    const chipField = (label, tipText, control, hint) => {
      const id = "sm-l-" + Math.random().toString(36).slice(2, 8);
      control.setAttribute("aria-labelledby", id);
      return el("div", { class: "kit-field" }, el("div", { class: "kit-field-label" }, el("span", { class: "kit-label", id, text: label }), tipText ? K.tip(tipText, "About " + label.toLowerCase()) : null),
        control, hint ? el("p", { class: "kit-hint", text: hint }) : null);
    };
    const swRow = (w, tipText, label) => el("div", { class: "sm-switchrow" }, w, tipText ? K.tip(tipText, label) : null);
    const sharedSw = K.toggle({ label: "Share it", desc: "Searches of everyone who reads all of its indexes read it too. Unshared, only yours do.", disabled: !can("searches.share") && !can("summaries.admin"), onChange: (on) => { f.shared = on; } });
    const rollSw = K.toggle({ label: "Roll up instead of a live view", desc: "Fill each bucket once it has closed rather than as events arrive; the summary then lags by a bucket.", onChange: (on) => { f.rollup = on; } });
    put(form,
      section(1, "The search", "A stats or timechart search, naming its indexes. Filters and fields before the stats are kept as they are.", ed.el || query, checkBox),
      section(2, "The bucket", "What each row of the summary covers.", chipField("Bucket", TIP.bucket, spanBox)),
      section(3, "Reach and retention", "How far back to fill now, and how long to keep the buckets.",
        chipField("Backfill", TIP.backfill, seg("sm-reach", REACH.map(([v, t]) => [v, t]), f.backfill, (v) => { f.backfill = v; }, "chips"), "Fills the past newest day first. You can backfill further later."),
        chipField("Keep buckets for", TIP.keep, seg("sm-keep", KEEP.map(([v, t]) => [v, t]), f.retention, (v) => { f.retention = v; }, "chips")),
        chipField("Late events", TIP.late, seg("sm-late", LATE, f.late, (v) => { f.late = v; }, "chips"), "Events this late still reach the buckets already filled.")),
      section(4, "Name and sharing", "How searches name it, and who else it serves.", el("div", { class: "kit-grid two" },
        el("div", { class: "kit-field" }, K.field({ label: "Name", tip: TIP.name, hint: "| from summary=<name> reads it.", control: nameIn }), nameErr),
        K.field({ label: "Description", hint: "Optional.", control: descIn })),
        el("div", { class: "sm-switches" }, swRow(sharedSw, TIP.share, "About sharing"), swRow(rollSw, TIP.rollup, "About roll-ups"))),
      el("div", { class: "sv-savebar" }, el("div", { class: "sv-savebar-in" }, saveBtn, el("a", { class: "sv-btn kit-btn", href: "#summaries", text: "Cancel" }), saveMsg)));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const name = nameIn.value.trim() || nameIn.placeholder;
      if (!/^[A-Za-z][A-Za-z0-9_.-]{0,63}$/.test(name)) { nameErr.hidden = false; put(nameErr, icon("alert"), "Start with a letter; letters, digits, _ . and - only."); nameIn.focus(); return; }
      nameErr.hidden = true;
      saveBtn.disabled = true; saveMsg.textContent = "";
      const r = await api("/api/summaries", { body: { name, description: descIn.value, query: query.value, span: f.span || (check && check.span) || "1h", shared: f.shared,
        backfill_days: Number(f.backfill), retention_days: Number(f.retention), look_back_minutes: Number(f.late), mode: f.rollup ? "rollup" : "", from: f.from || "search" } });
      saveBtn.disabled = false;
      if (!r.ok) { saveMsg.textContent = r.body.error || "Not made"; return; }
      toast("Made " + name + (f.backfill ? "; backfilling" : ""));
      location.hash = "#summaries/" + enc(r.body.summary.id);
    });
    const side = el("aside", { class: "sm-side" },
      sec({ id: "sm-est", title: "Estimate", icon: "gauge", children: [estBox] }),
      sec({ id: "sm-keeps", title: "What a summary keeps", icon: "info", children: [
        el("ul", { class: "sm-notes" },
          el("li", { text: "count, dc, sum, avg, min, max, percentiles, stdev, earliest and latest merge exactly across buckets; list and mode do not, so they are refused." }),
          el("li", { text: "Searches with the same filters and BY fields read it; the rest of each search runs on its rows." }),
          el("li", { text: "A search over times it does not cover reads the events for those times." }),
          el("li", { text: "On a cluster each shard keeps its own part, read through one table." }))] }));
    put(root(), page(crumbs("New summary"), head({ title: "New summary", lead: "Keep a stats or timechart search per time bucket, so searches and panels over long ranges read a few rows instead of every event. Write the search; the page checks it as you type and can measure the speedup.", actions: [howLink()] }),
      el("div", { class: "sm-newcols" }, el("div", { class: "sm-newmain" }, form), side)));
    drawSpan(); drawEstimate();
    if (query.value.trim()) runCheck(false); else drawCheck();
  }

  // The estimate drawn: events read now against rows read from the summary.
  function estimateView(est, check) {
    if (!est || est.error) return el("p", { class: "sv-errtext", text: "Not measured: " + ((est && est.error) || "no answer") });
    const days = est.range_days || 1;
    const max = Math.max(est.events_in_range, est.rows_in_range, 1);
    const bar = (label, n, cls) => el("div", { class: "sm-ebar" }, el("div", { class: "sm-ebar-label" }, el("span", { text: label }), el("b", { text: fmtNum(n) })),
      el("div", { class: "sm-ebar-track" }, el("span", { class: cls, style: `width:${Math.max(0.6, (n / max) * 100).toFixed(2)}%` })));
    const speed = est.speedup >= 10 ? Math.round(est.speedup) : est.speedup.toFixed(1);
    return el("div", { class: "sm-estimate" },
      el("div", { class: "sm-speed" }, el("span", { class: "sm-speed-n", text: est.rows_per_day ? `${typeof speed === "number" ? fmtNum(speed) : speed}×` : "—" }), el("span", { class: "muted", text: est.rows_per_day ? "fewer rows to read over the range" : "no events in the last day to measure" })),
      bar(`Events read over ${Math.round(days)} day${Math.round(days) === 1 ? "" : "s"}`, est.events_in_range, "ev"),
      bar(`Summary rows over ${Math.round(days)} day${Math.round(days) === 1 ? "" : "s"}`, est.rows_in_range, "rw"),
      el("p", { class: "sv-hint", text: `From the last day: ${fmtNum(est.events_per_day)} events against ${fmtNum(est.rows_per_day)} rows at ${check.span}; the count took ${Math.round(est.events_ms)} ms.` }));
  }

  // ---- dialogs ---------------------------------------------------------------------
  let dlg = null;
  function closeDialog() {
    if (dlg) { const d = dlg; dlg = null; if (d.open) d.close(); d.remove(); }
  }
  function dialog(title, sub, ...body) {
    closeDialog();
    const d = el("dialog", { class: "sm-dialog", "aria-label": title });
    const close = el("button", { type: "button", class: "sv-icon-btn", title: "Close", "aria-label": "Close", onclick: closeDialog }, icon("x"));
    d.append(el("div", { class: "sm-dlg-head" }, el("div", null, el("h3", { text: title }), sub ? el("p", { class: "sv-hint", text: sub }) : null), close),
      el("div", { class: "sm-dlg-body" }, ...body));
    d.addEventListener("cancel", (e) => { e.preventDefault(); closeDialog(); });
    d.addEventListener("click", (e) => { if (e.target === d) closeDialog(); });
    document.body.append(d);
    dlg = d;
    d.showModal();
    return d;
  }

  // Rebuild or delete: the preview first, then the name typed to confirm.
  async function confirmDialog(v, action) {
    const d = dialog(action === "rebuild" ? "Rebuild " + v.name : "Delete " + v.name, "Read what happens, then type the summary's name to go on.",
      el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), "Working out what it would do"));
    const r = await api(`/api/summaries/${enc(v.id)}/preview?action=${action}`);
    if (dlg !== d) return;
    const body = d.querySelector(".sm-dlg-body");
    if (!r.ok) { put(body, el("p", { class: "sv-errtext", text: r.body.error })); return; }
    const p = r.body, users = p.summary.used_by || [];
    const input = el("input", { class: "mono", placeholder: v.name, "aria-label": "Type the summary's name to confirm", autocomplete: "off", spellcheck: "false" });
    const go = el("button", { type: "button", class: "sv-btn " + (action === "delete" ? "danger" : "primary"), disabled: "" }, icon(action === "delete" ? "trash" : "refresh"), el("span", { text: action === "delete" ? "Delete it" : "Rebuild it" }));
    const msg = el("span", { class: "sv-save-msg" });
    input.addEventListener("input", () => { go.disabled = input.value !== p.confirm; });
    input.addEventListener("keydown", (e) => { if (e.key === "Enter" && !go.disabled) go.click(); });
    go.addEventListener("click", async () => {
      go.disabled = true;
      put(msg, el("span", { class: "sv-spinner" }));
      const res = await api(`/api/summaries/${enc(v.id)}` + (action === "rebuild" ? "/rebuild" : ""), { method: action === "rebuild" ? "POST" : "DELETE", body: { confirm: input.value } });
      if (!res.ok) { msg.textContent = res.body.error || action + " failed"; go.disabled = false; return; }
      closeDialog();
      toast(action === "delete" ? "Deleted " + v.name : "Rebuilding " + v.name);
      location.hash = action === "delete" ? "#summaries" : "#summaries/" + enc(v.id);
      route(location.hash);
    });
    put(body,
      el("div", { class: "sm-preview-stats" },
        el("div", null, el("span", { class: "muted", text: "Rows" }), el("b", { text: fmtNum(p.summary.rows || 0) })),
        el("div", null, el("span", { class: "muted", text: "On disk" }), el("b", { text: fmtBytes(p.summary.bytes || 0) })),
        el("div", null, el("span", { class: "muted", text: "Reaches back" }), el("b", { text: reachText(p.summary) })),
        el("div", null, el("span", { class: "muted", text: "Read by" }), el("b", { text: fmtNum(users.length) }))),
      el("ol", { class: "sm-plan" }, ...(p.steps || []).map((s) => el("li", { text: s }))),
      users.length ? el("div", { class: "sv-banner warn" }, icon("alert"), el("div", { class: "sv-banner-text" },
        el("b", { text: `${users.length === 1 ? "One reader" : users.length + " readers"} ${action === "delete" ? "will read the events again" : "read the events until the backfill reaches their range"}: ` }),
        users.slice(0, 6).map((u) => u.title + (u.panel ? " (" + u.panel + ")" : "")).join(", ") + (users.length > 6 ? ", and more" : ""))) : null,
      el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: `Type ${p.confirm} to confirm` }), input),
      el("div", { class: "sm-dlg-actions" }, go, el("button", { type: "button", class: "sv-btn", text: "Cancel", onclick: closeDialog }), msg));
    input.focus();
  }

  function backfillDialog(v) {
    let days = 90;
    const now = Date.now();
    const from = v.covered_from ? Date.parse(v.covered_from) : now;
    const info = el("p", { class: "sv-hint" });
    const show = () => {
      const target = now - days * 86400000;
      info.textContent = target >= from ? `It reaches ${reachText(v)} back already; choose further.` : `Fills ${fmtTime(new Date(target).toISOString()).slice(0, 10)} to ${fmtTime(new Date(from).toISOString()).slice(0, 10)}, about ${Math.ceil((from - target) / 86400000)} daily steps, newest first. Searches use each day as soon as it is filled.`;
    };
    const go = el("button", { type: "button", class: "sv-btn primary" }, icon("history"), el("span", { text: "Start the backfill" }));
    go.addEventListener("click", async () => {
      go.disabled = true;
      const s = await act(v, "backfill", { days: Number(days) });
      if (s) closeDialog(); else go.disabled = false;
    });
    const custom = el("input", { type: "number", min: "1", max: "3660", value: String(days), "aria-label": "Days back", class: "sm-days" });
    custom.addEventListener("input", () => { days = Math.max(1, Math.min(3660, Number(custom.value) || 1)); show(); });
    dialog("Backfill " + v.name, "Fill the summary further back. It runs on the engine; this page shows its progress.",
      el("div", { class: "sv-form" },
        seg("sm-bf", [[7, "7 days"], [30, "30 days"], [90, "90 days"], [180, "180 days"], [365, "1 year"]], days, (d) => { days = d; custom.value = String(d); show(); }, "chips"),
        el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "Or days back" }), custom), info,
        el("div", { class: "sm-dlg-actions" }, go, el("button", { type: "button", class: "sv-btn", text: "Cancel", onclick: closeDialog }))));
    show();
  }

  function editDialog(v) {
    const name = el("input", { value: v.name, "aria-label": "Name" });
    const desc = el("input", { value: v.description || "", "aria-label": "Description" });
    let keep = v.retention_days;
    let late = lookBack(v);
    const shared = el("input", { type: "checkbox" });
    shared.checked = !!v.shared;
    if (!v.shared && !can("searches.share") && !can("summaries.admin")) shared.disabled = true;
    const msg = el("span", { class: "sv-save-msg" });
    const save = el("button", { type: "button", class: "sv-btn primary" }, icon("check"), el("span", { text: "Save" }));
    save.addEventListener("click", async () => {
      const r = await api("/api/summaries/" + enc(v.id), { method: "PUT", body: { name: name.value.trim(), description: desc.value, shared: shared.checked, retention_days: Number(keep), look_back_minutes: Number(late) } });
      if (!r.ok) { msg.textContent = r.body.error; return; }
      closeDialog(); toast("Saved"); route(location.hash);
    });
    dialog("Edit " + v.name, "Its search and bucket stay; to change those, make a new summary.",
      el("div", { class: "sv-form" },
        el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "Name" }), name),
        el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "Description" }), desc),
        el("div", { class: "sv-field" }, el("span", { class: "sv-label", text: "Keep buckets for" }), seg("sm-ekeep", KEEP, keep, (x) => { keep = x; }, "chips")),
        el("div", { class: "sv-field" }, el("span", { class: "sv-label", text: "Late events" }), seg("sm-elate", LATE, late, (x) => { late = x; }, "chips")),
        el("label", { class: "sv-switch big" }, shared, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "Shared" }), el("span", { class: "sv-hint", text: "Everyone who reads all of its indexes reads it." }))),
        el("div", { class: "sm-dlg-actions" }, save, el("button", { type: "button", class: "sv-btn", text: "Cancel", onclick: closeDialog }), msg)));
  }

  // ---- "Speed this up", from a dashboard panel -----------------------------------
  // The panel's search, what a summary of it would keep, the estimated
  // speedup over the panel's range, and a summary made in one step (or
  // the full form, for more options).
  async function speedUp(p) {
    const range = { earliest: p.earliest || "-24h", latest: p.latest || "now" };
    const d = dialog("Speed this up", (p.title ? `"${p.title}": ` : "") + "keep this panel's search in a summary, so it reads per-bucket rows instead of every event.",
      el("pre", { class: "sv-code small", text: p.query }),
      el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), "Checking the search and measuring the last day"));
    const r = await api("/api/summaries/check", { body: { query: p.query, earliest: range.earliest, latest: range.latest, tz: p.tz || "", estimate: true } });
    if (dlg !== d) return;
    const body = d.querySelector(".sm-dlg-body");
    const c = r.ok ? r.body : { ok: false, problem: r.body.error };
    if (!c.ok) {
      put(body, el("pre", { class: "sv-code small", text: p.query }),
        el("div", { class: "sm-verdict bad" }, icon("alert"), el("div", null, el("b", { text: "This panel cannot be sped up with a summary. " }), el("span", { text: c.problem || "" }))),
        el("div", { class: "sm-dlg-actions" }, el("button", { type: "button", class: "sv-btn", text: "Close", onclick: closeDialog })));
      return;
    }
    let span = c.span;
    const days = Math.min(400, Math.max(1, Math.ceil((c.range_s || 86400) / 86400)));
    const name = el("input", { value: slug(p.title || "panel") + "_" + span, "aria-label": "Name", maxlength: "64" });
    const msg = el("span", { class: "sv-save-msg" });
    const make = el("button", { type: "button", class: "sv-btn primary" }, icon("bolt"), el("span", { text: "Make the summary" }));
    const canMake = can("summaries.write") || can("summaries.admin");
    make.disabled = !canMake;
    make.addEventListener("click", async () => {
      make.disabled = true;
      const res = await api("/api/summaries", { body: { name: name.value.trim(), query: c.summary_query, span, backfill_days: days, retention_days: Math.max(400, days), from: p.from || "dashboard" } });
      if (!res.ok) { msg.textContent = res.body.error; make.disabled = false; return; }
      put(body, el("div", { class: "sm-verdict ok" }, icon("check"), el("div", null, el("b", { text: "Made. " }),
          el("span", { text: `It backfills ${days} days, newest first; the panel reads each day from it as soon as it is filled.` }))),
        el("div", { class: "sm-dlg-actions" }, el("a", { class: "sv-btn primary", href: "#summaries/" + enc(res.body.summary.id), onclick: () => closeDialog() }, icon("layers"), el("span", { text: "Watch it fill" })),
          el("button", { type: "button", class: "sv-btn", text: "Back to the dashboard", onclick: closeDialog })));
    });
    const more = new URLSearchParams({ q: c.summary_query, span, days: String(days), from: p.from || "dashboard", earliest: range.earliest, latest: range.latest });
    put(body,
      el("div", { class: "sm-su" },
        el("div", { class: "sm-su-main" },
          el("p", { class: "sv-label", text: "The panel's search" }),
          el("pre", { class: "sv-code small", text: p.query }),
          (c.existing || []).length ? el("div", { class: "sv-banner" }, icon("info"), el("div", { class: "sv-banner-text" }, "It already reads ", ...c.existing.map((x, i) => [i ? ", " : "", el("a", { href: "#summaries/" + enc(x.id), onclick: () => closeDialog(), text: x.name })]).flat(), ".")) : null,
          el("p", { class: "sv-label", text: "The summary would keep" }),
          el("pre", { class: "sv-code small", text: c.summary_query }),
          el("div", { class: "sm-facts" },
            el("span", { class: "sv-chip static" }, icon("db"), (c.indexes || []).join(", ")),
            el("span", { class: "sv-chip static" }, icon(c.mode === "view" ? "bolt" : "clock"), c.mode === "view" ? "live" : "roll-up"),
            el("span", { class: "sv-chip static" }, icon("history"), `backfills ${days} days`)),
          el("div", { class: "sv-field" }, el("span", { class: "sv-label", text: "Bucket" }), seg("sm-su-span", SPANS.map((s) => [s, s === c.span ? s + " (suggested)" : s]), span, (v) => { span = v; name.value = name.value.replace(/_[0-9]+[mhd]$/, "") + "_" + v; }, "chips")),
          el("label", { class: "sv-field" }, el("span", { class: "sv-label", text: "Name" }), name)),
        el("div", { class: "sm-su-side" }, estimateView(c.estimate || { error: c.estimate_error }, c))),
      el("div", { class: "sm-dlg-actions" }, make, el("a", { class: "sv-btn", href: "#summaries/new?" + more.toString(), onclick: () => closeDialog(), text: "More options" }),
        el("button", { type: "button", class: "sv-btn", text: "Cancel", onclick: closeDialog }), msg,
        canMake ? null : el("span", { class: "sv-hint", text: "Making a summary needs summaries.write." })));
  }

  // ---- the badge, for the search page and the dashboards -------------------------
  // How much of a result's range came from the summary.
  function share(summary, earliest, latest) {
    const total = Date.parse(latest) - Date.parse(earliest);
    if (!(total > 0)) return 100;
    const covered = (summary.covered || []).reduce((n, r) => n + Math.max(0, Date.parse(r.to) - Date.parse(r.from)), 0);
    return Math.max(0, Math.min(100, Math.round((covered / total) * 100)));
  }
  function badge(res, opts = {}) {
    const s = res.summary;
    if (!s && !opts.bypassed) return null;
    if (!s) return el("span", { class: "sm-badge off", title: "This search read the events; summaries were bypassed" }, icon("layers"), "Events only",
      opts.toggle ? el("button", { type: "button", class: "linkish", text: "Use summaries", onclick: () => opts.toggle(false) }) : null);
    const pct = s.explicit ? 100 : share(s, res.earliest, res.latest);
    return el("span", { class: "sm-badge", title: `${pct}% of the range came from the summary ${s.name} (${s.span} buckets)` + (s.raw && s.raw.length ? "; the rest from the events" : "") },
      icon("bolt"), "From summary ", el("a", { href: "#summaries/" + enc(s.id), text: s.name }), el("span", { class: "sm-badge-pct", text: s.explicit ? "" : ` · ${pct}%` }),
      opts.toggle && !s.explicit ? el("button", { type: "button", class: "linkish", text: "Read the events instead", title: "Run the search again over the events, bypassing the summary", onclick: () => opts.toggle(true) }) : null);
  }

  window.LoglineSummaries = { route, teardown, speedUp, badge, share, icon };
})();
