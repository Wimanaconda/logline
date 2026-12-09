/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The Health page (docs/HEALTH.md), built on the settings kit (kit.js).
   It leads with an answer: one verdict (all good, needs a look, a
   problem) with its reasons, then a status card for CPU, memory, disk,
   ingest, search and ClickHouse that says in words where each stands
   against THIS host: its cores, its memory, its disks, and the marks
   where resource protection acts (GET /api/health/report carries them
   under "guard"). Then the trend charts over index=_metrics, each with
   its normal, busy and high bands from those same marks, the range
   that is usual for this host (the middle 80% of the last week's
   hours) and a line on what it means; the services with their logs
   and restart; the searches running; ingest by input, index and
   sourcetype; every check; and the host's facts. Nothing here changes
   what the engine alarms on: the page only shows it. app.js's helpers
   come from window.Logline and window.LoglineApp. */
(function () {
  "use strict";
  const L = window.Logline, K = L;
  const { $, el, api, can, fmtNum, fmtTime, fmtDate, fmtBytes, theme } = L;
  const { fmtDuration, cssVar, withAlpha, bugReportForm, showServiceLogs } = window.LoglineApp;

  const REFRESH_S = 30;
  // CPU: the engine does not act on it, so these marks are the page's
  // guide (D-R3-health-2): from 70% a host has little room for a burst,
  // from 90% searches queue for the processors.
  const CPU_MARKS = { warn: 70, critical: 90 };
  const USUAL_TTL = 15 * 60e3;
  const view = { r: null, usual: null, usualAt: 0, usualBusy: null, ui: null };
  let healthTimer = null;

  const cap = (t) => String(t || "").replace(/^./, (c) => c.toUpperCase());
  const pct = (v) => `${(+v).toFixed(v < 10 && Math.abs(v % 1) > 0.05 ? 1 : 0)}%`;
  const plural = (n, one, many) => `${fmtNum(n)} ${n === 1 ? one : many || one + "s"}`;
  const fmtCount = (n) => n >= 1e9 ? (n / 1e9).toFixed(1) + "B" : n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M" : n >= 1e4 ? Math.round(n / 1e3) + "k" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(Math.round(n));
  const level = (v, m) => (v >= m.critical ? "high" : v >= m.warn ? "busy" : "normal");
  const GUARD_LEVEL = { ok: "normal", warning: "busy", critical: "high" };
  const LEVEL_WORD = { normal: "Normal", busy: "Busy", high: "High" };
  // Where the engine acts on a figure, its levels are states: busy is a
  // warning, high a failure, as resource protection judges them.
  const ACTED = { normal: "ok", busy: "warn", high: "error" };
  const valid = (t) => t && !String(t).startsWith("0001-");
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  const DEFAULT_GUARD = { running: false, disk: { warn: 80, critical: 90, resume: 85 }, memory: { warn: 85, critical: 95, resume: 90 }, disk_action: "halt", memory_action: "halt", early_minutes: 10, resources: [] };
  const guardOf = (r) => (r && r.guard) || DEFAULT_GUARD;
  const diskAct = (g) => g.off ? "nothing is done (resource protection watches only)" : g.disk_action === "rolloff" ? "Logline deletes the oldest days of events to make room" : "Logline holds new events back until there is room";
  const memAct = (g) => g.off ? "nothing is done (resource protection watches only)" : g.memory_action === "shed" ? "Logline stops the heaviest searches" : "Logline holds new events back";

  // ---- searches over index=_metrics -----------------------------------------------------
  // Two at a time (the per-user cap is two by default), each retried on
  // a 429 while the cap is full.
  let active = 0;
  const waiting = [];
  async function search(body) {
    if (active >= 2) await new Promise((r) => waiting.push(r));
    active++;
    try {
      let res;
      for (let attempt = 0; ; attempt++) {
        res = await api("/api/search", { body });
        if (res.status !== 429 || attempt === 3) break;
        await sleep(1000 * Math.max(1, res.body.retry_after_s || 1));
      }
      return res;
    } finally {
      active--;
      const next = waiting.shift();
      if (next) next();
    }
  }

  // ---- what is usual for this host --------------------------------------------------------
  // One search over the last week in hourly steps; a figure's usual range
  // is the middle 80% of its hours (the 10th to the 90th percentile), once
  // there is a day of them. Kept for a quarter of an hour.
  const USUAL_Q = "index=_metrics (source=host OR source=clickhouse OR source=disk OR source=vector) | timechart span=1h avg(cpu_load_percent) as cpu, max(mem_used) as mem, max(storage_used_pct) as disk, avg(net_rx_bps) as received, avg(selects_ps) as selects, avg(select_avg_ms) as select_ms, avg(inserted_rows_ps) as rows, avg(events_in_ps) as ingest";
  const USUAL_MIN_HOURS = 24;
  async function loadUsual(force) {
    if (!force && view.usualAt && Date.now() - view.usualAt < USUAL_TTL) return view.usual;
    if (view.usualBusy) return view.usualBusy;
    view.usualBusy = (async () => {
      const res = await search({ query: USUAL_Q, earliest: "-7d", latest: "now", limit: 1000 });
      view.usualAt = Date.now();
      view.usual = res.ok ? usualFrom(res.body) : { cols: {}, series: {}, hours: 0, error: res.body.error || "the search failed", forbidden: res.status === 403 };
      view.usualBusy = null;
      return view.usual;
    })();
    return view.usualBusy;
  }
  const quantile = (sorted, q) => {
    const i = (sorted.length - 1) * q, lo = Math.floor(i), hi = Math.ceil(i);
    return sorted[lo] + (sorted[hi] - sorted[lo]) * (i - lo);
  };
  function usualFrom(body) {
    const out = { cols: {}, series: {}, hours: 0 };
    const rows = body.rows || [];
    for (const col of body.columns || []) {
      if (col === "_time") continue;
      // Memory in use and a disk's share are never truly zero: a zero is
      // an hour without samples.
      const zeroGap = col === "mem" || col === "disk";
      const pts = rows.map((r) => [new Date(r._time).getTime(), r[col] == null || r[col] === "" ? null : Number(r[col])])
        .filter((p) => p[1] != null && isFinite(p[1]) && !(zeroGap && p[1] === 0));
      out.series[col] = pts;
      const vals = pts.map((p) => p[1]).sort((a, b) => a - b);
      out.hours = Math.max(out.hours, vals.length);
      if (vals.length >= USUAL_MIN_HOURS) out.cols[col] = [quantile(vals, 0.1), quantile(vals, 0.9)];
    }
    return out;
  }
  const usualRange = (key) => (view.usual && view.usual.cols[key]) || null;
  // usualText says the usual range, or why there is none yet.
  function usualText(key, fmt, per) {
    const u = view.usual;
    if (!u) return "Working out what is usual for this host...";
    if (u.forbidden) return "No usual range: this account may not read index=_metrics.";
    if (u.error) return "No usual range: " + u.error;
    const r = u.cols[key];
    if (!r) return u.hours < USUAL_MIN_HOURS ? `No usual range yet: it needs a day of samples (${plural(u.hours, "hour")} so far).` : "No usual range: no samples of this.";
    const a = fmt(r[0]), b = fmt(r[1]);
    return `Usual for this host: ${a === b ? a : a + " to " + b}${per || ""}.`;
  }

  // ---- small visuals of the page's own (kit gaps: a later lift) ------------------------------
  // bandBar is a value on a track tinted normal, busy and high at the
  // marks, with the usual range bracketed under it. Everything it draws
  // is also said in its label.
  function bandBar({ value, max = 100, marks, usual, fmt = pct, label, state }) {
    const at = (v) => Math.max(0, Math.min(100, (v / max) * 100));
    const track = el("div", { class: "hl-band-track" });
    const zone = (from, to, cls) => { const z = el("span", { class: "hl-band-zone " + cls }); z.style.setProperty("left", at(from) + "%"); z.style.setProperty("width", Math.max(0, at(to) - at(from)) + "%"); return z; };
    if (marks) track.append(zone(0, marks.warn, "is-normal"), zone(marks.warn, marks.critical, "is-busy"), zone(marks.critical, max, "is-high"), tick(at(marks.warn)), tick(at(marks.critical)));
    else track.append(zone(0, max, "is-plain"));
    const fill = el("span", { class: "hl-band-fill is-" + (state || "ok") });
    fill.style.setProperty("width", at(value) + "%");
    const needle = el("span", { class: "hl-band-needle is-" + (state || "ok") });
    needle.style.setProperty("left", at(value) + "%");
    track.append(fill, needle);
    if (usual) {
      const u = el("span", { class: "hl-band-usual" });
      u.style.setProperty("left", at(usual[0]) + "%");
      u.style.setProperty("width", Math.max(1.5, at(usual[1]) - at(usual[0])) + "%");
      track.append(u);
    }
    const words = [`${label}: ${fmt(value)}`, marks ? `busy from ${fmt(marks.warn)}, high from ${fmt(marks.critical)}` : "", usual ? `usual ${fmt(usual[0])} to ${fmt(usual[1])}` : ""].filter(Boolean).join("; ");
    return el("div", { class: "hl-band", role: "img", "aria-label": words }, track);
  }
  function tick(left) {
    const s = el("span", { class: "hl-band-tick" });
    s.style.setProperty("left", left + "%");
    return s;
  }
  // spark is a small line of a series (the last hour's events a minute).
  function spark(values, label) {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 120 28");
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("class", "hl-spark");
    svg.setAttribute("aria-hidden", "true");
    const top = Math.max(1, ...values);
    const pts = values.map((v, i) => `${(i / Math.max(1, values.length - 1)) * 120},${26 - (v / top) * 24}`).join(" ");
    const area = document.createElementNS(NS, "polygon");
    area.setAttribute("points", `0,28 ${pts} 120,28`);
    area.setAttribute("class", "hl-spark-area");
    const line = document.createElementNS(NS, "polyline");
    line.setAttribute("points", pts);
    line.setAttribute("class", "hl-spark-line");
    svg.append(area, line);
    return el("div", { class: "hl-spark-wrap" }, svg, el("span", { class: "kit-sr", text: label }));
  }
  // says is the card's verdict in words: the level, then why.
  const says = (word, text) => el("p", { class: "hl-says" }, el("strong", { text: word + ": " }), el("span", { text }));
  const usualLine = (text) => el("p", { class: "hl-usual" }, K.icon("history", "sm"), el("span", { text }));

  // ---- the page ---------------------------------------------------------------------------
  function jump(id) {
    const n = document.getElementById(id);
    if (!n) return;
    if (n.setOpen && !n.classList.contains("is-open")) n.setOpen(true);
    n.scrollIntoView({ behavior: window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  }

  function build() {
    const root = $("health-root");
    const ui = {};
    ui.checked = el("span", { class: "hl-checked", role: "status" });
    ui.verdict = el("div", { class: "hl-verdict-wrap", "aria-live": "polite" });
    ui.notices = el("div", { class: "kit-callouts" });
    ui.cards = el("div");
    ui.svcNote = el("div");
    ui.services = el("div");
    ui.trendNotice = el("div");
    ui.trendNote = el("p", { class: "kit-hint hl-trend-note" });
    ui.trends = el("div", { class: "hl-charts" });
    ui.searches = el("div");
    ui.ingest = el("div");
    ui.checks = el("div");
    ui.facts = el("div");
    ui.range = rangeControl();
    const logs = $("service-logs");
    ui.secNow = K.section({ id: "hl-now", title: "Right now", icon: "gauge",
      intro: "Each figure against this host: its cores, its memory, its disks, and the marks where Logline acts. A word says where it stands; the bar shows the normal, busy and high zones, and the bracket under it what is usual here.",
      children: [ui.cards, el("div", { class: "kit-sub" }, K.icon("server"), el("span", { text: "Services" })), ui.svcNote, ui.services, logs] });
    ui.secTrends = K.section({ id: "hl-trends", title: "Over time", icon: "pulse",
      intro: "The same figures over the last hour, day or week. The shaded bands are where a figure is busy or high for this host; the blue band is its usual range. Every chart is a search you can open, change or put on a dashboard.",
      actions: [ui.range], children: [bandKey(), ui.trendNote, ui.trendNotice, ui.trends] });
    ui.secSearches = K.section({ id: "hl-searches", title: "Searches running", icon: "search",
      intro: "The searches running now against the slots this host allows at once. A search that holds a slot too long can be cancelled; you see your own, an administrator everyone's.",
      children: [ui.searches] });
    ui.secIngest = K.section({ id: "hl-ingest", title: "Ingest by input", icon: "plug",
      intro: "What came in: events in the last hour and day, by input, index and sourcetype. A silent input, one that normally receives data and got nothing for 15 minutes, comes first.",
      children: [ui.ingest] });
    ui.secChecks = K.section({ id: "hl-checks", title: "Checks", icon: "check-circle",
      intro: "Every check Logline runs on itself (the same as logline doctor), problems first, each with what to do.",
      children: [ui.checks] });
    ui.secFacts = K.section({ id: "hl-facts", title: "About this host", icon: "server", collapsible: true, open: false,
      intro: "The host's size and the figures behind the cards, as plain facts.",
      children: [ui.facts] });
    root.replaceChildren(el("div", { class: "kit-page hl-page" },
      K.pageHeader({
        title: "Health", icon: "heart", docs: "HEALTH.md",
        lead: "How Logline is doing on this host: whether anything needs you, how busy the machine is against what it can take, and what is coming in. Open it when searches feel slow or data seems missing. It refreshes itself every 30 seconds.",
        actions: [ui.checked, K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => { renderHealthPage(); renderTrends(true); loadUsual(true).then(afterUsual); } })],
      }),
      K.howSteps([
        { icon: "check-circle", title: "The answer", text: "One line up top: all good, needs a look, or a problem, and why." },
        { icon: "gauge", title: "Right now", text: "Each figure against this host's size and the marks where Logline acts." },
        { icon: "pulse", title: "Over time", text: "Charts with normal, busy and high bands and what is usual here." },
        { icon: "list", title: "Checks", text: "Every check Logline runs on itself, with what to do." },
      ], { label: "What is on this page" }),
      ui.verdict, ui.notices, ui.secNow, ui.secTrends, ui.secSearches, ui.secIngest, ui.secChecks, ui.secFacts));
    view.ui = ui;
    return ui;
  }

  // The range of the charts: three buttons, one pressed.
  function rangeControl() {
    const box = el("div", { class: "hl-range", role: "group", "aria-label": "Chart range" });
    for (const [k, label] of [["1h", "Hour"], ["24h", "Day"], ["7d", "Week"]]) {
      const b = el("button", { type: "button", class: "hl-range-btn", "data-range": k, "aria-pressed": String(k === trendRange), text: label });
      b.addEventListener("click", () => {
        if (k === trendRange) return;
        trendRange = k;
        try { localStorage.setItem("health-trend-range", trendRange); } catch (err) { /* this page only */ }
        for (const x of box.children) x.setAttribute("aria-pressed", String(x.dataset.range === trendRange));
        buildTrendCards();
        renderTrends(true);
      });
      box.append(b);
    }
    return box;
  }
  function bandKey() {
    const item = (cls, word, text) => el("li", { class: "hl-key-item" }, el("span", { class: "hl-key-swatch " + cls, "aria-hidden": "true" }), el("strong", { text: word }), el("span", { text }));
    return el("ul", { class: "hl-key", "aria-label": "How to read the charts" },
      item("is-normal", "Normal", "no shading: room to spare"),
      item("is-busy", "Busy", "a warning: worth a look if it stays"),
      item("is-high", "High", "where Logline acts, or work slows down"),
      item("is-usual", "Usual", "the middle 80% of this host's last week"));
  }

  async function renderHealthPage() {
    const ui = view.ui && view.ui.verdict.isConnected ? view.ui : build();
    const { ok, body } = await api("/api/health/report");
    clearTimeout(healthTimer);
    healthTimer = setTimeout(() => { if (!$("page-health").hidden) renderHealthPage(); }, REFRESH_S * 1000);
    if (!ok) {
      ui.verdict.replaceChildren(K.callout({ state: "error", title: "The health report did not load.", text: body.error || "failed", action: { label: "Try again", icon: "refresh", onClick: renderHealthPage } }));
      return;
    }
    view.r = body;
    ui.checked.replaceChildren(K.icon("clock", "sm"), el("span", { text: `Checked ${fmtTime(body.checked_at).slice(11, 19)}` }));
    renderAll();
    renderTrends();
    loadUsual().then(afterUsual);
  }
  // afterUsual draws again what the usual ranges feed: the cards and the
  // charts' bands.
  function afterUsual() {
    if (!view.r) return;
    renderNow();
    renderIngest();
    for (const entry of trendCharts.values()) if (entry.series) { if (trendsVisible()) repaint(entry); else entry.stale = true; }
  }

  function renderAll() {
    renderNotices();
    renderNow();
    renderServices();
    renderRunningSearches(view.r.searches);
    renderIngest();
    renderChecks();
    renderFacts();
  }

  // ---- the answer ---------------------------------------------------------------------------
  function renderVerdict(reasons) {
    const r = view.r;
    const errors = reasons.filter((x) => x.state === "error").length, warns = reasons.filter((x) => x.state === "warn").length;
    const st = errors || r.status === "fail" ? "error" : warns || r.status === "warn" ? "warn" : "ok";
    const title = { ok: "All good", warn: "Needs a look", error: "Problem" }[st];
    const sentence = st === "ok" ? "Every check passes and every figure is in its normal range for this host."
      : [errors ? plural(errors, "problem") : "", warns ? plural(warns, "thing") + " to look at" : ""].filter(Boolean).join(" and ") + (errors ? ": something is failing or held back." : "; nothing has stopped.");
    const shown = reasons.slice(0, 5);
    const list = shown.length ? el("ul", { class: "hl-reasons" }, ...shown.map((x) => el("li", { class: "hl-reason" },
      K.chip(x.state, x.state === "error" ? "Problem" : "Look"), el("span", { class: "hl-reason-text", text: x.text }),
      x.jump ? el("button", { type: "button", class: "kit-link", onclick: () => jump(x.jump) }, el("span", { text: "Show" }), K.icon("next", "sm")) : null))) : null;
    const more = reasons.length > shown.length ? el("p", { class: "kit-hint" }, el("span", { text: `And ${reasons.length - shown.length} more under ` }), el("button", { type: "button", class: "kit-link", onclick: () => jump("hl-checks") }, el("span", { text: "Checks" }))) : null;
    const icon = { ok: "check-circle", warn: "alert", error: "error" }[st];
    view.ui.verdict.replaceChildren(el("section", { class: "hl-verdict is-" + st, "aria-label": "Overall health" },
      el("span", { class: "hl-verdict-icon" }, K.icon(icon)),
      el("div", { class: "hl-verdict-text" },
        el("p", { class: "hl-verdict-kicker", text: "Overall" }),
        el("h3", { class: "hl-verdict-title", text: title }),
        el("p", { class: "hl-verdict-sentence", text: sentence }), list, more)));
  }

  function renderNotices() {
    const r = view.r, g = guardOf(r), items = [];
    if (g.halted) items.push({ state: "error", title: "New events are held back.", text: `${cap(g.reason || "a resource is at critical")}${valid(g.since) ? ` (since ${fmtDate(g.since)})` : ""}. Senders keep them and send again once there is room.`,
      action: can("settings.write") ? { label: "Resource protection", href: "#settings/guard" } : null });
    else if (g.shedding) items.push({ state: "error", title: "Memory is critical.", text: "Logline is stopping the heaviest searches and scheduled searches wait until there is room.", action: can("settings.write") ? { label: "Resource protection", href: "#settings/guard" } : null });
    if (!r.installed) items.push({ state: "info", title: "Service control is off here.", text: "This host was not set up by logline install, so the services' state, logs and restart are not available." });
    else if (r.helper_error) items.push({ state: "warn", title: "Service control is unavailable.", text: r.helper_error });
    view.ui.notices.hidden = !items.length;
    view.ui.notices.replaceChildren(...items.map((x) => K.callout(x)));
  }
  // notice is a line after a restart; it goes with the next refresh.
  function notice(state, text) {
    view.ui.notices.hidden = false;
    view.ui.notices.append(K.callout({ state, text }));
  }

  // ---- right now: the six cards ----------------------------------------------------------------
  function renderNow() {
    const r = view.r;
    const cards = [cpuCard(r), memCard(r), diskCard(r), ingestCard(r), searchCard(r), clickhouseCard(r)];
    view.ui.cards.replaceChildren(K.statusRow(cards.map((c) => c.node)));
    const reasons = cards.flatMap((c) => c.reasons || []);
    // A check a card already said in plain words is not said twice.
    const covered = new Set(cards.filter((c) => (c.reasons || []).length).flatMap((c) => c.covers || []));
    for (const c of r.checks || []) {
      if (c.status !== "fail" && c.status !== "warn") continue;
      if (covered.has(c.name)) continue;
      reasons.push({ state: c.status === "fail" ? "error" : "warn", text: `${cap(c.name)}: ${c.message}`, jump: "hl-checks" });
    }
    reasons.sort((a, b) => (a.state === "error" ? 0 : 1) - (b.state === "error" ? 0 : 1));
    renderVerdict(reasons);
    view.ui.secNow.setStatus(cards.some((c) => c.state === "error") ? { state: "error", text: "Something is high" } : cards.some((c) => c.state === "warn") ? { state: "warn", text: "Needs a look" } : { state: "ok", text: "Normal" });
  }

  function cpuCard(r) {
    const s = r.system, cores = s.cpus || 0;
    const coresText = cores ? plural(cores, "core") : "the host";
    let v = s.cpu_pct, fromLoad = false;
    if (v == null && s.load1 && cores) { v = Math.min(100, (100 * s.load1) / cores); fromLoad = true; }
    if (v == null) return { state: "off", node: K.statusCard({ state: "off", stateText: "Not known", icon: "gauge", title: "CPU", value: "Not known", detail: "This host does not say how busy its processors are (Logline reads it from /proc on Linux)." }) };
    const lv = level(v, CPU_MARKS);
    // The engine does not act on CPU: busy is a note, high a look.
    const st = lv === "high" ? "warn" : lv === "busy" ? "info" : "ok";
    const u = usualRange("cpu");
    const detail = fromLoad ? `From the load average: ${s.load1.toFixed(2)} on ${coresText}.` : `Busy over the last half minute${s.load1 ? `; load ${s.load1.toFixed(2)}` : ""}.`;
    const why = { normal: `under ${CPU_MARKS.warn}% is normal here.`, busy: `from ${CPU_MARKS.warn}% the host has little room for a burst; searches may slow.`, high: `from ${CPU_MARKS.critical}% searches wait for the processors. Look for a heavy search, or give the host more cores.` }[lv];
    const reasons = lv === "high" ? [{ state: "warn", text: `CPU is at ${pct(v)} of ${coresText}: high (from ${CPU_MARKS.critical}%).`, jump: "hl-trends" }] : [];
    return { state: st, reasons, node: K.statusCard({ state: st, stateText: LEVEL_WORD[lv], icon: "gauge", title: "CPU", value: `${pct(v)} of ${coresText}`, detail,
      extra: [bandBar({ value: v, marks: CPU_MARKS, usual: u, label: "CPU", state: st === "info" ? "warn" : st }), says(LEVEL_WORD[lv], cap(why)), usualLine(usualText("cpu", pct))],
      action: lv === "high" ? { kind: "link", label: "Searches running", onClick: () => jump("hl-searches") } : null }) };
  }

  function memCard(r) {
    const g = guardOf(r), m = g.memory, s = r.system, c = r.clickhouse || {};
    const res = (g.resources || []).find((x) => x.kind === "memory" && x.total);
    let v, total, free;
    if (res) { v = res.pct; total = res.total; free = res.free; }
    else if (s.ram_total) { v = (100 * (s.ram_total - s.ram_available)) / s.ram_total; total = s.ram_total; free = s.ram_available; }
    if (v == null) return { state: "off", node: K.statusCard({ state: "off", stateText: "Not known", icon: "layers", title: "Memory", value: "Not known", detail: "This host does not say how much memory it has." }) };
    const lv = res && GUARD_LEVEL[res.level] ? GUARD_LEVEL[res.level] : level(v, m);
    const st = ACTED[lv];
    const chLine = c.memory_limit ? ` ClickHouse holds ${fmtBytes(c.memory_used)} of its ${fmtBytes(c.memory_limit)} limit.` : "";
    const worse = res && res.clickhouse_pct > res.host_pct ? " ClickHouse's share of its own limit is the higher figure, so it is the one shown." : "";
    const why = { normal: `under ${m.warn}% is normal here. At ${m.critical}% ${memAct(g)}.`, busy: `past the ${m.warn}% warning mark. At ${m.critical}% ${memAct(g)}.`, high: `at ${m.critical}% or more, ${memAct(g)}. Stop a heavy search, or give the host more memory and run sudo logline tune.` }[lv];
    const reasons = lv === "normal" ? [] : [{ state: st, text: `Memory is at ${pct(v)} of ${fmtBytes(total)}: ${lv === "high" ? "high" : "past the warning mark"} (${lv === "high" ? m.critical : m.warn}%).`, jump: "hl-trends" }];
    return { state: st, reasons, covers: ["resource guard"], node: K.statusCard({ state: st, stateText: LEVEL_WORD[lv], icon: "layers", title: "Memory", value: worse ? `${pct(v)} of ClickHouse's limit` : `${pct(v)} of ${fmtBytes(total)}`,
      detail: `${fmtBytes(free)} free.${chLine}${worse}`,
      extra: [bandBar({ value: v, marks: m, usual: memUsualPct(total), label: "Memory", state: st }), says(LEVEL_WORD[lv], cap(why) + guardNote(g)), usualLine(usualText("mem", fmtBytes))],
      action: lv !== "normal" && can("settings.write") ? { kind: "link", label: "Resource protection", href: "#settings/guard" } : null }) };
  }
  const memUsualPct = (total) => { const u = usualRange("mem"); return u && total ? [100 * u[0] / total, 100 * u[1] / total] : null; };
  const guardNote = (g) => g.running ? "" : " (Resource protection is not running in this engine: these are its default marks.)";

  function diskCard(r) {
    const g = guardOf(r), d = g.disk, s = r.system;
    const disks = (g.resources || []).filter((x) => x.kind === "disk" && x.total);
    let res = disks.slice().sort((a, b) => b.pct - a.pct)[0];
    if (!res && s.disk_total) res = { name: s.data_dir || "the data directory", total: s.disk_total, free: s.disk_free, pct: 100 * (1 - s.disk_free / s.disk_total), headroom: true };
    if (!res) return { state: "off", node: K.statusCard({ state: "off", stateText: "Not known", icon: "disk", title: "Disk", value: "Not known", detail: "The size of the disk under the data directory is not known." }) };
    const lv = GUARD_LEVEL[res.level] || level(res.pct, d);
    let st = ACTED[lv];
    const reasons = [];
    if (lv !== "normal") reasons.push({ state: st, text: `Disk ${res.name} is ${pct(res.pct)} full: ${lv === "high" ? "high" : "past the warning mark"} (${lv === "high" ? d.critical : d.warn}%).`, jump: "hl-trends" });
    // The forecast: the guard's (the last few minutes) when it fills fast,
    // else a line fitted to the last week's hours.
    let fc = "";
    if (res.full_in_min != null && res.full_in_min < 24 * 60) {
      fc = `At the rate it fills now, full in about ${res.full_in_min < 90 ? Math.max(1, Math.round(res.full_in_min)) + " min" : Math.round(res.full_in_min / 60) + " h"}.`;
      if (res.full_in_min < 6 * 60) { reasons.push({ state: "error", text: `Disk ${res.name} fills fast: ${fc.toLowerCase()}`, jump: "trend-disk" }); if (st === "ok") st = "warn"; }
    } else {
      const f = weekForecast();
      if (f) {
        fc = f.flat ? "Not growing over the last week." : `At the last week's rate, full ${f.days < 1 ? "within a day" : f.days > 365 ? "in more than a year" : `in about ${Math.round(f.days)} days`}.`;
        if (!f.flat && f.days < 7) { reasons.push({ state: "warn", text: `Disk ${res.name} fills within a week at the last week's rate.`, jump: "trend-disk" }); if (st === "ok") st = "warn"; }
      }
    }
    if (res.headroom === false) { reasons.push({ state: "warn", text: `Disk ${res.name} has less free space than its largest day of events: ClickHouse may not find room to merge it.`, jump: "hl-trends" }); if (st === "ok") st = "warn"; }
    const why = { normal: `under ${d.warn}% is normal here. At ${d.critical}% ${diskAct(g)}.`, busy: `past the ${d.warn}% warning mark. At ${d.critical}% ${diskAct(g)}. Shorten retention or add space before then.`, high: `at ${d.critical}% or more, ${diskAct(g)}. Free space now: shorten retention, add a disk or roll off old days.` }[lv];
    const many = disks.length > 1 ? ` The fullest of ${disks.length} disks.` : "";
    return { state: st, reasons, covers: ["resource guard"], node: K.statusCard({ state: st, stateText: st === "warn" && lv === "normal" ? "Filling" : LEVEL_WORD[lv], icon: "disk", title: "Disk", value: `${pct(res.pct)} of ${fmtBytes(res.total)}`,
      detail: `${fmtBytes(res.free)} free on ${res.name}.${many}`,
      extra: [bandBar({ value: res.pct, marks: d, usual: usualRange("disk"), label: "Disk used", state: st }), says(LEVEL_WORD[lv], cap(why) + guardNote(g)), fc ? usualLine(fc) : usualLine(usualText("disk", pct))],
      action: st !== "ok" && can("settings.write") ? { kind: "link", label: "Resource protection", href: "#settings/guard" } : null }) };
  }
  // weekForecast fits a line to the last week's hourly fullest disk.
  function weekForecast() {
    const u = view.usual;
    if (!u || !u.series.disk || u.series.disk.length < USUAL_MIN_HOURS) return null;
    return forecastOf([{ name: "disk", data: u.series.disk }], 7 * 86400e3);
  }

  function ingestCard(r) {
    const g = guardOf(r), ing = r.ingest || {};
    const inputs = ing.by_input || [];
    const silent = inputs.filter((x) => x.status === "silent");
    const receiving = inputs.filter((x) => x.status === "receiving").length;
    const u = usualRange("ingest");
    const hourly = u ? [u[0] * 3600, u[1] * 3600] : null;
    const last = ing.last_hour || 0;
    // Like with like: what the inputs received in the last hour (their
    // own counters) against what Vector's inputs usually receive.
    const sampled = inputs.filter((x) => x.status !== "unknown");
    const received = sampled.reduce((n, x) => n + (x.events_1h || 0), 0);
    let st = "ok", word = "Flowing";
    const reasons = [];
    if (g.halted) { st = "error"; word = "Held back"; reasons.push({ state: "error", text: `New events are held back: ${g.reason || "a resource is at critical"}.`, jump: "hl-ingest" }); }
    else if (silent.length) { st = "warn"; word = "Silent input"; reasons.push({ state: "warn", text: `${silent.length === 1 ? "An input stopped" : silent.length + " inputs stopped"} receiving: ${silent.map((x) => x.input).join(", ")}.`, jump: "hl-ingest" }); }
    else if (!last && !ing.last_24h) { st = "off"; word = "No data yet"; }
    else if (hourly && hourly[0] > 0 && sampled.length && received < hourly[0] / 4) { st = "info"; word = "Quieter"; }
    const per = (ing.per_minute || []).map((x) => x.count || 0);
    const inputsLine = inputs.length ? `${fmtNum(receiving)} of ${plural(inputs.length, "input")} receiving now.` : "No inputs set up yet.";
    const why = st === "off" ? "nothing came in over the last day. Add an input to start." : st === "info" ? "well under the usual hour here. Fine at night; otherwise check the senders." : st === "ok" ? "events arrive and are written." : "";
    return { state: st, reasons, covers: silent.length ? ["inputs"] : [], node: K.statusCard({ state: st, stateText: word, icon: "plug", title: "Ingest", value: `${fmtNum(last)} events`,
      detail: `Indexed in the last hour; ${fmtNum(ing.last_24h || 0)} in the last day. ${inputsLine}`,
      extra: [per.length > 1 ? spark(per, `Events a minute over the last hour, up to ${fmtNum(Math.max(...per))}`) : null, why ? says(word, cap(why)) : null, usualLine(sampled.length ? `The inputs received about ${fmtCount(received)} in the last hour. ${usualText("ingest", (v) => fmtCount(v * 3600), " an hour")}` : usualText("ingest", (v) => fmtCount(v * 3600), " received an hour"))],
      action: st === "off" && can("inputs.write") ? { label: "Add an input", href: "#inputs" } : st === "warn" || st === "error" ? { kind: "link", label: "Ingest by input", onClick: () => jump("hl-ingest") } : null }) };
  }

  function searchCard(r) {
    const sr = r.searches;
    if (!sr) return { state: "off", node: K.statusCard({ state: "off", stateText: "Not known", icon: "search", title: "Search", value: "Not known" }) };
    const n = sr.running || 0, cap2 = sr.concurrency || 0;
    const frac = cap2 ? n / cap2 : 0;
    const st = cap2 && n >= cap2 ? "warn" : frac >= 0.75 ? "info" : "ok";
    const word = st === "warn" ? "Full" : st === "info" ? "Busy" : "Room";
    const queued = sr.jobs ? sr.jobs.queued : 0;
    const reasons = st === "warn" ? [{ state: "warn", text: `Every search slot is in use (${n} of ${cap2}): new searches wait.`, jump: "hl-searches" }] : [];
    const why = st === "warn" ? "new searches wait for a slot. Cancel a long one, or raise the slots on Search limits." : st === "info" ? "most slots are in use; a few more and searches wait." : "searches start at once.";
    return { state: st, reasons, node: K.statusCard({ state: st, stateText: word, icon: "search", title: "Search", value: cap2 ? `${n} of ${cap2} slots` : `${n} running`,
      detail: `Searches running at once (${sr.per_user} per user, ${sr.per_admin} per admin).${queued ? ` ${plural(queued, "search job")} waiting.` : ""}`,
      extra: [slots(n, cap2), says(word, cap(why)), usualLine(usualText("select_ms", (v) => `${v < 10 ? v.toFixed(1) : Math.round(v)} ms`, " a query"))],
      action: n ? { kind: "link", label: "Searches running", onClick: () => jump("hl-searches") } : null }) };
  }
  // slots: one pip a slot, filled while a search holds it.
  function slots(n, total) {
    if (!total) return null;
    const show = Math.min(total, 32);
    return el("div", { class: "hl-slots", role: "img", "aria-label": `${n} of ${total} search slots in use` },
      ...Array.from({ length: show }, (_, i) => el("span", { class: "hl-slot" + (i < n ? " is-used" : "") })),
      total > show ? el("span", { class: "kit-hint", text: `+${total - show}` }) : null);
  }

  function clickhouseCard(r) {
    const c = r.clickhouse || {}, g = guardOf(r);
    const svc = (r.services || []).find((x) => x.name === "clickhouse");
    const errCheck = (r.checks || []).find((x) => x.name === "clickhouse errors" && (x.status === "warn" || x.status === "fail"));
    const table = c.parts ? `${fmtNum(c.rows)} events in ${plural(c.parts, "part")}, ${fmtBytes(c.bytes)} on disk${c.uncompressed > c.bytes ? ` (${(c.uncompressed / c.bytes).toFixed(1)}x compressed)` : ""}.` : "The events table is empty.";
    if (c.error) return { state: "error", reasons: [{ state: "error", text: `ClickHouse does not answer: ${c.error}`, jump: "hl-checks" }],
      node: K.statusCard({ state: "error", stateText: "Not answering", icon: "database", title: "ClickHouse", value: "Not answering", detail: c.error, action: { kind: "link", label: "Checks", onClick: () => jump("hl-checks") } }) };
    if (svc && svc.state !== "active") return { state: "error", reasons: [{ state: "error", text: `The ClickHouse service is ${svc.state}.`, jump: "hl-now" }],
      node: K.statusCard({ state: "error", stateText: cap(svc.state), icon: "database", title: "ClickHouse", value: cap(svc.state), detail: `${svc.unit}: ${svc.state}${svc.sub ? " (" + svc.sub + ")" : ""}.` }) };
    let v = null, lv = "normal";
    if (c.memory_limit) { v = (100 * c.memory_used) / c.memory_limit; lv = level(v, g.memory); }
    let st = ACTED[lv];
    const reasons = [];
    if (errCheck) { if (st === "ok") st = "warn"; reasons.push({ state: errCheck.status === "fail" ? "error" : "warn", text: `ClickHouse errors: ${errCheck.message}`, jump: "hl-checks" }); }
    const word = errCheck && lv === "normal" ? "Errors" : LEVEL_WORD[lv];
    const why = v == null ? "it answers." : { normal: `under ${g.memory.warn}% of its own limit is normal. At ${g.memory.critical}% ${memAct(g)}.`, busy: `its memory is past the ${g.memory.warn}% mark of its own limit; heavy searches may fail.`, high: `its memory is at its limit: queries fail rather than the host running out. ${cap(memAct(g))}.` }[lv];
    return { state: st, reasons, covers: errCheck ? ["clickhouse errors"] : [], node: K.statusCard({ state: st, stateText: word, icon: "database", title: "ClickHouse",
      value: v != null ? `${pct(v)} of its memory` : r.versions.clickhouse ? `Version ${r.versions.clickhouse}` : "Answering",
      detail: `${c.memory_limit ? `${fmtBytes(c.memory_used)} of a ${fmtBytes(c.memory_limit)} limit. ` : ""}${table}`,
      extra: [v != null ? bandBar({ value: v, marks: g.memory, label: "ClickHouse memory", state: st }) : null, says(word, cap(why)), usualLine(usualText("rows", (x) => fmtCount(x), " rows written a second"))],
      action: errCheck ? { kind: "link", label: "Checks", onClick: () => jump("hl-checks") } : null }) };
  }

  // ---- services ---------------------------------------------------------------------------------
  function renderServices() {
    const r = view.r, ui = view.ui;
    const control = can("services.control") && !r.helper_error;
    if (!(r.services || []).length) {
      ui.svcNote.replaceChildren(el("p", { class: "kit-hint", text: r.installed ? "No service status: the root helper did not answer." : "The services' state, logs and restart are on hosts set up by logline install." }));
      ui.services.replaceChildren();
      return;
    }
    ui.svcNote.replaceChildren();
    const DOES = { clickhouse: "Stores the events and answers searches.", vector: "Receives the inputs and writes events to ClickHouse.", engine: "This web app, the searches, the alerts and the API." };
    ui.services.replaceChildren(el("div", { class: "kit-cards hl-services" }, ...r.services.map((svc) => {
      const version = { engine: r.versions.engine, clickhouse: r.versions.clickhouse, vector: r.versions.vector }[svc.name] || "";
      const st = svc.state === "active" ? "ok" : svc.state === "activating" ? "warn" : "error";
      const word = svc.state === "active" ? "Running" : svc.state === "activating" ? "Starting" : cap(svc.state || "stopped");
      const running = valid(svc.since);
      const facts = running ? [`Since ${fmtDate(svc.since)}`, `pid ${svc.pid}`, svc.restarts ? `restarted ${svc.restarts}x` : "", svc.memory ? `${fmtBytes(svc.memory)} memory` : ""].filter(Boolean).join(", ") : "Not running.";
      const actions = control ? el("div", { class: "kit-actions hl-svc-actions" },
        K.button("Logs", { icon: "file", size: "sm", onClick: () => { showServiceLogs(svc.name); setTimeout(() => $("service-logs").scrollIntoView({ block: "nearest" }), 50); } }),
        K.button("Restart", { icon: "refresh", size: "sm", kind: "danger", onClick: () => restart(svc) })) : null;
      return K.statusCard({ state: st, stateText: word, icon: svc.name === "clickhouse" ? "database" : svc.name === "vector" ? "route" : "server", title: svc.name,
        value: el("span", { class: "kit-mono", text: version || svc.unit }), detail: `${DOES[svc.name] || ""} ${svc.unit}: ${svc.state}${svc.sub ? " (" + svc.sub + ")" : ""}. ${facts}.`, extra: actions });
    })));
  }
  async function restart(svc) {
    if (!confirm(`Restart ${svc.name}?${svc.name === "engine" ? " The UI will reconnect." : ""}`)) return;
    const res = await api(`/api/services/${svc.name}/restart`, { method: "POST", body: {} });
    notice(res.ok ? "info" : "error", res.ok ? res.body.message : res.body.error);
    setTimeout(renderHealthPage, 3000);
    if (svc.name !== "engine") showServiceLogs(svc.name);
  }

  // ---- searches running ---------------------------------------------------------------------
  // The searches running now, against the caps; the caller's own, or
  // everyone's for an admin, each with a Cancel button.
  function renderRunningSearches(sr) {
    const ui = view.ui;
    if (!ui) return;
    const n = sr ? sr.running || 0 : 0, total = sr ? sr.concurrency || 0 : 0;
    ui.secSearches.setStatus(!sr ? null : total && n >= total ? { state: "warn", text: "Every slot in use" } : { state: n ? "info" : "ok", text: n ? `${n} of ${total} slots` : "None running" });
    const head = sr ? el("div", { class: "hl-search-head" }, slots(n, total),
      el("p", { class: "kit-hint", text: `${n} of ${total} slots in use. Each person may run ${sr.per_user} at once, an administrator ${sr.per_admin}.${sr.jobs ? ` Search jobs: ${sr.jobs.queued} waiting, ${sr.jobs.running} running, ${sr.jobs.kept} finished with results kept.` : ""}` })) : null;
    if (!sr || !sr.searches || !sr.searches.length) {
      ui.searches.replaceChildren(...[head, K.emptyState({ art: "done", title: "No searches running", text: "Nothing holds a slot right now. Searches you or others start show here while they run." })].filter(Boolean));
      return;
    }
    const now = Date.now();
    ui.searches.replaceChildren(head, el("ul", { class: "hl-running" }, ...sr.searches.map((x) =>
      el("li", { class: "hl-run" },
        el("span", { class: "hl-run-icon" }, K.icon("run")),
        el("div", { class: "hl-run-body" },
          el("div", { class: "hl-run-meta" }, el("strong", { text: x.user }), el("span", { class: "kit-hint", text: `running for ${fmtDuration(Math.max(0, Math.round((now - Date.parse(x.started)) / 1000)))}` })),
          el("code", { class: "hl-run-query", text: x.query })),
        K.button("Cancel", { size: "sm", kind: "danger", icon: "x", label: `Cancel ${x.user}'s search`, onClick: async () => {
          const res = await api(`/api/searches/${encodeURIComponent(x.id)}`, { method: "DELETE" });
          if (!res.ok) alert(res.body.error);
          // The search gives its slot back once its query is killed.
          setTimeout(renderHealthPage, 1000);
        } })))));
  }

  // ---- ingest ---------------------------------------------------------------------------------
  // A table that becomes a list of labelled rows on a phone.
  function table(cols, rows, label) {
    return el("div", { class: "hl-table-wrap" }, el("table", { class: "hl-table", "aria-label": label },
      el("thead", null, el("tr", null, ...cols.map((c) => el("th", { scope: "col", class: c.num ? "is-num" : null, text: c.label })))),
      el("tbody", null, ...rows.map((row) => el("tr", null, ...cols.map((c, i) => {
        const v = row[i];
        return el("td", { class: c.num ? "is-num" : null, "data-label": c.label }, ...(v instanceof Node ? [v] : [el("span", { text: v == null ? "" : String(v) })]));
      }))))));
  }
  const INPUT_STATE = { receiving: "ok", silent: "warn", idle: "info", quiet: "off", unknown: "off" };
  const INPUT_WORD = { receiving: "Receiving", silent: "Silent", idle: "Idle", quiet: "Nothing today", unknown: "No samples" };
  function renderIngest() {
    const r = view.r, ing = r.ingest || {}, ui = view.ui;
    const inputs = ing.by_input || [];
    const silent = inputs.filter((x) => x.status === "silent").length;
    ui.secIngest.setStatus(guardOf(r).halted ? { state: "error", text: "Held back" } : silent ? { state: "warn", text: `${silent} silent` } : !ing.last_24h ? { state: "off", text: "Nothing yet" } : { state: "ok", text: "Flowing" });
    const u = usualRange("ingest");
    const facts = K.kvGrid([
      ["Last hour", `${fmtNum(ing.last_hour || 0)} events`],
      ["Last 24 hours", `${fmtNum(ing.last_24h || 0)} events`],
      ["Usually received an hour", u ? `${fmtCount(u[0] * 3600)} to ${fmtCount(u[1] * 3600)}` : "Not known yet"],
      ["Inputs", inputs.length ? `${inputs.filter((x) => x.status === "receiving").length} of ${inputs.length} receiving` : "None enabled"],
    ]);
    const chart = el("article", { class: "hl-chart hl-chart-wide", id: "trend-ingest" },
      el("div", { class: "hl-chart-head" }, el("h4", { class: "hl-chart-title", text: "Events a minute" }), K.tip("Events written to the events table each minute over the last hour, from every input and the platform's own logs.", "About events a minute"),
        el("span", { class: "kit-spacer" })),
      el("p", { class: "hl-chart-note", text: "the last hour, all indexes" }),
      el("div", { class: "hl-chart-body" }, el("div", { class: "hl-chart-empty", text: "Nothing indexed in the last hour." })));
    const byInput = inputs.length ? inputsTable(inputs) : K.emptyState({ art: "target", title: "No inputs yet", text: "An input is where events come in: syslog, files, the HTTP event collector, collectors on other machines.",
      action: can("inputs.write") ? { label: "Add an input", href: "#inputs", icon: "plus" } : null });
    const byIndex = ing.by_index && ing.by_index.length
      ? table([{ label: "Index" }, { label: "Events (24 h)", num: true }, { label: "Last event" }], ing.by_index.map((x) => [el("span", { class: "kit-mono", text: x.index }), fmtNum(x.count), fmtDate(x.last)]), "Events by index")
      : el("p", { class: "kit-hint", text: "Nothing indexed in the last 24 hours." });
    const bySt = ing.by_sourcetype && ing.by_sourcetype.length
      ? table([{ label: "Sourcetype" }, { label: "Events (24 h)", num: true }, { label: "Last hour", num: true }, { label: "Last event" }], ing.by_sourcetype.map((x) => [el("span", { class: "kit-mono", text: x.sourcetype }), fmtNum(x.count), fmtNum(x.last_hour), fmtDate(x.last)]), "Events by sourcetype")
      : el("p", { class: "kit-hint", text: "Nothing indexed in the last 24 hours." });
    ui.ingest.replaceChildren(facts, chart,
      el("div", { class: "kit-sub" }, K.icon("plug"), el("span", { text: "By input" })),
      el("p", { class: "kit-hint hl-sub-intro" }, el("span", { text: "Rates from each input's own counters, sampled every ten seconds; the hour and day figures are estimates from them. " }),
        K.tip("Silent: an input that normally receives data (an event a minute or more over the day) got nothing for 15 minutes. Idle: a few events today, none lately, which is normal for a quiet log. The name opens its rate over the day on the search page.", "About the input states")),
      byInput,
      el("div", { class: "hl-two" },
        el("div", null, el("div", { class: "kit-sub" }, K.icon("database"), el("span", { text: "By index" })), byIndex),
        el("div", null, el("div", { class: "kit-sub" }, K.icon("tag"), el("span", { text: "By sourcetype" })), bySt)));
    drawIngestChart(ing.per_minute || []);
  }
  // Per-input rates, from Vector's source-component samples in
  // index=_metrics; the silent ones come first: they are what the page
  // is for.
  function inputsTable(rows) {
    const order = { silent: 0, receiving: 1, idle: 2, quiet: 3, unknown: 4 };
    rows = rows.slice().sort((a, b) => (order[a.status] - order[b.status]) || (b.events_ps - a.events_ps) || a.input.localeCompare(b.input));
    return table([{ label: "Input" }, { label: "Status" }, { label: "Type" }, { label: "Events/s (5 min)", num: true }, { label: "Bytes/s (5 min)", num: true }, { label: "Last hour", num: true }, { label: "Last 24 h", num: true }, { label: "Last received" }],
      rows.map((x) => {
        const none = x.status === "unknown";
        const last = none ? "" : valid(x.last_active) ? fmtDate(x.last_active) : "never today";
        return [el("a", { href: `#q=${encodeURIComponent(`index=_metrics source=vector_component component=${x.component} | timechart avg(events_in_ps)`)}&earliest=-24h&latest=now`, text: x.input, title: "Its rate over the day, on the search page" }),
          K.chip(INPUT_STATE[x.status] || "off", INPUT_WORD[x.status] || x.status), x.type,
          none ? "" : trendFmt.ps(x.events_ps), none || !x.bytes_bps ? "" : trendFmt.bps(x.bytes_bps), none ? "" : fmtNum(x.events_1h), none ? "" : fmtNum(x.events_24h), last];
      }), "Ingest by input");
  }
  function renderIngestByInput(rows) {
    if (view.r) { view.r.ingest.by_input = rows; renderIngest(); }
  }

  // ---- checks -----------------------------------------------------------------------------------
  const CHECK_STATE = { ok: "ok", warn: "warn", fail: "error", skip: "off" };
  const CHECK_WORD = { ok: "OK", warn: "Warning", fail: "Failing", skip: "Skipped" };
  function renderChecks() {
    const r = view.r, ui = view.ui;
    const checks = r.checks || [];
    const n = { ok: 0, warn: 0, fail: 0, skip: 0 };
    checks.forEach((c) => { if (c.status in n) n[c.status]++; });
    ui.secChecks.setStatus(n.fail ? { state: "error", text: `${n.fail} failing` } : n.warn ? { state: "warn", text: `${n.warn} to look at` } : { state: "ok", text: `All ${n.ok} pass` });
    const rank = { fail: 0, warn: 1, ok: 2, skip: 3 };
    const sorted = checks.slice().sort((a, b) => (rank[a.status] ?? 4) - (rank[b.status] ?? 4));
    const row = (c) => {
      const li = el("li", { class: "hl-check is-" + (CHECK_STATE[c.status] || "off") },
        el("div", { class: "hl-check-head" }, K.chip(CHECK_STATE[c.status] || "off", CHECK_WORD[c.status] || c.status), el("strong", { class: "hl-check-name", text: c.name })),
        el("p", { class: "hl-check-msg", text: c.message }),
        c.fix && c.status !== "ok" ? el("p", { class: "hl-check-fix" }, el("strong", { text: "What to do: " }), el("span", { text: c.fix })) : null);
      if (c.status === "fail" && can("services.control")) {
        // A failing check is a bug report with the check's own words
        // (docs/SELF-LOGGING.md, "Sending a bundle").
        const box = el("div", { class: "hl-report", hidden: "" });
        const text = () => ["Logline bug report", `time: ${new Date().toISOString()}`, `check: ${c.name}`, `status: ${c.status}`, `message: ${c.message}`, c.fix ? `fix: ${c.fix}` : null,
          `engine: ${r.versions.engine || "?"}; clickhouse: ${r.versions.clickhouse || "?"}`, `browser: ${navigator.userAgent}`].filter(Boolean).join("\n");
        li.append(el("div", { class: "kit-actions" }, K.button("Report to the maintainers", { size: "sm", icon: "send", onClick: () => {
          if (box.hidden) box.replaceChildren(bugReportForm(`Check failed: ${c.name}`, text));
          box.hidden = !box.hidden;
        } })), box);
      }
      return li;
    };
    const open = sorted.filter((c) => c.status === "fail" || c.status === "warn");
    const rest = sorted.filter((c) => !(c.status === "fail" || c.status === "warn"));
    const restList = el("ul", { class: "hl-checks", hidden: "" }, ...rest.map(row));
    const toggle = rest.length ? K.button(`Show the ${plural(rest.length, "check")} that pass${rest.length === 1 ? "es" : ""} or were skipped`, { kind: "ghost", size: "sm", icon: "chevron" }) : null;
    if (toggle) {
      toggle.setAttribute("aria-expanded", "false");
      toggle.addEventListener("click", () => {
        restList.hidden = !restList.hidden;
        toggle.setAttribute("aria-expanded", String(!restList.hidden));
        toggle.lastChild.textContent = restList.hidden ? `Show the ${plural(rest.length, "check")} that pass${rest.length === 1 ? "es" : ""} or were skipped` : "Hide them";
      });
    }
    ui.checks.replaceChildren(
      K.bar([{ value: n.ok, state: "ok", text: "Pass" }, { value: n.warn, state: "warn", text: "Warning" }, { value: n.fail, state: "error", text: "Failing" }, { value: n.skip, state: "off", text: "Skipped" }], { label: "Checks" }),
      open.length ? el("ul", { class: "hl-checks" }, ...open.map(row)) : el("p", { class: "hl-allpass" }, K.icon("check-circle", "sm"), el("span", { text: "Every check passes." })),
      toggle, restList);
  }

  // ---- the host's facts --------------------------------------------------------------------------
  function renderFacts() {
    const r = view.r, s = r.system, c = r.clickhouse || {}, sr = r.searches;
    const kv = [
      ["Host", `${s.hostname || "this host"}, ${plural(s.cpus || 0, "CPU")}${s.load1 ? ", load " + s.load1.toFixed(2) : ""}${s.cpu_pct != null ? `, ${pct(s.cpu_pct)} busy` : ""}`],
      ["Memory", s.ram_total ? `${fmtBytes(s.ram_available)} available of ${fmtBytes(s.ram_total)}` : "unknown"],
      ["Disk", s.disk_total ? `${fmtBytes(s.disk_free)} free of ${fmtBytes(s.disk_total)} (${Math.round((100 * s.disk_free) / s.disk_total)}%)` : "unknown"],
      ["ClickHouse memory", c.memory_limit ? `${fmtBytes(c.memory_used)} used of ${fmtBytes(c.memory_limit)} limit` : (c.error || "unknown")],
      ["Events table", c.parts ? `${fmtNum(c.rows)} rows, ${fmtBytes(c.bytes)} on disk (${c.uncompressed > c.bytes ? (c.uncompressed / c.bytes).toFixed(1) + "x compressed, " : ""}${fmtNum(c.parts)} parts, ${c.oldest_day} to ${c.newest_day})` : "empty"],
      ["Engine", `${r.versions.engine}, up ${fmtDuration(s.engine_uptime_s)}${r.budget.max_events ? ", " + fmtNum(r.budget.max_events) + " events per search" : ""}`],
      ["Vector buffer", r.budget.vector_buffer ? fmtBytes(r.budget.vector_buffer) + " on disk" : "default"],
    ];
    if (sr) kv.push(["Searches", `${sr.running} running of ${sr.concurrency} at once (${sr.per_user} per user, ${sr.per_admin} per admin)`]);
    if (sr && sr.jobs) kv.push(["Search jobs", `${sr.jobs.queued} queued, ${sr.jobs.running} running, ${sr.jobs.kept} finished with results kept`]);
    const g = guardOf(r);
    kv.push(["Resource protection", `${g.running ? (g.off ? "watch only" : "on") : "not running in this engine"}: disks warn at ${g.disk.warn}%, act at ${g.disk.critical}%; memory warns at ${g.memory.warn}%, acts at ${g.memory.critical}%`]);
    view.ui.facts.replaceChildren(K.kvGrid(kv));
  }

  // ---- health trends ---------------------------------------------------------
  // Each chart is a search over index=_metrics, run through /api/search
  // like any other and linked to the search page, so what the page draws
  // is what anyone can search and put on a dashboard. A service keeps its
  // colour on every chart; the charts animate from one refresh to the next.
  const trendRanges = {
    "1h": { earliest: "-1h", span: "1m", label: "hour", refreshS: 30 },
    "24h": { earliest: "-24h", span: "10m", label: "day", refreshS: 300 },
    "7d": { earliest: "-7d", span: "1h", label: "week", refreshS: 900 },
  };
  let trendRange = "1h";
  try { const r = localStorage.getItem("health-trend-range"); if (trendRanges[r]) trendRange = r; } catch (e) { /* no storage: the hour */ }
  const trendFixed = { host: 1, engine: 2, vector: 3, clickhouse: 4, received: 1, sent: 2, selects: 1, inserts: 2, "select ms": 5, rows: 6, events: 1 };
  const trendSlots = new Map();
  function trendColor(name, palette) {
    if (trendFixed[name]) return palette[trendFixed[name] - 1];
    if (!trendSlots.has(name)) trendSlots.set(name, 6 + trendSlots.size);
    return palette[(trendSlots.get(name) - 1) % palette.length];
  }
  const trendFmt = {
    pct: (v) => `${(+v).toFixed(v < 10 ? 1 : 0)}%`,
    bytes: (v) => fmtBytes(v),
    bps: (v) => fmtBytes(v) + "/s",
    ps: (v) => `${fmtNum(Math.round(v * 100) / 100)}/s`,
    ms: (v) => `${(+v).toFixed(v < 10 ? 2 : 0)} ms`,
    count: (v) => fmtNum(Math.round(v)),
  };
  // A chart's bands: the marks where the figure is busy and high on this
  // host (resource protection's for memory and disks, the page's guide
  // for CPU), with the axis's top; none for a figure without marks.
  const bandsOf = {
    cpu: () => ({ marks: CPU_MARKS, max: 100 }),
    mem: (r) => {
      const g = guardOf(r), res = (g.resources || []).find((x) => x.kind === "memory" && x.total);
      const total = (res && res.total) || (r && r.system.ram_total);
      return total ? { marks: { warn: (g.memory.warn / 100) * total, critical: (g.memory.critical / 100) * total }, max: total } : null;
    },
    disk: (r) => ({ marks: guardOf(r).disk, max: 100 }),
  };
  // charts: one search may feed several charts, each taking some of its
  // columns; every chart has one unit and so one axis. means is the line
  // under it: what the figure is and what to do when it is high.
  const trendSearches = [
    { q: (s) => `index=_metrics (source=host OR source=service) | eval series=if(source="host", "host", service) | timechart span=${s} avg(cpu_load_percent) by series`,
      charts: [{ id: "cpu", title: "CPU", note: "share of the whole host, by service", unit: "pct", bands: "cpu", usual: "cpu", usualSeries: "host",
        tip: "The host line is all of the machine's processors; a service's line is its share of the whole host, so the services add up to at most the host.",
        means: () => `How hard the processors work. Short peaks during big searches are normal; if it stays in the high band (from ${CPU_MARKS.critical}%), searches queue: look for a heavy search or give the host more cores.` }] },
    { q: (s) => `index=_metrics (source=host OR source=service) | eval series=if(source="host", "host", service) | timechart span=${s} max(mem_used) by series`,
      charts: [{ id: "mem", title: "Memory", note: "host: in use; services: their own", unit: "bytes", zeroIsGap: true, bands: "mem", usual: "mem", usualSeries: "host",
        tip: "Drawn against the host's whole memory. A service's figure includes the file cache the kernel charges to it, which it gives back when memory is needed.",
        means: (r) => { const g = guardOf(r); return `Memory in use on the host. At ${g.memory.critical}% ${memAct(g)} so the host does not run out. If it stays high, give the host more memory and run sudo logline tune.`; } }] },
    { q: (s) => `index=_metrics source=disk | timechart span=${s} max(storage_used_pct) by disk`,
      charts: [{ id: "disk", title: "Disk used", note: "by disk", unit: "pct", forecast: true, zeroIsGap: true, bands: "disk", usual: "disk",
        tip: "Every disk Logline writes to. On the day and week ranges a dashed line carries each disk's trend forward to when it would be full.",
        means: (r) => { const g = guardOf(r); return `How full each disk is. At ${g.disk.critical}% ${diskAct(g)}. If it climbs, shorten retention, add a disk or move old days to a cold tier.`; } }] },
    { q: (s) => `index=_metrics source=service | eval io=read_bps + write_bps | timechart span=${s} avg(io) by service`,
      charts: [{ id: "io", title: "Disk I/O", note: "read and written, by service", unit: "bps",
        tip: "Bytes read plus written each second, from each service's own counters.",
        means: () => "How much each service reads and writes. Merges and big searches come in bursts; steady high I/O with slow searches means the disk is the limit." }] },
    { q: (s) => `index=_metrics source=host | timechart span=${s} avg(net_rx_bps) as received, avg(net_tx_bps) as sent`,
      charts: [{ id: "net", title: "Network", note: "all interfaces but loopback", unit: "bps", usual: "received", usualSeries: "received",
        tip: "Bytes a second in and out of the host. The usual range is for what is received.",
        means: () => "Data in and out of the host. Received follows what senders send; a sudden drop to nothing can mean the senders or the network stopped." }] },
    { q: (s) => `index=_metrics source=clickhouse | timechart span=${s} avg(selects_ps) as selects, avg(inserts_ps) as inserts, avg(select_avg_ms) as "select ms", avg(inserted_rows_ps) as rows`,
      charts: [{ id: "chq", title: "ClickHouse queries", note: "per second", unit: "ps", cols: ["selects", "inserts"], usual: "selects", usualSeries: "selects",
        tip: "Selects are searches, dashboards and alerts reading; inserts are batches of events written. The usual range is for selects.",
        means: () => "Queries ClickHouse answers each second. Inserts follow ingest; selects follow searches, dashboards and alerts." },
      { id: "chlat", title: "ClickHouse select time", note: "average per query", unit: "ms", cols: ["select ms"], usual: "select_ms", usualSeries: "select ms",
        tip: "The average time ClickHouse took per select, over the step.",
        means: () => "How long a query takes. Above its usual range searches feel slow: look under Searches running for a heavy one, or at CPU and disk I/O." },
      { id: "chrows", title: "Rows inserted", note: "per second, into ClickHouse", unit: "ps", cols: ["rows"], usual: "rows", usualSeries: "rows",
        tip: "Events written each second, from every input and the platform's own logs.",
        means: () => "Events written each second. It follows what the inputs receive; a drop to nothing while senders send means ingestion stopped: check the inputs and resource protection." }] },
  ];
  const trendCharts = new Map(); // chart id -> { chart, series, c, forecast }
  // The charts move to their new values on a refresh, unless the user
  // asked the system for less motion: then they jump.
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  let trendRun = 0;
  const trendLast = {};
  function trendSearchHash(query, range) {
    const q = new URLSearchParams(); q.set("q", query); q.set("earliest", range.earliest); q.set("latest", "now");
    return "#" + q.toString();
  }
  function buildTrendCards() {
    const range = trendRanges[trendRange];
    for (const [id, entry] of trendCharts) {
      if (id === "ingest") continue;
      if (entry.chart) entry.chart.dispose();
      trendCharts.delete(id);
    }
    view.ui.trends.replaceChildren(...trendSearches.flatMap((s) => s.charts.map((c) => el("article", { class: "hl-chart", id: "trend-" + c.id },
      el("div", { class: "hl-chart-head" }, el("h4", { class: "hl-chart-title", text: c.title }), K.tip(c.tip, `About the ${c.title.toLowerCase()} chart`), el("span", { class: "kit-spacer" }),
        el("a", { class: "kit-link", href: trendSearchHash(s.q(range.span), range), title: "Open this chart's search on the search page" }, el("span", { text: "Search" }), K.icon("external", "sm"))),
      el("p", { class: "hl-chart-note", text: c.note }),
      el("div", { class: "hl-chart-body" }, el("div", { class: "hl-chart-empty", text: "Loading" })),
      el("div", { class: "hl-chart-key" }),
      el("p", { class: "hl-chart-means" }, el("strong", { text: "What it means: " }), el("span", { text: c.means(view.r) })),
      c.forecast ? el("p", { class: "hl-chart-forecast" }) : null))));
  }
  async function renderTrends(force) {
    if (!view.ui) return;
    const range = trendRanges[trendRange];
    if (!force && trendLast[trendRange] && Date.now() - trendLast[trendRange] < range.refreshS * 1000 - 1000) return;
    if (!view.ui.trends.children.length) buildTrendCards();
    trendLast[trendRange] = Date.now();
    const run = ++trendRun, key = trendRange;
    view.ui.trendNote.textContent = `The last ${range.label}, in ${range.span === "1m" ? "one-minute" : range.span === "10m" ? "ten-minute" : "one-hour"} steps.`;
    let empty = 0, forbidden = "";
    await Promise.all(trendSearches.map(async (s) => {
      const res = await search({ query: s.q(range.span), earliest: range.earliest, latest: "now", limit: 1000 });
      if (run !== trendRun || key !== trendRange) return;
      for (const c of s.charts) {
        // Every chart searches index=_metrics as the viewer: a role that
        // may not read it fails every search the same way, which is one
        // notice for the section, not eight red cards.
        if (res.status === 403) { forbidden = res.body.error || "forbidden"; empty++; continue; }
        if (!res.ok) { showTrendMessage(c, res.body.error || "search failed", true); continue; }
        if (!drawTrend(c, res.body)) empty++;
      }
    }));
    if (run !== trendRun) return;
    const total = trendSearches.reduce((n, s) => n + s.charts.length, 0);
    let text = "";
    if (forbidden) text = `This account may not read index=_metrics (${forbidden}), so there are no charts to draw; a role that reads it sees them here.`;
    else if (empty === total) text = "No samples in index=_metrics for this range. The engine writes one every ten seconds unless serve --metrics-interval is 0.";
    view.ui.trendNotice.replaceChildren(...(text ? [K.callout({ state: "info", text })] : []));
    // With nothing to draw the notice stands alone; the cards come back,
    // sized to the grid they were hidden in, with the first sample.
    const grid = view.ui.trends, wasHidden = grid.hidden;
    grid.hidden = !!text;
    view.ui.secTrends.setStatus(forbidden ? { state: "off", text: "Not readable" } : text ? { state: "off", text: "No samples" } : null);
    if (wasHidden && !text) showTrends();
  }
  function showTrendMessage(c, text, isError) {
    const card = $("trend-" + c.id);
    if (!card) return;
    const entry = trendCharts.get(c.id);
    if (entry) { if (entry.chart) entry.chart.dispose(); trendCharts.delete(c.id); }
    card.querySelector(".hl-chart-body").replaceChildren(el("div", { class: "hl-chart-empty" + (isError ? " is-error" : ""), text }));
    const fc = card.querySelector(".hl-chart-forecast"); if (fc) fc.textContent = "";
  }
  // trendSeries turns a timechart result into ECharts series: the
  // trailing bucket the range ends in is dropped while it is still empty.
  function trendSeries(c, res) {
    const cols = (c.cols || res.columns.filter((x) => x !== "_time")).filter((x) => res.columns.includes(x));
    const rows = res.rows.slice();
    // timechart leaves a bucket without samples null for avg and max and
    // fills it with 0 for count (#252); a null cell, or a row of zeros from
    // a count chart, is a gap (the engine was not running), drawn as one.
    // Where a true zero cannot happen (memory in use, a disk's used share)
    // every zero is a series' missing bucket too.
    const blank = (r) => cols.every((x) => r[x] == null || Number(r[x]) === 0);
    while (rows.length && blank(rows[rows.length - 1])) rows.pop();
    if (!rows.length || rows.every(blank)) return null;
    const value = (r, name) => r[name] == null || blank(r) || (c.zeroIsGap && Number(r[name]) === 0) ? null : Number(r[name]);
    return cols.map((name) => ({ name, data: rows.map((r) => [new Date(r._time).getTime(), value(r, name)]) }));
  }
  // forecastOf fits a line to each disk's used share over the range and
  // returns the one that fills soonest, with its projection to 100%.
  function forecastOf(series, rangeMS) {
    let best = null;
    for (const s of series) {
      const pts = s.data.filter((p) => p[1] != null);
      if (pts.length < 6) continue;
      const n = pts.length, mx = pts.reduce((a, p) => a + p[0], 0) / n, my = pts.reduce((a, p) => a + p[1], 0) / n;
      let sxy = 0, sxx = 0;
      for (const [x, y] of pts) { sxy += (x - mx) * (y - my); sxx += (x - mx) * (x - mx); }
      if (!sxx) continue;
      const slope = sxy / sxx, last = pts[n - 1];
      const at = (x) => my + slope * (x - mx);
      if (slope <= 0) { if (!best) best = { name: s.name, flat: true }; continue; }
      const full = mx + (100 - my) / slope;
      if (!best || best.flat || full < best.full) {
        const end = Math.min(full, last[0] + rangeMS);
        best = { name: s.name, full, days: (full - last[0]) / 86400000, line: [[last[0], at(last[0])], [end, at(end)]] };
      }
    }
    return best;
  }
  function drawTrend(c, res) {
    const card = $("trend-" + c.id);
    if (!card || typeof echarts === "undefined") return false;
    const series = trendSeries(c, res);
    if (!series) { showTrendMessage(c, "No samples in this range."); return false; }
    let entry = trendCharts.get(c.id);
    if (!entry) { entry = { chart: null }; trendCharts.set(c.id, entry); }
    entry.c = c; entry.series = series; entry.card = card;
    const fc = card.querySelector(".hl-chart-forecast");
    entry.forecast = null;
    // An hour of samples says little about how fast a disk fills; the
    // forecast is drawn for the day and the week.
    if (c.forecast && trendRange === "1h") fc.textContent = "The fill forecast is drawn on the Day and Week ranges.";
    else if (c.forecast) {
      const rangeMS = { "24h": 86400e3, "7d": 7 * 86400e3 }[trendRange];
      const f = forecastOf(series, rangeMS);
      entry.forecast = f && !f.flat ? f : null;
      const label = trendRanges[trendRange].label;
      fc.textContent = !f ? "Not enough samples for a forecast yet."
        : f.flat ? `Not growing over the last ${label}.`
        : `At the last ${label}'s rate, ${f.name} is full ${f.days < 1 ? "within a day" : f.days > 365 ? "in more than a year" : `in about ${Math.round(f.days)} days`}${f.days <= 365 ? ` (${fmtDate(new Date(f.full).toISOString())})` : ""}.`;
    }
    // A search that was in flight when the user left the page lands on a
    // hidden page, where the chart's box is 0x0 and ECharts would draw
    // nothing: the data waits for showTrends.
    if (trendsVisible()) paintTrend(entry); else entry.stale = true;
    return true;
  }
  function trendsVisible() { return !$("page-health").hidden; }
  // showTrends runs when the Health page comes back on screen: a chart
  // that got its data while the page was hidden is drawn now, and one
  // drawn earlier takes the size the box has now.
  function showTrends() {
    for (const entry of trendCharts.values()) {
      if (entry.stale) repaint(entry);
      else if (entry.chart) entry.chart.resize();
    }
  }
  // The key under a chart, in words: where its bands are and its usual
  // range, so nothing is said by the shading alone.
  function chartKey(c, b, usual, fmt) {
    const parts = [];
    if (b) parts.push(el("span", { class: "hl-key-item" }, el("span", { class: "hl-key-swatch is-busy", "aria-hidden": "true" }), el("span", { text: `Busy from ${fmt(b.marks.warn)}` })),
      el("span", { class: "hl-key-item" }, el("span", { class: "hl-key-swatch is-high", "aria-hidden": "true" }), el("span", { text: `High from ${fmt(b.marks.critical)}` })));
    if (usual) parts.push(el("span", { class: "hl-key-item" }, el("span", { class: "hl-key-swatch is-usual", "aria-hidden": "true" }), el("span", { text: `Usual ${fmt(usual[0])} to ${fmt(usual[1])}${c.usualSeries && c.usualSeries !== "host" ? ` (${c.usualSeries})` : ""}` })));
    else if (c.usual) parts.push(el("span", { class: "kit-hint", text: usualText(c.usual, fmt) }));
    if (!b && !c.usual) parts.push(el("span", { class: "kit-hint", text: "No marks for this figure: compare it with its own past on the Day and Week ranges." }));
    return parts;
  }
  function paintTrend(entry) {
    const { c, series } = entry;
    const card = $("trend-" + c.id);
    if (!card) return;
    if (!entry.chart || !entry.box || !entry.box.isConnected) {
      if (entry.chart) entry.chart.dispose();
      entry.box = el("div", { class: "hl-chart-box" });
      card.querySelector(".hl-chart-body").replaceChildren(entry.box);
      entry.chart = echarts.init(entry.box, null, { renderer: "canvas" });
    }
    entry.stale = false;
    const fmt = trendFmt[c.unit];
    const b = c.bands && view.r ? bandsOf[c.bands](view.r) : null;
    const usual = c.usual ? usualRange(c.usual) : null;
    card.querySelector(".hl-chart-key").replaceChildren(...chartKey(c, b, usual, fmt));
    const means = card.querySelector(".hl-chart-means span");
    if (means && view.r) means.textContent = c.means(view.r);
    paint(entry.chart, { series, fmt, bands: b, usual, forecast: entry.forecast, max: b ? b.max : c.unit === "pct" ? 100 : undefined });
  }
  // paint draws one chart: its lines, the busy and high bands, the usual
  // range and a forecast, in the theme's colours.
  function paint(chart, { series, fmt, bands, usual, forecast, max }) {
    const palette = []; for (let i = 1; i <= 10; i++) palette.push(cssVar("--chart-" + i));
    const text = cssVar("--text"), muted = cssVar("--muted"), border = cssVar("--border"), panel = cssVar("--panel");
    const warnC = cssVar("--warn"), badC = cssVar("--bad"), accent = cssVar("--accent");
    const label = (name, color) => ({ show: true, position: "insideLeft", color, fontSize: 10, fontWeight: 600, formatter: name });
    const areas = [];
    if (bands) {
      areas.push([{ yAxis: bands.marks.warn, itemStyle: { color: withAlpha(warnC, 0.08) }, label: label("busy", muted) }, { yAxis: bands.marks.critical }]);
      areas.push([{ yAxis: bands.marks.critical, itemStyle: { color: withAlpha(badC, 0.1) }, label: label("high", muted) }, { yAxis: bands.max }]);
    }
    if (usual) areas.push([{ yAxis: usual[0], itemStyle: { color: withAlpha(accent, 0.13), borderColor: withAlpha(accent, 0.45), borderWidth: 1, borderType: "dashed" }, label: { show: false } }, { yAxis: Math.max(usual[1], usual[0] * 1.001 + 1e-9) }]);
    const out = series.map((s, i) => {
      const color = trendColor(s.name, palette);
      return { name: s.name, type: "line", data: s.data, smooth: 0.25, showSymbol: false, symbol: "circle", symbolSize: 8, connectNulls: false,
        lineStyle: { width: 2, color }, itemStyle: { color }, emphasis: { focus: "series" },
        areaStyle: series.length === 1 ? { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: withAlpha(color, 0.3) }, { offset: 1, color: withAlpha(color, 0.02) }]) } : undefined,
        markArea: i === 0 && areas.length ? { silent: true, data: areas } : undefined };
    });
    if (forecast) {
      const color = trendColor(forecast.name, palette);
      out.push({ name: forecast.name + " forecast", type: "line", data: forecast.line, showSymbol: false, silent: true,
        lineStyle: { width: 1.5, type: "dashed", color }, itemStyle: { color }, tooltip: { show: false } });
    }
    const axis = { axisLine: { lineStyle: { color: border } }, axisTick: { show: false }, axisLabel: { color: muted, hideOverlap: true } };
    chart.setOption({
      color: palette, backgroundColor: "transparent", animation: !reducedMotion.matches, animationDuration: 600, animationDurationUpdate: 600,
      textStyle: { color: text, fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif" },
      grid: { left: 4, right: 12, top: 12, bottom: series.length > 1 ? 28 : 4, containLabel: true },
      legend: { show: series.length > 1, bottom: 0, type: "scroll", icon: "circle", itemWidth: 8, itemHeight: 8, textStyle: { color: muted },
        data: series.map((s) => s.name), pageTextStyle: { color: muted }, pageIconColor: muted, pageIconInactiveColor: border },
      // richText draws the tooltip on the canvas: an HTML tooltip's
      // colour markers are inline styles, which the page's CSP refuses.
      tooltip: { trigger: "axis", confine: true, renderMode: "richText", backgroundColor: panel, borderColor: border, borderWidth: 1, padding: 8,
        textStyle: { color: text, fontSize: 12, lineHeight: 18 },
        axisPointer: { type: "line", lineStyle: { color: muted } },
        formatter: (items) => fmtTime(new Date(items[0].axisValue).toISOString()).slice(0, 16).replace("T", " ") +
          items.filter((i) => i.value[1] != null && !i.seriesName.endsWith(" forecast")).map((i) => `\n${i.marker}${i.seriesName}: ${fmt(i.value[1])}`).join("") },
      xAxis: { type: "time", ...axis, splitLine: { show: false } },
      yAxis: { type: "value", min: 0, max: max != null ? max : undefined,
        ...axis, axisLine: { show: false }, axisLabel: { color: muted, formatter: (v) => fmt(v) },
        splitLine: { lineStyle: { color: border, type: "dashed" } } },
      series: out,
    }, { replaceMerge: ["series"] });
  }
  // The last hour's events a minute, from the report. No usual band:
  // the table counts every index, the platform's own samples included,
  // which Vector's counters do not.
  function drawIngestChart(rows) {
    const card = $("trend-ingest");
    if (!card || typeof echarts === "undefined") return;
    const prev = trendCharts.get("ingest");
    if (prev && prev.chart) prev.chart.dispose();
    trendCharts.delete("ingest");
    if (rows.length < 2) return;
    // The minute under way is still filling: it is left out.
    const minute = Math.floor(Date.now() / 60000) * 60000;
    const pts = rows.map((x) => [new Date(x._time).getTime(), x.count]).filter((p) => p[0] < minute);
    if (pts.length < 2) return;
    const entry = { c: { id: "ingest" }, series: [{ name: "events", data: pts }], ingest: true };
    trendCharts.set("ingest", entry);
    if (trendsVisible()) paintIngest(entry); else entry.stale = true;
  }
  function paintIngest(entry) {
    const card = $("trend-ingest");
    if (!card) return;
    if (!entry.chart || !entry.box || !entry.box.isConnected) {
      if (entry.chart) entry.chart.dispose();
      entry.box = el("div", { class: "hl-chart-box" });
      card.querySelector(".hl-chart-body").replaceChildren(entry.box);
      entry.chart = echarts.init(entry.box, null, { renderer: "canvas" });
    }
    entry.stale = false;
    paint(entry.chart, { series: entry.series, fmt: trendFmt.count });
  }
  // repaint draws a chart of either kind again (new data, a new theme).
  function repaint(entry) { if (entry.ingest) paintIngest(entry); else paintTrend(entry); }
  theme.listeners.push(() => { for (const entry of trendCharts.values()) if (entry.series) { if (trendsVisible()) repaint(entry); else entry.stale = true; } });
  window.addEventListener("resize", () => { for (const { chart } of trendCharts.values()) if (chart) chart.resize(); });

  window.LoglineHealth = { render: renderHealthPage, showTrends, renderTrends, renderRunningSearches, renderIngestByInput };
})();
