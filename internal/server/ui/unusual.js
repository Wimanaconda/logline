/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The Unusual activity page (docs/BASELINES.md): alerts that learn what is
   usual for every entity a search names and fire when one leaves it. The
   list with its templates; the guided builder, whose chart of the metric
   against its expected band and whose backtest follow the sensitivity
   slider as it moves; and an alert's page with the chart, its entities
   (suppress, let fire again, reset; previewed, then made, then followed),
   its builds and its settings. Loaded after app.js, which hands over its
   helpers as window.Logline and routes #unusual here. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtTime, ago, docLink, can } = L;
  const enc = encodeURIComponent;
  const root = () => document.getElementById("page-unusual");
  const isSet = (t) => t && !String(t).startsWith("0001-");
  const plural = (n, word, words) => `${fmtNum(n)} ${n === 1 ? word : (words || word + "s")}`;
  const cap = (s) => s ? s[0].toUpperCase() + s.slice(1) : s;
  const put = (node, ...kids) => { if (node) node.replaceChildren(...kids.filter((k) => k != null && k !== false)); };
  const reduced = () => window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const SEP = "\x1f";

  // ---- icons ------------------------------------------------------------------------
  const ICONS = {
    pulse: ["M3 12h4l2.5-6 5 12 2.5-6h4"],
    spike: ["M3 18h4l3-11 3 7 2-4h6"],
    drop: ["M3 6h4l3 11 3-7 2 4h6"],
    sparkle: ["M12 3l1.8 5.2L19 10l-5.2 1.8L12 17l-1.8-5.2L5 10l5.2-1.8z", "M19 16l.8 2.2L22 19l-2.2.8L19 22l-.8-2.2L16 19l2.2-.8z"],
    star: ["M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8-4.3-4.1 5.9-.9z"],
    lock: [{ r: [5, 11, 14, 10, 2] }, "M8 11V8a4 4 0 0 1 8 0v3"],
    upload: ["M12 15V4", "M7.5 8.5L12 4l4.5 4.5", "M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"],
    network: [{ r: [9, 3, 6, 5, 1.5] }, { r: [3, 16, 6, 5, 1.5] }, { r: [15, 16, 6, 5, 1.5] }, "M12 8v4", "M6 16v-2h12v2"],
    alert: ["M12 3.5L2.5 20h19z", "M12 10v4.5", "M12 17.4v.1"],
    globe: [{ c: [12, 12, 9] }, "M3 12h18", "M12 3c2.6 2.6 3.8 5.6 3.8 9s-1.2 6.4-3.8 9c-2.6-2.6-3.8-5.6-3.8-9S9.4 5.6 12 3z"],
    user: [{ c: [12, 8, 4] }, "M4.5 20.5a7.5 7.5 0 0 1 15 0"],
    terminal: [{ r: [3, 4, 18, 16, 2] }, "M7 9l3 3-3 3", "M12.5 15H17"],
    search: [{ c: [11, 11, 6.5] }, "M20 20l-4.2-4.2"],
    plus: ["M12 5v14", "M5 12h14"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    info: [{ c: [12, 12, 9] }, "M12 11v5.5", "M12 7.6v.1"],
    clock: [{ c: [12, 12, 9] }, "M12 7.5V12l3 2"],
    sliders: ["M4 6h10", "M18 6h2", { c: [16, 6, 2] }, "M4 12h4", "M12 12h8", { c: [10, 12, 2] }, "M4 18h12", "M20 18h0", { c: [18, 18, 2] }],
    refresh: ["M20 11a8 8 0 0 0-14.6-4.5L4 8", "M4 4v4h4", "M4 13a8 8 0 0 0 14.6 4.5L20 16", "M20 20v-4h-4"],
    trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 13h10l1-13", "M9 7V4h6v3"],
    edit: ["M4 20h4L19 9l-4-4L4 16z", "M13.5 6.5l4 4"],
    inbox: ["M3.5 13l3-8h11l3 8", "M3.5 13v6h17v-6", "M3.5 13h5l1.5 2.5h4l1.5-2.5h5"],
    bell: ["M6 9a6 6 0 0 1 12 0c0 6 2.5 8 2.5 8h-17S6 15 6 9z", "M10 20.5a2.2 2.2 0 0 0 4 0"],
    chart: ["M4 20V4", "M4 20h16", "M7 15l4-5 3 3 5-7"],
    list: ["M8 6h12", "M8 12h12", "M8 18h12", "M4 6h.01", "M4 12h.01", "M4 18h.01"],
    layers: ["M12 3l9 5-9 5-9-5z", "M3 13l9 5 9-5"],
    eyeOff: ["M3 3l18 18", "M10.6 6.2A9.9 9.9 0 0 1 12 6c5 0 9 6 9 6a17 17 0 0 1-2.6 3.2", "M6.4 7.6A16.6 16.6 0 0 0 3 12s4 6 9 6a9 9 0 0 0 4.5-1.2", "M9.9 9.9a3 3 0 0 0 4.2 4.2"],
    eye: ["M3 12s4-6 9-6 9 6 9 6-4 6-9 6-9-6-9-6z", { c: [12, 12, 3] }],
    rotate: ["M4 12a8 8 0 1 0 2.3-5.7L4 8.6", "M4 4v4.6h4.6"],
    play: ["M8 5.5v13l10.5-6.5z"],
    external: ["M14 4h6v6", "M20 4l-9 9", "M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"],
    copy: [{ r: [9, 9, 11, 11, 2] }, "M5 15V6a2 2 0 0 1 2-2h8"],
    flask: ["M9 3h6", "M10 3v6L4.5 18.5A1.7 1.7 0 0 0 6 21h12a1.7 1.7 0 0 0 1.5-2.5L14 9V3", "M7 15h10"],
    database: [{ c: [12, 6, 0] }, "M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z", "M4 6v6c0 1.7 3.6 3 8 3s8-1.3 8-3V6", "M4 12v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"],
    target: [{ c: [12, 12, 9] }, { c: [12, 12, 5] }, { c: [12, 12, 1] }],
    back: ["M15 6l-6 6 6 6"],
    chevron: ["M9 6l6 6-6 6"],
  };
  const NS = "http://www.w3.org/2000/svg";
  function icon(name, cls) {
    const s = document.createElementNS(NS, "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("class", "sv-ic" + (cls ? " " + cls : ""));
    s.setAttribute("aria-hidden", "true");
    s.setAttribute("focusable", "false");
    for (const part of ICONS[name] || []) {
      let n;
      if (typeof part === "string") { n = document.createElementNS(NS, "path"); n.setAttribute("d", part); }
      else if (part.c) { n = document.createElementNS(NS, "circle"); ["cx", "cy", "r"].forEach((k, i) => n.setAttribute(k, part.c[i])); }
      else if (part.r) { n = document.createElementNS(NS, "rect"); ["x", "y", "width", "height", "rx"].forEach((k, i) => n.setAttribute(k, part.r[i])); }
      s.append(n);
    }
    return s;
  }
  function btn(text, opts = {}) {
    const cls = ["sv-btn", opts.kind || "", opts.size || ""].filter(Boolean).join(" ");
    const attrs = { class: cls, title: opts.title || null, "aria-label": opts.label || null };
    const kids = [opts.icon ? icon(opts.icon) : null, text ? el("span", { text }) : null];
    if (opts.href) return el("a", { ...attrs, href: opts.href, target: opts.target || null, rel: opts.target ? "noopener noreferrer" : null }, ...kids);
    return el("button", { ...attrs, type: opts.type || "button", onclick: opts.onclick || null, disabled: opts.disabled ? "disabled" : null }, ...kids);
  }
  function banner(kind, title, text, ...more) {
    return el("div", { class: "sv-banner " + kind, role: kind === "bad" ? "alert" : "status" }, icon(kind === "ok" ? "check" : kind === "bad" || kind === "warn" ? "alert" : "info"),
      el("div", { class: "sv-banner-text" }, el("strong", { text: title }), text ? el("span", { text }) : null, ...more));
  }
  const exact = (iso) => fmtTime(iso).slice(0, 19);
  function until(iso) {
    const s = (new Date(iso).getTime() - Date.now()) / 1000;
    if (s <= 0) return "due now";
    if (s < 3600) return `in ${Math.max(1, Math.round(s / 60))} min`;
    if (s < 86400) return `in ${Math.round(s / 3600)} h`;
    return `in ${Math.round(s / 86400)} d`;
  }
  const when = (iso, future) => isSet(iso) ? el("time", { datetime: iso, title: exact(iso), text: future ? until(iso) : ago(iso) }) : el("span", { class: "muted", text: future ? "not scheduled" : "never" });
  const short = (n) => n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M" : n >= 1e4 ? Math.round(n / 1e3) + "k" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(Math.round(n * 100) / 100);
  const bytes = (b) => b >= 1 << 30 ? (b / (1 << 30)).toFixed(1) + " GiB" : b >= 1 << 20 ? (b / (1 << 20)).toFixed(1) + " MiB" : b >= 1024 ? Math.round(b / 1024) + " KiB" : (b || 0) + " B";
  const durText = (s) => s >= 86400 ? plural(Math.round(s / 86400), "day") : s >= 3600 ? plural(Math.round(s / 3600), "hour") : plural(Math.round(s / 60), "minute");
  const tookText = (ms) => ms == null ? "" : ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(1) + " s";
  const num = (v) => v == null || v === "" ? null : Number(v);
  const round = (v, d = 2) => v == null ? "" : Number(v).toLocaleString(undefined, { maximumFractionDigits: d });
  function copyButton(text, label) {
    const b = el("button", { type: "button", class: "ua-copy", title: "Copy", "aria-label": label || "Copy" }, icon("copy", "sm"));
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { await navigator.clipboard.writeText(text); b.classList.add("done"); setTimeout(() => b.classList.remove("done"), 1200); } catch (err) { /* the browser refused; nothing to do */ }
    });
    return b;
  }

  // ---- the vocabulary ---------------------------------------------------------------------
  const MODES = {
    band: { title: "Spike or drop", icon: "pulse", text: "A metric per entity and time bucket, against the band its own past says is usual for that hour." },
    new: { title: "First time seen", icon: "sparkle", text: "A value an entity has not had before: a new country for a user, a new process on a host." },
    rare: { title: "Rare value", icon: "star", text: "A value few entities have: a process that runs on one host, an agent string one client sends." },
  };
  const METRICS = [["count", "Events", "how many events"], ["dc", "Distinct values", "how many distinct values of a field"], ["sum", "Sum", "the sum of a number field"], ["avg", "Average", "the average of a number field"]];
  const SEVERITIES = ["info", "low", "medium", "high", "critical"];
  const HOLDS = [[0, "Every run"], [900, "15 min"], [3600, "1 hour"], [21600, "6 hours"], [86400, "1 day"]];
  const WARMUPS = [["1d", "1 day"], ["3d", "3 days"], ["7d", "7 days"], ["14d", "14 days"], ["30d", "30 days"]];
  const SEASONS = { auto: "Hour of the week, or of the day while history is thin", week: "Hour of the week (Monday 9:00 against Mondays 9:00)", day: "Hour of the day (9:00 against every 9:00)", none: "No season: every bucket against the ones before" };
  const spanSecs = (s) => { const m = /^(\d+)([smhdw])$/.exec(s || ""); if (!m) return 0; return Number(m[1]) * { s: 1, m: 60, h: 3600, d: 86400, w: 604800 }[m[2]]; };
  const metricName = (r) => r.metric === "count" || !r.metric ? "count" : `${r.metric}(${r.metric_field || "?"})`;
  const metricWords = (r) => ({ count: "events", dc: `distinct ${r.metric_field || "values"}`, sum: `sum of ${r.metric_field || "a field"}`, avg: `average ${r.metric_field || "value"}` })[r.metric || "count"];
  const entityWords = (r) => (r.by || []).join(" and ") || "entity";
  const counting = (r) => (r.metric || "count") !== "avg";
  const modeChip = (mode) => el("span", { class: "ua-mode m-" + mode }, icon(MODES[mode].icon, "sm"), el("span", { text: MODES[mode].title }));
  const sevPill = (s) => el("span", { class: "sv-sev sev-" + s }, el("i", { class: "dot", "aria-hidden": "true" }), cap(s));

  // ---- state ----------------------------------------------------------------------------------
  const st = { data: null, view: "", id: "", tab: "chart", rule: null, draft: null, preview: null, sens: null, ent: { q: "", state: "", sort: "volume", desc: true, offset: 0, sel: new Set() }, charts: {}, timer: null, seq: 0 };
  const writer = () => !!(st.data && st.data.can_edit);
  function go(hash) { if (location.hash !== hash) location.hash = hash; else route(hash); }

  // ---- routing ---------------------------------------------------------------------------------
  // #unusual                     the alerts and the templates
  // #unusual/new[?template=id]   the builder, from scratch or a template
  // #unusual/<id>[/entities|/builds|/settings]   an alert
  // #unusual/<id>/edit           the builder over an alert
  function route(hash) {
    const raw = (hash || location.hash).replace(/^#/, "");
    const [path, qs] = raw.split("?");
    const parts = path.split("/");
    const params = new URLSearchParams(qs || "");
    disposeCharts();
    if (!parts[1]) { st.view = "list"; renderList(); }
    else if (parts[1] === "new") { st.view = "build"; st.id = ""; renderBuilder(null, params.get("template") || ""); }
    else {
      st.id = decodeURIComponent(parts[1]);
      if (parts[2] === "edit") { st.view = "build"; renderBuilder(st.id, ""); }
      else { st.view = "rule"; st.tab = ["entities", "builds", "settings"].includes(parts[2]) ? parts[2] : "chart"; renderRule(); }
    }
    if (!st.timer) st.timer = setInterval(tick, 3000);
    document.removeEventListener("keydown", onKey);
    document.addEventListener("keydown", onKey);
  }
  function teardown() {
    if (st.timer) clearInterval(st.timer);
    st.timer = null;
    disposeCharts();
    document.removeEventListener("keydown", onKey);
  }
  function onKey(e) {
    if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test((document.activeElement || {}).tagName || "")) {
      const box = document.getElementById("ua-q");
      if (box) { e.preventDefault(); box.focus(); }
    }
  }
  function disposeCharts() {
    for (const c of Object.values(st.charts)) { try { c.dispose(); } catch (e) { /* already gone */ } }
    st.charts = {};
  }
  // A build under way is followed every 3 seconds.
  let tickN = 0;
  async function tick() {
    if (document.hidden || !root() || root().hidden) return;
    tickN++;
    if (st.view === "rule" && st.rule) {
      const p = st.rule.progress;
      if (p && p.state === "running") await refreshRule();
      else if (tickN % 10 === 0) await refreshRule(true);
    } else if (st.view === "list" && st.data) {
      const busy = (st.data.rules || []).some((r) => r.progress && r.progress.state === "running");
      if (busy || tickN % 10 === 0) { await loadList(); drawRules(); }
    }
  }
  async function loadList() {
    const r = await api("/api/baselines");
    if (r.ok) st.data = r.body;
    return r;
  }

  // ---- the theme's colours for the charts ------------------------------------------------------------
  function colors() {
    const cs = getComputedStyle(document.documentElement), v = (n) => cs.getPropertyValue(n).trim();
    return { text: v("--text"), muted: v("--muted"), border: v("--border"), panel: v("--panel"), bg: v("--bg"), value: v("--ua-value"), expected: v("--ua-expected"), band: v("--ua-band"),
      spike: v("--ua-spike"), drop: v("--ua-drop"), warm: v("--ua-warm"), fire: v("--ua-fire"), accent: v("--accent") };
  }
  function alpha(hex, a) {
    const m = /^#([0-9a-f]{6})$/i.exec(String(hex).trim());
    if (!m) return hex;
    const n = parseInt(m[1], 16);
    return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
  }
  L.theme.listeners.push(() => { if (!root() || root().hidden) return; if (st.view === "build" || (st.view === "rule" && st.tab === "chart")) drawPreview(); });
  window.addEventListener("resize", () => { for (const c of Object.values(st.charts)) { try { c.resize(); } catch (e) { /* gone */ } } });

  // ---- the sensitivity: what fires, on the page --------------------------------------------------
  // The page applies a sensitivity to the preview's rows itself, so the
  // chart and the backtest follow the slider without a search.
  function sensOf(rule, presets) {
    const p = (presets || []).find((x) => x.name === (rule.sensitivity || "medium")) || { threshold: 3.5, min_volume: 10, warmup_s: 7 * 86400, max_entities: 2000, entities: 3 };
    return {
      preset: rule.threshold || rule.min_volume != null || rule.warmup ? "custom" : (rule.sensitivity || "medium"),
      threshold: rule.threshold || p.threshold,
      minVolume: rule.min_volume != null ? rule.min_volume : p.min_volume,
      warmupS: rule.warmup ? spanSecs(rule.warmup) : p.warmup_s,
      direction: rule.direction || "both",
      factor: rule.factor || 0,
      entities: rule.entities || p.entities,
      maxEntities: rule.max_entities || p.max_entities,
    };
  }
  // fires says a preview row fires at the sensitivity.
  function fires(row, s, mode) {
    const t = new Date(row.t).getTime();
    if (mode === "new") return row.entity_first_seen && t - new Date(row.entity_first_seen).getTime() >= s.warmupS * 1000;
    if (mode === "rare") return Number(row.entities) < s.entities;
    if (row.state !== "ready" || row.score == null) return false;
    const score = Number(row.score), v = Number(row.v), exp = Number(row.expected);
    if (Math.abs(score) < s.threshold) return false;
    if (s.direction === "up" && score <= 0) return false;
    if (s.direction === "down" && score >= 0) return false;
    if (s.minVolume > 0 && (score > 0 ? v < s.minVolume : exp < s.minVolume)) return false;
    if (s.factor > 1 && (score > 0 ? v < s.factor * exp : v * s.factor > exp)) return false;
    if (row.first_seen && t - new Date(row.first_seen).getTime() < s.warmupS * 1000) return false;
    return true;
  }

  // ---- the list -----------------------------------------------------------------------------------
  async function renderList() {
    const box = root();
    if (!st.data) put(box, el("div", { class: "sv-loading muted" }, el("span", { class: "sv-spinner" }), "Loading the alerts..."));
    const r = await loadList();
    if (!r.ok) { put(box, banner("bad", "The Unusual activity alerts did not load", r.body.error)); return; }
    const d = st.data, rules = d.rules || [];
    const on = rules.filter((x) => x.enabled).length;
    const tracked = rules.reduce((a, x) => a + ((x.status || {}).entities || 0), 0);
    const fired = rules.reduce((a, x) => a + ((x.search || {}).fired || 0), 0);
    const kpi = (lbl, val, sub, ic, tone) => el("div", { class: "ua-kpi" + (tone ? " " + tone : "") }, el("div", { class: "lbl" }, icon(ic, "sm"), lbl), el("div", { class: "val", text: val }), sub ? el("div", { class: "sub", text: sub }) : null);
    const head = el("div", { class: "ua-head" },
      el("div", { class: "ua-title" }, el("div", { class: "ua-markicon" }, icon("pulse")),
        el("div", null, el("h2", { text: "Unusual activity" }),
          el("p", { class: "muted" }, "Alerts that learn what is usual for every user, host or address a search names, hour by hour, and fire when one leaves it: a spike or a drop in a metric, a value it never had, a value few others have. Their firings are items in the alert inbox. ",
            docLink("BASELINES.md", "How it works"), "."))),
      el("div", { class: "sv-pagehead-actions" },
        btn("Saved searches", { kind: "ghost", icon: "bell", href: "#saved" }),
        writer() ? btn("New alert", { kind: "primary", icon: "plus", onclick: () => go("#unusual/new") }) : null));
    const kpis = el("div", { class: "ua-kpis" },
      kpi("Alerts", fmtNum(rules.length), `${fmtNum(on)} on`, "bell"),
      kpi("Entities tracked", short(tracked), "across every baseline", "target"),
      kpi("Runs that fired", fmtNum(fired), "of the runs each alert keeps", "alert", fired ? "hot" : ""),
      kpi("Kept in ClickHouse", bytes((d.usage || {}).bytes || 0), `${short((d.usage || {}).rows || 0)} rows, two builds per alert`, "database"));
    const gallery = el("section", { class: "ua-gallery-wrap" },
      el("div", { class: "ua-card-head" }, el("h3", null, icon("sparkle"), "Start from a template"), el("span", { class: "muted", text: "Each opens the builder with the search, the entity and the metric filled in; change any of it." })),
      el("div", { class: "ua-gallery" }, ...(d.templates || []).map((t) => {
        const a = el("a", { class: "ua-tpl", href: "#unusual/new?template=" + enc(t.id) },
          el("div", { class: "ua-tpl-top" }, el("span", { class: "ua-tpl-icon m-" + t.rule.mode }, icon(t.icon in ICONS ? t.icon : MODES[t.rule.mode].icon)), modeChip(t.rule.mode)),
          el("strong", { text: t.title }), el("span", { class: "muted", text: t.description }),
          t.needs ? el("span", { class: "ua-needs" }, icon("info", "sm"), "Needs " + t.needs) : null);
        if (!writer()) a.removeAttribute("href");
        return a;
      })));
    const list = el("div", { id: "ua-list" });
    put(box, el("div", { class: "sv-page ua-page" }, head, kpis, el("div", { id: "ua-flash", class: "sv-flash" }),
      rules.length ? null : emptyState(), rules.length ? list : null, gallery));
    if (rules.length) drawRules();
  }
  function emptyState() {
    return el("div", { class: "sv-empty ua-empty" },
      el("div", { class: "sv-empty-icon" }, icon("pulse")),
      el("h3", { text: "No Unusual activity alert yet" }),
      el("p", { class: "muted", text: "Pick a template below or start from a search. The builder shows the metric against its band for any entity, and how often the alert would have fired over the past weeks, before you save it." }),
      writer() ? el("div", { class: "sv-empty-actions" }, btn("New alert", { kind: "primary", icon: "plus", onclick: () => go("#unusual/new") })) : null);
  }
  const listState = { q: "", mode: "" };
  function buildState(r) {
    const p = r.progress, s = r.status || {};
    if (p && p.state === "running") return ["run", p.kind === "delete" ? "Removing" : "Building", null];
    if (!r.enabled) return ["off", "Off", null];
    if (s.error && (!s.built_at || new Date(s.error_at) > new Date(s.built_at))) return ["bad", "Build failed", s.error];
    if (!s.build) return ["quiet", "Not built yet", null];
    if (r.search && r.search.last_error) return ["bad", "Last run failed", r.search.last_error];
    return ["ok", "Watching", null];
  }
  function statePill(r) {
    const [cls, text, err] = buildState(r);
    return el("span", { class: "ua-state s-" + cls, title: err || null }, el("i", { class: "dot", "aria-hidden": "true" }), text);
  }
  function drawRules() {
    const list = document.getElementById("ua-list");
    if (!list || !st.data) return;
    const rules = st.data.rules || [];
    const q = el("input", { id: "ua-q", type: "search", placeholder: "Filter by title, field or search", value: listState.q, "aria-label": "Filter the alerts" });
    const counts = { "": rules.length, band: 0, new: 0, rare: 0 };
    rules.forEach((r) => { counts[r.mode]++; });
    const chips = el("div", { class: "sv-chips", role: "group", "aria-label": "Kind" }, ...[["", "All"], ["band", "Spike or drop"], ["new", "First time seen"], ["rare", "Rare value"]].map(([m, t]) =>
      el("button", { type: "button", class: "sv-chip", "aria-pressed": listState.mode === m ? "true" : "false", onclick: () => { listState.mode = m; drawRules(); } }, el("span", { text: t }), el("b", { text: String(counts[m]) }))));
    const shown = rules.filter((r) => (!listState.mode || r.mode === listState.mode) &&
      (!listState.q || [r.title, r.query, r.describe, ...(r.by || []), r.field].join(" ").toLowerCase().includes(listState.q.toLowerCase())));
    const rows = shown.map((r) => {
      const s = r.status || {}, sv = r.search || {};
      const href = "#unusual/" + enc(r.id);
      const sw = el("input", { type: "checkbox", role: "switch", "aria-label": (r.enabled ? "Turn off " : "Turn on ") + r.title });
      sw.checked = !!r.enabled;
      sw.disabled = !r.can_edit;
      sw.addEventListener("change", async () => {
        const res = await api("/api/baselines/" + enc(r.id), { method: "PUT", body: { enabled: sw.checked } });
        if (!res.ok) { sw.checked = !sw.checked; flash("bad", "Not changed", res.body.error); return; }
        await loadList(); drawRules();
      });
      const p = r.progress;
      const progress = p && p.state === "running" ? el("div", { class: "ua-mini-progress" }, el("i", { style: `width: ${progressPct(p)}%` })) : null;
      const tr = el("tr", { class: "sv-row" },
        el("td", { class: "c-on", "data-label": "On" }, el("label", { class: "sv-switch" }, sw, el("span", { class: "track" }))),
        el("td", { class: "c-title", "data-label": "Alert" }, el("div", { class: "sv-name" }, el("a", { href, text: r.title })), el("div", { class: "sv-sub", text: cap(r.describe) })),
        el("td", { class: "c-mode", "data-label": "Kind" }, modeChip(r.mode)),
        el("td", { class: "c-sev", "data-label": "Severity" }, sevPill(r.severity)),
        el("td", { class: "c-ents num", "data-label": "Entities" }, s.build ? el("span", null, el("b", { text: fmtNum(s.entities) }), s.seen > s.entities ? el("span", { class: "ua-capped", title: r.capped }, icon("alert", "sm")) : null) : el("span", { class: "muted", text: "-" })),
        el("td", { class: "c-state", "data-label": "Baseline" }, statePill(r), progress, s.built_at ? el("div", { class: "sv-sub" }, "built ", when(s.built_at)) : null),
        el("td", { class: "c-fired", "data-label": "Fired" }, sv.runs_kept ? el("div", null, el("b", { text: fmtNum(sv.fired) }), el("span", { class: "muted", text: ` of ${fmtNum(sv.runs_kept)} runs` }),
          sv.last_fired ? el("div", { class: "sv-sub" }, "last ", when(sv.last_fired)) : null) : el("span", { class: "muted", text: "no runs yet" })),
        el("td", { class: "c-owner", "data-label": "Owner", text: r.owner }));
      tr.addEventListener("click", (e) => { if (!e.target.closest("a, button, input, label") && !String(window.getSelection() || "")) go(href); });
      return tr;
    });
    q.addEventListener("input", () => { listState.q = q.value; const pos = q.selectionStart; drawRules(); const nq = document.getElementById("ua-q"); if (nq) { nq.focus(); nq.setSelectionRange(pos, pos); } });
    put(list,
      el("div", { class: "sv-toolbar" }, el("div", { class: "sv-searchbox" }, icon("search"), q), chips, el("span", { class: "sv-shown muted", text: `${fmtNum(shown.length)} of ${fmtNum(rules.length)}` })),
      shown.length ? el("div", { class: "sv-listbox" }, el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table ua-table" },
        el("thead", null, el("tr", null, ...[["c-on", ""], ["c-title", "Alert"], ["c-mode", "Kind"], ["c-sev", "Severity"], ["c-ents num", "Entities"], ["c-state", "Baseline"], ["c-fired", "Fired"], ["c-owner", "Owner"]]
          .map(([c, t]) => el("th", { class: c, scope: "col", text: t })))), el("tbody", null, ...rows))))
        : el("p", { class: "muted ua-none", text: "No alert matches the filter." }));
  }
  function flash(kind, title, text) {
    const box = document.getElementById("ua-flash");
    if (!box) return;
    if (!kind) { put(box); return; }
    put(box, banner(kind, title, text, btn("Dismiss", { kind: "ghost", size: "sm", onclick: () => put(box) })));
  }
  function progressPct(p) {
    if (!p) return 0;
    if (p.state === "done") return 100;
    const phase = { planning: 5, reading: 15, writing: 80, checking: 92, removing: 50 }[p.phase] || 5;
    if (p.phase === "reading" && p.total_rows > 0) return Math.min(78, 15 + 63 * (p.read_rows / p.total_rows));
    return phase;
  }
  function progressText(p) {
    if (!p) return "";
    if (p.kind === "delete") return "Removing the alert, its saved search and its builds...";
    const words = { planning: "Planning the summary as the alert's owner", reading: "Reading the history", writing: "Writing the baseline", checking: "Counting the build" }[p.phase] || p.phase;
    const rows = p.read_rows ? ` (${short(p.read_rows)}${p.total_rows ? " of " + short(p.total_rows) : ""} rows read)` : "";
    return `${words}${rows}...`;
  }

  // ---- the builder ------------------------------------------------------------------------------------
  async function renderBuilder(id, template) {
    const box = root();
    put(box, el("div", { class: "sv-loading muted" }, el("span", { class: "sv-spinner" }), "Opening the builder..."));
    if (!st.data) { const r = await loadList(); if (!r.ok) { put(box, banner("bad", "The builder did not open", r.body.error)); return; } }
    let rule;
    if (id) {
      const r = await api("/api/baselines/" + enc(id));
      if (!r.ok) { put(box, banner("bad", "That alert did not load", r.body.error)); return; }
      rule = JSON.parse(JSON.stringify(r.body.rule));
      st.rule = r.body.rule;
    } else {
      const t = (st.data.templates || []).find((x) => x.id === template);
      rule = t ? JSON.parse(JSON.stringify(t.rule)) : { mode: "band", metric: "count", by: [], query: "", severity: "medium", throttle_s: 3600 };
      rule.enabled = true;
      rule.template = t ? t.id : "";
    }
    rule.mode = rule.mode || "band";
    rule.by = rule.by || [];
    st.draft = rule;
    st.sens = sensOf(rule, st.data.presets);
    st.preview = null;
    st.fields = null;
    st.entity = "";
    st.days = 14;
    drawBuilder(id);
    if (rule.query && rule.by.length) { suggest(); runPreview(); }
  }

  function seg(name, options, value, onPick, opts = {}) {
    const g = el("div", { class: "ua-seg" + (opts.wide ? " wide" : ""), role: "radiogroup", "aria-label": name });
    const draw = (val) => {
      put(g, ...options.map(([v, t, sub]) => {
        const b = el("button", { type: "button", role: "radio", "aria-checked": String(v) === String(val) ? "true" : "false", tabindex: String(v) === String(val) ? "0" : "-1", class: String(v) === String(val) ? "on" : "" },
          el("span", { text: t }), sub ? el("small", { text: sub }) : null);
        b.addEventListener("click", () => { draw(v); onPick(v); });
        b.addEventListener("keydown", (e) => {
          if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key)) return;
          e.preventDefault();
          const i = options.findIndex(([x]) => String(x) === String(v));
          const n = options[(i + (e.key === "ArrowLeft" || e.key === "ArrowUp" ? options.length - 1 : 1)) % options.length][0];
          draw(n); onPick(n);
          const on = g.querySelector('[aria-checked="true"]'); if (on) on.focus();
        });
        return b;
      }));
    };
    draw(value);
    return g;
  }
  function field(label, input, help, cls) {
    const id = "ua-f-" + label.toLowerCase().replace(/[^a-z0-9]+/g, "-");
    if (input && input.tagName && !input.id) input.id = id;
    return el("div", { class: "ua-field" + (cls ? " " + cls : "") }, el("label", { for: input && input.id ? input.id : null, text: label }), input, help ? el("div", { class: "ua-help", text: help }) : null);
  }
  function section(n, title, sub, ...kids) {
    return el("section", { class: "ua-sec", "aria-labelledby": "ua-sec-" + n },
      el("div", { class: "ua-sec-head" }, el("span", { class: "ua-step", text: String(n) }), el("div", null, el("h3", { id: "ua-sec-" + n, text: title }), sub ? el("p", { class: "muted", text: sub }) : null)),
      el("div", { class: "ua-sec-body" }, ...kids));
  }

  function drawBuilder(id) {
    const r = st.draft, box = root();
    const editing = !!id;
    const title = el("input", { type: "text", value: r.title || "", placeholder: "Sign-in failures per user", maxlength: "200" });
    const desc = el("textarea", { rows: "2", placeholder: "What it is for, who looks at it (optional)" }, r.description || "");
    title.addEventListener("input", () => { r.title = title.value; heading.textContent = title.value.trim() || (editing ? "Edit the alert" : "New Unusual activity alert"); });
    desc.addEventListener("input", () => { r.description = desc.value; });
    const heading = el("h2", { text: r.title || (editing ? "Edit the alert" : "New Unusual activity alert") });

    // 1. The kind.
    const kinds = el("div", { class: "ua-kinds", role: "radiogroup", "aria-label": "Kind" }, ...Object.entries(MODES).map(([m, k]) => {
      const b = el("button", { type: "button", role: "radio", class: "ua-kind m-" + m, "aria-checked": r.mode === m ? "true" : "false", disabled: editing ? "disabled" : null },
        el("span", { class: "ua-kind-icon" }, icon(k.icon)), el("strong", { text: k.title }), el("span", { class: "muted", text: k.text }));
      b.addEventListener("click", () => { r.mode = m; st.sens = sensOf(r, st.data.presets); st.preview = null; drawBuilder(id); schedulePreview(0); });
      return b;
    }));

    // 2. What to watch, the entity and the metric.
    const query = el("textarea", { class: "ua-query", rows: "2", spellcheck: "false", placeholder: "index=auth action=failure" }, r.query || "");
    query.addEventListener("input", () => { r.query = query.value; });
    query.addEventListener("change", () => { suggest(); schedulePreview(400); });
    const sample = el("select", { "aria-label": "Read fields from" }, ...[["-24h", "the last 24 hours"], ["-7d", "the last 7 days"], ["-1h", "the last hour"]].map(([v, t]) => el("option", { value: v, text: t })));
    sample.value = st.sample || "-24h";
    sample.addEventListener("change", () => { st.sample = sample.value; suggest(); });
    const fieldsBox = el("div", { id: "ua-fields", class: "ua-fields" });
    const pickers = el("div", { id: "ua-pickers", class: "ua-pickers" });

    // 3. Sensitivity.
    const sens = el("div", { id: "ua-sens" });
    // 4. Shape.
    const shape = el("div", { id: "ua-shape" });

    const sevSeg = seg("Severity", SEVERITIES.map((s) => [s, cap(s)]), r.severity || "medium", (v) => { r.severity = v; });
    const holdSeg = seg("Hold", HOLDS.map(([s, t]) => [s, t]), r.throttle_s != null ? r.throttle_s : 3600, (v) => { r.throttle_s = Number(v); });
    const enabled = el("input", { type: "checkbox", role: "switch" });
    enabled.checked = r.enabled !== false;
    enabled.addEventListener("change", () => { r.enabled = enabled.checked; });

    const saveMsg = el("span", { class: "ua-save-msg muted", "aria-live": "polite" });
    const save = btn(editing ? "Save changes" : "Create the alert", { kind: "primary", icon: "check", onclick: () => saveDraft(id, save, saveMsg) });
    const previewBtn = btn("Preview", { icon: "play", onclick: () => runPreview() });

    const form = el("div", { class: "ua-form" },
      section(1, "What kind of unusual", "Choose what counts as out of the ordinary.", kinds),
      section(2, "What to watch", "A search, and the field (or fields) that name an entity. Logline reads a sample of the search and suggests the fields it holds.",
        field("Search", query, "Search terms and commands that work event by event: iplocation, eval, rex, lookup."),
        el("div", { class: "ua-row" }, el("span", { class: "muted", text: "Read the fields from" }), sample, btn("Read the fields", { size: "sm", icon: "refresh", onclick: () => suggest() })),
        fieldsBox, pickers),
      section(3, "Sensitivity", "How far from usual is unusual. The chart and the backtest follow the slider as it moves.", sens),
      section(4, "History and buckets", "How the baseline is learned.", shape),
      section(5, "The alert", "What it is called, how loud it is, and how often one entity may fire.",
        field("Title", title), field("Description", desc),
        field("Severity", sevSeg), field("Hold an entity after it fired", holdSeg, "The inbox counts every firing; the hold quiets the actions (email, chat, paging) for that entity."),
        el("label", { class: "sv-switch big" }, enabled, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "On" }),
          el("span", { class: "muted", text: "Builds the baseline now and starts comparing once it is built." })))));

    const chartCard = el("section", { class: "ua-card ua-chart-card", id: "ua-chart-card" });
    const backCard = el("section", { class: "ua-card", id: "ua-back-card" });
    const side = el("div", { class: "ua-side" }, chartCard, backCard);

    put(box, el("div", { class: "sv-page ua-page ua-builder" },
      el("nav", { class: "sv-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#unusual", text: "Unusual activity" }), icon("chevron", "sm"),
        editing ? el("a", { href: "#unusual/" + enc(id), text: st.rule ? st.rule.title : id }) : null, editing ? icon("chevron", "sm") : null, el("span", { "aria-current": "page", text: editing ? "Edit" : "New alert" })),
      el("div", { class: "ua-head" }, el("div", { class: "ua-title" }, el("div", { class: "ua-markicon m-" + r.mode }, icon(MODES[r.mode].icon)),
        el("div", null, heading, el("p", { class: "muted", text: MODES[r.mode].text })))),
      el("div", { id: "ua-flash", class: "sv-flash" }),
      el("div", { class: "ua-build" }, form, side),
      el("div", { class: "sv-savebar ua-savebar" }, el("div", { class: "sv-savebar-in" }, saveMsg, el("span", { class: "spacer" }),
        btn("Cancel", { kind: "ghost", href: editing ? "#unusual/" + enc(id) : "#unusual" }), previewBtn, writer() ? save : null))));
    drawFieldsAndPickers();
    drawSens();
    drawShape();
    drawPreview();
  }

  // The fields a sample of the search holds, as chips that pick the
  // entity, and the metric or value field pickers.
  async function suggest() {
    const r = st.draft;
    const box = document.getElementById("ua-fields");
    if (!box || !r.query || !r.query.trim()) { st.fields = null; drawFieldsAndPickers(); return; }
    put(box, el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), "Reading a sample of the search..."));
    const res = await api("/api/baselines/suggest", { body: { query: r.query, earliest: st.sample || "-24h" } });
    if (!res.ok) { st.fields = null; put(box, banner("bad", "The search did not run", res.body.error)); return; }
    st.fields = res.body;
    drawFieldsAndPickers();
  }
  function drawFieldsAndPickers() {
    const r = st.draft, box = document.getElementById("ua-fields"), pickers = document.getElementById("ua-pickers");
    if (!box || !pickers) return;
    const fields = (st.fields && st.fields.fields) || [];
    if (st.fields) {
      const chip = (f) => {
        const isBy = r.by.includes(f.name), isVal = r.mode !== "band" && r.field === f.name, isMetric = r.mode === "band" && r.metric !== "count" && r.metric_field === f.name;
        const b = el("button", { type: "button", class: "ua-fchip" + (f.entity ? " ent" : "") + (isBy ? " by" : "") + (isVal || isMetric ? " val" : ""), "aria-pressed": isBy ? "true" : "false",
          title: `${Math.round(f.coverage * 100)}% of the sample, ${fmtNum(f.distinct)} values${f.top && f.top.length ? ": " + f.top.slice(0, 4).join(", ") : ""}` },
          el("span", { class: "n", text: f.name }), el("span", { class: "c", text: Math.round(f.coverage * 100) + "%" }), f.numeric ? el("span", { class: "k", text: "#" }) : null);
        b.addEventListener("click", () => toggleBy(f.name));
        return b;
      };
      const ents = fields.filter((f) => f.entity), rest = fields.filter((f) => !f.entity);
      put(box,
        el("div", { class: "ua-fields-head" }, el("strong", { text: `${fmtNum(st.fields.events)} events read` }), el("span", { class: "muted", text: " Press a field to make it the entity (up to three); the suggested ones are what most events carry with a few values each." })),
        ents.length ? el("div", { class: "ua-fchips" }, el("span", { class: "ua-fchips-lbl", text: "Suggested" }), ...ents.slice(0, 16).map(chip)) : null,
        rest.length ? el("details", { class: "ua-more-fields" }, el("summary", { text: `${fmtNum(rest.length)} more fields` }), el("div", { class: "ua-fchips" }, ...rest.slice(0, 60).map(chip))) : null,
        !fields.length ? el("p", { class: "muted", text: "The sample holds no fields; widen the time range or the search." }) : null);
    } else {
      put(box, el("p", { class: "muted ua-hint" }, icon("info", "sm"), "Write a search and press Read the fields to see what it holds."));
    }
    // The entity, typed or picked.
    const byInput = el("input", { type: "text", value: r.by.join(", "), placeholder: "user, host, src_ip", spellcheck: "false" });
    byInput.addEventListener("change", () => { r.by = byInput.value.split(",").map((s) => s.trim()).filter(Boolean).slice(0, 3); st.entity = ""; drawFieldsAndPickers(); schedulePreview(200); });
    const names = fields.map((f) => f.name);
    const list = el("datalist", { id: "ua-field-names" }, ...names.map((n) => el("option", { value: n })));
    const kids = [field("Entity", byInput, "The field, or up to three comma-separated, that name who or what: each value gets a baseline of its own."), list];
    if (r.mode === "band") {
      const mseg = seg("Metric", METRICS.map(([v, t]) => [v, t]), r.metric || "count", (v) => { r.metric = v; if (v === "count") r.metric_field = ""; drawFieldsAndPickers(); schedulePreview(200); }, { wide: true });
      kids.push(field("Measure", mseg, METRICS.find((m) => m[0] === (r.metric || "count"))[2] + " per entity and bucket"));
      if (r.metric && r.metric !== "count") {
        const opts = fields.filter((f) => r.metric === "dc" || f.numeric);
        const mf = el("input", { type: "text", value: r.metric_field || "", list: "ua-field-names", placeholder: r.metric === "dc" ? "dest" : "bytes_out", spellcheck: "false" });
        mf.addEventListener("change", () => { r.metric_field = mf.value.trim(); schedulePreview(200); });
        kids.push(field(r.metric === "dc" ? "Of the field" : "Of the number field", mf, opts.length ? "Suggested: " + opts.slice(0, 6).map((f) => f.name).join(", ") : ""));
      }
    } else {
      const vf = el("input", { type: "text", value: r.field || "", list: "ua-field-names", placeholder: r.mode === "new" ? "country" : "process", spellcheck: "false" });
      vf.addEventListener("change", () => { r.field = vf.value.trim(); schedulePreview(200); });
      kids.push(field("Value field", vf, r.mode === "new" ? "Fires on a value of this field an entity has not had in the look-back." : "Fires on a value of this field that fewer than N entities have."));
    }
    put(pickers, ...kids);
    for (const i of pickers.querySelectorAll("input[type=text]")) i.setAttribute("autocomplete", "off");
  }
  function toggleBy(name) {
    const r = st.draft;
    if (r.by.includes(name)) r.by = r.by.filter((x) => x !== name);
    else if (r.by.length < 3) r.by = [...r.by, name];
    st.entity = "";
    drawFieldsAndPickers();
    schedulePreview(300);
  }

  // The sensitivity: the presets, the slider, and the values over them.
  function drawSens() {
    const box = document.getElementById("ua-sens");
    if (!box) return;
    const r = st.draft, s = st.sens, presets = st.data.presets || [];
    const applyPreset = (name) => {
      const p = presets.find((x) => x.name === name);
      if (p) Object.assign(s, { preset: name, threshold: p.threshold, minVolume: p.min_volume, warmupS: p.warmup_s, maxEntities: p.max_entities, entities: p.entities });
      else s.preset = "custom";
      syncSensToRule(); drawSens(); applySens();
    };
    const pseg = seg("Sensitivity", [...presets.map((p) => [p.name, cap(p.name), p.name === "low" ? "fewer, surer" : p.name === "high" ? "more, earlier" : "balanced"]), ["custom", "Custom", "your values"]], s.preset, applyPreset, { wide: true });
    const kids = [field("Preset", pseg)];
    if (r.mode === "band") {
      const slider = el("input", { type: "range", min: "1.5", max: "8", step: "0.1", value: String(s.threshold), "aria-label": "Threshold in spreads", class: "ua-slider" });
      const out = el("output", { class: "ua-slider-out", text: s.threshold.toFixed(1) });
      const ticks = el("div", { class: "ua-ticks", "aria-hidden": "true" }, ...presets.map((p) => {
        const t = el("span", { class: "ua-tick", text: cap(p.name) });
        t.style.left = `${((p.threshold - 1.5) / 6.5) * 100}%`;
        return t;
      }));
      slider.addEventListener("input", () => {
        s.threshold = Number(slider.value); s.preset = "custom"; out.textContent = s.threshold.toFixed(1);
        for (const b of box.querySelectorAll(".ua-seg [role=radio]")) { const on = b.textContent.startsWith("Custom"); b.setAttribute("aria-checked", on ? "true" : "false"); b.classList.toggle("on", on); }
        syncSensToRule(); applySens();
      });
      kids.push(el("div", { class: "ua-slider-row" }, el("div", { class: "ua-slider-lbl" }, el("strong", { text: "Threshold" }), el("span", { class: "muted", text: "spreads away from the expected value" })),
        el("div", { class: "ua-slider-box" }, slider, ticks), out));
      const dir = seg("Direction", [["both", "Spikes and drops"], ["up", "Spikes"], ["down", "Drops"]], s.direction, (v) => { s.direction = v; s.preset = s.preset === "custom" ? "custom" : s.preset; syncSensToRule(); applySens(); });
      const mv = el("input", { type: "number", min: "0", step: "1", value: String(s.minVolume) });
      mv.addEventListener("input", () => { s.minVolume = Math.max(0, Number(mv.value) || 0); s.preset = "custom"; syncSensToRule(); applySens(); });
      const factor = el("input", { type: "number", min: "0", step: "0.5", value: s.factor ? String(s.factor) : "", placeholder: "off" });
      factor.addEventListener("input", () => { s.factor = Number(factor.value) || 0; syncSensToRule(); applySens(); });
      kids.push(el("div", { class: "ua-grid2" }, field("Direction", dir), field("Least volume", mv, "A spike needs at least this value, a drop this expected value: quiet entities stay quiet."),
        field("And a factor of", factor, "Also ask for this many times the expected value (or a fraction of it for a drop); empty for none.")));
    } else if (r.mode === "rare") {
      const n = el("input", { type: "range", min: "2", max: "20", step: "1", value: String(s.entities), class: "ua-slider", "aria-label": "Rare when fewer entities than" });
      const out = el("output", { class: "ua-slider-out", text: String(s.entities) });
      n.addEventListener("input", () => { s.entities = Number(n.value); out.textContent = n.value; s.preset = "custom"; syncSensToRule(); applySens(); });
      kids.push(el("div", { class: "ua-slider-row" }, el("div", { class: "ua-slider-lbl" }, el("strong", { text: "Rare when fewer entities than" }), el("span", { class: "muted", text: `of the ${entityWords(r)} values have it` })),
        el("div", { class: "ua-slider-box" }, n), out));
    }
    const warm = el("select", null, ...WARMUPS.map(([v, t]) => el("option", { value: v, text: t })));
    const cur = WARMUPS.find(([v]) => spanSecs(v) === s.warmupS);
    if (!cur) warm.append(el("option", { value: "custom", text: durText(s.warmupS) }));
    warm.value = cur ? cur[0] : "custom";
    warm.addEventListener("change", () => { s.warmupS = spanSecs(warm.value); s.preset = "custom"; syncSensToRule(); applySens(); });
    const capIn = el("input", { type: "number", min: "1", max: "20000", step: "100", value: String(s.maxEntities) });
    capIn.addEventListener("change", () => { s.maxEntities = Math.min(20000, Math.max(1, Number(capIn.value) || 1)); s.preset = "custom"; syncSensToRule(); schedulePreview(300); });
    kids.push(el("div", { class: "ua-grid2" },
      field("Warm-up", warm, r.mode === "rare" ? "The alert compares once it has seen this much history." : "A new entity is watched this long before it can fire."),
      field("Track at most", capIn, `The busiest ${entityWords(r)} values; the rest are not compared, and the alert says so.`)));
    put(box, ...kids);
  }
  // syncSensToRule writes the page's sensitivity into the draft as the
  // API takes it: a preset alone, or its values over it.
  function syncSensToRule() {
    const r = st.draft, s = st.sens, p = (st.data.presets || []).find((x) => x.name === s.preset);
    if (p && s.direction === (r.direction || "both")) {
      r.sensitivity = p.name; delete r.threshold; delete r.min_volume; delete r.warmup; delete r.max_entities; delete r.entities;
    } else {
      r.sensitivity = r.sensitivity && r.sensitivity !== "custom" ? r.sensitivity : "medium";
      if (r.mode === "band") { r.threshold = s.threshold; r.min_volume = s.minVolume; } else { delete r.threshold; delete r.min_volume; }
      r.warmup = Math.round(s.warmupS / 3600) % 24 === 0 ? Math.round(s.warmupS / 86400) + "d" : Math.round(s.warmupS / 3600) + "h";
      r.max_entities = s.maxEntities;
      if (r.mode === "rare") r.entities = s.entities; else delete r.entities;
    }
    r.direction = r.mode === "band" && s.direction !== "both" ? s.direction : "";
    r.factor = r.mode === "band" && s.factor > 1 ? s.factor : 0;
  }
  function drawShape() {
    const box = document.getElementById("ua-shape");
    if (!box) return;
    const r = st.draft;
    if (r.mode === "band") {
      const spans = st.data.spans || ["15m", "1h", "1d"];
      const span = seg("Bucket", spans.map((s) => [s, s]), r.span || "1h", (v) => { r.span = v; schedulePreview(300); });
      const season = el("select", null, ...Object.entries(SEASONS).map(([v, t]) => el("option", { value: v, text: t })));
      season.value = r.season || "auto";
      season.addEventListener("change", () => { r.season = season.value; schedulePreview(300); });
      const weeks = el("input", { type: "range", min: "1", max: "12", step: "1", value: String(r.weeks || 4), class: "ua-slider", "aria-label": "Weeks of history" });
      const out = el("output", { class: "ua-slider-out", text: plural(r.weeks || 4, "week") });
      weeks.addEventListener("input", () => { out.textContent = plural(Number(weeks.value), "week"); });
      weeks.addEventListener("change", () => { r.weeks = Number(weeks.value); schedulePreview(300); });
      put(box, field("Bucket", span, "The metric is counted per entity in buckets this long; the alert runs a few minutes after each one ends."),
        field("Compare with", season), el("div", { class: "ua-slider-row" }, el("div", { class: "ua-slider-lbl" }, el("strong", { text: "History" }), el("span", { class: "muted", text: "how far back the band is learned" })), el("div", { class: "ua-slider-box" }, weeks), out),
        el("p", { class: "ua-help" }, icon("database", "sm"), ` The baseline keeps a row per tracked entity and hour of the week (or of the day): at most ${fmtNum(st.sens.maxEntities)} x 168 rows, a few megabytes, built again daily.`));
    } else {
      const lb = seg("Look back", [[7, "7 days"], [14, "14 days"], [30, "30 days"], [60, "60 days"], [90, "90 days"]], r.lookback_days || 30, (v) => { r.lookback_days = Number(v); schedulePreview(300); });
      put(box, field("Remember", lb, r.mode === "new" ? "A value counts as new when the entity has not had it in this long." : "Rarity is counted over this long."),
        el("p", { class: "ua-help" }, icon("database", "sm"), " The baseline keeps a row per entity and value seen in the look-back, built again every six hours."));
    }
  }

  let previewTimer = null;
  function schedulePreview(ms) {
    clearTimeout(previewTimer);
    previewTimer = setTimeout(() => runPreview(), ms);
  }
  // runPreview asks the engine for the draft's chart and backtest.
  async function runPreview(parts) {
    const r = st.view === "build" ? st.draft : st.rule;
    if (!r) return;
    const cc = document.getElementById("ua-chart-card"), bc = document.getElementById("ua-back-card");
    if (!r.query || !r.by || !r.by.length || (r.mode !== "band" && !r.field) || (r.mode === "band" && r.metric && r.metric !== "count" && !r.metric_field)) {
      st.preview = null; drawPreview(); return;
    }
    const seq = ++st.seq;
    const busy = (box) => { if (box && !(parts && parts.length === 1 && parts[0] === "chart" && box.id === "ua-back-card")) box.classList.add("is-busy"); };
    busy(cc); busy(bc);
    const res = await api("/api/baselines/preview", { body: { rule: { ...r, title: r.title || "preview" }, entity: st.entity, days: st.days, parts: parts || [] } });
    if (seq !== st.seq) return;
    if (cc) cc.classList.remove("is-busy");
    if (bc) bc.classList.remove("is-busy");
    if (!res.ok) { st.preview = { error: res.body.error }; drawPreview(); return; }
    if (parts && st.preview && !st.preview.error) Object.assign(st.preview, res.body);
    else st.preview = res.body;
    if (res.body.chart) st.entity = res.body.chart.entity;
    drawPreview();
  }
  function applySens() { drawChart(); drawBacktest(); }
  function drawPreview() { drawChartCard(); drawBacktest(); }

  // ---- the chart --------------------------------------------------------------------------------------
  function drawChartCard() {
    const card = document.getElementById("ua-chart-card");
    if (!card) return;
    const r = st.view === "build" ? st.draft : st.rule, pv = st.preview;
    const ents = (pv && pv.entities) || [];
    const sel = el("select", { "aria-label": "Entity", class: "ua-entsel" }, ...ents.map((e) => el("option", { value: e.key, text: `${e.label} (${fmtNum(e.count)} in 7 days)` })));
    if (st.entity && !ents.some((e) => e.key === st.entity)) sel.append(el("option", { value: st.entity, text: st.entity.split(SEP).join(" ") }));
    sel.value = st.entity || "";
    sel.addEventListener("change", () => { st.entity = sel.value; runPreview(["chart"]); });
    const typed = el("input", { type: "search", placeholder: "Another: type a value", "aria-label": "Chart another entity", class: "ua-enttype", spellcheck: "false" });
    typed.addEventListener("change", () => { if (typed.value.trim()) { st.entity = typed.value.split(",").map((s) => s.trim()).join(SEP); runPreview(["chart"]); } });
    const days = seg("Backtest", [[7, "7 d"], [14, "14 d"], [28, "28 d"]], st.days || 14, (v) => { st.days = Number(v); runPreview(); });
    const label = pv && pv.chart ? pv.chart.label : "";
    const title = r && r.mode === "band" ? `${cap(metricWords(r))} per ${r.span || "1h"}` + (label ? ` for ${label}` : "") : r ? `${cap(entityWords(r))} ${label}: events per day and the ${r.field || "values"} it took` : "";
    const body = el("div", { class: "ua-chart-body" });
    put(card,
      el("div", { class: "ua-card-head" }, el("h3", null, icon("chart"), el("span", { text: title || "The chart" })), el("span", { class: "spacer" }), days),
      ents.length ? el("div", { class: "ua-chart-tools" }, sel, typed) : null,
      body,
      r && r.mode === "band" ? el("div", { class: "ua-legend" },
        el("span", null, el("i", { class: "lg-value" }), "Actual"), el("span", null, el("i", { class: "lg-expected" }), "Expected"), el("span", null, el("i", { class: "lg-band" }), "Usual range"),
        el("span", null, el("i", { class: "lg-spike" }), "Unusual: spike"), el("span", null, el("i", { class: "lg-drop" }), "Unusual: drop"), el("span", null, el("i", { class: "lg-warm" }), "Warming up")) : null);
    drawChart();
  }
  function drawChart() {
    const card = document.getElementById("ua-chart-card");
    const body = card && card.querySelector(".ua-chart-body");
    if (!body) return;
    const r = st.view === "build" ? st.draft : st.rule, pv = st.preview;
    if (st.charts.main) { try { st.charts.main.dispose(); } catch (e) { /* gone */ } delete st.charts.main; }
    if (!pv) {
      put(body, el("div", { class: "ua-chart-empty" }, icon("chart"), el("p", { class: "muted", text: st.view === "build" ? "Write a search and pick the entity: the chart shows the metric for one of them against the band its own past says is usual, and marks what would fire." : "Loading the chart..." })));
      return;
    }
    if (pv.error) { put(body, banner("bad", "The preview did not run", pv.error)); return; }
    const rows = (pv.chart && pv.chart.rows) || [];
    if (!rows.length) { put(body, el("div", { class: "ua-chart-empty" }, icon("info"), el("p", { class: "muted", text: "No events for this entity in the range." }))); return; }
    if (!window.echarts) { put(body, el("p", { class: "muted", text: "The chart library did not load." })); return; }
    const box = el("div", { class: "ua-echart", role: "img", "aria-label": "The metric against its expected band" });
    put(body, box);
    const c = colors(), s = st.sens, k = s.threshold;
    const chart = echarts.init(box, null, { renderer: "canvas" });
    st.charts.main = chart;
    const base = {
      animation: !reduced(), backgroundColor: "transparent",
      textStyle: { color: c.text, fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif" },
      tooltip: { trigger: "axis", backgroundColor: c.panel, borderColor: c.border, textStyle: { color: c.text, fontSize: 12 }, confine: true },
      grid: { left: 48, right: 18, top: 16, bottom: 58 },
      xAxis: { type: "time", axisLine: { lineStyle: { color: c.border } }, axisLabel: { color: c.muted, hideOverlap: true }, splitLine: { show: false } },
      yAxis: { type: "value", axisLabel: { color: c.muted, formatter: (v) => short(v) }, splitLine: { lineStyle: { color: c.border, type: "dashed", opacity: 0.6 } } },
      dataZoom: [{ type: "inside", throttle: 50 }, { type: "slider", height: 18, bottom: 10, borderColor: c.border, fillerColor: alpha(c.accent, 0.12), handleStyle: { color: c.panel, borderColor: c.muted },
        dataBackground: { lineStyle: { color: c.muted, opacity: 0.4 }, areaStyle: { color: c.muted, opacity: 0.08 } }, textStyle: { color: c.muted } }],
    };
    if (r.mode === "band") {
      const pts = rows.map((x) => {
        const t = new Date(x.t).getTime(), e = num(x.expected), sp = num(x.spread);
        const lo = e == null ? null : (counting(r) ? Math.max(0, e - k * sp) : e - k * sp), hi = e == null ? null : e + k * sp;
        return { t, v: num(x.v), e, lo, hi, row: x };
      });
      const backFrom = pv.backtest_from ? new Date(pv.backtest_from).getTime() : null;
      const warm = [];
      let ws = null;
      for (const p of pts) {
        const isWarm = p.row.state === "warming up" || (p.row.first_seen && p.t - new Date(p.row.first_seen).getTime() < s.warmupS * 1000);
        if (isWarm && ws == null) ws = p.t;
        if (!isWarm && ws != null) { warm.push([{ xAxis: ws }, { xAxis: p.t }]); ws = null; }
      }
      if (ws != null) warm.push([{ xAxis: ws }, { xAxis: pts[pts.length - 1].t }]);
      const spikes = [], drops = [];
      for (const p of pts) if (fires(p.row, s, "band")) (Number(p.row.score) > 0 ? spikes : drops).push([p.t, p.v, p.row]);
      const fmt = (v) => v == null ? "-" : round(v);
      base.tooltip.formatter = (ps) => {
        const p = pts.find((x) => x.t === (ps[0] && ps[0].value && ps[0].value[0]));
        if (!p) return "";
        const d = new Date(p.t).toLocaleString([], { weekday: "short", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
        const isFire = fires(p.row, s, "band");
        return `<b>${d}</b><br>${metricName(r)}: <b>${fmt(p.v)}</b><br>expected ${fmt(p.e)}, usual ${fmt(p.lo)} to ${fmt(p.hi)}<br>` +
          (p.row.score != null ? `${round(p.row.score, 2)} spreads ${Number(p.row.score) >= 0 ? "above" : "below"}` : "no history yet") +
          `<br>${isFire ? "WOULD FIRE" : p.row.state}`;
      };
      base.series = [
        { name: "lower", type: "line", data: pts.map((p) => [p.t, p.lo]), stack: "band", symbol: "none", lineStyle: { opacity: 0 }, connectNulls: false, silent: true },
        { name: "Usual range", type: "line", data: pts.map((p) => [p.t, p.lo == null ? null : p.hi - p.lo]), stack: "band", symbol: "none", lineStyle: { opacity: 0 }, areaStyle: { color: alpha(c.band, 0.22) }, silent: true },
        { name: "Expected", type: "line", data: pts.map((p) => [p.t, p.e]), symbol: "none", lineStyle: { color: c.expected, width: 1.4, type: "dashed" }, silent: true,
          markArea: { silent: true, itemStyle: { color: alpha(c.warm, 0.1) }, data: warm },
          markLine: backFrom ? { silent: true, symbol: "none", lineStyle: { color: c.muted, type: "dotted" }, label: { color: c.muted, formatter: "backtest", position: "insideEndTop" }, data: [{ xAxis: backFrom }] } : undefined },
        { name: "Actual", type: "line", data: pts.map((p) => [p.t, p.v]), symbol: "none", lineStyle: { color: c.value, width: 2 }, z: 3 },
        { name: "Spike", type: "scatter", data: spikes, symbolSize: 11, itemStyle: { color: c.spike, borderColor: c.panel, borderWidth: 2 }, z: 5 },
        { name: "Drop", type: "scatter", data: drops, symbolSize: 11, symbol: "diamond", itemStyle: { color: c.drop, borderColor: c.panel, borderWidth: 2 }, z: 5 },
      ];
      // Zoom to the backtest by default, the history a slide away.
      if (backFrom) { base.dataZoom[0].startValue = backFrom; base.dataZoom[1].startValue = backFrom; }
    } else {
      const vol = (pv.volume || []).map((x) => [new Date(x._time).getTime(), Number(x.count)]);
      const marks = rows.map((x) => ({ value: [new Date(x.t).getTime(), 0], row: x, fire: fires(x, s, r.mode) }));
      const maxV = Math.max(1, ...vol.map((v) => v[1]));
      base.tooltip = { trigger: "item", backgroundColor: c.panel, borderColor: c.border, textStyle: { color: c.text, fontSize: 12 }, confine: true,
        formatter: (p) => p.seriesName === "Events" ? `${new Date(p.value[0]).toLocaleDateString()}: <b>${fmtNum(p.value[1])}</b> events` :
          `<b>${r.field} ${p.data.row.value}</b><br>first ${new Date(p.data.row.t).toLocaleString()}<br>` + (r.mode === "rare" ? `${fmtNum(p.data.row.entities)} ${entityWords(r)} values have it` : "") +
          `<br>${p.data.fire ? "WOULD FIRE" : "would not fire"}` };
      base.series = [
        { name: "Events", type: "bar", data: vol, barMaxWidth: 14, itemStyle: { color: alpha(c.value, 0.55), borderRadius: [3, 3, 0, 0] } },
        { name: "Values", type: "scatter", data: marks.map((m) => ({ ...m, value: [m.value[0], maxV * 1.06] })), symbolSize: (v, p) => p.data.fire ? 13 : 8,
          itemStyle: { color: (p) => p.data.fire ? c.spike : c.muted, borderColor: c.panel, borderWidth: 2 },
          label: { show: true, position: "top", color: c.text, fontSize: 11, formatter: (p) => p.data.fire ? String(p.data.row.value) : "" } },
      ];
      base.yAxis.max = Math.ceil(maxV * 1.25);
    }
    chart.setOption(L.canvasTooltip(base));
  }

  // ---- the backtest ---------------------------------------------------------------------------------------
  function drawBacktest() {
    const card = document.getElementById("ua-back-card");
    if (!card) return;
    const r = st.view === "build" ? st.draft : st.rule, pv = st.preview, s = st.sens;
    if (st.charts.back) { try { st.charts.back.dispose(); } catch (e) { /* gone */ } delete st.charts.back; }
    const head = el("div", { class: "ua-card-head" }, el("h3", null, icon("flask"), el("span", { text: "What would have fired" })));
    if (!pv || pv.error || !pv.candidates) { put(card, head, el("p", { class: "muted ua-none", text: pv && pv.error ? "" : "The backtest runs the rule over the past weeks of your data as it is now, and counts per day what would have fired." })); return; }
    const from = new Date(pv.backtest_from).getTime(), to = new Date(pv.latest).getTime();
    const hits = pv.candidates.filter((x) => fires(x, s, r.mode) && new Date(x.t).getTime() >= from);
    const days = [];
    for (let t = Math.floor(from / 86400000) * 86400000; t < to; t += 86400000) days.push({ t, n: 0 });
    for (const h of hits) { const i = Math.floor((new Date(h.t).getTime() - days[0].t) / 86400000); if (days[i]) days[i].n++; }
    const byEnt = new Map();
    for (const h of hits) { const e = byEnt.get(h.key) || { key: h.key, label: h.label, n: 0, last: 0 }; e.n++; e.last = Math.max(e.last, new Date(h.t).getTime()); byEnt.set(h.key, e); }
    const top = [...byEnt.values()].sort((a, b) => b.n - a.n).slice(0, 8);
    const perDay = hits.length / Math.max(1, pv.days || days.length);
    const tone = perDay > 20 ? "bad" : perDay > 5 ? "warn" : "ok";
    const verdict = !hits.length ? "Nothing would have fired: the data looks usual at this sensitivity, or there is not enough history yet." :
      perDay > 20 ? "That is a lot of alerts a day: raise the threshold, the least volume or the hold." : perDay > 5 ? "Several a day: fine for a busy estate, noisy for a small one." : "A few, the kind worth a look.";
    const bars = el("div", { class: "ua-back-chart", role: "img", "aria-label": `Firings per day over ${days.length} days` });
    const list = top.length ? el("ol", { class: "ua-top" }, ...top.map((e) => {
      const b = el("button", { type: "button", class: "ua-top-ent", title: "Chart this entity" }, el("span", { class: "lbl", text: e.label }), el("span", { class: "n", text: plural(e.n, "time") }));
      b.addEventListener("click", () => { st.entity = e.key; runPreview(["chart"]); const cc = document.getElementById("ua-chart-card"); if (cc) cc.scrollIntoView({ block: "nearest", behavior: reduced() ? "auto" : "smooth" }); });
      return el("li", null, b);
    })) : null;
    put(card, head,
      el("div", { class: "ua-back-figs" },
        el("div", { class: "ua-big t-" + tone }, el("b", { text: fmtNum(hits.length) }), el("span", { text: ` in ${pv.days || days.length} days` })),
        el("div", { class: "ua-back-sub" }, el("span", { text: `${round(perDay, 1)} a day, ${fmtNum(byEnt.size)} ${entityWords(r)} values` }), el("span", { class: "muted", text: verdict }))),
      bars,
      top.length ? el("div", { class: "ua-sub-h", text: "The entities that would have fired most" }) : null, list,
      pv.candidates_capped ? el("p", { class: "ua-help", text: "The backtest read the 10,000 furthest buckets; a lower threshold may count more than shown." }) : null,
      el("p", { class: "ua-help" }, icon("clock", "sm"), ` Read in ${tookText(pv.took_ms)}, over your data as you may search it.`));
    if (!window.echarts) return;
    const c = colors();
    const chart = echarts.init(bars, null, { renderer: "canvas" });
    st.charts.back = chart;
    chart.setOption(L.canvasTooltip({
      animation: !reduced(), backgroundColor: "transparent",
      grid: { left: 30, right: 6, top: 8, bottom: 22 },
      tooltip: { trigger: "axis", backgroundColor: c.panel, borderColor: c.border, textStyle: { color: c.text, fontSize: 12 }, formatter: (ps) => `${new Date(ps[0].value[0]).toLocaleDateString([], { weekday: "short", month: "short", day: "numeric" })}: <b>${ps[0].value[1]}</b>` },
      xAxis: { type: "time", axisLine: { lineStyle: { color: c.border } }, axisLabel: { color: c.muted, hideOverlap: true, formatter: (v) => new Date(v).toLocaleDateString([], { month: "short", day: "numeric" }) }, splitLine: { show: false } },
      yAxis: { type: "value", minInterval: 1, axisLabel: { color: c.muted }, splitLine: { lineStyle: { color: c.border, type: "dashed", opacity: 0.5 } } },
      series: [{ type: "bar", data: days.map((d) => [d.t + 43200000, d.n]), barMaxWidth: 16, itemStyle: { color: c.fire, borderRadius: [3, 3, 0, 0] } }],
    }));
  }

  async function saveDraft(id, button, msg) {
    const r = st.draft;
    syncSensToRule();
    const body = { ...r };
    delete body.status; delete body.search; delete body.progress; delete body.resolved; delete body.describe; delete body.alert_query; delete body.summary_query; delete body.can_edit; delete body.fields; delete body.capped; delete body.next_build;
    button.disabled = true;
    msg.textContent = id ? "Saving..." : "Creating the alert...";
    const res = id ? await api("/api/baselines/" + enc(id), { method: "PUT", body: { rule: body, updated_at: r.updated_at } }) : await api("/api/baselines", { body: { rule: body } });
    button.disabled = false;
    if (!res.ok) { msg.textContent = ""; flash("bad", id ? "Not saved" : "Not created", res.body.error); window.scrollTo({ top: 0, behavior: reduced() ? "auto" : "smooth" }); return; }
    st.data = null;
    go("#unusual/" + enc(res.body.rule.id));
  }

  // ---- one alert --------------------------------------------------------------------------------------------
  async function renderRule() {
    const box = root();
    if (!st.rule || st.rule.id !== st.id) put(box, el("div", { class: "sv-loading muted" }, el("span", { class: "sv-spinner" }), "Loading the alert..."));
    if (!st.data) await loadList();
    const res = await api("/api/baselines/" + enc(st.id));
    if (!res.ok) { put(box, banner("bad", "That alert did not load", res.body.error), btn("Back to Unusual activity", { href: "#unusual", icon: "back" })); return; }
    const fresh = !st.rule || st.rule.id !== st.id;
    st.rule = res.body.rule;
    if (fresh) { st.preview = null; st.entity = ""; st.days = 14; st.ent = { q: "", state: "", sort: "volume", desc: true, offset: 0, sel: new Set() }; }
    st.sens = sensOf(st.rule, (st.data && st.data.presets) || res.body.presets);
    drawRule();
    if (st.tab === "chart" && (fresh || !st.preview)) runPreview();
  }
  async function refreshRule(quiet) {
    const res = await api("/api/baselines/" + enc(st.id));
    if (!res.ok || st.view !== "rule") return;
    const was = st.rule && st.rule.progress && st.rule.progress.state === "running";
    st.rule = res.body.rule;
    const now = st.rule.progress && st.rule.progress.state === "running";
    if (now || !quiet || (was && !now)) {
      drawHero();
      if (was && !now && st.tab === "entities") drawEntities();
    }
  }
  function drawRule() {
    const r = st.rule, box = root();
    const tabs = el("div", { class: "ua-tabs", role: "tablist", "aria-label": r.title }, ...[["chart", "Chart and backtest", "chart"], ["entities", "Entities", "target"], ["builds", "Builds", "layers"], ["settings", "Settings", "sliders"]]
      .map(([v, t, ic]) => el("a", { href: "#unusual/" + enc(r.id) + (v === "chart" ? "" : "/" + v), role: "tab", class: "ua-tab" + (st.tab === v ? " active" : ""), "aria-selected": st.tab === v ? "true" : "false" },
        icon(ic, "sm"), el("span", { text: t }), v === "entities" && (r.status || {}).entities ? el("b", { class: "count", text: short(r.status.entities) }) : null)));
    put(box, el("div", { class: "sv-page ua-page ua-rule" },
      el("nav", { class: "sv-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#unusual", text: "Unusual activity" }), icon("chevron", "sm"), el("span", { "aria-current": "page", text: r.title })),
      el("div", { id: "ua-hero" }), el("div", { id: "ua-flash", class: "sv-flash" }), tabs, el("div", { id: "ua-tab" })));
    drawHero();
    if (st.tab === "chart") drawChartTab();
    else if (st.tab === "entities") drawEntities();
    else if (st.tab === "builds") drawBuilds();
    else drawSettings();
  }
  function drawHero() {
    const box = document.getElementById("ua-hero");
    if (!box) return;
    const r = st.rule, s = r.status || {}, sv = r.search || {}, p = r.progress;
    const running = p && p.state === "running";
    const sw = el("input", { type: "checkbox", role: "switch", "aria-label": "On" });
    sw.checked = !!r.enabled; sw.disabled = !r.can_edit;
    sw.addEventListener("change", async () => {
      const res = await api("/api/baselines/" + enc(r.id), { method: "PUT", body: { enabled: sw.checked } });
      if (!res.ok) { sw.checked = !sw.checked; flash("bad", "Not changed", res.body.error); return; }
      st.rule = res.body.rule; drawHero();
    });
    const build = btn("Build now", { icon: "refresh", disabled: running || !r.can_edit, title: "Learn the baseline again from the history now", onclick: async () => {
      const res = await api("/api/baselines/" + enc(r.id) + "/build", { method: "POST" });
      if (!res.ok) { flash("bad", "The build did not start", res.body.error); return; }
      await refreshRule();
    } });
    const actions = el("div", { class: "sv-hero-actions" },
      el("label", { class: "sv-switch", title: r.enabled ? "On: built and compared" : "Off: neither built nor compared" }, sw, el("span", { class: "track" }), el("span", { class: "text", text: r.enabled ? "On" : "Off" })),
      r.can_edit ? btn("Edit", { icon: "edit", href: "#unusual/" + enc(r.id) + "/edit" }) : null, r.can_edit ? build : null,
      btn("Inbox", { kind: "ghost", icon: "inbox", href: "#inbox?status=all&snoozed=show&rule=" + enc(sv.id), title: "This alert's items in the alert inbox" }),
      btn("Search", { kind: "ghost", icon: "search", href: "#q=" + enc(r.alert_query) + "&earliest=" + enc("-24h") + "&latest=now", title: "Run the alert's comparison over the last day" }));
    const hero = el("div", { class: "sv-hero ua-hero" + (r.enabled ? "" : " is-off") },
      el("div", { class: "sv-hero-main" }, el("div", { class: "ua-markicon m-" + r.mode }, icon(MODES[r.mode].icon)),
        el("div", { class: "sv-hero-text" }, el("p", { class: "sv-eyebrow", text: "Unusual activity, " + MODES[r.mode].title.toLowerCase() }), el("h2", { text: r.title }),
          el("div", { class: "sv-badges" }, sevPill(r.severity), statePill(r), el("span", { class: "sv-meta" }, icon("user", "sm"), r.owner)),
          el("p", { class: "sv-desc", text: r.description || cap(r.describe) + "." }))),
      actions);
    const notes = [];
    if (running) {
      const bar = el("div", { class: "ua-progress", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(Math.round(progressPct(p))) }, el("i", { style: `width: ${progressPct(p)}%` }));
      notes.push(el("div", { class: "ua-run" }, el("span", { class: "sv-spinner" }), el("div", { class: "ua-run-text" }, el("strong", { text: `Build ${p.build || ""}` }), el("span", { class: "muted", text: progressText(p) }), bar)));
    } else if (p && p.state === "failed") notes.push(banner("bad", "The last build failed", p.error));
    else if (s.error && (!s.built_at || new Date(s.error_at) > new Date(s.built_at))) notes.push(banner("bad", "The last build failed", s.error, " It is tried again in 15 minutes; Build now tries at once."));
    if (!s.build && !running && r.enabled) notes.push(banner("info", "Not built yet", "The leader builds it within a few minutes, or press Build now. The alert runs once the baseline is built."));
    if (r.capped) notes.push(banner("warn", "Not every entity is tracked", r.capped));
    if (sv.last_error) notes.push(banner("bad", "The alert's last run failed", sv.last_error));
    const stat = (lbl, val, sub) => el("div", { class: "sv-stat" }, el("div", { class: "sv-stat-label", text: lbl }), el("div", { class: "sv-stat-value" }, val), sub ? el("div", { class: "sv-stat-sub" }, sub) : null);
    const stats = el("div", { class: "sv-stats" },
      stat("Entities tracked", s.build ? el("span", null, fmtNum(s.entities), s.seen > s.entities ? el("span", { class: "muted", text: ` of ${fmtNum(s.seen)}` }) : null) : el("span", { class: "muted", text: "-" }), `${entityWords(r)} values`),
      stat("Baseline", s.build ? el("span", null, "Build ", String(s.build)) : el("span", { class: "muted", text: "none yet" }), s.built_at ? el("span", null, "built ", when(s.built_at), r.next_build ? el("span", null, ", next ", when(r.next_build, true)) : null) : null),
      stat("History", s.history_start ? el("span", { text: durText((new Date(s.build_end) - new Date(s.history_start)) / 1000) }) : el("span", { class: "muted", text: "-" }), s.build_end ? el("span", null, "to ", when(s.build_end)) : null),
      stat("Kept", el("span", { text: s.bytes ? bytes(s.bytes) : "-" }), s.rows ? `${fmtNum(s.rows)} rows` : null),
      stat("Runs", sv.runs_kept ? el("span", null, fmtNum(sv.fired), el("span", { class: "muted", text: ` fired of ${fmtNum(sv.runs_kept)}` })) : el("span", { class: "muted", text: "none yet" }),
        sv.next_run ? el("span", null, cap(sv.cron_text || ""), ", next ", when(sv.next_run, true)) : sv.cron_text ? cap(sv.cron_text) : null));
    put(box, hero, ...notes, stats);
  }
  function drawChartTab() {
    const tab = document.getElementById("ua-tab");
    const r = st.rule, s = st.sens;
    const sensLine = r.mode === "band" ? `${round(s.threshold, 1)} spreads, ${s.direction === "both" ? "spikes and drops" : s.direction === "up" ? "spikes" : "drops"}, at least ${round(s.minVolume)}, warm-up ${durText(s.warmupS)}` :
      r.mode === "rare" ? `fewer than ${s.entities} ${entityWords(r)} values, over ${r.lookback_days} days` : `not had in ${r.lookback_days} days, warm-up ${durText(s.warmupS)}`;
    const try_ = r.mode === "band" ? (() => {
      const slider = el("input", { type: "range", min: "1.5", max: "8", step: "0.1", value: String(s.threshold), class: "ua-slider", "aria-label": "Try another threshold" });
      const out = el("output", { class: "ua-slider-out", text: s.threshold.toFixed(1) });
      slider.addEventListener("input", () => { s.threshold = Number(slider.value); out.textContent = s.threshold.toFixed(1); applySens(); });
      return el("div", { class: "ua-try" }, el("span", { class: "muted", text: "Try a threshold" }), el("div", { class: "ua-slider-box" }, slider), out,
        r.can_edit ? btn("Keep it", { size: "sm", onclick: () => { st.draft = null; go("#unusual/" + enc(r.id) + "/edit"); } }) : null);
    })() : null;
    put(tab, el("div", { class: "ua-sensline" }, icon("sliders", "sm"), el("span", null, el("strong", { text: cap(r.sensitivity || "medium") + ": " }), sensLine), try_),
      el("div", { class: "ua-chartgrid" }, el("section", { class: "ua-card ua-chart-card", id: "ua-chart-card" }), el("section", { class: "ua-card", id: "ua-back-card" })));
    drawPreview();
    if (!st.preview) runPreview();
  }

  // ---- entities -------------------------------------------------------------------------------------------------
  async function drawEntities() {
    const tab = document.getElementById("ua-tab");
    if (!tab) return;
    const r = st.rule, e = st.ent;
    const qs = new URLSearchParams({ q: e.q, state: e.state, sort: e.sort, desc: e.desc ? "1" : "0", offset: String(e.offset), limit: "50" });
    if (!tab.firstChild) put(tab, el("div", { class: "sv-loading muted" }, el("span", { class: "sv-spinner" }), "Reading the entities..."));
    const res = await api("/api/baselines/" + enc(r.id) + "/entities?" + qs);
    if (st.view !== "rule" || st.tab !== "entities") return;
    if (!res.ok) { put(tab, banner("bad", "The entities did not load", res.body.error)); return; }
    const page = res.body;
    const states = page.states || {};
    const all = Object.values(states).reduce((a, n) => a + n, 0);
    const chip = (v, t, n, cls) => el("button", { type: "button", class: "sv-chip " + (cls || ""), "aria-pressed": e.state === v ? "true" : "false", onclick: () => { e.state = v; e.offset = 0; drawEntities(); } },
      cls ? el("i", { class: "dot", "aria-hidden": "true" }) : null, el("span", { text: t }), el("b", { text: fmtNum(n || 0) }));
    const q = el("input", { id: "ua-q", type: "search", placeholder: "Find an entity", value: e.q, "aria-label": "Find an entity" });
    let qt = null;
    q.addEventListener("input", () => { clearTimeout(qt); qt = setTimeout(() => { e.q = q.value; e.offset = 0; drawEntities().then(() => { const n = document.getElementById("ua-q"); if (n) { n.focus(); n.setSelectionRange(n.value.length, n.value.length); } }); }, 300); });
    const sortBtn = (key, text, cls) => el("th", { class: cls || "", scope: "col", "aria-sort": e.sort === key ? (e.desc ? "descending" : "ascending") : null },
      el("button", { type: "button", class: "sv-sort" + (e.sort === key ? " on" + (e.desc ? " desc" : "") : ""), onclick: () => { if (e.sort === key) e.desc = !e.desc; else { e.sort = key; e.desc = key !== "entity"; } drawEntities(); } }, el("span", { text }), icon("chevron", "sm")));
    const allBox = el("input", { type: "checkbox", "aria-label": "Select every entity shown" });
    allBox.checked = page.entities.length > 0 && page.entities.every((x) => e.sel.has(x.key));
    allBox.addEventListener("change", () => { page.entities.forEach((x) => { if (allBox.checked) e.sel.add(x.key); else e.sel.delete(x.key); }); drawEntities(); });
    const statePill2 = (x) => {
      const cls = { ready: "ok", "warming up": "warm", suppressed: "off", reset: "warm" }[x.state] || "quiet";
      const title = x.suppressed ? `Suppressed by ${x.suppressed.by || "?"}${x.suppressed.note ? ": " + x.suppressed.note : ""}${isSet(x.suppressed.until) ? ", until " + exact(x.suppressed.until) : ""}` :
        x.reset_at ? "Reset " + exact(x.reset_at) + "; the next build forgets what came before" : x.state === "warming up" ? "Seen for less than the warm-up" : "Compared on every run";
      return el("span", { class: "ua-state s-" + cls, title }, el("i", { class: "dot", "aria-hidden": "true" }), cap(x.state));
    };
    const rows = page.entities.map((x) => {
      const box = el("input", { type: "checkbox", "aria-label": "Select " + x.label });
      box.checked = e.sel.has(x.key);
      box.addEventListener("change", () => { if (box.checked) e.sel.add(x.key); else e.sel.delete(x.key); drawSelBar(page); });
      const chartBtn = el("button", { type: "button", class: "sv-btn ghost sm", title: "Chart " + x.label, onclick: () => { st.entity = x.key; go("#unusual/" + enc(r.id)); setTimeout(() => runPreview(["chart"]), 0); } }, icon("chart", "sm"));
      const exp = r.mode === "band" ? (x.expected != null ? el("span", null, el("b", { text: round(x.expected) }), el("span", { class: "muted", text: " ± " + round(x.spread) })) : el("span", { class: "muted", text: "-" }))
        : el("span", { class: "ua-top-vals", title: (x.top || []).join(", ") }, el("b", { text: fmtNum(x.values) }), " ", el("span", { class: "muted", text: (x.top || []).slice(0, 3).join(", ") }));
      return el("tr", null,
        r.can_edit ? el("td", { class: "c-sel" }, box) : null,
        el("td", { class: "c-ent", "data-label": cap(entityWords(r)) }, el("div", { class: "ua-entname", text: x.label }), r.by.length > 1 ? el("div", { class: "sv-sub", text: Object.entries(x.fields).map(([k, v]) => `${k}=${v}`).join(" ") }) : null),
        el("td", { "data-label": "State" }, statePill2(x)),
        el("td", { class: "num", "data-label": r.mode === "band" ? "Expected now" : "Values" }, exp),
        el("td", { class: "num", "data-label": r.mode === "band" ? "Volume" : "Events" }, short(x.total)),
        el("td", { class: "num", "data-label": "Samples" }, fmtNum(x.samples)),
        el("td", { "data-label": "First seen" }, when(x.first_seen)),
        el("td", { "data-label": "Last seen" }, when(x.last_seen)),
        el("td", { class: "c-act" }, chartBtn));
    });
    const pager = el("div", { class: "ua-pager" }, el("span", { class: "muted", text: page.total ? `${fmtNum(e.offset + 1)} to ${fmtNum(Math.min(page.total, e.offset + page.entities.length))} of ${fmtNum(page.total)}` : "" }),
      btn("Previous", { size: "sm", disabled: e.offset === 0, onclick: () => { e.offset = Math.max(0, e.offset - 50); drawEntities(); } }),
      btn("Next", { size: "sm", disabled: e.offset + 50 >= page.total, onclick: () => { e.offset += 50; drawEntities(); } }));
    put(tab,
      el("div", { class: "sv-chips" }, chip("", "All", all), chip("ready", "Ready", states.ready, "c-ok"), chip("warming", "Warming up", states["warming up"], "c-warm"),
        chip("suppressed", "Suppressed", states.suppressed, "c-off"), chip("reset", "Reset", states.reset, "c-warm")),
      el("div", { class: "sv-toolbar" }, el("div", { class: "sv-searchbox" }, icon("search"), q), el("span", { class: "sv-shown muted", text: `build ${page.build || "-"}` })),
      el("div", { id: "ua-selbar", class: "ua-selbar", role: "region", "aria-label": "Selected entities", hidden: "hidden" }),
      el("div", { id: "ua-confirm" }),
      page.entities.length ? el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table ua-ents" },
        el("thead", null, el("tr", null, r.can_edit ? el("th", { class: "c-sel" }, allBox) : null, sortBtn("entity", cap(entityWords(r))), el("th", { scope: "col", text: "State" }),
          r.mode === "band" ? sortBtn("expected", "Expected now", "num") : el("th", { class: "num", scope: "col", text: "Values" }), sortBtn("volume", r.mode === "band" ? "Volume" : "Events", "num"),
          sortBtn("samples", "Samples", "num"), sortBtn("first_seen", "First seen"), sortBtn("last_seen", "Last seen"), el("th", { class: "c-act" }))),
        el("tbody", null, ...rows)))
        : el("div", { class: "sv-empty" }, el("div", { class: "sv-empty-icon" }, icon("target")), el("h3", { text: page.build ? "No entity matches" : "No baseline yet" }),
          el("p", { class: "muted", text: page.build ? "Change the filter or the state." : "The entities appear once the first build is done." })),
      page.total > 50 ? pager : null,
      suppressedList());
    drawSelBar(page);
  }
  // The suppressed entities, with who and why, to let fire again.
  function suppressedList() {
    const r = st.rule, list = r.suppressed || [];
    if (!list.length) return null;
    return el("section", { class: "ua-card ua-supp" }, el("div", { class: "ua-card-head" }, el("h3", null, icon("eyeOff"), "Suppressed")),
      el("ul", { class: "ua-supp-list" }, ...list.map((x) => el("li", null, el("strong", { text: x.label || x.entity }),
        el("span", { class: "muted", text: ` by ${x.by || "?"}, ${ago(x.at)}${isSet(x.until) ? ", until " + exact(x.until) : ", for good"}${x.note ? ": " + x.note : ""}` }),
        r.can_edit ? btn("Let it fire", { size: "sm", kind: "ghost", icon: "eye", onclick: () => confirmAction("unsuppress", [{ key: x.entity, label: x.label }]) }) : null))));
  }
  function drawSelBar(page) {
    const bar = document.getElementById("ua-selbar");
    if (!bar) return;
    const e = st.ent, n = e.sel.size;
    bar.hidden = n === 0;
    if (!n) { put(bar); return; }
    const refs = () => [...e.sel].map((k) => { const x = page.entities.find((y) => y.key === k); return { key: k, label: x ? x.label : k.split(SEP).join(" ") }; });
    put(bar, el("strong", { text: plural(n, "entity", "entities") + " selected" }), el("span", { class: "spacer" }),
      btn("Suppress...", { size: "sm", icon: "eyeOff", onclick: () => confirmAction("suppress", refs()) }),
      btn("Let fire again", { size: "sm", icon: "eye", onclick: () => confirmAction("unsuppress", refs()) }),
      btn("Reset...", { size: "sm", icon: "rotate", onclick: () => confirmAction("reset", refs()) }),
      btn("Clear", { size: "sm", kind: "ghost", onclick: () => { e.sel.clear(); drawEntities(); } }));
  }
  // confirmAction previews a change to entities, then makes it on a yes,
  // then follows the build a reset starts.
  async function confirmAction(action, refs) {
    const box = document.getElementById("ua-confirm");
    if (!box) return;
    const r = st.rule;
    const words = { suppress: ["Suppress", "eyeOff"], unsuppress: ["Let fire again", "eye"], reset: ["Reset", "rotate"] }[action];
    const note = el("input", { type: "text", placeholder: "Why: a pen test, a known batch job (kept with it)", maxlength: "300" });
    const dur = el("select", null, ...[[0, "For good"], [4, "4 hours"], [24, "1 day"], [168, "7 days"], [720, "30 days"]].map(([v, t]) => el("option", { value: String(v), text: t })));
    put(box, el("div", { class: "ua-confirm" }, el("span", { class: "sv-spinner" }), el("span", { class: "muted", text: "Working out what changes..." })));
    const body = { action, entities: refs, dry_run: true };
    const pv = await api("/api/baselines/" + enc(r.id) + "/entities", { body });
    if (!pv.ok) { put(box, banner("bad", "The preview did not run", pv.body.error)); return; }
    const go_ = btn(words[0], { kind: action === "reset" ? "danger" : "primary", icon: words[1], disabled: pv.body.change === 0 });
    const names = refs.slice(0, 6).map((x) => x.label).join(", ") + (refs.length > 6 ? ` and ${fmtNum(refs.length - 6)} more` : "");
    go_.addEventListener("click", async () => {
      go_.disabled = true;
      const res = await api("/api/baselines/" + enc(r.id) + "/entities", { body: { action, entities: refs, note: note.value, hours: Number(dur.value) || 0 } });
      if (!res.ok) { put(box, banner("bad", "Not changed", res.body.error)); return; }
      st.ent.sel.clear();
      put(box, banner("ok", `${plural(res.body.changed, "entity", "entities")} changed`, action === "reset" ? "The baseline is being built again without their history; the progress shows above." : ""));
      await refreshRule();
      st.rule = (await api("/api/baselines/" + enc(r.id))).body.rule || st.rule;
      drawHero();
      setTimeout(() => drawEntities(), 400);
    });
    put(box, el("div", { class: "ua-confirm" + (action === "reset" ? " danger" : "") },
      el("div", { class: "ua-confirm-text" }, el("strong", { text: `${words[0]} ${names}?` }),
        el("span", { class: "muted", text: `${plural(pv.body.change, "entity", "entities")} ${pv.body.message}${pv.body.already ? `; ${fmtNum(pv.body.already)} already so` : ""}.` })),
      action === "suppress" ? el("div", { class: "ua-grid2" }, field("Note", note), field("For", dur)) : null,
      el("div", { class: "ua-actions" }, go_, btn("Cancel", { kind: "ghost", onclick: () => put(box) }))));
  }

  // ---- builds and settings ---------------------------------------------------------------------------------
  function drawBuilds() {
    const tab = document.getElementById("ua-tab");
    const r = st.rule, list = (r.status || {}).builds || [];
    if (!list.length) { put(tab, el("div", { class: "sv-empty" }, el("div", { class: "sv-empty-icon" }, icon("layers")), el("h3", { text: "No build yet" }), el("p", { class: "muted", text: "A build learns the baseline from the history; the leader builds when due, or Build now." }))); return; }
    put(tab, el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table ua-builds" },
      el("thead", null, el("tr", null, ...["Build", "When", "By", "History", "Rows", "Entities", "Took", ""].map((t, i) => el("th", { scope: "col", class: [4, 5, 6].includes(i) ? "num" : "", text: t })))),
      el("tbody", null, ...list.map((b) => el("tr", { class: b.error ? "is-bad" : "" },
        el("td", { "data-label": "Build" }, el("b", { text: String(b.build) }), b.build === r.status.build ? el("span", { class: "sv-pill ok", text: "read" }) : b.build === r.status.prev ? el("span", { class: "sv-pill quiet", text: "kept" }) : null),
        el("td", { "data-label": "When" }, when(b.at)),
        el("td", { "data-label": "By", text: b.by === "logline" ? "schedule" : b.by || "" }),
        el("td", { "data-label": "History", text: `${exact(b.history_start).slice(0, 10)} to ${exact(b.build_end).slice(0, 16)}` }),
        el("td", { class: "num", "data-label": "Rows", text: b.error ? "" : fmtNum(b.rows) }),
        el("td", { class: "num", "data-label": "Entities", text: b.error ? "" : `${fmtNum(b.entities)}${b.seen > b.entities ? " of " + fmtNum(b.seen) : ""}` }),
        el("td", { class: "num", "data-label": "Took", text: tookText(b.took_ms) }),
        el("td", { "data-label": "" }, b.error ? el("span", { class: "sv-errtext", text: b.error }) : null)))))),
      el("p", { class: "ua-help" }, icon("database", "sm"), " Two builds are kept: the one searches read and the one before, for a search that started before the newest was done."));
  }
  function drawSettings() {
    const tab = document.getElementById("ua-tab");
    const r = st.rule, s = r.resolved || {};
    const code = (label, text) => el("div", { class: "ua-code" }, el("div", { class: "ua-code-head" }, el("span", { text: label }), copyButton(text, "Copy " + label),
      el("a", { class: "sv-btn ghost sm", href: "#q=" + enc(text) + "&earliest=-24h&latest=now", title: "Open in search" }, icon("external", "sm"))), el("pre", { class: "sv-code", text: text }));
    const dl = (pairs) => el("dl", { class: "sv-dl" }, ...pairs.filter(Boolean).flatMap(([k, v]) => [el("dt", { text: k }), el("dd", null, v)]));
    const sv = r.search || {};
    put(tab, el("div", { class: "sv-cols" },
      el("div", { class: "sv-col-main" },
        el("section", { class: "sv-card" }, el("div", { class: "sv-card-head" }, icon("search"), el("h3", { text: "The searches" })),
          code("What it watches", r.query), code("The alert's comparison", r.alert_query), code("The build's summary", r.summary_query)),
        el("section", { class: "sv-card" }, el("div", { class: "sv-card-head" }, icon("bell"), el("h3", { text: "The saved alert" })),
          el("p", { class: "sv-lead" }, "It runs as the saved alert ", el("a", { href: "#saved/" + enc(sv.id), text: sv.id }), ". Its search, schedule, severity and hold are set here; actions you add there (an email, a chat or paging message) stay. Its firings group by ",
            el("code", { text: (r.fields || []).join(", ") }), " in the alert inbox."),
          dl([["Runs", cap(sv.cron_text || sv.cron)], ["Over", el("code", { text: `${sv.earliest} to ${sv.latest}` })], ["Actions", plural(sv.actions || 0, "action")]]))),
      el("div", { class: "sv-col-side" },
        el("section", { class: "sv-card" }, el("div", { class: "sv-card-head" }, icon("sliders"), el("h3", { text: "Sensitivity" })),
          dl([["Preset", cap(r.sensitivity)], r.mode === "band" ? ["Threshold", `${round(s.threshold, 1)} spreads`] : null, r.mode === "band" ? ["Direction", s.direction === "both" ? "spikes and drops" : s.direction === "up" ? "spikes" : "drops"] : null,
            r.mode === "band" ? ["Least volume", round(s.min_volume)] : null, s.factor ? ["Factor", round(s.factor)] : null, ["Warm-up", durText(s.warmup_s)], ["Track at most", fmtNum(s.max_entities)],
            r.mode === "rare" ? ["Rare under", `${s.entities} entities`] : null])),
        el("section", { class: "sv-card" }, el("div", { class: "sv-card-head" }, icon("layers"), el("h3", { text: "Shape" })),
          dl([["Entity", (r.by || []).join(", ")], r.mode === "band" ? ["Metric", metricName(r)] : ["Value field", r.field], r.mode === "band" ? ["Bucket", r.span] : null,
            r.mode === "band" ? ["Season", SEASONS[r.season] || r.season] : null, r.mode === "band" ? ["History", plural(r.weeks, "week")] : ["Look-back", plural(r.lookback_days, "day")]])),
        r.can_edit ? el("section", { class: "sv-card ua-danger" }, el("div", { class: "sv-card-head" }, icon("trash"), el("h3", { text: "Remove" })),
          el("p", { class: "muted", text: "Removes the alert, its saved alert and its builds. The inbox items it opened stay." }), el("div", { id: "ua-remove" }, btn("Remove...", { kind: "danger", icon: "trash", onclick: removeFlow }))) : null)));
  }
  async function removeFlow() {
    const box = document.getElementById("ua-remove"), r = st.rule;
    put(box, el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), "Working out what goes..."));
    const pv = await api("/api/baselines/" + enc(r.id) + "?preview=1", { method: "DELETE" });
    if (!pv.ok) { put(box, banner("bad", "The preview did not run", pv.body.error)); return; }
    const p = pv.body.preview;
    const typed = el("input", { type: "text", placeholder: r.id, "aria-label": "Type the alert's id to confirm", autocomplete: "off", spellcheck: "false" });
    const goBtn = btn("Remove the alert", { kind: "danger", icon: "trash", disabled: true });
    typed.addEventListener("input", () => { goBtn.disabled = typed.value.trim() !== r.id; });
    goBtn.addEventListener("click", async () => {
      goBtn.disabled = true;
      const res = await api("/api/baselines/" + enc(r.id), { method: "DELETE" });
      if (!res.ok) { put(box, banner("bad", "Not removed", res.body.error)); return; }
      const bar = el("div", { class: "ua-progress" }, el("i", { style: "width: 40%" }));
      put(box, el("div", { class: "ua-run" }, el("span", { class: "sv-spinner" }), el("div", { class: "ua-run-text" }, el("span", { text: "Removing the alert..." }), bar)));
      for (let i = 0; i < 300; i++) {
        await new Promise((ok) => setTimeout(ok, 700));
        const pr = await api("/api/baselines/" + enc(r.id) + "/progress");
        if (!pr.ok) continue;
        if (pr.body.progress.state === "failed") { put(box, banner("bad", "The removal failed", pr.body.progress.error)); return; }
        if (pr.body.progress.state === "done") break;
      }
      st.data = null; st.rule = null;
      go("#unusual");
      setTimeout(() => flash("ok", `${r.title} is removed`, `Its saved alert and ${plural(p.builds.length, "build")} went; the inbox items stay.`), 300);
    });
    put(box, el("div", { class: "ua-confirm danger" },
      el("ul", { class: "ua-impact" },
        el("li", null, "the saved alert ", el("code", { text: p.search || "-" }), ` and its ${plural(p.search_runs, "kept run")}`),
        el("li", null, el("b", { text: plural(p.builds.length, "build") }), ` (${fmtNum(p.rows)} rows, ${bytes(p.bytes)}) in ClickHouse`),
        el("li", null, "its suppressed and reset entities")),
      field(`Type ${r.id} to remove it`, typed),
      el("div", { class: "ua-actions" }, goBtn, btn("Keep it", { kind: "ghost", onclick: () => put(box, btn("Remove...", { kind: "danger", icon: "trash", onclick: removeFlow })) }))));
    typed.focus();
  }

  window.LoglineUnusual = { route, teardown };
})();
