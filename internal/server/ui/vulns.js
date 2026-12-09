/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The Vulnerabilities page (docs/VULNERABILITIES.md): Logline's own
   components (the engine's and the agents' Go modules, the UI's
   libraries, ClickHouse, Vector and the host's packages) checked
   against OSV.dev on a schedule or on demand, or against an advisory
   file uploaded on a host that cannot reach it. An overview with the
   risk summary, the findings with filters and a side panel per finding
   (what it means in plain words, how to patch it, and accept the risk
   or record a mitigation, each previewed before it is recorded), the
   components and the SBOM, the register of accepted risks, the history
   and the settings. Loaded after app.js, which hands over its helpers
   as window.Logline and routes #vulns here. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtTime, ago, docLink } = L;
  const enc = encodeURIComponent;
  const root = () => document.getElementById("page-vulns");
  const isSet = (t) => t && !String(t).startsWith("0001-");
  const plural = (n, word, words) => `${fmtNum(n)} ${n === 1 ? word : (words || word + "s")}`;
  const cap = (s) => s ? s[0].toUpperCase() + s.slice(1) : s;
  const put = (node, ...kids) => node.replaceChildren(...kids.filter((k) => k != null && k !== false));

  // ---- icons ------------------------------------------------------------------------
  const ICONS = {
    shield: ["M12 3l7.5 3v5.5c0 4.7-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.8-7.5-9.5V6z"],
    shieldCheck: ["M12 3l7.5 3v5.5c0 4.7-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.8-7.5-9.5V6z", "M8.5 12l2.5 2.5 4.5-5"],
    shieldAlert: ["M12 3l7.5 3v5.5c0 4.7-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.8-7.5-9.5V6z", "M12 8v4.5", "M12 15.6v.1"],
    alert: ["M12 3.5L2.5 20h19z", "M12 10v4.5", "M12 17.4v.1"],
    info: [{ c: [12, 12, 9] }, "M12 11v5.5", "M12 7.6v.1"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    refresh: ["M20 11a8 8 0 0 0-14.6-4.5L4 8", "M4 4v4h4", "M4 13a8 8 0 0 0 14.6 4.5L20 16", "M20 20v-4h-4"],
    upload: ["M12 15V4", "M7.5 8.5L12 4l4.5 4.5", "M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"],
    download: ["M12 4v11", "M7.5 10.5L12 15l4.5-4.5", "M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"],
    search: [{ c: [11, 11, 6.5] }, "M20 20l-4.2-4.2"],
    box: ["M3.5 7.5L12 3l8.5 4.5v9L12 21l-8.5-4.5z", "M3.5 7.5L12 12l8.5-4.5", "M12 12v9"],
    layers: ["M12 3l9 5-9 5-9-5z", "M3 13l9 5 9-5"],
    clock: [{ c: [12, 12, 9] }, "M12 7.5V12l3 2"],
    history: ["M3.5 12a8.5 8.5 0 1 0 2.5-6", "M3.5 4v4h4", "M12 7.5V12l3 2"],
    sliders: ["M4 6h10", "M18 6h2", { c: [16, 6, 2] }, "M4 12h4", "M12 12h8", { c: [10, 12, 2] }, "M4 18h12", { c: [18, 18, 2] }],
    radar: [{ c: [12, 12, 9] }, { c: [12, 12, 5] }, "M12 12l6.4-6.4", { c: [12, 12, 1] }],
    list: ["M8 6h12", "M8 12h12", "M8 18h12", "M4 6h.01", "M4 12h.01", "M4 18h.01"],
    external: ["M14 4h6v6", "M20 4l-9 9", "M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"],
    copy: [{ r: [9, 9, 11, 11, 2] }, "M5 15V6a2 2 0 0 1 2-2h8"],
    arrowUp: ["M12 19V5", "M6 11l6-6 6 6"],
    wrench: ["M14.5 6.5a4 4 0 0 0-5.3 5.3L4 17l3 3 5.2-5.2a4 4 0 0 0 5.3-5.3l-2.6 2.6-2.4-.6-.6-2.4z"],
    hand: ["M8 13V5.5a1.5 1.5 0 0 1 3 0V12", "M11 11V4.5a1.5 1.5 0 0 1 3 0V12", "M14 11.5V6a1.5 1.5 0 0 1 3 0v8c0 4-2.5 6.5-6 6.5-2.5 0-4-1.2-5.5-3.5L4 14.5a1.5 1.5 0 0 1 2.5-1.6L8 15"],
    inbox: ["M3.5 13l3-8h11l3 8", "M3.5 13v6h17v-6", "M3.5 13h5l1.5 2.5h4l1.5-2.5h5"],
    code: ["M8 7l-5 5 5 5", "M16 7l5 5-5 5"],
    terminal: [{ r: [3, 4, 18, 16, 2] }, "M7 9l3 3-3 3", "M12.5 15H17"],
    file: ["M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z", "M14 3v5h5"],
    server: [{ r: [3.5, 4, 17, 7, 1.5] }, { r: [3.5, 13, 17, 7, 1.5] }, "M7 7.5h.01", "M7 16.5h.01"],
    globe: [{ c: [12, 12, 9] }, "M3 12h18", "M12 3c2.6 2.6 3.8 5.6 3.8 9s-1.2 6.4-3.8 9c-2.6-2.6-3.8-5.6-3.8-9S9.4 5.6 12 3z"],
    cpu: [{ r: [6, 6, 12, 12, 2] }, { r: [9.5, 9.5, 5, 5, 1] }, "M9 3v3", "M15 3v3", "M9 18v3", "M15 18v3", "M3 9h3", "M3 15h3", "M18 9h3", "M18 15h3"],
    database: ["M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3z", "M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6", "M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"],
    flow: ["M4 7h10", "M14 4l3 3-3 3", "M20 17H10", "M10 14l-3 3 3 3"],
    monitor: [{ r: [3, 4, 18, 12, 2] }, "M8 20h8", "M12 16v4"],
    agent: [{ c: [12, 8, 4] }, "M4.5 20.5a7.5 7.5 0 0 1 15 0"],
    flame: ["M12 3c1 3.5 5 5.5 5 10a5 5 0 0 1-10 0c0-2.2 1-3.6 2-4.6 0 1.6.8 2.6 1.8 3.1C10.5 9.2 11 6 12 3z"],
    calendar: [{ r: [3.5, 5, 17, 15, 2] }, "M3.5 10h17", "M8 3v4", "M16 3v4"],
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
    if (opts.href) return el("a", { ...attrs, href: opts.href, target: opts.target || null, rel: opts.target ? "noopener noreferrer" : null, download: opts.download || null }, ...kids);
    return el("button", { ...attrs, type: opts.type || "button", onclick: opts.onclick || null, disabled: opts.disabled ? "disabled" : null }, ...kids);
  }
  const exact = (iso) => fmtTime(iso).slice(0, 19);
  const dayOf = (iso) => isSet(iso) ? String(iso).slice(0, 10) : "";
  function until(iso) {
    const s = (new Date(iso).getTime() - Date.now()) / 1000;
    if (s <= 0) return "due now";
    if (s < 3600) return `in ${Math.max(1, Math.round(s / 60))} min`;
    if (s < 86400) return `in ${Math.round(s / 3600)} h`;
    return `in ${Math.ceil(s / 86400)} days`;
  }
  const when = (iso, future) => isSet(iso) ? el("time", { datetime: iso, title: exact(iso), text: future ? until(iso) : ago(iso) }) : el("span", { class: "muted", text: future ? "not scheduled" : "never" });
  const daysLeft = (iso) => Math.ceil((new Date(iso).getTime() - Date.now()) / 86400000);
  function copyButton(text, label) {
    const b = el("button", { type: "button", class: "vu-copy", title: "Copy", "aria-label": label || "Copy" }, icon("copy", "sm"));
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { await navigator.clipboard.writeText(text); b.classList.add("done"); setTimeout(() => b.classList.remove("done"), 1200); } catch (err) { /* the browser refused; nothing to do */ }
    });
    return b;
  }

  // ---- the vocabulary -----------------------------------------------------------------
  const SEVS = ["critical", "high", "medium", "low", "unknown"];
  const SEV_TEXT = { critical: "Critical", high: "High", medium: "Medium", low: "Low", unknown: "Unrated" };
  const sevBadge = (s, score) => el("span", { class: "sv-sev vu-sev sev-" + (s === "unknown" ? "info" : s), title: score ? `CVSS ${score.toFixed(1)}` : SEV_TEXT[s] },
    el("i", { class: "dot" }), SEV_TEXT[s] || s, score ? el("b", { class: "vu-score", text: score.toFixed(1) }) : null);
  const PARTS = {
    engine: ["Engine", "cpu"], ui: ["Web interface", "monitor"], agent: ["Collectors", "agent"],
    clickhouse: ["ClickHouse", "database"], vector: ["Vector", "flow"], os: ["Host packages", "server"],
  };
  const PART_ORDER = ["engine", "ui", "agent", "clickhouse", "vector", "os"];
  const partTag = (p) => el("span", { class: "vu-part p-" + p }, icon((PARTS[p] || [p, "box"])[1], "sm"), el("span", { text: (PARTS[p] || [p])[0] }));
  const STATUS = {
    open: ["bad", "Open"], recheck: ["warn", "Re-check due"], accepted: ["acc", "Risk accepted"], mitigated: ["mit", "Mitigated"], fixed: ["ok", "Fixed"],
  };
  const statusPill = (v) => {
    const [cls, text] = STATUS[v.status] || ["quiet", v.status];
    return el("span", { class: "vu-status s-" + cls, title: v.returned ? "The accepted risk expired; the finding is back." : null }, el("i", { class: "dot" }), v.returned ? "Back: acceptance expired" : text);
  };
  const REACH = {
    called: ["bad", "Called", "Logline's code calls a vulnerable function: the call graph recorded when the release was built reaches it."],
    "not-called": ["ok", "Not called", "Nothing in Logline's code calls the vulnerable functions, by the call graph recorded when the release was built; the module still ships until it is upgraded."],
    linked: ["bad", "In the binary", "A vulnerable function is in the binary, so the code can run."],
    package: ["warn", "Package linked", "The package is in the binary, though not the vulnerable functions by name: the compiler may have inlined them, so count it as reachable."],
    "not-linked": ["ok", "Not linked", "None of the vulnerable functions is in the binary: Logline most likely never runs that code."],
    unknown: ["quiet", "Not known", "The advisory names no functions, or the binary's table could not be read."],
  };
  const reachChip = (r) => { const [cls, text, title] = REACH[r] || REACH.unknown; return el("span", { class: "vu-reach r-" + cls, title }, icon("code", "sm"), text); };
  const compName = (c) => c.part === "clickhouse" ? "ClickHouse" : c.part === "vector" ? "Vector" : c.name === "stdlib" ? "Go standard library" : c.name;
  const ver = (v) => String(v || "").replace(/^v(?=\d)/, "");
  const EVERY = [[0, "On demand only"], [6, "Every 6 hours"], [12, "Every 12 hours"], [24, "Once a day"], [72, "Every 3 days"], [168, "Once a week"]];

  // ---- the page's state -------------------------------------------------------------------
  const st = {
    view: "", data: null, timer: null, panel: null, panelData: null, form: null,
    f: { q: "", sev: new Set(), status: "active", part: "", reach: "", kev: false },
    hist: null, comps: null, settings: null,
  };

  // ---- routing -------------------------------------------------------------------------------
  // #vulns                    the overview
  // #vulns/findings           the findings; #vulns/finding/<key> with its panel
  // #vulns/components, #vulns/register, #vulns/history, #vulns/settings
  function route(hash) {
    const raw = (hash || location.hash).replace(/^#/, "");
    const parts = raw.split("/");
    let view = parts[1] || "overview";
    st.panel = null;
    if (view === "finding") { view = "findings"; st.panel = decodeURIComponent(parts.slice(2).join("/")); }
    if (!["overview", "findings", "components", "register", "history", "settings"].includes(view)) view = "overview";
    if (!root().firstChild) shell();
    showView(view);
  }
  function teardown() {
    if (st.timer) clearInterval(st.timer);
    st.timer = null;
    document.removeEventListener("keydown", onKey);
  }
  function onKey(e) {
    if (e.key === "Escape" && st.panel) { closePanel(); return; }
    if (e.key === "/" && st.view === "findings" && !/INPUT|TEXTAREA|SELECT/.test((document.activeElement || {}).tagName || "")) {
      const box = document.getElementById("vu-q");
      if (box) { e.preventDefault(); box.focus(); }
    }
  }
  function closePanel() { location.hash = "vulns/findings"; }

  function shell() {
    const tabs = el("div", { class: "vu-tabs", role: "tablist", "aria-label": "Vulnerabilities" },
      ...[["overview", "Overview", "radar"], ["findings", "Findings", "shieldAlert"], ["components", "Components", "layers"], ["register", "Decisions", "hand"], ["history", "History", "history"], ["settings", "Settings", "sliders"]]
        .map(([v, text, ic]) => el("a", { href: "#vulns" + (v === "overview" ? "" : "/" + v), role: "tab", "data-view": v, class: "vu-tab" }, icon(ic, "sm"), el("span", { text }), el("b", { class: "count", "data-count": v, hidden: "hidden" }))));
    put(root(),
      el("div", { class: "vu-head" },
        el("div", { class: "vu-title" },
          el("div", { class: "vu-mark" }, icon("shield")),
          el("div", null, el("h2", { text: "Vulnerabilities" }),
            el("p", { class: "muted" }, "Logline's own software checked against public advisories: the engine and collectors, the web interface's libraries, ClickHouse, Vector and the host packages Logline depends on. Only names and versions leave the host. ", docLink("VULNERABILITIES.md", "How it works"), "."))),
        el("div", { class: "vu-head-actions", id: "vu-actions" })),
      el("div", { id: "vu-checkline" }),
      tabs, el("div", { id: "vu-flash", class: "sv-flash" }), el("div", { id: "vu-body", class: "vu-body" }, el("div", { class: "sv-loading" }, el("span", { class: "sv-spinner" }), el("span", { class: "muted", text: "Reading the findings..." }))),
      el("div", { id: "vu-scrim", class: "vu-scrim", hidden: "hidden", onclick: closePanel }),
      el("aside", { id: "vu-panel", class: "vu-panel", hidden: "hidden", role: "dialog", "aria-modal": "false", "aria-label": "Finding" }),
      el("div", { id: "vu-modal-host" }));
    document.addEventListener("keydown", onKey);
  }

  async function showView(view) {
    const changed = st.view !== view;
    st.view = view;
    if (changed) flash();
    for (const t of root().querySelectorAll(".vu-tab")) {
      const on = t.dataset.view === view;
      t.classList.toggle("active", on);
      t.setAttribute("aria-selected", on ? "true" : "false");
    }
    if (!st.data || changed) await load();
    if (!st.data) return;
    render();
    renderPanel();
    if (!st.timer) st.timer = setInterval(tick, 3000);
  }
  function render() {
    const v = st.view;
    if (v === "overview") renderOverview();
    else if (v === "findings") renderFindings();
    else if (v === "components") renderComponents();
    else if (v === "register") renderRegister();
    else if (v === "history") renderHistory();
    else renderSettings();
  }

  // A check under way is followed every 3 seconds; otherwise the page
  // reads again every minute.
  let ticks = 0;
  async function tick() {
    if (document.hidden || !root() || root().hidden) return;
    ticks++;
    const running = st.data && st.data.progress && st.data.progress.state === "running";
    if (!running && ticks % 20) return;
    const was = running;
    await load();
    const now = st.data && st.data.progress && st.data.progress.state === "running";
    drawProgress();
    if (was && !now) {
      const p = st.data.progress;
      if (p && p.state === "failed") flash("bad", "The check failed", p.error);
      else flash("ok", "The check is done", summaryLine());
      st.hist = null;
      if (st.view !== "settings") render();
      if (st.panel) renderPanel();
    }
  }

  async function load() {
    const res = await api("/api/vulns");
    if (!res.ok) {
      const b = document.getElementById("vu-body");
      if (b) put(b, banner("bad", "The vulnerabilities did not load", res.body.error));
      return;
    }
    st.data = res.body;
    const s = st.data.summary, fs = st.data.findings || [];
    const counts = { findings: s.unaddressed, register: s.accepted + s.mitigated + s.recheck, components: st.data.components };
    for (const b of root().querySelectorAll("[data-count]")) {
      const n = counts[b.dataset.count];
      b.textContent = n ? fmtNum(n) : "";
      b.hidden = !n;
      b.classList.toggle("hot", b.dataset.count === "findings" && (s.open.critical + s.open.high) > 0);
    }
    drawHeadActions();
    drawCheckline();
  }
  function summaryLine() {
    const s = st.data.summary;
    return s.unaddressed ? `${plural(s.unaddressed, "finding")} need attention: ${s.open.critical} critical, ${s.open.high} high.` : "Nothing needs attention.";
  }

  function banner(kind, title, text, ...more) {
    return el("div", { class: "sv-banner " + kind, role: kind === "bad" ? "alert" : "status" }, icon(kind === "ok" ? "check" : kind === "bad" ? "alert" : kind === "warn" ? "alert" : "info"),
      el("div", { class: "sv-banner-text" }, el("strong", { text: title }), text ? el("span", { text }) : null, ...more));
  }
  function flash(kind, title, text) {
    const box = document.getElementById("vu-flash");
    if (!box) return;
    if (!kind) { put(box); return; }
    put(box, banner(kind, title, text, el("button", { type: "button", class: "sv-btn ghost sm", text: "Dismiss", onclick: () => put(box) })));
  }
  const body = () => document.getElementById("vu-body");

  // ---- the head: actions, the state of the checking ----------------------------------------
  function drawHeadActions() {
    const box = document.getElementById("vu-actions");
    if (!box) return;
    const running = st.data.progress && st.data.progress.state === "running";
    const offline = st.data.settings.offline;
    const exportWrap = exportMenu();
    put(box,
      exportWrap,
      btn("Upload advisories", { icon: "upload", onclick: openUpload, title: "Check against an OSV export, a result file, CISA's catalog or FIRST's EPSS scores" }),
      btn(running ? "Checking..." : "Check now", { kind: "primary", icon: "refresh", disabled: running || offline, onclick: checkNow, title: offline ? "This host is set to offline: upload an advisory file instead" : "Ask OSV.dev about every component now" }));
  }
  function exportMenu() {
    const id = "vu-export-btn";
    const b = btn("Export", { icon: "download" });
    b.id = id;
    b.setAttribute("aria-haspopup", "true");
    b.setAttribute("aria-expanded", "false");
    const q = filterQuery();
    const item = (ic, title, sub, href) => el("a", { class: "sv-menu-item", role: "menuitem", href, download: "" }, icon(ic), el("span", null, el("strong", { text: title }), el("span", { class: "sv-sub", text: sub })));
    const menu = el("div", { class: "sv-menu vu-menu", role: "menu", hidden: "hidden", "aria-labelledby": id },
      item("file", "Findings as CSV", st.view === "findings" ? "The findings the filters show" : "Every finding, with its decision", "/api/vulns/export?format=csv" + (st.view === "findings" ? "&" + q : "")),
      item("file", "Report as PDF", "The summary, the findings, the decisions and the recent checks", "/api/vulns/export?format=pdf" + (st.view === "findings" ? "&" + q : "")),
      item("box", "SBOM, CycloneDX", "What the platform runs, as CycloneDX 1.6 JSON", "/api/vulns/sbom?format=cyclonedx"),
      item("box", "SBOM, SPDX", "The same as SPDX 2.3 JSON", "/api/vulns/sbom?format=spdx"));
    const close = () => { menu.hidden = true; b.setAttribute("aria-expanded", "false"); };
    b.addEventListener("click", (e) => {
      e.stopPropagation();
      const open = menu.hidden;
      menu.hidden = !open;
      b.setAttribute("aria-expanded", String(open));
      if (open) { const f = menu.querySelector("a"); if (f) f.focus(); document.addEventListener("click", close, { once: true }); }
    });
    menu.addEventListener("keydown", (e) => { if (e.key === "Escape") { close(); b.focus(); } });
    return el("div", { class: "sv-menu-wrap" }, b, menu);
  }
  function drawCheckline() {
    const box = document.getElementById("vu-checkline");
    if (!box) return;
    const c = st.data.check, set = st.data.settings;
    const p = st.data.progress;
    if (p && p.state === "running") { put(box, progressBox(p)); return; }
    if (c.state === "never" || c.state === "failed" && !isSet(c.at)) {
      put(box, el("div", { class: "vu-notchecked" },
        el("div", { class: "ic" }, icon("shieldAlert")),
        el("div", { class: "t" }, el("strong", { text: "Not checked" }), el("span", { text: c.text }),
          c.error ? el("span", { class: "sv-errtext", text: c.error }) : null,
          el("span", { class: "muted", text: set.offline ? "This host is set to offline: upload an OSV export or a result file from a host that reaches OSV.dev." : "Nothing leaves this host until you check once: a check asks OSV.dev about each component by name and version, nothing else, and then repeats on the schedule in Settings." })),
        el("div", { class: "acts" }, set.offline ? null : btn("Check now", { kind: "primary", icon: "refresh", onclick: checkNow }), btn("Upload advisories", { icon: "upload", onclick: openUpload }))));
      return;
    }
    const kind = c.state === "current" ? "ok" : c.state === "stale" ? "warn" : "bad";
    put(box, el("div", { class: "vu-checkline k-" + kind },
      el("span", { class: "vu-dot" }),
      el("span", { class: "main" }, el("strong", { text: c.state === "current" ? (c.source === "upload" ? "Checked offline" : "Checked") : c.state === "stale" ? "Out of date" : "Last check failed" }),
        " ", c.state === "current" ? when(c.at) : el("span", { text: c.text })),
      el("span", { class: "sep" }), el("span", { class: "muted", text: `${fmtNum(st.data.checked_components)} of ${plural(st.data.components, "component")} checked` }),
      el("span", { class: "sep" }), el("span", { class: "muted" }, c.source === "upload" ? `advisories as of ${dayOf(c.as_of)}` : "against OSV.dev"),
      isSet(c.next) && !set.offline ? el("span", { class: "sep" }) : null,
      isSet(c.next) && !set.offline ? el("span", { class: "muted" }, "next ", when(c.next, true)) : null,
      set.offline ? el("span", { class: "vu-offline-tag", text: "offline" }) : null,
      c.error ? el("span", { class: "vu-err", title: c.error }, icon("alert", "sm"), "last try failed") : null));
  }
  const PHASES = { components: "Reading the components", querying: "Asking OSV.dev", fetching: "Fetching advisories", ratings: "Fetching ratings", exploitability: "Reading exploitability", matching: "Matching", done: "Done" };
  function progressBox(p) {
    const pct = p.total ? Math.round((p.done / p.total) * 100) : null;
    const bar = el("progress", { class: "vu-progress", max: "100", "aria-label": "Progress" });
    if (pct != null) bar.value = pct;
    return el("div", { class: "vu-run" }, el("span", { class: "sv-spinner" }),
      el("strong", { text: PHASES[p.phase] || p.phase }), p.total ? el("span", { class: "muted", text: `${p.done} of ${p.total}` }) : null, bar,
      el("span", { class: "muted" }, "started ", when(p.started), p.by ? ` by ${p.by}` : ""));
  }
  function drawProgress() {
    drawHeadActions();
    drawCheckline();
  }
  async function checkNow() {
    const r = await api("/api/vulns/check", { method: "POST" });
    if (!r.ok && r.status !== 409) { flash("bad", "The check did not start", r.body.error); return; }
    await load();
  }

  // ---- the overview ---------------------------------------------------------------------------
  function renderOverview() {
    const d = st.data, s = d.summary, fs = d.findings || [];
    const active = fs.filter((v) => v.status !== "fixed");
    if (d.check.state === "never" || (!isSet(d.check.at))) {
      put(body(), emptyState());
      return;
    }
    const mix = el("div", { class: "vu-mix", role: "img", "aria-label": SEVS.map((x) => `${s.open[x]} ${SEV_TEXT[x].toLowerCase()}`).join(", ") },
      ...SEVS.filter((x) => s.open[x]).map((x) => { const i = el("i", { class: "sev-" + (x === "unknown" ? "info" : x), title: `${SEV_TEXT[x]}: ${s.open[x]}` }); i.style.flexGrow = String(s.open[x]); return i; }));
    const next = s.next_expiry;
    const kpis = el("div", { class: "vu-kpis" },
      kpi("Need attention", fmtNum(s.unaddressed), s.unaddressed ? mix : el("span", { class: "ok", text: "nothing open" }), "shieldAlert", s.unaddressed ? (s.open.critical ? "crit" : "warn") : "good", "#vulns/findings"),
      kpi("Critical", fmtNum(s.open.critical), s.kev ? el("span", { class: "bad", text: `${s.kev} exploited in the wild` }) : "open, not decided", "flame", s.open.critical ? "crit" : "", "#vulns/findings?sev=critical"),
      kpi("High", fmtNum(s.open.high), "open, not decided", "alert", s.open.high ? "warn" : "", "#vulns/findings?sev=high"),
      kpi("Code that can run", fmtNum(s.linked), "vulnerable code called or linked in", "code", s.linked ? "warn" : "", "#vulns/findings?reach=can-run"),
      kpi("Patchable now", fmtNum(s.patchable), s.patchable ? "a release or package has the fix" : "no fix to apply yet", "arrowUp", s.patchable ? "go" : "", "#vulns/findings"),
      kpi("Decisions", fmtNum(s.accepted + s.mitigated), next ? el("span", null, "next expiry ", when(next.expires, true)) : s.recheck ? el("span", { class: "bad", text: `${s.recheck} due for a re-check` }) : "accepted or mitigated", "hand", s.recheck ? "warn" : "", "#vulns/register"));
    // The severity strip with counts.
    const sevCard = el("section", { class: "sv-card vu-card" },
      el("div", { class: "vu-card-head" }, el("h3", null, icon("shieldAlert"), "By severity"), el("span", { class: "spacer" }), el("a", { class: "vu-more", href: "#vulns/findings", text: "All findings" })),
      el("div", { class: "vu-sevgrid" }, ...SEVS.map((x) => el("a", { class: "vu-sevcell sev-" + (x === "unknown" ? "info" : x), href: "#vulns/findings", onclick: () => { st.f.sev = new Set([x]); st.f.status = "active"; } },
        el("span", { class: "n", text: fmtNum(s.open[x]) }), el("span", { class: "l", text: SEV_TEXT[x] }),
        el("span", { class: "bar" }, (() => { const i = el("i"); i.style.width = (s.unaddressed ? Math.max(s.open[x] ? 4 : 0, (s.open[x] / s.unaddressed) * 100) : 0) + "%"; return i; })())))),
      el("div", { class: "vu-statusline" },
        statusStat("Open", active.filter((v) => v.status === "open").length, "open"), statusStat("Re-check due", s.recheck, "recheck"),
        statusStat("Risk accepted", s.accepted, "accepted"), statusStat("Mitigated", s.mitigated, "mitigated"), statusStat("Fixed lately", s.fixed, "fixed")));
    // Top open findings.
    const top = active.filter((v) => v.status === "open" || v.status === "recheck").slice(0, 6);
    const topCard = el("section", { class: "sv-card vu-card" },
      el("div", { class: "vu-card-head" }, el("h3", null, icon("flame"), "Needs attention first"), el("span", { class: "spacer" }), el("a", { class: "vu-more", href: "#vulns/findings", text: "Work the list" })),
      top.length ? el("ul", { class: "vu-toplist" }, ...top.map((v) => el("li", null,
        el("a", { href: "#vulns/finding/" + enc(v.key), class: "vu-toprow" },
          sevBadge(v.severity, v.score),
          el("span", { class: "t" }, el("strong", { text: v.advisory }), el("span", { class: "muted", text: `${compName(v.component)} ${ver(v.component.version)}${v.summary ? " · " + v.summary : ""}` })),
          v.kev ? el("span", { class: "vu-kev", title: "On CISA's catalog of known exploited vulnerabilities" }, "KEV") : null,
          el("span", { class: "fix " + (v.patch.kind === "upgrade" || v.patch.kind === "package" ? "go" : ""), text: v.fixed ? "fix " + ver(v.fixed) : "no fix yet" }),
          icon("chevron", "sm"))))) :
        el("div", { class: "vu-allclear" }, icon("shieldCheck"), el("p", null, el("strong", { text: "Nothing needs attention. " }), s.accepted + s.mitigated ? "Every finding is fixed, accepted or mitigated." : "No advisory covers what this platform runs.")));
    // Where they are.
    const byPart = el("section", { class: "sv-card vu-card" },
      el("div", { class: "vu-card-head" }, el("h3", null, icon("layers"), "Where they are"), el("span", { class: "spacer" }), el("a", { class: "vu-more", href: "#vulns/components", text: "Components" })),
      hbars(PART_ORDER.map((p) => ({ label: PARTS[p][0], n: s.by_part[p] || 0, icon: icon(PARTS[p][1], "sm"), cls: "p-" + p, href: "#vulns/findings", onclick: () => { st.f.part = p; st.f.status = "active"; } })), d.parts));
    const oldest = s.oldest;
    const oldCard = el("section", { class: "sv-card vu-card" },
      el("div", { class: "vu-card-head" }, el("h3", null, icon("clock"), "Oldest unaddressed")),
      oldest ? el("a", { class: "vu-oldest", href: "#vulns/finding/" + enc(oldest.key) },
        el("div", { class: "age" }, el("b", { text: String(Math.max(0, Math.floor((Date.now() - new Date(oldest.first_seen).getTime()) / 86400000))) }), el("span", { text: "days open" })),
        el("div", { class: "t" }, el("div", { class: "row1" }, sevBadge(oldest.severity, oldest.score), el("strong", { text: oldest.advisory })),
          el("span", { class: "muted", text: `${compName(oldest.component)} ${ver(oldest.component.version)}, first seen ${dayOf(oldest.first_seen)}` }))) :
        el("p", { class: "muted vu-none", text: "Nothing is waiting." }),
      el("h4", { class: "vu-sub", text: "Accepted risks by expiry" }),
      registerMini());
    put(body(), kpis, el("div", { class: "vu-grid2" }, sevCard, topCard), el("div", { class: "vu-grid2" }, byPart, oldCard));
  }
  function statusStat(label, n, s) {
    return el("a", { class: "vu-sstat s-" + (STATUS[s] || ["quiet"])[0], href: "#vulns/" + (s === "accepted" || s === "mitigated" || s === "recheck" ? "register" : "findings"), onclick: () => { if (s !== "accepted" && s !== "mitigated" && s !== "recheck") { st.f.status = s; st.f.sev.clear(); } } },
      el("i", { class: "dot" }), el("span", { text: label }), el("b", { text: fmtNum(n) }));
  }
  function registerMini() {
    const acc = (st.data.findings || []).filter((v) => v.status === "accepted").sort((a, b) => a.decision.expires.localeCompare(b.decision.expires)).slice(0, 4);
    if (!acc.length) return el("p", { class: "muted vu-none", text: "No risk is accepted." });
    return el("ul", { class: "vu-expiries" }, ...acc.map((v) => {
      const left = daysLeft(v.decision.expires);
      return el("li", null, el("a", { href: "#vulns/finding/" + enc(v.key), text: v.advisory }), el("span", { class: "muted", text: v.decision.owner }),
        el("span", { class: "vu-days " + (left <= 7 ? "soon" : ""), text: left <= 0 ? "today" : `${left} d` }));
    }));
  }
  function kpi(label, value, sub, ic, tone, href) {
    return el("a", { class: "vu-kpi " + (tone || ""), href: href.replace(/\?.*$/, ""), onclick: () => {
      const q = new URLSearchParams(href.split("?")[1] || "");
      if (!href.startsWith("#vulns/findings")) return;
      st.f = { q: "", sev: new Set(q.get("sev") ? [q.get("sev")] : []), status: "active", part: "", reach: q.get("reach") || "", kev: false };
    } }, el("div", { class: "lbl" }, icon(ic, "sm"), label), el("div", { class: "val", text: value }), el("div", { class: "sub" }, sub));
  }
  function hbars(rows, parts) {
    const max = Math.max(1, ...rows.map((r) => r.n));
    return el("ul", { class: "vu-hbars" }, ...rows.map((r) => {
      const fill = el("i", { class: "fill " + (r.cls || "") });
      fill.style.width = (r.n ? Math.max(3, (r.n / max) * 100) : 0) + "%";
      const comps = (parts || {})[r.cls.replace("p-", "")] || 0;
      return el("li", null, r.icon, el("a", { class: "lbl", href: r.href, onclick: r.onclick, text: r.label }), el("span", { class: "bar" }, fill),
        el("b", { class: "n", text: fmtNum(r.n) }), el("span", { class: "muted c", text: plural(comps, "component") }));
    }));
  }
  function emptyState() {
    const offline = st.data.settings.offline;
    return el("div", { class: "vu-empty" },
      el("div", { class: "vu-empty-hero" },
        el("div", { class: "vu-empty-mark" }, icon("shield")),
        el("h3", { text: "Find out what Logline itself is exposed to" }),
        el("p", { class: "muted", text: `Logline knows the ${plural(st.data.components || 0, "component")} it runs. A check asks OSV.dev, which gathers the Go, GitHub, npm and Ubuntu advisory databases, which of them have known vulnerabilities, and lists each with what to do about it. Until a check runs, nothing is known: no finding here does not mean no vulnerability.` }),
        el("div", { class: "sv-empty-actions" }, offline ? null : btn("Check now", { kind: "primary", icon: "refresh", onclick: checkNow }), btn("Upload advisories", { icon: "upload", onclick: openUpload }), btn("See the components", { kind: "ghost", icon: "layers", href: "#vulns/components" }))),
      el("div", { class: "vu-empty-steps" }, ...[
        ["layers", "The bill of materials", "Every Go module in the engine and the collectors, the web interface's libraries, ClickHouse, Vector and the host packages, exportable as CycloneDX or SPDX."],
        ["radar", "Checked daily", "Against OSV.dev online; offline hosts take an OSV export or a result file from a host that is online."],
        ["hand", "Decided, not hidden", "Patch, accept the risk until a date, or record a mitigation. Accepted risks stay on doctor and the Health page."],
      ].map(([ic, t, p]) => el("div", { class: "step" }, el("span", { class: "ic" }, icon(ic)), el("strong", { text: t }), el("span", { class: "muted", text: p })))));
  }

  // ---- the findings ------------------------------------------------------------------------------
  function filterQuery() {
    const q = new URLSearchParams();
    const f = st.f;
    if (f.q) q.set("q", f.q);
    if (f.sev.size) q.set("severity", [...f.sev].join(","));
    if (f.status === "active") q.set("status", "open,recheck,accepted,mitigated");
    else if (f.status) q.set("status", f.status);
    if (f.part) q.set("part", f.part);
    if (f.reach) q.set("reach", f.reach);
    if (f.kev) q.set("kev", "true");
    return q.toString();
  }
  function matches(v) {
    const f = st.f;
    if (f.sev.size && !f.sev.has(v.severity)) return false;
    if (f.status === "active" && v.status === "fixed") return false;
    if (f.status && f.status !== "active" && v.status !== f.status) return false;
    if (f.part && v.component.part !== f.part) return false;
    if (f.reach === "can-run" ? !["called", "linked", "package"].includes(v.reach) : f.reach && v.reach !== f.reach) return false;
    if (f.kev && !v.kev) return false;
    if (!f.q) return true;
    return [v.advisory, v.cve, v.summary, v.component.name, compName(v.component), v.component.version, ...(v.aliases || [])].join(" ").toLowerCase().includes(f.q);
  }
  function renderFindings() {
    const fs = st.data.findings || [];
    if (!isSet(st.data.check.at)) { put(body(), emptyState()); return; }
    const q = el("input", { id: "vu-q", type: "search", value: st.f.q, placeholder: "Advisory, CVE, component or words", "aria-label": "Filter the findings", autocomplete: "off" });
    q.addEventListener("input", () => { st.f.q = q.value.trim().toLowerCase(); drawFindings(); });
    const sevChips = el("div", { class: "sv-chips vu-sevchips", role: "group", "aria-label": "Severity" }, ...SEVS.map((x) => {
      const n = fs.filter((v) => v.severity === x && (st.f.status !== "active" || v.status !== "fixed")).length;
      return el("button", { type: "button", class: "sv-chip vu-chip sev-" + (x === "unknown" ? "info" : x), "aria-pressed": st.f.sev.has(x) ? "true" : "false", onclick: () => { st.f.sev.has(x) ? st.f.sev.delete(x) : st.f.sev.add(x); renderFindings(); } },
        el("i", { class: "dot" }), SEV_TEXT[x], el("b", { text: String(n) }));
    }));
    const sel = (label, value, opts, onchange) => {
      const s = el("select", { "aria-label": label }, ...opts.map(([v, t]) => el("option", { value: v, text: t })));
      s.value = value;
      s.addEventListener("change", () => onchange(s.value));
      return el("label", { class: "vu-sel" }, el("span", { text: label }), s);
    };
    const kev = el("label", { class: "sv-switch vu-kevsw" }, el("input", { type: "checkbox", checked: st.f.kev ? "checked" : null }), el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "Exploited (KEV)" })));
    kev.querySelector("input").addEventListener("change", (e) => { st.f.kev = e.target.checked; drawFindings(); });
    const anyFilter = st.f.q || st.f.sev.size || st.f.status !== "active" || st.f.part || st.f.reach || st.f.kev;
    put(body(),
      el("div", { class: "vu-toolbar" },
        el("div", { class: "sv-searchbox" }, icon("search"), q),
        sel("Status", st.f.status, [["active", "Not fixed"], ["open", "Open"], ["recheck", "Re-check due"], ["accepted", "Risk accepted"], ["mitigated", "Mitigated"], ["fixed", "Fixed"], ["", "Everything"]], (v) => { st.f.status = v; renderFindings(); }),
        sel("Part", st.f.part, [["", "Every part"], ...PART_ORDER.map((p) => [p, PARTS[p][0]])], (v) => { st.f.part = v; drawFindings(); }),
        sel("Code", st.f.reach, [["", "Any"], ["can-run", "Can run"], ["called", "Called"], ["linked", "In the binary"], ["package", "Package linked"], ["not-called", "Not called"], ["not-linked", "Not linked"], ["unknown", "Not known"]], (v) => { st.f.reach = v; drawFindings(); }),
        kev),
      el("div", { class: "vu-chipsrow" }, sevChips, anyFilter ? btn("Clear filters", { kind: "ghost", size: "sm", icon: "x", onclick: () => { st.f = { q: "", sev: new Set(), status: "active", part: "", reach: "", kev: false }; renderFindings(); } }) : null),
      el("div", { id: "vu-table" }));
    drawFindings();
  }
  function drawFindings() {
    const box = document.getElementById("vu-table");
    if (!box) return;
    const rows = (st.data.findings || []).filter(matches);
    if (!rows.length) {
      put(box, el("div", { class: "vu-allclear" }, icon("shieldCheck"), el("p", null, el("strong", { text: (st.data.findings || []).length ? "No finding matches the filters." : "No findings." }),
        " ", (st.data.findings || []).length ? "" : "Nothing this platform runs is covered by an advisory, as of the last check.")));
      return;
    }
    const head = el("tr", null, ...[["Severity", "c-sev"], ["Advisory", "c-adv"], ["Component", "c-comp"], ["Installed", "c-ver opt"], ["Fixed in", "c-fix"], ["Code", "c-reach opt"], ["Status", "c-st"], ["Found", "c-seen opt"]]
      .map(([t, c]) => el("th", { class: c, scope: "col", text: t })));
    const tb = el("tbody");
    for (const v of rows) {
      const tr = el("tr", { class: "sv-row" + (st.panel === v.key ? " selected" : "") + (v.status === "fixed" ? " gone" : ""), tabindex: "0", "aria-label": `${v.advisory}, ${v.severity}, ${compName(v.component)}` });
      const open = () => { location.hash = "vulns/finding/" + enc(v.key); };
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(); } });
      tr.append(
        el("td", { class: "c-sev" }, sevBadge(v.severity, v.score)),
        el("td", { class: "c-adv" }, el("div", { class: "vu-adv" }, el("a", { href: "#vulns/finding/" + enc(v.key), text: v.advisory, onclick: (e) => e.stopPropagation() }),
          v.cve && v.cve !== v.advisory ? el("span", { class: "muted cve", text: v.cve }) : null, v.kev ? el("span", { class: "vu-kev", title: "On CISA's catalog of known exploited vulnerabilities" }, "KEV") : null),
          v.summary ? el("div", { class: "sv-sub", text: v.summary, title: v.summary }) : null),
        el("td", { class: "c-comp" }, el("div", { class: "vu-comp" }, partTag(v.component.part), el("span", { class: "nm", text: compName(v.component), title: v.component.name }))),
        el("td", { class: "c-ver opt mono", text: ver(v.component.version) }),
        el("td", { class: "c-fix" }, v.fixed ? el("span", { class: "vu-fixed " + (v.patch.kind === "upgrade" || v.patch.kind === "package" ? "go" : ""), title: v.patch.text }, icon("arrowUp", "sm"), ver(v.fixed)) : el("span", { class: "muted", text: "none yet" })),
        el("td", { class: "c-reach opt" }, reachChip(v.reach)),
        el("td", { class: "c-st" }, statusPill(v)),
        el("td", { class: "c-seen opt" }, when(v.first_seen)));
      tb.append(tr);
    }
    put(box, el("div", { class: "sv-tablewrap vu-tablewrap" }, el("table", { class: "sv-table vu-table" }, el("thead", null, head), tb)),
      el("p", { class: "muted vu-foot", text: `${plural(rows.length, "finding")} shown. Click one for what it means and what to do.` }));
  }

  // ---- a finding's panel ---------------------------------------------------------------------------
  async function renderPanel() {
    const panel = document.getElementById("vu-panel"), scrim = document.getElementById("vu-scrim");
    if (!panel) return;
    if (!st.panel || st.view !== "findings") { panel.hidden = true; scrim.hidden = true; st.form = null; return; }
    const res = await api("/api/vulns/finding?key=" + enc(st.panel));
    if (!res.ok) { panel.hidden = false; scrim.hidden = false; put(panel, panelHead("Finding", null), banner("bad", "The finding did not load", res.body.error)); return; }
    st.panelData = res.body;
    drawPanel();
    panel.hidden = false;
    scrim.hidden = false;
    const h = panel.querySelector("h3");
    if (h && !panel.contains(document.activeElement)) h.focus();
  }
  function panelHead(title, v) {
    return el("div", { class: "vu-panel-head" },
      el("div", { class: "t" },
        el("div", { class: "row0" }, v ? sevBadge(v.severity, v.score) : null, v ? statusPill(v) : null, v && v.kev ? el("span", { class: "vu-kev big" }, icon("flame", "sm"), "Exploited in the wild") : null),
        el("h3", { tabindex: "-1", text: title }),
        v ? el("div", { class: "muted ids" }, ...[v.cve && v.cve !== v.advisory ? v.cve : null, ...(v.aliases || []).filter((a) => a !== v.cve)].filter(Boolean).slice(0, 4).map((a) => el("span", { class: "vu-alias", text: a }))) : null),
      el("button", { type: "button", class: "vu-x", title: "Close", "aria-label": "Close", onclick: closePanel }, icon("x")));
  }
  function drawPanel() {
    const panel = document.getElementById("vu-panel");
    const v = st.panelData.finding, tl = st.panelData.timeline || [];
    const c = v.component;
    const facts = el("div", { class: "vu-facts" },
      fact("Component", compName(c), el("span", null, partTag(c.part), c.name !== compName(c) ? el("span", { class: "mono", text: " " + c.name }) : null)),
      fact("Installed", ver(c.version), (c.used_by || []).join(", ")),
      fact("Fixed in", v.fixed ? ver(v.fixed) : "no fixed version", v.fixed ? "upstream" : "the advisory names none"),
      fact("Score", v.score ? v.score.toFixed(1) + " / 10" : SEV_TEXT[v.severity], v.score_source || (v.vector ? "" : "no rating"), v.vector),
      fact("Code", (REACH[v.reach] || REACH.unknown)[1], v.symbols && v.symbols.length ? v.symbols.slice(0, 3).join(", ") : (REACH[v.reach] || REACH.unknown)[2]),
      fact("Exploitability", v.kev ? "Known exploited" : v.epss ? (v.epss * 100).toFixed(1) + "% (EPSS)" : "not known", v.epss ? `percentile ${Math.round((v.epss_percentile || 0) * 100)}, EPSS by FIRST.org` + (v.epss_date ? `, scores of ${v.epss_date} (uploaded)` : "") : v.kev ? "CISA KEV catalog" : "KEV and EPSS are off or silent"),
      fact("Published", dayOf(v.published) || "not given", isSet(v.modified) ? "modified " + dayOf(v.modified) : ""),
      fact("First seen here", dayOf(v.first_seen), isSet(v.resolved_at) ? "fixed " + dayOf(v.resolved_at) : "last seen " + dayOf(v.last_seen)));
    const meaning = el("section", { class: "vu-psec vu-meaning" }, el("h4", null, icon("info"), "What this means"), el("p", { text: v.plain }));
    const actions = decisionSection(v);
    const refs = el("section", { class: "vu-psec" }, el("h4", null, icon("external"), "The advisory"),
      el("ul", { class: "vu-refs" },
        el("li", null, el("a", { href: v.link, target: "_blank", rel: "noopener noreferrer" }, icon("external", "sm"), `${v.advisory} on OSV.dev`)),
        ...(v.references || []).slice(0, 6).map((r) => el("li", null, el("a", { href: r.url, target: "_blank", rel: "noopener noreferrer" }, el("span", { class: "rt", text: (r.type || "web").toLowerCase() }), el("span", { class: "u", text: r.url.replace(/^https?:\/\//, "") }))))),
      v.details ? el("details", { class: "vu-details" }, el("summary", { text: "The advisory's own text" }), el("pre", { text: v.details })) : null,
      el("p", { class: "muted vu-small" }, v.matched === "local" ? "Matched here against an uploaded file's version ranges." : "OSV.dev said this advisory covers the installed version.", " Advisory data: its source database's license, linked from OSV.dev."));
    const timeline = el("section", { class: "vu-psec" }, el("h4", null, icon("history"), "Timeline"),
      tl.length ? el("ol", { class: "vu-timeline" }, ...tl.map((e) => el("li", { class: "a-" + e.action },
        el("span", { class: "dot" }), el("div", null, el("div", { class: "row1" }, el("strong", { text: ACTIONS[e.action] || e.action }), e.by ? el("span", { class: "muted", text: " by " + e.by }) : null, el("span", { class: "spacer" }), when(e.at)),
          e.text ? el("div", { class: "muted", text: e.text }) : null)))) : el("p", { class: "muted vu-none", text: "Nothing yet." }));
    put(panel, panelHead(v.advisory + (v.summary ? ": " + v.summary : ""), v), facts, meaning, actions, refs, timeline);
  }
  const ACTIONS = { found: "Found", returned: "Found again", fixed: "No longer found", accept: "Risk accepted", mitigate: "Mitigation recorded", reopen: "Decision withdrawn", expired: "Acceptance expired", recheck: "Re-check due", inbox: "Filed in the inbox" };
  function fact(label, val, sub, mono) {
    return el("div", { class: "vu-fact" }, el("div", { class: "lbl", text: label }), el("div", { class: "val", text: val }), sub ? el("div", { class: "sub" }, sub) : null, mono ? el("div", { class: "vec mono", text: mono, title: mono }) : null);
  }

  // The three actions: Patch, Accept risk, Mitigate. A decision is a
  // form, then a preview of what it does, then the record.
  function decisionSection(v) {
    const sec = el("section", { class: "vu-psec vu-actions" }, el("h4", null, icon("wrench"), "What to do"));
    if (v.status === "fixed") {
      sec.append(el("div", { class: "vu-done" }, icon("shieldCheck"), el("span", { text: `No longer found since ${dayOf(v.resolved_at)}: the component was upgraded, or the advisory no longer covers it.` })));
      return sec;
    }
    sec.append(patchBox(v));
    if (v.decision) sec.append(decisionCard(v));
    const f = st.form;
    if (f && f.key === v.key) { sec.append(decisionForm(v, f)); return sec; }
    sec.append(el("div", { class: "vu-choices" },
      choice("accept", "Accept the risk", "Say why, who owns it and until when. It leaves the open count and comes back when it expires.", "hand", v),
      choice("mitigate", "Record a mitigation", "A compensating control: what was done, who owns it, and when to look again.", "shield", v)),
      inboxRow(v));
    return sec;
  }
  function choice(kind, title, sub, ic, v) {
    return el("button", { type: "button", class: "vu-choice k-" + kind, onclick: () => { st.form = { key: v.key, kind, reason: v.decision && v.decision.kind === kind ? v.decision.reason : "", owner: (L.me() || {}).name || "", date: "", preview: null, error: "" }; drawPanel(); } },
      el("span", { class: "ic" }, icon(ic)), el("span", { class: "t" }, el("strong", { text: v.decision && v.decision.kind === kind ? title.replace(/^(Accept|Record)/, "Change") : title }), el("span", { class: "muted", text: sub })), icon("chevron", "sm"));
  }
  function patchBox(v) {
    const p = v.patch;
    const go = p.kind === "upgrade" || p.kind === "package";
    const box = el("div", { class: "vu-patch k-" + p.kind },
      el("div", { class: "head" }, el("span", { class: "ic" }, icon(go ? "arrowUp" : p.kind === "none" ? "clock" : "info")), el("strong", { text: go ? "Patch" : p.kind === "release" ? "Patch: a newer release exists" : "Patch: not available yet" })),
      el("p", { text: p.text }));
    if (p.command) box.append(el("div", { class: "vu-cmd" }, icon("terminal", "sm"), el("code", { text: p.command }), copyButton(p.command, "Copy the command")));
    if (p.kind === "upgrade" || p.kind === "release") {
      // Upgrade runs here: the fetch, the check, the confirm and the
      // progress, as the Upgrade page runs them (#349).
      const flow = el("div", { class: "vu-patchflow" });
      const start = () => window.LoglineUpgrade && window.LoglineUpgrade.patchFlow ? window.LoglineUpgrade.patchFlow(flow, p.version) : (location.hash = "#settings/upgrade");
      box.append(el("div", { class: "acts" }, ...(st.data.can_upgrade
        ? [p.kind === "upgrade" ? btn(`Upgrade to ${p.version}`, { kind: "primary", icon: "arrowUp", onclick: start }) : null,
          btn(p.kind === "upgrade" ? "The Upgrade page" : `See ${p.version} on the Upgrade page`, { kind: "ghost", icon: "arrowUp", href: "#settings/upgrade" })]
        : [el("span", { class: "muted", text: "An account with upgrades.run upgrades from Settings, Upgrade." })])), flow);
    }
    return box;
  }
  function decisionCard(v) {
    const d = v.decision;
    const accept = d.kind === "accept";
    const left = accept ? daysLeft(d.expires) : d.recheck && isSet(d.recheck) ? daysLeft(d.recheck) : null;
    const meter = el("i");
    if (accept) {
      const total = Math.max(1, (new Date(d.expires) - new Date(d.at)) / 86400000);
      meter.style.width = Math.max(2, Math.min(100, ((total - Math.max(0, left)) / total) * 100)) + "%";
    }
    return el("div", { class: "vu-decision k-" + d.kind + (v.returned ? " expired" : "") },
      el("div", { class: "head" }, icon(accept ? "hand" : "shield"), el("strong", { text: accept ? (v.returned ? "The accepted risk expired" : "Risk accepted") : v.status === "recheck" ? "Mitigated, re-check due" : "Mitigated" }), el("span", { class: "spacer" }),
        btn("Withdraw", { kind: "ghost", size: "sm", icon: "x", onclick: () => withdraw(v) })),
      el("blockquote", { text: d.reason }),
      el("div", { class: "meta" }, el("span", null, "Owner ", el("b", { text: d.owner })), el("span", null, "Recorded by ", el("b", { text: d.by }), " ", when(d.at)),
        accept ? el("span", null, v.returned ? "Expired " : "Until ", el("b", { text: dayOf(d.expires) }), left > 0 ? ` (${left} days left)` : "") : isSet(d.recheck) ? el("span", null, "Re-check ", el("b", { text: dayOf(d.recheck) })) : el("span", { class: "muted", text: "No re-check date" })),
      accept && !v.returned ? el("div", { class: "vu-meter", title: `${left} days left` }, meter) : null);
  }
  async function withdraw(v) {
    if (!confirm(`Withdraw the ${v.decision.kind === "accept" ? "accepted risk" : "mitigation"} for ${v.advisory}? The finding is open again; the withdrawal is audited.`)) return;
    const r = await api("/api/vulns/reopen", { method: "POST", body: { key: v.key } });
    if (!r.ok) { flash("bad", "The decision was not withdrawn", r.body.error); return; }
    flash("ok", `${v.advisory} is open again`, "The withdrawal is in the audit log and the configuration history.");
    await load(); drawFindings(); renderPanel();
  }
  function inboxRow(v) {
    if (!st.data.inbox) return null;
    return el("div", { class: "vu-inboxrow" }, icon("inbox", "sm"),
      v.inbox ? el("span", null, "Filed as inbox item ", st.data.can_inbox ? el("a", { href: "#inbox/" + v.inbox, text: "#" + v.inbox }) : el("b", { text: "#" + v.inbox }), ".")
        : el("span", { class: "muted", text: "Not in the alert inbox: new critical and high findings go there by the settings." }),
      el("span", { class: "spacer" }),
      btn(v.inbox ? "File again" : "Send to the inbox", { kind: "ghost", size: "sm", onclick: async () => {
        const r = await api("/api/vulns/inbox", { method: "POST", body: { key: v.key } });
        if (!r.ok) { flash("bad", "The finding was not filed", r.body.error); return; }
        flash("ok", `Filed as inbox item #${r.body.item}`, "Its triage, assignment and chat routing are the inbox's.");
        await load(); renderPanel();
      } }));
  }
  function addDays(n) { const d = new Date(Date.now() + n * 86400000); return d.toISOString().slice(0, 10); }
  function decisionForm(v, f) {
    const accept = f.kind === "accept";
    const reason = el("textarea", { rows: "4", maxlength: "4000", placeholder: accept ? "Why the risk is acceptable for now: what makes it unreachable or unimportant here." : "What was done: the control, where, and how it was checked.", "aria-label": accept ? "Justification" : "What was done" });
    reason.value = f.reason;
    reason.addEventListener("input", () => { f.reason = reason.value; f.preview = null; drawPreview(); });
    const owner = el("input", { type: "text", value: f.owner, "aria-label": "Owner", autocomplete: "off", spellcheck: "false" });
    owner.addEventListener("input", () => { f.owner = owner.value; f.preview = null; drawPreview(); });
    const date = el("input", { type: "date", value: f.date, min: addDays(1), max: accept ? addDays(366) : null, "aria-label": accept ? "Accepted until" : "Re-check on" });
    date.addEventListener("input", () => { f.date = date.value; f.preview = null; drawQuick(); drawPreview(); });
    const quick = el("div", { class: "vu-quick", role: "group", "aria-label": "Quick dates" });
    function drawQuick() {
      put(quick, ...(accept ? [[30, "30 days"], [90, "90 days"], [180, "180 days"], [365, "A year"]] : [[14, "2 weeks"], [30, "30 days"], [90, "90 days"]]).map(([n, t]) =>
        el("button", { type: "button", class: "vu-qd" + (f.date === addDays(n) ? " on" : ""), text: t, onclick: () => { f.date = addDays(n); date.value = f.date; f.preview = null; drawQuick(); drawPreview(); } })));
    }
    drawQuick();
    const out = el("div", { class: "vu-preview", "aria-live": "polite" });
    function drawPreview() {
      if (f.error) { put(out, el("p", { class: "sv-errtext", text: f.error })); return; }
      if (!f.preview) { put(out); return; }
      put(out, el("div", { class: "vu-pv" }, el("strong", null, icon("info", "sm"), "When you confirm"), el("ul", null, ...f.preview.map((t) => el("li", { text: t })))));
    }
    drawPreview();
    const send = async (preview) => {
      f.error = "";
      const r = await api("/api/vulns/decision", { method: "POST", body: { key: v.key, kind: f.kind, reason: f.reason, owner: f.owner, [accept ? "expires" : "recheck"]: f.date, preview } });
      if (!r.ok) { f.error = r.body.error || "refused"; f.preview = null; drawPreview(); return; }
      if (preview) { f.preview = r.body.preview; drawPreview(); drawButtons(); return; }
      st.form = null;
      flash("ok", accept ? `The risk of ${v.advisory} is accepted until ${f.date}` : `The mitigation of ${v.advisory} is recorded`, "It is in the audit log and the configuration history.");
      await load(); drawFindings(); renderPanel();
    };
    const buttons = el("div", { class: "vu-formacts" });
    function drawButtons() {
      put(buttons, btn("Cancel", { kind: "ghost", onclick: () => { st.form = null; drawPanel(); } }),
        el("span", { class: "spacer" }),
        f.preview ? btn(accept ? "Confirm: accept the risk" : "Confirm: record it", { kind: "primary", icon: "check", onclick: () => send(false) }) : btn("Preview", { kind: "primary", onclick: () => send(true) }));
    }
    drawButtons();
    reason.addEventListener("input", drawButtons);
    owner.addEventListener("input", drawButtons);
    date.addEventListener("input", drawButtons);
    return el("div", { class: "vu-form k-" + f.kind },
      el("div", { class: "vu-form-head" }, icon(accept ? "hand" : "shield"), el("strong", { text: accept ? "Accept the risk" : "Record a mitigation" })),
      el("label", { class: "vu-field" }, el("span", { class: "lbl", text: accept ? "Justification" : "What was done" }), reason, el("span", { class: "help muted", text: "A sentence or more. Others will read it in the register, doctor and the PDF report." })),
      el("div", { class: "vu-form2" },
        el("label", { class: "vu-field" }, el("span", { class: "lbl", text: "Owner" }), owner, el("span", { class: "help muted", text: "An account here, answerable for it." })),
        el("label", { class: "vu-field" }, el("span", { class: "lbl", text: accept ? "Accepted until" : "Re-check on (optional)" }), date, quick)),
      out, buttons);
  }

  // ---- components ---------------------------------------------------------------------------------
  async function renderComponents() {
    put(body(), el("div", { class: "sv-loading" }, el("span", { class: "sv-spinner" }), el("span", { class: "muted", text: "Reading what the platform runs..." })));
    if (!st.comps) {
      const r = await api("/api/vulns/components");
      if (st.view !== "components") return;
      if (!r.ok) { put(body(), banner("bad", "The components did not load", r.body.error)); return; }
      st.comps = r.body;
    }
    const comps = st.comps.components || [];
    const open = {};
    for (const v of st.data.findings || []) if (v.status !== "fixed") open[v.component.part + "|" + v.component.name] = (open[v.component.part + "|" + v.component.name] || 0) + 1;
    const q = el("input", { type: "search", placeholder: "Filter by name or version", "aria-label": "Filter the components" });
    const groups = el("div", { class: "vu-compgroups" });
    const draw = () => {
      const t = q.value.trim().toLowerCase();
      put(groups, ...PART_ORDER.map((p) => {
        const list = comps.filter((c) => c.part === p && (!t || (c.name + " " + c.version + " " + compName(c)).toLowerCase().includes(t)));
        if (!list.length) return null;
        return el("section", { class: "sv-card vu-card vu-compcard" },
          el("div", { class: "vu-card-head" }, el("h3", null, icon(PARTS[p][1]), PARTS[p][0]), el("span", { class: "muted", text: plural(list.length, "component") })),
          el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table vu-ctable" },
            el("thead", null, el("tr", null, el("th", { text: "Component" }), el("th", { text: "Version" }), el("th", { class: "opt", text: "Checked as" }), el("th", { class: "opt", text: "Read from" }), el("th", { class: "opt", text: "Runs in" }), el("th", { class: "num", text: "Findings" }))),
            el("tbody", null, ...list.map((c) => {
              const n = open[c.part + "|" + c.name] || 0;
              return el("tr", null,
                el("td", null, el("div", { class: "vu-cname" }, el("span", { class: "nm", text: compName(c) }), c.kind === "application" ? el("span", { class: "sv-tag", text: "application" }) : null, c.package ? el("span", { class: "sv-tag", text: "package " + c.package }) : null),
                  c.name !== compName(c) ? el("div", { class: "sv-sub mono", text: c.name }) : null),
                el("td", { class: "mono", text: ver(c.version) }),
                el("td", { class: "opt" }, c.ecosystem ? el("span", { class: "vu-eco", text: c.ecosystem }) : el("span", { class: "muted", text: "not checked", title: "Logline itself: no public database lists it" })),
                el("td", { class: "opt muted", text: c.source }),
                el("td", { class: "opt muted", text: (c.used_by || []).join(", ") }),
                el("td", { class: "num" }, n ? el("a", { href: "#vulns/findings", class: "vu-ncount", text: String(n), onclick: () => { st.f = { q: c.name.toLowerCase(), sev: new Set(), status: "active", part: c.part, reach: "", kev: false }; } }) : el("span", { class: "muted", text: "0" })));
            })))));
      }));
    };
    q.addEventListener("input", draw);
    put(body(),
      el("div", { class: "vu-sbombar" },
        el("div", { class: "sv-searchbox" }, icon("search"), q),
        el("span", { class: "muted", text: `${plural(comps.length, "component")}, ${comps.filter((c) => c.ecosystem).length} checked` }),
        el("span", { class: "spacer" }),
        btn("CycloneDX", { icon: "download", href: "/api/vulns/sbom?format=cyclonedx", download: "", title: "Download the SBOM as CycloneDX 1.6 JSON" }),
        btn("SPDX", { icon: "download", href: "/api/vulns/sbom?format=spdx", download: "", title: "Download the SBOM as SPDX 2.3 JSON" })),
      (st.comps.warnings || []).length ? banner("warn", "Some components could not be read", (st.comps.warnings || []).join(" ")) : null,
      nodesCard(st.comps),
      groups,
      el("p", { class: "muted vu-foot" }, "Each release also ships its SBOM as logline-sbom.cdx.json. ", el("code", { text: "logline sbom --host" }), " prints this list on the host. ",
        st.comps.call_graph ? "Whether vulnerable code is called comes from the call graph recorded when this release was built." : "This build carries no call graph, so whether vulnerable code runs is read from the binaries' function tables."));
    draw();
  }

  // nodesCard: on a cluster, each node's engine, agents, ClickHouse and
  // Vector (#349). The engine and agent components below are this
  // node's; in the middle of an upgrade the others may run another
  // version, with other modules.
  function nodesCard(c) {
    const nodes = c.nodes || [];
    if (!nodes.length) return null;
    const engines = [...new Set(nodes.map((n) => n.engine).filter(Boolean))];
    const self = nodes.find((n) => n.this);
    const dash = () => el("span", { class: "muted", text: "-" });
    return el("section", { class: "sv-card vu-card vu-compcard" },
      el("div", { class: "vu-card-head" }, el("h3", null, icon("layers"), "Nodes"), el("span", { class: "muted", text: engines.length > 1 ? `${engines.length} engine versions` : plural(nodes.length, "node") })),
      engines.length > 1 ? banner("warn", "The nodes run more than one version", `An upgrade is under way or was left unfinished. The engine and collector components below are this node's${self && self.engine ? " (" + self.engine + ")" : ""}; a node on another version carries that version's modules, which the next check after the upgrade reads.`) : null,
      el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table vu-ctable" },
        el("thead", null, el("tr", null, el("th", { text: "Node" }), el("th", { class: "opt", text: "Roles" }), el("th", { text: "Engine" }), el("th", { class: "opt", text: "Collectors" }), el("th", { class: "opt", text: "ClickHouse" }), el("th", { class: "opt", text: "Vector" }), el("th", { class: "opt", text: "Recorded" }))),
        el("tbody", null, ...nodes.map((n) => el("tr", null,
          el("td", null, el("span", { class: "nm", text: n.name }), n.this ? el("span", { class: "sv-tag", text: "this node" }) : null),
          el("td", { class: "opt muted", text: (n.roles || []).join(", ") }),
          el("td", { class: "mono" }, n.engine ? ver(n.engine) : el("span", { class: "muted", text: "no record" }), engines.length > 1 && self && n.engine && n.engine !== self.engine ? el("span", { class: "sv-tag", text: "other version" }) : null),
          el("td", { class: "opt mono" }, n.agents && n.engine ? ver(n.engine) : dash()),
          el("td", { class: "opt mono" }, n.clickhouse ? ver(n.clickhouse) : dash()),
          el("td", { class: "opt mono" }, n.vector ? ver(n.vector) : dash()),
          el("td", { class: "opt muted", title: n.seen ? fmtTime(n.seen) : null }, n.seen ? ago(n.seen) : dash(), n.stale ? el("span", { class: "sv-tag", text: "not heard from" }) : null)))))));
  }

  // ---- the register of decisions ------------------------------------------------------------------
  function renderRegister() {
    const fs = (st.data.findings || []).filter((v) => v.decision && v.status !== "fixed");
    const acc = fs.filter((v) => v.decision.kind === "accept").sort((a, b) => a.decision.expires.localeCompare(b.decision.expires));
    const mit = fs.filter((v) => v.decision.kind === "mitigate");
    const row = (v, accept) => {
      const d = v.decision, date = accept ? d.expires : d.recheck;
      const left = isSet(date) ? daysLeft(date) : null;
      const tr = el("tr", { class: "sv-row" + (v.returned || v.status === "recheck" ? " due" : ""), tabindex: "0" });
      const open = () => { location.hash = "vulns/finding/" + enc(v.key); };
      tr.addEventListener("click", open);
      tr.addEventListener("keydown", (e) => { if (e.key === "Enter") open(); });
      tr.append(el("td", null, sevBadge(v.severity, v.score)),
        el("td", null, el("a", { href: "#vulns/finding/" + enc(v.key), text: v.advisory, onclick: (e) => e.stopPropagation() }), el("div", { class: "sv-sub", text: `${compName(v.component)} ${ver(v.component.version)}` })),
        el("td", null, el("span", { class: "sv-owner" }, el("span", { class: "sv-avatar", text: (d.owner || "?")[0].toUpperCase() }), el("span", { text: d.owner }))),
        el("td", null, isSet(date) ? el("span", { class: "vu-days " + (left <= 0 ? "over" : left <= 14 ? "soon" : "") }, dayOf(date), el("small", { text: left <= 0 ? (accept ? " expired" : " due") : ` ${left} d` })) : el("span", { class: "muted", text: "none" })),
        el("td", { class: "opt vu-why" }, el("span", { text: d.reason, title: d.reason })));
      return tr;
    };
    const table = (list, accept) => list.length ? el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table vu-rtable" },
      el("thead", null, el("tr", null, el("th", { text: "Severity" }), el("th", { text: "Finding" }), el("th", { text: "Owner" }), el("th", { text: accept ? "Until" : "Re-check" }), el("th", { class: "opt", text: accept ? "Why" : "What was done" }))),
      el("tbody", null, ...list.map((v) => row(v, accept))))) : el("p", { class: "muted vu-none", text: accept ? "No risk is accepted." : "No mitigation is recorded." });
    put(body(),
      el("p", { class: "muted vu-lead", text: "Every decision has a reason, an owner and a date, is in the audit log and the configuration history, and stays visible: doctor and the Health page warn about each accepted risk until it expires, and it comes back here when it does." }),
      el("section", { class: "vu-regsec" }, el("div", { class: "vu-card-head plain" }, el("h3", null, icon("hand"), "Accepted risks"), el("span", { class: "muted", text: plural(acc.length, "finding") })), table(acc, true)),
      el("section", { class: "vu-regsec" }, el("div", { class: "vu-card-head plain" }, el("h3", null, icon("shield"), "Mitigations"), el("span", { class: "muted", text: plural(mit.length, "finding") })), table(mit, false)));
  }

  // ---- history --------------------------------------------------------------------------------------
  async function renderHistory() {
    if (!st.hist) {
      put(body(), el("div", { class: "sv-loading" }, el("span", { class: "sv-spinner" }), el("span", { class: "muted", text: "Reading the history..." })));
      const r = await api("/api/vulns/history");
      if (st.view !== "history") return;
      if (!r.ok) { put(body(), banner("bad", "The history did not load", r.body.error)); return; }
      st.hist = r.body;
    }
    const runs = st.hist.runs || [], log = st.hist.log || [];
    const VIA = { schedule: "Scheduled", manual: "Check now", upload: "Upload", cli: "Command line" };
    const advOf = (key) => String(key).split("|")[0];
    const trend = runChart(runs.filter((r) => r.ok).slice(0, 30).reverse());
    const runsTable = runs.length ? el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table vu-htable" },
      el("thead", null, el("tr", null, el("th", { text: "When" }), el("th", { text: "How" }), el("th", { class: "opt", text: "Against" }), el("th", { class: "num opt", text: "Components" }), el("th", { class: "num", text: "New" }), el("th", { class: "num", text: "Fixed" }), el("th", { text: "Outcome" }), el("th", { class: "num opt", text: "Took" }))),
      el("tbody", null, ...runs.map((r) => el("tr", null,
        el("td", null, when(r.at)), el("td", null, VIA[r.via] || r.via, r.by ? el("span", { class: "muted", text: " · " + r.by }) : null),
        el("td", { class: "opt muted", text: r.source.replace(/^https?:\/\//, "") }), el("td", { class: "num opt", text: fmtNum(r.checked || 0) }),
        el("td", { class: "num" }, (r.new || []).length ? el("b", { class: "vu-new", text: "+" + r.new.length }) : "0"),
        el("td", { class: "num" }, (r.resolved || []).length ? el("b", { class: "vu-gone", text: "-" + r.resolved.length }) : "0"),
        el("td", null, r.ok ? el("span", { class: "vu-status s-ok" }, el("i", { class: "dot" }), (r.warnings || []).length ? "done, with notes" : "done") : el("span", { class: "vu-status s-bad", title: r.error }, el("i", { class: "dot" }), "failed"),
          !r.ok ? el("div", { class: "sv-sub", text: r.error, title: r.error }) : null),
        el("td", { class: "num opt muted", text: r.ms < 1000 ? r.ms + " ms" : (r.ms / 1000).toFixed(1) + " s" })))))) : el("p", { class: "muted vu-none", text: "No check has run yet." });
    put(body(),
      el("section", { class: "sv-card vu-card" }, el("div", { class: "vu-card-head" }, el("h3", null, icon("shieldAlert"), "Open findings over the checks")), trend),
      el("div", { class: "vu-grid2 wide" },
        el("section", { class: "vu-regsec" }, el("div", { class: "vu-card-head plain" }, el("h3", null, icon("history"), "Checks"), el("span", { class: "muted", text: plural(runs.length, "run") })), runsTable),
        el("section", { class: "sv-card vu-card" }, el("div", { class: "vu-card-head" }, el("h3", null, icon("list"), "What changed")),
          log.length ? el("ol", { class: "vu-timeline compact" }, ...log.slice(0, 60).map((e) => el("li", { class: "a-" + e.action },
            el("span", { class: "dot" }), el("div", null, el("div", { class: "row1" }, el("strong", { text: ACTIONS[e.action] || e.action }), el("a", { href: "#vulns/finding/" + enc(e.key), text: " " + advOf(e.key) }), el("span", { class: "spacer" }), when(e.at)),
              e.text || e.by ? el("div", { class: "muted", text: [e.by, e.text].filter(Boolean).join(": ") }) : null)))) : el("p", { class: "muted vu-none", text: "Nothing yet." }))));
  }
  // Open findings by severity after each run, stacked.
  function runChart(runs) {
    if (runs.length < 2) return el("p", { class: "muted vu-none", text: "The chart appears after two checks." });
    const W = 900, H = 180, padL = 34, padB = 22, padT = 8, padR = 8;
    const tot = (r) => SEVS.reduce((a, x) => a + ((r.counts || {})[x] || 0), 0);
    const max = Math.max(1, ...runs.map(tot));
    const s = document.createElementNS(NS, "svg");
    s.setAttribute("viewBox", `0 0 ${W} ${H}`);
    s.setAttribute("class", "vu-chart");
    s.setAttribute("role", "img");
    s.setAttribute("aria-label", `Open findings over the last ${runs.length} checks`);
    const mk = (tag, attrs) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); return n; };
    const y = (v) => padT + (H - padT - padB) * (1 - v / max);
    for (let g = 0; g <= 3; g++) {
      const v = Math.round((max * g) / 3), yy = y(v);
      s.append(mk("line", { class: "grid", x1: padL, x2: W - padR, y1: yy, y2: yy }));
      const t = mk("text", { class: "axis", x: padL - 6, y: yy + 4, "text-anchor": "end" }); t.textContent = String(v); s.append(t);
    }
    const bw = (W - padL - padR) / runs.length;
    runs.forEach((r, i) => {
      let base = 0;
      const w = Math.max(2, Math.min(34, bw * 0.64)), x = padL + i * bw + (bw - w) / 2;
      for (const sev of SEVS) {
        const n = (r.counts || {})[sev] || 0;
        if (!n) continue;
        s.append(mk("rect", { class: "seg sev-" + (sev === "unknown" ? "info" : sev), x: x.toFixed(1), y: y(base + n).toFixed(1), width: w.toFixed(1), height: Math.max(1, y(base) - y(base + n)).toFixed(1), rx: "2" }));
        base += n;
      }
      const hit = mk("rect", { class: "hit", x: (padL + i * bw).toFixed(1), y: padT, width: bw.toFixed(1), height: H - padT - padB });
      const title = document.createElementNS(NS, "title");
      title.textContent = `${exact(r.at)}: ${tot(r)} open` + SEVS.filter((x) => (r.counts || {})[x]).map((x) => `\n${SEV_TEXT[x]}: ${r.counts[x]}`).join("");
      hit.append(title);
      s.append(hit);
    });
    [0, runs.length - 1].forEach((i, k) => {
      const t = mk("text", { class: "axis", x: (padL + i * bw + bw / 2).toFixed(1), y: H - 5, "text-anchor": k ? "end" : "start" });
      t.textContent = new Date(runs[i].at).toLocaleDateString([], { month: "short", day: "numeric" });
      s.append(t);
    });
    return el("div", null, s, el("div", { class: "vu-legend" }, ...SEVS.map((x) => el("span", null, el("i", { class: "sev-" + (x === "unknown" ? "info" : x) }), SEV_TEXT[x]))));
  }

  // ---- settings --------------------------------------------------------------------------------------
  async function renderSettings() {
    const r = await api("/api/vulns/settings");
    if (st.view !== "settings") return;
    if (!r.ok) { put(body(), banner("bad", "The settings did not load", r.body.error)); return; }
    const s = { ...r.body.settings }, dests = r.body.destinations || [], defs = r.body.defaults || {};
    const sw = (key, title, sub) => {
      const i = el("input", { type: "checkbox", checked: s[key] ? "checked" : null });
      i.addEventListener("change", () => { s[key] = i.checked; dirty(); });
      return el("label", { class: "sv-switch big" }, i, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: title }), el("span", { class: "muted", text: sub })));
    };
    const select = (key, opts, num) => {
      const e = el("select", null, ...opts.map(([v, t]) => el("option", { value: String(v), text: t })));
      e.value = String(s[key] == null ? "" : s[key]);
      e.addEventListener("change", () => { s[key] = num ? Number(e.value) : e.value; dirty(); });
      return e;
    };
    const text = (key, ph) => {
      const e = el("input", { type: "url", value: s[key] || "", placeholder: ph, spellcheck: "false" });
      e.addEventListener("input", () => { s[key] = e.value.trim(); dirty(); });
      return e;
    };
    const stale = el("input", { type: "number", min: "1", max: "365", value: String(s.stale_days || 7) });
    stale.addEventListener("input", () => { s.stale_days = Number(stale.value) || 7; dirty(); });
    const field = (label, ctl, help) => el("label", { class: "vu-field" }, el("span", { class: "lbl", text: label }), ctl, help ? el("span", { class: "help muted", text: help }) : null);
    const msg = el("span", { class: "muted", "aria-live": "polite" });
    const save = btn("Save", { kind: "primary", disabled: true, onclick: async () => {
      const res = await api("/api/vulns/settings", { method: "PUT", body: s });
      if (!res.ok) { msg.className = "sv-errtext"; msg.textContent = res.body.error; return; }
      msg.className = "muted"; msg.textContent = "Saved; the change is in the audit log and the configuration history.";
      save.disabled = true;
      await load();
    } });
    function dirty() { save.disabled = false; msg.className = "muted"; msg.textContent = "Unsaved changes"; }
    put(body(), el("div", { class: "vu-settings" },
      el("section", { class: "sv-card vu-card" }, el("div", { class: "vu-card-head" }, el("h3", null, icon("clock"), "When to check")),
        el("div", { class: "vu-form2" }, field("Schedule", select("every_hours", EVERY, true), "Run on the cluster's leader; Check now runs at any time."),
          field("Out of date after", el("span", { class: "vu-inline" }, stale, el("span", { class: "muted", text: "days" })), "Older advisories make the page say so.")),
        sw("offline", "This host is offline", "Never ask OSV.dev or anything else: findings come only from files uploaded here. The page says \"not checked\" until one is.")),
      el("section", { class: "sv-card vu-card" }, el("div", { class: "vu-card-head" }, el("h3", null, icon("globe"), "Sources and what is sent")),
        el("div", { class: "vu-terms" }, el("strong", null, icon("info", "sm"), "OSV.dev"),
          el("p", { text: "A free vulnerability database run by Google's open source security team, gathering the Go, GitHub, npm, Ubuntu and other databases. It needs no account and states no rate limit. The engine sends each component's ecosystem, name and version; never the host's name, address, license or data. Each advisory carries its source's license (the Go and GitHub databases CC-BY 4.0, Ubuntu's CC-BY-SA 4.0); the page links every advisory to its source." }),
          el("a", { href: "https://google.github.io/osv.dev/data/", target: "_blank", rel: "noopener noreferrer" }, icon("external", "sm"), "OSV's data sources and licenses")),
        field("OSV API", text("osv_url", defs.osv), "Leave empty for OSV.dev; a mirror that answers as it does works too."),
        sw("kev", "Flag known exploited vulnerabilities", "Reads CISA's KEV catalog (CC0 1.0) once per check. Nothing is sent but the request."),
        sw("epss", "Exploit prediction scores", "Asks FIRST's EPSS API with the CVE ids of the findings, nothing else; EPSS is free with no registration, FIRST asks for attribution.")),
      el("section", { class: "sv-card vu-card" }, el("div", { class: "vu-card-head" }, el("h3", null, icon("inbox"), "Who hears about new findings")),
        sw("inbox", "File new findings in the alert inbox", "One item per advisory and component, under the source \"platform\"; every new finding on CISA's catalog goes too."),
        el("div", { class: "vu-form2" }, field("At or above", select("alert_min", [["critical", "Critical"], ["high", "High and critical"], ["medium", "Medium and up"], ["low", "Every rated finding"], ["none", "None (KEV only)"]])),
          field("Chat or paging destination", select("destination", [["", "None"], ...dests.map((d) => [d.id, `${d.name} (${d.type})`])]), dests.length ? "Posts one message per check with the new findings." : "Set one up under Settings, Chat and paging."))),
      el("div", { class: "sv-savebar" }, el("div", { class: "sv-savebar-in" }, msg, el("span", { class: "spacer" }), save))));
  }

  // ---- upload -------------------------------------------------------------------------------------------
  function openUpload() {
    const host = document.getElementById("vu-modal-host");
    let file = null;
    const input = el("input", { type: "file", accept: ".zip,.json,.csv,.gz,application/json,application/zip,text/csv,application/gzip", class: "vu-file", "aria-label": "Advisory file" });
    const name = el("span", { class: "muted", text: "No file chosen" });
    const go = btn("Check against it", { kind: "primary", icon: "upload", disabled: true });
    const out = el("div", { "aria-live": "polite" });
    const pick = (f) => { file = f; name.textContent = f ? `${f.name}, ${(f.size / 1048576).toFixed(1)} MiB` : "No file chosen"; go.disabled = !f; };
    input.addEventListener("change", () => pick(input.files[0] || null));
    const drop = el("label", { class: "vu-drop" }, icon("upload"), el("strong", { text: "Drop a file here or choose one" }), name, input);
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); pick(e.dataTransfer.files[0] || null); });
    const close = () => { put(host); document.removeEventListener("keydown", esc); };
    const esc = (e) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", esc);
    go.addEventListener("click", async () => {
      go.disabled = true;
      put(out, el("div", { class: "vu-run" }, el("span", { class: "sv-spinner" }), el("strong", { text: "Reading and matching..." })));
      try {
        const res = await fetch("/api/vulns/upload?name=" + enc(file.name), { method: "POST", headers: { "X-Logline-Client": "web", "Content-Type": "application/octet-stream" }, body: file });
        let b = {};
        try { b = await res.json(); } catch (e) { b = { error: res.statusText }; }
        if (!res.ok) { put(out, banner("bad", "The file was not used", b.error)); go.disabled = false; return; }
        close();
        const kinds = { osv: "OSV records", result: "a result file", kev: "CISA's catalog", epss: "FIRST's EPSS scores" };
        flash("ok", `Checked against ${kinds[b.kind] || b.kind}`, b.kind === "epss"
          ? `${plural(b.records, "score")} read, of ${String(b.as_of || "").slice(0, 10)}; the findings with a CVE carry them now.`
          : `${plural(b.records, "record")} read, ${b.kept} about this platform: ${(b.run.new || []).length} new, ${(b.run.resolved || []).length} no longer found.`);
        st.hist = null;
        await load(); render();
      } catch (e) { put(out, banner("bad", "The upload failed", String(e))); go.disabled = false; }
    });
    put(host, el("div", { class: "vu-modal-scrim", onclick: close }),
      el("div", { class: "vu-modal", role: "dialog", "aria-modal": "true", "aria-label": "Upload advisories" },
        el("div", { class: "vu-modal-head" }, el("h3", { text: "Check against an advisory file" }), el("button", { type: "button", class: "vu-x", "aria-label": "Close", onclick: close }, icon("x"))),
        el("p", { class: "muted", text: "For a host that cannot reach OSV.dev. Nothing leaves the host; the file is read here and only the advisories about this platform are kept." }),
        el("ul", { class: "vu-kinds" },
          el("li", null, el("strong", { text: "An OSV export" }), el("span", { class: "muted" }, "A per-ecosystem all.zip from OSV's bucket, such as Go/all.zip, or a JSON list of records. Matched here by version range.")),
          el("li", null, el("strong", { text: "A result file" }), el("span", { class: "muted" }, "From ", el("code", { text: "logline vulns fetch --sbom sbom.json -o result.json" }), " on a connected machine, with this host's SBOM from the Components tab.")),
          el("li", null, el("strong", { text: "CISA's KEV catalog" }), el("span", { class: "muted", text: "known_exploited_vulnerabilities.json, to flag what is exploited in the wild." })),
          el("li", null, el("strong", { text: "FIRST's EPSS scores" }), el("span", { class: "muted" }, "The daily ", el("code", { text: "epss_scores-YYYY-MM-DD.csv.gz" }), " FIRST publishes (first.org/epss), gzipped or not, to score the findings' CVEs. Upload it after the advisories."))),
        drop, out,
        el("div", { class: "vu-formacts" }, btn("Cancel", { kind: "ghost", onclick: close }), el("span", { class: "spacer" }), go)));
    go.focus();
  }

  window.LoglineVulns = { route, teardown };
})();
