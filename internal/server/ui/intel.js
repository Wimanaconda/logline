/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The Threat Intel page (docs/INTEL.md): an overview of what matched
   (matches over time, the top indicators and entities, the feeds'
   health), the feeds as cards with their state and a sparkline, a
   wizard that adds one (a preset with its terms, any URL with the
   format told and the columns mapped, a TAXII 2.1 collection found by
   discovery, an uploaded file, pasted text), the indicator browser with
   its facets and each indicator's detail, the allowlist, the matching
   settings with the built-in detection, and a box that checks any value.
   Loaded after app.js, which hands over its helpers as window.Logline
   and routes #intel here. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtTime, ago, docLink } = L;
  const enc = encodeURIComponent;
  const root = () => document.getElementById("page-intel");
  const isSet = (t) => t && !String(t).startsWith("0001-");
  const plural = (n, word, words) => `${fmtNum(n)} ${n === 1 ? word : (words || word + "s")}`;
  const cap = (s) => s ? s[0].toUpperCase() + s.slice(1) : s;
  // replaceChildren that leaves out the parts a condition left null.
  const put = (node, ...kids) => node.replaceChildren(...kids.filter((k) => k != null && k !== false));

  // ---- icons ----------------------------------------------------------------------
  const ICONS = {
    radar: [{ c: [12, 12, 9] }, { c: [12, 12, 5] }, "M12 12l6.4-6.4", { c: [12, 12, 1] }],
    globe: [{ c: [12, 12, 9] }, "M3 12h18", "M12 3c2.6 2.6 3.8 5.6 3.8 9s-1.2 6.4-3.8 9c-2.6-2.6-3.8-5.6-3.8-9S9.4 5.6 12 3z"],
    network: [{ r: [9, 3, 6, 5, 1.5] }, { r: [3, 16, 6, 5, 1.5] }, { r: [15, 16, 6, 5, 1.5] }, "M12 8v4", "M6 16v-2h12v2"],
    at: [{ c: [12, 12, 3.6] }, "M15.6 12v1.5a2.5 2.5 0 0 0 5 0V12a8.6 8.6 0 1 0-3.4 6.9"],
    link: ["M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1", "M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"],
    hash: ["M5 9h14", "M5 15h14", "M10 4L8 20", "M16 4l-2 16"],
    mail: [{ r: [3, 5, 18, 14, 2] }, "M3.5 7l8.5 6 8.5-6"],
    star: ["M12 3.5l2.6 5.3 5.9.9-4.3 4.1 1 5.8L12 16.9l-5.2 2.7 1-5.8-4.3-4.1 5.9-.9z"],
    server: [{ r: [3.5, 4, 17, 7, 1.5] }, { r: [3.5, 13, 17, 7, 1.5] }, "M7 7.5h.01", "M7 16.5h.01"],
    list: ["M8 6h12", "M8 12h12", "M8 18h12", "M4 6h.01", "M4 12h.01", "M4 18h.01"],
    upload: ["M12 15V4", "M7.5 8.5L12 4l4.5 4.5", "M4 15v4a1 1 0 0 0 1 1h14a1 1 0 0 0 1-1v-4"],
    paste: [{ r: [6, 4, 12, 17, 2] }, "M9 4V3h6v1", "M9 10h6", "M9 14h4"],
    refresh: ["M20 11a8 8 0 0 0-14.6-4.5L4 8", "M4 4v4h4", "M4 13a8 8 0 0 0 14.6 4.5L20 16", "M20 20v-4h-4"],
    trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 13h10l1-13", "M9 7V4h6v3"],
    search: [{ c: [11, 11, 6.5] }, "M20 20l-4.2-4.2"],
    plus: ["M12 5v14", "M5 12h14"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    shield: ["M12 3l7.5 3v5.5c0 4.7-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.8-7.5-9.5V6z"],
    shieldCheck: ["M12 3l7.5 3v5.5c0 4.7-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.8-7.5-9.5V6z", "M8.5 12l2.5 2.5 4.5-5"],
    alert: ["M12 3.5L2.5 20h19z", "M12 10v4.5", "M12 17.4v.1"],
    info: [{ c: [12, 12, 9] }, "M12 11v5.5", "M12 7.6v.1"],
    clock: [{ c: [12, 12, 9] }, "M12 7.5V12l3 2"],
    pulse: ["M3 12h4l2.5-6 5 12 2.5-6h4"],
    sliders: ["M4 6h10", "M18 6h2", { c: [16, 6, 2] }, "M4 12h4", "M12 12h8", { c: [10, 12, 2] }, "M4 18h12", "M20 18h0", { c: [18, 18, 2] }],
    external: ["M14 4h6v6", "M20 4l-9 9", "M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"],
    copy: [{ r: [9, 9, 11, 11, 2] }, "M5 15V6a2 2 0 0 1 2-2h8"],
    key: [{ c: [8, 15, 4] }, "M11 12l8-8", "M16 7l3 3", "M14 9l2 2"],
    chevron: ["M9 6l6 6-6 6"],
    back: ["M15 6l-6 6 6 6"],
    play: ["M8 5.5v13l10.5-6.5z"],
    power: ["M12 3.5v8", "M6.6 6.6a7.5 7.5 0 1 0 10.8 0"],
    user: [{ c: [12, 8, 4] }, "M4.5 20.5a7.5 7.5 0 0 1 15 0"],
    filter: ["M3.5 5h17l-6.5 8v6l-4 1.5V13z"],
    inbox: ["M3.5 13l3-8h11l3 8", "M3.5 13v6h17v-6", "M3.5 13h5l1.5 2.5h4l1.5-2.5h5"],
    file: ["M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z", "M14 3v5h5"],
    columns: [{ r: [3.5, 4, 17, 16, 2] }, "M9.5 4v16", "M14.5 4v16"],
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
  const svg = (tag, attrs) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs || {})) if (v != null) n.setAttribute(k, v); return n; };
  function btn(text, opts = {}) {
    const cls = ["sv-btn", opts.kind || "", opts.size || ""].filter(Boolean).join(" ");
    const attrs = { class: cls, title: opts.title || null, "aria-label": opts.label || null };
    const kids = [opts.icon ? icon(opts.icon) : null, text ? el("span", { text }) : null];
    if (opts.href) return el("a", { ...attrs, href: opts.href, target: opts.target || null, rel: opts.target ? "noopener noreferrer" : null }, ...kids);
    return el("button", { ...attrs, type: opts.type || "button", onclick: opts.onclick || null, disabled: opts.disabled ? "disabled" : null }, ...kids);
  }
  function until(iso) {
    const s = (new Date(iso).getTime() - Date.now()) / 1000;
    if (s <= 0) return "due now";
    if (s < 3600) return `in ${Math.max(1, Math.round(s / 60))} min`;
    if (s < 86400) return `in ${Math.round(s / 3600)} h`;
    return `in ${Math.round(s / 86400)} d`;
  }
  const exact = (iso) => fmtTime(iso).slice(0, 19);
  const when = (iso, future) => isSet(iso) ? el("time", { datetime: iso, title: exact(iso), text: future ? until(iso) : ago(iso) }) : el("span", { class: "muted", text: future ? "not scheduled" : "never" });
  const dateText = (iso) => isSet(iso) ? exact(iso).slice(0, 10) : "";
  const tookText = (ms) => ms == null ? "" : ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(1) + " s";
  const short = (n) => n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M" : n >= 1e4 ? Math.round(n / 1e3) + "k" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n);
  function copyButton(text, label) {
    const b = el("button", { type: "button", class: "ti-copy", title: "Copy", "aria-label": label || "Copy " + text }, icon("copy", "sm"));
    b.addEventListener("click", async (e) => {
      e.stopPropagation();
      try { await navigator.clipboard.writeText(text); b.classList.add("done"); setTimeout(() => b.classList.remove("done"), 1200); } catch (err) { /* the browser refused; nothing to do */ }
    });
    return b;
  }

  // ---- the vocabulary ---------------------------------------------------------------
  const TYPES = {
    ip: ["Address", "globe"], cidr: ["Network", "network"], domain: ["Domain", "at"], url: ["URL", "link"],
    md5: ["MD5", "hash"], sha1: ["SHA-1", "hash"], sha256: ["SHA-256", "hash"], email: ["Email", "mail"],
  };
  const TYPE_ORDER = ["ip", "cidr", "domain", "url", "md5", "sha1", "sha256", "email"];
  const typeChip = (t) => el("span", { class: "ti-type ty-" + t, title: (TYPES[t] || [t])[0] }, icon((TYPES[t] || [0, "hash"])[1], "sm"), el("span", { text: (TYPES[t] || [t])[0] }));
  const KINDS = { preset: ["Preset", "star"], url: ["URL", "link"], taxii: ["TAXII", "server"], list: ["List", "list"] };
  const EVERY = [[0, "On demand"], [900, "Every 15 minutes"], [1800, "Every 30 minutes"], [3600, "Every hour"], [10800, "Every 3 hours"], [21600, "Every 6 hours"], [43200, "Every 12 hours"], [86400, "Once a day"], [604800, "Once a week"]];
  const everyText = (s) => (EVERY.find((e) => e[0] === s) || [s, `Every ${s} s`])[1];
  const CONF = [["90", "90 and up"], ["70", "70 to 89"], ["40", "40 to 69"], ["0", "Below 40"]];
  const EXPIRY = [["never", "Never"], ["1d", "Within a day"], ["7d", "Within a week"], ["30d", "Within 30 days"], ["later", "Later"]];
  const confClass = (c) => c >= 90 ? "c-high" : c >= 70 ? "c-good" : c >= 40 ? "c-mid" : "c-low";
  function confMeter(c) {
    const bar = el("i", { class: "fill " + confClass(c) });
    bar.style.width = Math.max(4, Math.min(100, c)) + "%";
    return el("span", { class: "ti-conf", title: `Confidence ${c} of 100` }, el("span", { class: "track" }, bar), el("b", { text: String(c) }));
  }
  const STATES = { ok: ["ok", "Healthy"], failing: ["bad", "Failing"], refreshing: ["run", "Refreshing"], new: ["quiet", "Not fetched yet"], disabled: ["off", "Off"] };
  function statePill(f) {
    const s = f.progress && f.progress.state === "running" ? "refreshing" : (f.status || {}).state || "new";
    const [cls, text] = STATES[s] || ["quiet", s];
    return el("span", { class: "ti-state s-" + cls, title: (f.status || {}).error || null }, el("i", { class: "dot", "aria-hidden": "true" }), text);
  }

  // ---- charts -------------------------------------------------------------------------
  // A sparkline of daily counts as bars.
  function spark(values, label) {
    const W = 120, H = 28, n = values.length || 1, max = Math.max(1, ...values);
    const s = svg("svg", { class: "ti-spark", viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": label });
    const bw = W / n;
    values.forEach((v, i) => {
      const h = v ? Math.max(2, (v / max) * (H - 2)) : 1;
      s.append(svg("rect", { class: v ? "on" : "off", x: (i * bw + 0.6).toFixed(1), y: (H - h).toFixed(1), width: Math.max(1, bw - 1.2).toFixed(1), height: h.toFixed(1), rx: "1" }));
    });
    return s;
  }
  // Matches over time: stacked bars by indicator type with an axis,
  // gridlines and a tooltip on each bar.
  function matchChart(ov) {
    const W = 900, H = 220, padL = 40, padB = 26, padT = 10, padR = 8;
    const step = (ov.step_s || 3600) * 1000;
    const end = Math.floor(Date.now() / step) * step;
    const n = Math.max(1, Math.round((ov.hours * 3600000) / step));
    const buckets = [];
    for (let i = n - 1; i >= 0; i--) buckets.push({ t: end - i * step, n: 0, by: {} });
    const at = new Map(buckets.map((b, i) => [b.t, i]));
    for (const p of ov.series || []) {
      const t = Math.floor(new Date(p.t).getTime() / step) * step;
      const i = at.get(t);
      if (i == null) continue;
      buckets[i].n += p.n;
      for (const [k, v] of Object.entries(p.by_type || {})) buckets[i].by[k] = (buckets[i].by[k] || 0) + v;
    }
    const max = Math.max(1, ...buckets.map((b) => b.n));
    const s = svg("svg", { class: "ti-chart", viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `Matches per ${step >= 86400000 ? "day" : "hour"} over the last ${ov.hours} hours` });
    const y = (v) => padT + (H - padT - padB) * (1 - v / max);
    for (let g = 0; g <= 4; g++) {
      const v = Math.round((max * g) / 4), yy = y(v);
      s.append(svg("line", { class: "grid", x1: padL, x2: W - padR, y1: yy, y2: yy }));
      const tx = svg("text", { class: "axis", x: padL - 8, y: yy + 4, "text-anchor": "end" }); tx.textContent = short(v); s.append(tx);
    }
    const bw = (W - padL - padR) / n;
    buckets.forEach((b, i) => {
      let base = 0;
      const x = padL + i * bw + Math.min(2, bw * 0.15);
      const w = Math.max(1, bw - Math.min(4, bw * 0.3));
      for (const t of TYPE_ORDER) {
        const v = b.by[t] || 0;
        if (!v) continue;
        const r = svg("rect", { class: "seg ty-" + t, x: x.toFixed(1), y: y(base + v).toFixed(1), width: w.toFixed(1), height: Math.max(1, y(base) - y(base + v)).toFixed(1), rx: Math.min(3, w / 3).toFixed(1) });
        base += v;
        s.append(r);
      }
      const hit = svg("rect", { class: "hit", x: (padL + i * bw).toFixed(1), y: padT, width: bw.toFixed(1), height: H - padT - padB });
      const title = svg("title");
      const d = new Date(b.t);
      title.textContent = `${step >= 86400000 ? d.toLocaleDateString() : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" })}: ${fmtNum(b.n)} ${b.n === 1 ? "match" : "matches"}` +
        Object.entries(b.by).map(([k, v]) => `\n${(TYPES[k] || [k])[0]}: ${fmtNum(v)}`).join("");
      hit.append(title);
      s.append(hit);
    });
    const ticks = Math.min(6, n);
    for (let k = 0; k < ticks; k++) {
      const i = Math.round((k * (n - 1)) / Math.max(1, ticks - 1));
      const d = new Date(buckets[i].t);
      const tx = svg("text", { class: "axis", x: (padL + i * bw + bw / 2).toFixed(1), y: H - 6, "text-anchor": k === 0 ? "start" : k === ticks - 1 ? "end" : "middle" });
      tx.textContent = step >= 86400000 ? d.toLocaleDateString([], { month: "short", day: "numeric" }) : d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
      s.append(tx);
    }
    return s;
  }
  // Horizontal bars: label, bar, count.
  function hbars(rows, opts = {}) {
    const max = Math.max(1, ...rows.map((r) => r.n));
    if (!rows.length) return el("p", { class: "muted ti-none", text: opts.empty || "Nothing yet." });
    return el("ul", { class: "ti-hbars" }, ...rows.map((r) => {
      const fill = el("i", { class: "fill " + (r.cls || "") });
      fill.style.width = Math.max(1.5, (r.n / max) * 100) + "%";
      const label = r.href ? el("a", { href: r.href, class: "lbl", text: r.label, title: r.title || r.label }) : el("span", { class: "lbl", text: r.label, title: r.title || r.label });
      return el("li", null, r.icon || null, label, el("span", { class: "bar" }, fill), el("b", { class: "n", text: fmtNum(r.n) }));
    }));
  }

  // ---- the page's state ------------------------------------------------------------------
  const st = {
    view: "", sub: "", data: null, presets: null, overview: null, hours: 24, timer: null, flash: null,
    feedQ: "", feedState: "",
    ind: { q: "", type: new Set(), feed: new Set(), confidence: new Set(), expiry: new Set(), matched: false, sort: "value", desc: false, offset: 0, limit: 50 },
    panel: null, wiz: null, allowDraft: null,
  };
  const writer = () => !!(st.data && st.data.can_edit);
  const feedName = (id) => { const f = ((st.data && st.data.feeds) || []).find((x) => x.id === id); return f ? f.name : id; };

  // ---- routing ---------------------------------------------------------------------------
  // #intel                     the overview
  // #intel/feeds               the feeds; #intel/feeds/new the wizard;
  //                            #intel/feeds/<id> a feed's panel
  // #intel/indicators          the browser; #intel/indicator/<value> its panel
  // #intel/allowlist, #intel/settings
  function route(hash) {
    const raw = (hash || location.hash).replace(/^#/, "");
    const parts = raw.split("/");
    let view = parts[1] || "overview";
    const rest = parts.slice(2).map(decodeURIComponent).join("/");
    st.panel = null;
    if (view === "indicator") { view = "indicators"; st.panel = { kind: "indicator", id: rest }; }
    if (view === "feeds" && rest && rest !== "new") st.panel = { kind: "feed", id: rest };
    st.sub = view === "feeds" && rest === "new" ? "new" : "";
    if (!["overview", "feeds", "indicators", "allowlist", "settings"].includes(view)) view = "overview";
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
    if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test((document.activeElement || {}).tagName || "")) {
      const box = document.getElementById("ti-check-input");
      if (box) { e.preventDefault(); box.focus(); }
    }
  }
  function closePanel() { location.hash = st.view === "indicators" ? "intel/indicators" : "intel/feeds"; }

  function shell() {
    const input = el("input", { id: "ti-check-input", type: "search", placeholder: "Check an address, domain, URL, hash or email", "aria-label": "Check an indicator", autocomplete: "off", spellcheck: "false" });
    const form = el("form", { class: "ti-checkbox", role: "search" }, icon("search"), input, el("kbd", { text: "/", title: "Press / to check a value" }), btn("Check", { kind: "primary", size: "sm", type: "submit" }));
    form.addEventListener("submit", (e) => { e.preventDefault(); check(input.value); });
    const tabs = el("div", { class: "ti-tabs", role: "tablist", "aria-label": "Threat intel" },
      ...[["overview", "Overview", "radar"], ["feeds", "Feeds", "server"], ["indicators", "Indicators", "list"], ["allowlist", "Allowlist", "shieldCheck"], ["settings", "Matching", "sliders"]]
        .map(([v, text, ic]) => el("a", { href: "#intel" + (v === "overview" ? "" : "/" + v), role: "tab", "data-view": v, class: "ti-tab" }, icon(ic, "sm"), el("span", { text }), el("b", { class: "count", "data-count": v }))));
    put(root(), 
      el("div", { class: "ti-head" },
        el("div", { class: "ti-title" },
          el("div", { class: "ti-mark" }, icon("radar")),
          el("div", null, el("h2", { text: "Threat intel" }),
            el("p", { class: "muted" }, "Indicators from the feeds you choose, matched against your events: in searches with ", el("code", { text: "ioc" }), ", on every events search, and by the built-in detection, whose matches land in the alert inbox. ", docLink("INTEL.md", "How it works"), "."))),
        form),
      el("div", { id: "ti-check-out", class: "ti-check-out", hidden: "hidden", role: "region", "aria-live": "polite", "aria-label": "Check results" }),
      tabs, el("div", { id: "ti-flash", class: "sv-flash" }), el("div", { id: "ti-body", class: "ti-body" }),
      el("div", { id: "ti-scrim", class: "ti-scrim", hidden: "hidden", onclick: closePanel }),
      el("aside", { id: "ti-panel", class: "ti-panel", hidden: "hidden", role: "dialog", "aria-modal": "false", "aria-label": "Details" }));
    document.addEventListener("keydown", onKey);
  }

  async function showView(view) {
    const changed = st.view !== view;
    st.view = view;
    if (changed && st.flashView !== view) flash();
    for (const t of root().querySelectorAll(".ti-tab")) {
      const on = t.dataset.view === view;
      t.classList.toggle("active", on);
      t.setAttribute("aria-selected", on ? "true" : "false");
    }
    if (!st.data || changed) await load();
    if (!st.data) return;
    if (view === "overview") renderOverview();
    else if (view === "feeds") st.sub === "new" ? renderWizard() : renderFeeds();
    else if (view === "indicators") renderIndicators();
    else if (view === "allowlist") renderAllowlist();
    else renderSettings();
    renderPanel();
    if (!st.timer) st.timer = setInterval(tick, 5000);
  }

  // A refresh under way is followed every 5 seconds; the rest every 30.
  let ticks = 0;
  async function tick() {
    if (document.hidden || !root() || root().hidden) return;
    ticks++;
    const busy = ((st.data && st.data.feeds) || []).some((f) => (f.progress && f.progress.state === "running") || (f.status || {}).state === "refreshing") || (st.data && st.data.build && st.data.build.state === "running");
    if (!busy && ticks % 6) return;
    await load();
    if (st.view === "feeds" && st.sub !== "new") drawFeeds();
    else if (st.view === "overview" && !busy) renderOverview(true);
    if (st.panel && st.panel.kind === "feed") refreshFeedPanel();
  }

  async function load() {
    const res = await api("/api/intel");
    if (!res.ok) {
      const body = document.getElementById("ti-body");
      if (body) put(body, banner("bad", "The threat intelligence did not load", res.body.error));
      return;
    }
    st.data = res.body;
    const feeds = st.data.feeds || [];
    const counts = { feeds: feeds.length, indicators: (st.data.active || {}).rows || 0, allowlist: st.data.allowlisted || 0 };
    for (const b of root().querySelectorAll("[data-count]")) {
      const n = counts[b.dataset.count];
      b.textContent = n ? short(n) : "";
      b.hidden = !n;
    }
  }

  function banner(kind, title, text, ...more) {
    return el("div", { class: "sv-banner " + kind, role: kind === "bad" ? "alert" : "status" }, icon(kind === "ok" ? "check" : kind === "bad" ? "alert" : "info"),
      el("div", { class: "sv-banner-text" }, el("strong", { text: title }), text ? el("span", { text }) : null, ...more));
  }
  function flash(kind, title, text) {
    const box = document.getElementById("ti-flash");
    if (!box) return;
    st.flashView = kind ? (location.hash.replace(/^#intel\/?/, "").split("/")[0] || "overview") : "";
    if (!kind) { put(box, ); return; }
    const close = el("button", { type: "button", class: "sv-btn ghost sm", text: "Dismiss", onclick: () => put(box, ) });
    put(box, banner(kind, title, text, close));
  }
  const body = () => document.getElementById("ti-body");

  // ---- the check box ---------------------------------------------------------------------
  async function check(text) {
    const out = document.getElementById("ti-check-out");
    const values = String(text || "").split(/[\s,;]+/).filter(Boolean);
    if (!values.length) { out.hidden = true; return; }
    out.hidden = false;
    put(out, el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), "Checking..."));
    const res = await api("/api/intel/check", { method: "POST", body: { values } });
    if (!res.ok) { put(out, banner("bad", "The check did not run", res.body.error)); return; }
    const close = el("button", { type: "button", class: "ti-x", title: "Close", "aria-label": "Close the results", onclick: () => { out.hidden = true; } }, icon("x", "sm"));
    put(out, el("div", { class: "ti-check-head" }, el("strong", { text: `${plural(res.body.results.length, "value")} checked` }), close),
      el("ul", { class: "ti-verdicts" }, ...res.body.results.map(verdictRow)));
  }
  function verdictRow(v) {
    let cls = "v-clean", ic = "shieldCheck", head = "No match", detail = "No feed lists it.";
    if (!v.valid) { cls = "v-invalid"; ic = "info"; head = "Not an indicator"; detail = "Not an address, network, domain, URL, hash or email address."; }
    else if (v.match) {
      cls = "v-match"; ic = "alert"; head = "Match";
      detail = `${(TYPES[v.match.type] || [v.match.type])[0]} ${v.match.value} · ${v.how} · confidence ${v.match.confidence} · ${(v.match.feeds || []).map(feedName).join(", ")}${v.match.threat ? " · " + v.match.threat : ""}`;
    } else if (v.allowed) { cls = "v-allowed"; ic = "shield"; head = "Allowlisted"; detail = `Covered by ${v.allowed.value}${v.allowed.note ? " (" + v.allowed.note + ")" : ""}: it never matches.`; }
    else if ((v.inactive || []).length) { cls = "v-inactive"; ic = "clock"; head = "Listed, not matching"; detail = `${v.inactive.map(feedName).join(", ")} list it, but the feed is off or the indicator expired.`; }
    return el("li", { class: "ti-verdict " + cls },
      el("span", { class: "ic" }, icon(ic)),
      el("div", { class: "txt" }, el("div", { class: "row1" }, el("code", { text: v.input }), v.type ? typeChip(v.type) : null, el("b", { text: head })), el("div", { class: "muted", text: detail })),
      v.valid ? btn("Details", { kind: "ghost", size: "sm", href: "#intel/indicator/" + enc(v.match ? v.match.value : v.value) }) : null);
  }

  // ---- the overview ----------------------------------------------------------------------
  async function renderOverview(quiet) {
    const box = body();
    const d = st.data, feeds = d.feeds || [], a = d.active || {};
    if (!feeds.length) { put(box, emptyState()); return; }
    if (!quiet) put(box, el("div", { class: "sv-loading" }, el("span", { class: "sv-spinner" }), el("span", { class: "muted", text: "Counting the matches..." })));
    const res = await api("/api/intel/overview?hours=" + st.hours);
    if (st.view !== "overview") return;
    if (!res.ok) { put(box, banner("bad", "The matches did not load", res.body.error)); return; }
    const ov = res.body;
    st.overview = ov;
    const healthy = feeds.filter((f) => f.enabled && (f.status || {}).state === "ok").length;
    const failing = feeds.filter((f) => f.enabled && (f.status || {}).state === "failing").length;
    const det = d.detection;
    const delta = ov.previous ? Math.round(((ov.matches - ov.previous) / ov.previous) * 100) : null;
    const rangeText = { 24: "24 hours", 168: "7 days", 720: "30 days" }[st.hours] || st.hours + " hours";
    const typeMix = el("div", { class: "ti-mix", title: "Indicators by type" }, ...TYPE_ORDER.filter((t) => (a.by_type || {})[t]).map((t) => {
      const i = el("i", { class: "ty-" + t, title: `${TYPES[t][0]}: ${fmtNum(a.by_type[t])}` });
      i.style.flexGrow = String(a.by_type[t]);
      return i;
    }));
    const stats = el("div", { class: "ti-kpis" },
      kpi("Indicators", fmtNum(a.rows || 0), a.version ? el("span", null, "Build ", el("b", { text: String(a.version) }), " · ", when(a.built_at)) : "Nothing built yet", typeMix, "list"),
      kpi("Feeds", `${healthy} of ${feeds.filter((f) => f.enabled).length}`, failing ? el("span", { class: "bad", text: `${failing} failing` }) : "healthy and on", null, "server", failing ? "warn" : ""),
      kpi(`Matches · ${rangeText}`, fmtNum(ov.matches), delta == null ? (ov.matches ? "none the period before" : "none yet") : el("span", { class: delta > 0 ? "up" : "down", text: `${delta > 0 ? "▲" : delta < 0 ? "▼" : "•"} ${Math.abs(delta)}% on the period before` }), null, "pulse", ov.matches ? "hot" : ""),
      kpi("Indicators seen", fmtNum(ov.indicators), ov.last_match ? el("span", null, "last match ", when(ov.last_match)) : "no match in the period", null, "radar"),
      kpi("Entities", fmtNum(ov.entities), "hosts and users that met one", null, "user"),
      kpi("Detection", det ? (det.enabled ? "On" : "Off") : "—", det ? el("a", { href: "#intel/settings", text: det.enabled ? `runs every ${(det.effective || {}).every} min` : "turn it on to alert" }) : "needs saved searches", null, "shield", det && det.enabled ? "on" : ""));
    const range = el("div", { class: "ti-seg", role: "group", "aria-label": "Range" }, ...[[24, "24 h"], [168, "7 days"], [720, "30 days"]].map(([h, t]) =>
      el("button", { type: "button", class: st.hours === h ? "on" : "", "aria-pressed": st.hours === h ? "true" : "false", text: t, onclick: () => { st.hours = h; renderOverview(); } })));
    const legend = el("div", { class: "ti-legend" }, ...TYPE_ORDER.filter((t) => (ov.by_type || {})[t]).map((t) => el("span", null, el("i", { class: "ty-" + t }), `${TYPES[t][0]} ${fmtNum(ov.by_type[t])}`)));
    const chartCard = el("section", { class: "sv-card ti-card ti-chartcard" },
      el("div", { class: "ti-card-head" }, el("h3", null, icon("pulse"), "Matches over time"), el("span", { class: "spacer" }), range),
      ov.matches ? matchChart(ov) : el("div", { class: "ti-chart-empty" }, icon("shieldCheck"), el("p", null, el("strong", { text: "No matches in this period. " }), det && !det.enabled ? "The detection is off, so nothing is matched on a schedule. " : "", det && !det.enabled ? el("a", { href: "#intel/settings", text: "Turn it on" }) : "")),
      ov.matches ? legend : null);
    const topInd = el("section", { class: "sv-card ti-card" },
      el("div", { class: "ti-card-head" }, el("h3", null, icon("radar"), "Top indicators"), el("span", { class: "spacer" }), el("a", { class: "ti-more", href: "#intel/indicators", text: "Browse all" })),
      ov.top_indicators.length ? el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table ti-table" },
        el("thead", null, el("tr", null, el("th", { text: "Indicator" }), el("th", { class: "opt", text: "Feeds" }), el("th", { class: "num c-n", text: "Matches" }), el("th", { class: "num opt c-n", text: "Entities" }), el("th", { class: "opt c-last", text: "Last" }))),
        el("tbody", null, ...ov.top_indicators.map((t) => el("tr", { class: "sv-row", onclick: () => { location.hash = "intel/indicator/" + enc(t.indicator); } },
          el("td", null, el("div", { class: "ti-ind" }, typeChip(t.type), el("a", { class: "mono", href: "#intel/indicator/" + enc(t.indicator), text: t.indicator }))),
          el("td", { class: "opt" }, el("div", { class: "sv-tags" }, ...(t.feeds || []).map((f) => el("span", { class: "sv-tag", text: feedName(f) })))),
          el("td", { class: "num c-n" }, el("b", { text: fmtNum(t.matches) })), el("td", { class: "num opt c-n", text: fmtNum(t.entities) }), el("td", { class: "opt c-last" }, when(t.last))))))) :
        el("p", { class: "muted ti-none", text: "No indicator matched in this period." }));
    const topEnt = el("section", { class: "sv-card ti-card" },
      el("div", { class: "ti-card-head" }, el("h3", null, icon("user"), "Top entities"), el("span", { class: "spacer" }), L.can("inbox.read") ? el("a", { class: "ti-more", href: "#inbox?source=intel", text: "In the inbox" }) : null),
      hbars(ov.top_entities.map((e) => ({ label: e.entity, n: e.matches, cls: "ent", title: `${e.entity}: ${plural(e.matches, "match", "matches")} of ${plural(e.indicators, "indicator")}, last ${ago(e.last)}`, href: e.item && L.can("inbox.read") ? "#inbox/" + e.item : null })), { empty: "No entity met an indicator in this period." }));
    const health = el("section", { class: "sv-card ti-card" },
      el("div", { class: "ti-card-head" }, el("h3", null, icon("server"), "Feed health"), el("span", { class: "spacer" }), el("a", { class: "ti-more", href: "#intel/feeds", text: "Manage feeds" })),
      el("ul", { class: "ti-health" }, ...feeds.map((f) => el("li", null,
        statePill(f), el("a", { class: "name", href: "#intel/feeds/" + enc(f.id), text: f.name }),
        el("span", { class: "muted cnt", text: plural((f.status || {}).count || 0, "indicator") }),
        spark(f.matches || new Array(14).fill(0), `${f.name}: matches per day for 14 days`),
        el("span", { class: "muted when" }, when((f.status || {}).last_ok))))));
    const byType = el("section", { class: "sv-card ti-card" },
      el("div", { class: "ti-card-head" }, el("h3", null, icon("list"), "What the feeds hold")),
      hbars(TYPE_ORDER.filter((t) => (a.by_type || {})[t]).map((t) => ({ label: TYPES[t][0], n: a.by_type[t], cls: "ty-" + t, icon: icon(TYPES[t][1], "sm"), href: "#intel/indicators" }))),
      el("h4", { class: "ti-sub", text: "Matches by feed" }),
      hbars(Object.entries(ov.by_feed || {}).sort((x, y) => y[1] - x[1]).map(([f, n]) => ({ label: feedName(f), n, cls: "feed" })), { empty: "No feed's indicators matched in this period." }));
    const warn = a.error ? banner("warn", "The last build failed; searches read the one before", a.error) : null;
    put(box, ...[warn, stats, chartCard, el("div", { class: "ti-grid2" }, topInd, topEnt), el("div", { class: "ti-grid2" }, health, byType)].filter(Boolean));
  }
  function kpi(label, value, sub, extra, ic, tone) {
    return el("div", { class: "ti-kpi " + (tone || "") }, el("div", { class: "lbl" }, icon(ic, "sm"), label), el("div", { class: "val", text: value }), el("div", { class: "sub" }, sub), extra || null);
  }

  function emptyState() {
    const presets = ["feodo-c2", "spamhaus-drop-v4", "certpl-domains"];
    return el("div", { class: "ti-empty" },
      el("div", { class: "ti-empty-hero" },
        el("div", { class: "ti-empty-mark" }, icon("radar")),
        el("h3", { text: "Bring in your first indicators" }),
        el("p", { class: "muted", text: "A feed is a list of addresses, domains, URLs, file hashes or email addresses known to be bad. Logline ships none: you choose the sources, it fetches them on a schedule and matches every indicator against your events." }),
        writer() ? el("div", { class: "sv-empty-actions" }, btn("Add a feed", { kind: "primary", icon: "plus", href: "#intel/feeds/new" }), btn("Paste a list", { icon: "paste", onclick: () => { location.hash = "intel/feeds/new"; setTimeout(() => wizPick("paste"), 0); } }))
          : el("p", { class: "muted", text: "Someone with lookups.write adds feeds." })),
      el("div", { class: "ti-empty-steps" }, ...[["server", "Choose sources", "Presets of free feeds with their terms, any URL, a TAXII server, or your own lists."], ["radar", "Match everywhere", "ioc in searches, every events search enriched, and a detection that runs every 5 minutes."], ["inbox", "Work the matches", "Each indicator and host is one item in the alert inbox, routed to chat or paging."]]
        .map(([ic, t, p]) => el("div", { class: "step" }, el("span", { class: "ic" }, icon(ic)), el("strong", { text: t }), el("span", { class: "muted", text: p })))),
      writer() ? el("div", { class: "ti-empty-presets" }, el("h4", { text: "Free feeds that need no account" }), el("div", { class: "ti-preset-grid" }, ...presets.map((id) => presetMini(id)))) : null);
  }
  function presetMini(id) {
    const card = el("button", { type: "button", class: "ti-preset mini", onclick: () => { location.hash = "intel/feeds/new"; setTimeout(() => { wizPick("preset"); wizPreset(id); }, 0); } },
      el("span", { class: "ti-preset-name", text: id }));
    api("/api/intel/presets").then((r) => {
      if (!r.ok) return;
      st.presets = r.body;
      const p = r.body.presets.find((x) => x.id === id);
      if (p) put(card, el("span", { class: "prov", text: p.provider }), el("span", { class: "ti-preset-name", text: p.name }), el("span", { class: "types" }, ...p.types.map(typeChip)));
    });
    return card;
  }

  // ---- the feeds -------------------------------------------------------------------------
  function renderFeeds() {
    const box = body();
    const feeds = st.data.feeds || [];
    if (!feeds.length) { put(box, emptyState()); return; }
    const q = el("input", { type: "search", value: st.feedQ, placeholder: "Filter by name, provider or URL", "aria-label": "Filter the feeds" });
    q.addEventListener("input", () => { st.feedQ = q.value.trim().toLowerCase(); drawFeeds(); });
    const states = [["", "All"], ["ok", "Healthy"], ["failing", "Failing"], ["disabled", "Off"]];
    const chips = el("div", { class: "sv-chips", role: "group", "aria-label": "State" }, ...states.map(([v, t]) => {
      const n = v ? feeds.filter((f) => (f.enabled ? (f.status || {}).state : "disabled") === v).length : feeds.length;
      return el("button", { type: "button", class: "sv-chip" + (v === "failing" ? " st-fail" : ""), "aria-pressed": st.feedState === v ? "true" : "false", onclick: () => { st.feedState = v; renderFeeds(); } }, v === "failing" ? el("i", { class: "dot" }) : null, t, el("b", { text: String(n) }));
    }));
    put(box, 
      el("div", { class: "ti-feedbar" }, el("div", { class: "sv-searchbox" }, icon("search"), q), chips, el("span", { class: "spacer" }),
        writer() ? btn("Refresh all", { icon: "refresh", onclick: refreshAll }) : null,
        writer() ? btn("Add a feed", { kind: "primary", icon: "plus", href: "#intel/feeds/new" }) : null),
      el("div", { id: "ti-feeds", class: "ti-feeds" }));
    drawFeeds();
  }
  async function refreshAll() {
    const ids = (st.data.feeds || []).filter((f) => f.enabled && f.kind !== "list").map((f) => f.id);
    let failed = 0;
    for (const id of ids) {
      const r = await api("/api/intel/feeds/" + enc(id) + "/refresh", { method: "POST" });
      if (!r.ok && r.status !== 409) failed++;
    }
    flash(failed ? "warn" : "ok", failed ? `${failed} of ${ids.length} refreshes did not start` : `Refreshing ${plural(ids.length, "feed")}`, "Each card shows its progress.");
    await load(); drawFeeds();
  }
  function drawFeeds() {
    const grid = document.getElementById("ti-feeds");
    if (!grid || !st.data) return;
    const feeds = (st.data.feeds || []).filter((f) => {
      const s = f.enabled ? (f.status || {}).state : "disabled";
      if (st.feedState && s !== st.feedState) return false;
      if (!st.feedQ) return true;
      return [f.name, f.id, f.url, f.preset, (f.preset_info || {}).provider, f.description].join(" ").toLowerCase().includes(st.feedQ);
    });
    if (!feeds.length) { put(grid, el("p", { class: "muted", text: "No feed matches the filter." })); return; }
    put(grid, ...feeds.map(feedCard));
  }
  function feedCard(f) {
    const s = f.status || {}, run = f.progress && f.progress.state === "running" ? f.progress : null;
    const [kindText, kindIcon] = KINDS[f.kind] || [f.kind, "link"];
    const source = f.kind === "list" ? "Kept here: uploads and pastes" : f.kind === "taxii" ? `${hostOf(f.url)} · ${f.collection_title || f.collection}` : (f.preset_info ? f.preset_info.provider : hostOf(f.url));
    const types = Object.entries(s.by_type || {}).sort((x, y) => y[1] - x[1]);
    const sw = el("input", { type: "checkbox", role: "switch", "aria-label": (f.enabled ? "Turn off " : "Turn on ") + f.name, disabled: writer() ? null : "disabled" });
    sw.checked = f.enabled;
    sw.addEventListener("change", async () => {
      const r = await api("/api/intel/feeds/" + enc(f.id), { method: "PUT", body: { enabled: sw.checked } });
      if (!r.ok) { sw.checked = !sw.checked; flash("bad", "The feed did not change", r.body.error); return; }
      flash("ok", sw.checked ? `${f.name} is on` : `${f.name} is off`, sw.checked ? "Its indicators are fetched and match again." : "Its indicators leave the matching at the next build, now.");
      await load(); drawFeeds();
    });
    const refresh = btn("", { kind: "ghost", size: "sm", icon: "refresh", label: "Refresh " + f.name, title: "Refresh now", disabled: !writer() || !!run || !f.enabled, onclick: async (e) => { e.stopPropagation(); await startRefresh(f.id); } });
    const total = (f.matches || []).reduce((x, y) => x + y, 0);
    return el("article", { class: "ti-feed" + (f.enabled ? "" : " off") + (s.state === "failing" && f.enabled ? " failing" : "") },
      el("header", null,
        el("span", { class: "ti-kind k-" + f.kind, title: kindText }, icon(kindIcon)),
        el("div", { class: "ti-feed-title" }, el("a", { href: "#intel/feeds/" + enc(f.id), text: f.name }), el("div", { class: "muted src", text: source, title: f.url || "" })),
        el("label", { class: "sv-switch", title: f.enabled ? "On" : "Off" }, sw, el("span", { class: "track" }))),
      el("div", { class: "ti-feed-body" },
        el("div", { class: "ti-feed-count" }, el("b", { text: fmtNum(s.count || 0) }), el("span", { class: "muted", text: (s.count === 1 ? " indicator" : " indicators") + (f.active && f.active !== s.count ? ` · ${fmtNum(f.active)} active` : "") })),
        el("div", { class: "ti-feed-types" }, ...types.slice(0, 4).map(([t, n]) => el("span", { class: "ti-mini ty-" + t, title: `${(TYPES[t] || [t])[0]}: ${fmtNum(n)}` }, icon((TYPES[t] || [0, "hash"])[1], "sm"), short(n)))),
        el("div", { class: "ti-feed-spark" }, spark(f.matches || new Array(14).fill(0), `${f.name}: matches per day, last 14 days`), el("span", { class: "muted", text: total ? `${plural(total, "match", "matches")} · 14 d` : "no matches · 14 d" }))),
      run ? progressLine(run) : (s.state === "failing" && f.enabled ? el("div", { class: "ti-feed-err", title: s.error }, icon("alert", "sm"), el("span", { text: s.error })) : null),
      el("footer", null,
        statePill(f),
        el("span", { class: "muted" }, "Refreshed ", when(s.last_ok)),
        el("span", { class: "muted opt" }, f.every ? el("span", null, "· next ", when(f.next_run, true)) : "· on demand"),
        el("span", { class: "spacer" }),
        el("span", { class: "muted ti-conf-lbl", text: "Confidence" }), confMeter(f.confidence),
        refresh));
  }
  function hostOf(u) { try { return new URL(String(u).replace("{key}", "key")).host; } catch (e) { return u || ""; } }
  const PHASES = { fetching: "Fetching", reading: "Reading", writing: "Writing to ClickHouse", building: "Building the dictionaries", removing: "Removing" };
  function progressLine(p) {
    const order = ["fetching", "reading", "writing", "building"];
    const at = Math.max(0, order.indexOf(p.phase));
    const bar = el("progress", { class: "ti-progress", max: String(order.length), value: String(at + 0.5) });
    return el("div", { class: "ti-run" }, el("span", { class: "sv-spinner" }), el("span", { text: (PHASES[p.phase] || p.phase || "Working") + (p.read ? ` · ${fmtNum(p.read)} rows` : "") }), bar);
  }
  async function startRefresh(id, full) {
    const r = await api("/api/intel/feeds/" + enc(id) + "/refresh" + (full ? "?full=1" : ""), { method: "POST" });
    if (!r.ok) { flash("bad", "The refresh did not start", r.body.error); return; }
    await load();
    if (st.view === "feeds" && st.sub !== "new") drawFeeds();
    if (st.panel && st.panel.kind === "feed") renderPanel();
  }

  // ---- a feed's panel ---------------------------------------------------------------------
  async function renderPanel() {
    const panel = document.getElementById("ti-panel"), scrim = document.getElementById("ti-scrim");
    if (!panel) return;
    if (!st.panel) { panel.hidden = true; scrim.hidden = true; return; }
    panel.hidden = false; scrim.hidden = false;
    put(panel, el("div", { class: "sv-loading" }, el("span", { class: "sv-spinner" }), el("span", { class: "muted", text: "Loading..." })));
    if (st.panel.kind === "feed") return drawFeedPanel(panel);
    return drawIndicatorPanel(panel);
  }
  const panelHead = (eyebrow, title, ...extra) => el("div", { class: "ti-panel-head" },
    el("div", { class: "t" }, el("div", { class: "sv-eyebrow", text: eyebrow }), el("h3", { tabindex: "-1", text: title })), ...extra,
    el("button", { type: "button", class: "ti-x", title: "Close (Esc)", "aria-label": "Close", onclick: closePanel }, icon("x")));

  async function refreshFeedPanel() {
    const f = ((st.data && st.data.feeds) || []).find((x) => x.id === (st.panel || {}).id);
    const box = document.getElementById("ti-fp-status");
    if (!f || !box) return;
    put(box, feedStatusBlock(f));
  }
  function feedStatusBlock(f) {
    const s = f.status || {}, run = f.progress && f.progress.state === "running" ? f.progress : null;
    return el("div", null,
      run ? progressLine(run) : null,
      f.progress && f.progress.state === "failed" ? banner("bad", "The last refresh from here failed", f.progress.error) : null,
      el("div", { class: "ti-stats" },
        stat("Indicators", fmtNum(s.count || 0), f.active != null ? `${fmtNum(f.active)} in the matching build` : ""),
        stat("Last refresh", s.last_run ? null : "never", null, when(s.last_run)),
        stat("Next", f.every ? null : "on demand", null, f.every && f.enabled ? when(f.next_run, true) : null),
        stat("Took", tookText(s.duration_ms) || "—", s.bytes ? fmtBytes(s.bytes) : "")),
      s.state === "failing" && f.enabled ? banner("bad", "The last refresh failed; the feed keeps what it had", s.error) : null);
  }
  const fmtBytes = (b) => b >= 1 << 20 ? (b / (1 << 20)).toFixed(1) + " MiB" : b >= 1024 ? Math.round(b / 1024) + " KiB" : b + " B";
  function stat(label, value, sub, node) {
    return el("div", { class: "ti-stat" }, el("div", { class: "lbl", text: label }), el("div", { class: "val" }, node || value || ""), sub ? el("div", { class: "muted sub", text: sub }) : null);
  }

  async function drawFeedPanel(panel) {
    const res = await api("/api/intel/feeds/" + enc(st.panel.id));
    if (!res.ok) { put(panel, panelHead("Feed", st.panel.id), banner("bad", "The feed did not load", res.body.error)); return; }
    const f = res.body.feed, s = f.status || {};
    const w = writer();
    const msg = el("div", { class: "ti-msg", role: "status" });
    const say = (ok, t) => { msg.textContent = t; msg.className = "ti-msg " + (ok ? "ok" : "bad"); };
    const [kindText, kindIcon] = KINDS[f.kind] || [f.kind, "link"];
    // Settings.
    const name = el("input", { type: "text", value: f.name, maxlength: "80" });
    const every = el("select", null, ...EVERY.filter(([v]) => f.kind !== "list" || v === 0).map(([v, t]) => el("option", { value: String(v), text: t, disabled: f.preset_info && v && v < f.preset_info.min_every ? "disabled" : null })));
    every.value = String(f.every);
    const conf = el("input", { type: "range", min: "1", max: "100", value: String(f.confidence), "aria-label": "Confidence" });
    const confOut = el("output", { text: String(f.confidence) });
    conf.addEventListener("input", () => { confOut.textContent = conf.value; });
    const srcConf = el("input", { type: "checkbox" }); srcConf.checked = !!f.source_confidence;
    const expire = el("input", { type: "number", min: "0", max: "3650", value: String(f.expire_days || 0) });
    const keep = el("input", { type: "checkbox" }); keep.checked = !!f.keep;
    const typeBoxes = TYPE_ORDER.map((t) => { const c = el("input", { type: "checkbox", value: t }); c.checked = !(f.types || []).length || f.types.includes(t); return [t, c]; });
    const urlIn = el("input", { type: "url", value: f.url || "", disabled: f.kind === "preset" || f.kind === "list" ? "disabled" : null });
    const secret = el("input", { type: "password", placeholder: f.auth && f.auth.secret_set ? "Set; type to replace" : "None", autocomplete: "off" });
    const save = btn("Save changes", { kind: "primary", icon: "check", disabled: !w });
    save.addEventListener("click", async () => {
      const types = typeBoxes.filter(([, c]) => c.checked).map(([t]) => t);
      const change = { name: name.value, every: Number(every.value), confidence: Number(conf.value), source_confidence: srcConf.checked, expire_days: Number(expire.value), keep: keep.checked,
        types: types.length === TYPE_ORDER.length ? [] : types, updated_at: f.updated_at };
      if (f.kind === "url" || f.kind === "taxii") change.url = urlIn.value.trim();
      if (secret.value) change.auth = Object.assign({}, f.auth, { secret: secret.value, secret_set: false });
      const r = await api("/api/intel/feeds/" + enc(f.id), { method: "PUT", body: change });
      if (!r.ok) { say(false, r.body.error); return; }
      say(true, r.body.refetch ? "Saved; the feed is fetched again with its new source." : "Saved; the indicators are built again with the new settings.");
      await load(); if (st.view === "feeds") drawFeeds(); drawFeedPanel(panel);
    });
    const settings = el("section", { class: "ti-psec" }, el("h4", null, icon("sliders", "sm"), "Settings"),
      el("div", { class: "ti-form" },
        field("Name", name, null, "span"),
        field("Refresh", every, f.preset_info ? `The source's terms allow at most ${everyText(f.preset_info.min_every).toLowerCase()}.` : null),
        field("Expire after (days)", expire, "Days after the feed last listed an indicator; 0 keeps it while listed."),
        field("Confidence", el("div", { class: "ti-range" }, conf, confOut), "Given to indicators, unless the source's own is used.", "span"),
        el("label", { class: "sv-switch span" }, srcConf, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "Use the source's own confidence" }), el("span", { class: "muted", text: "When an indicator carries one (STIX, ThreatFox)." }))),
        el("label", { class: "sv-switch span" }, keep, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "Keep what the feed stops listing until it expires" }), el("span", { class: "muted", text: "For feeds of recent additions; needs an expiry." }))),
        el("fieldset", { class: "ti-typeset span" }, el("legend", { text: "Indicator types to keep" }), ...typeBoxes.map(([t, c]) => el("label", null, c, typeChip(t)))),
        f.kind === "url" || f.kind === "taxii" ? field("URL", urlIn, null, "span") : null,
        f.auth && f.auth.kind ? field(f.auth.kind === "key" ? "Key" : f.auth.kind === "basic" ? "Password" : `Header ${f.auth.header}`, secret, "Sealed with the master key; never shown again.", "span") : null),
      el("div", { class: "ti-actions" }, save, msg));
    // The history: counts per refresh, and the table.
    const hist = (f.history || []).slice().reverse();
    const histChart = hist.length ? spark(hist.slice().reverse().map((h) => h.count), "Indicators per refresh") : null;
    const history = el("section", { class: "ti-psec" }, el("h4", null, icon("clock", "sm"), "Refreshes"), histChart ? el("div", { class: "ti-histspark" }, histChart, el("span", { class: "muted", text: "indicators per refresh, oldest first" })) : null,
      hist.length ? el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table ti-runs" },
        el("thead", null, el("tr", null, el("th", { text: "When" }), el("th", { class: "num", text: "Indicators" }), el("th", { class: "num", text: "+ / −" }), el("th", { class: "num opt", text: "Took" }), el("th", { text: "By" }))),
        el("tbody", null, ...hist.slice(0, 20).map((h) => el("tr", null,
          el("td", null, el("span", { class: "ti-dot " + (h.ok ? "ok" : "bad") }), when(h.at), h.error ? el("div", { class: "ti-err", text: h.error }) : null),
          el("td", { class: "num", text: fmtNum(h.count) }), el("td", { class: "num" }, el("span", { class: "add", text: "+" + fmtNum(h.added || 0) }), " ", el("span", { class: "rem", text: "−" + fmtNum(h.removed || 0) })),
          el("td", { class: "num opt", text: tookText(h.duration_ms) }), el("td", { class: "muted", text: h.by || "" })))))) : el("p", { class: "muted", text: "Not refreshed yet." }));
    // A list's indicators.
    const list = f.kind === "list" ? listEditor(f, say) : null;
    // The source and its terms.
    const src = el("section", { class: "ti-psec" }, el("h4", null, icon(kindIcon, "sm"), "Source"),
      el("dl", { class: "sv-dl" },
        el("dt", { text: "Kind" }), el("dd", { text: kindText + (f.preset_info ? ` · ${f.preset_info.provider}` : "") }),
        f.url ? el("dt", { text: "Address" }) : null, f.url ? el("dd", null, el("code", { text: f.url })) : null,
        f.collection ? el("dt", { text: "Collection" }) : null, f.collection ? el("dd", { text: `${f.collection_title || ""} (${f.collection})` }) : null,
        s.format ? el("dt", { text: "Read as" }) : null, s.format ? el("dd", { text: s.format + (s.skipped ? ` · ${fmtNum(s.skipped)} rows held no indicator` : "") }) : null,
        f.mapping ? el("dt", { text: "Columns" }) : null, f.mapping ? el("dd", { text: mappingText(f.mapping) }) : null,
        el("dt", { text: "Added" }), el("dd", null, when(f.created_at), f.created_by ? ` by ${f.created_by}` : "")),
      f.preset_info ? el("div", { class: "ti-terms" }, el("strong", null, icon("file", "sm"), `Terms: ${f.preset_info.license}`), el("p", { text: f.preset_info.terms }), el("a", { href: f.preset_info.terms_url, target: "_blank", rel: "noopener noreferrer", text: "Read the source's terms" })) : null);
    // Remove: preview, confirm, then the job.
    const danger = w ? el("section", { class: "ti-psec ti-danger" }, el("h4", null, icon("trash", "sm"), "Remove the feed"),
      el("p", { class: "muted", text: "Its indicators leave the matching; matches already made stay in the inbox and the overview." }),
      el("div", { id: "ti-remove" }, btn("Remove...", { kind: "danger", icon: "trash", onclick: () => removeFlow(f) }))) : null;
    put(panel, 
      panelHead(kindText + " feed", f.name, statePill(f)),
      f.description ? el("p", { class: "muted ti-desc", text: f.description }) : null,
      el("div", { class: "ti-panel-actions" },
        w ? btn("Refresh now", { kind: "primary", icon: "refresh", disabled: !f.enabled || (f.progress && f.progress.state === "running"), onclick: () => startRefresh(f.id) }) : null,
        w && f.kind === "taxii" ? btn("Read from the start", { icon: "refresh", title: "Ignore the last refresh's date and read the whole collection", onclick: () => startRefresh(f.id, true) }) : null,
        btn("Browse its indicators", { icon: "list", href: "#intel/indicators", onclick: () => { st.ind.feed = new Set([f.id]); st.ind.offset = 0; } })),
      el("div", { id: "ti-fp-status" }, feedStatusBlock(f)),
      list, settings, history, src, danger);
    const h = panel.querySelector("h3"); if (h) h.focus();
  }
  function mappingText(m) {
    return Object.entries({ value: m.value, type: m.type || m.fixed_type, confidence: m.confidence, threat: m.threat, tags: m.tags, reference: m.ref, "first seen": m.first_seen, "last seen": m.last_seen })
      .filter(([, v]) => v).map(([k, v]) => `${k}: ${v}`).join(" · ") + (m.path ? ` · list at ${m.path}` : "");
  }
  function field(label, input, help, cls) {
    return el("label", { class: "ti-field " + (cls || "") }, el("span", { class: "lbl", text: label }), input, help ? el("span", { class: "muted help", text: help }) : null);
  }
  function removeFlow(f) {
    const box = document.getElementById("ti-remove");
    put(box, el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), "Working out what goes..."));
    api("/api/intel/feeds/" + enc(f.id) + "?preview=1", { method: "DELETE" }).then((r) => {
      if (!r.ok) { put(box, banner("bad", "The preview did not run", r.body.error)); return; }
      const p = r.body;
      const typed = el("input", { type: "text", placeholder: f.id, "aria-label": "Type the feed's id to confirm", autocomplete: "off" });
      const go = btn("Remove the feed", { kind: "danger", icon: "trash", disabled: true });
      typed.addEventListener("input", () => { go.disabled = typed.value.trim() !== f.id; });
      go.addEventListener("click", async () => {
        go.disabled = true;
        const res = await api("/api/intel/feeds/" + enc(f.id), { method: "DELETE" });
        if (!res.ok) { put(box, banner("bad", "The feed was not removed", res.body.error)); return; }
        const bar = el("progress", { class: "ti-progress", max: "3", value: "1" });
        const text = el("span", { text: "Removing the feed..." });
        put(box, el("div", { class: "ti-run" }, el("span", { class: "sv-spinner" }), text, bar));
        for (let i = 0; i < 600; i++) {
          await new Promise((ok) => setTimeout(ok, 1000));
          const pr = await api("/api/intel/progress/" + enc(f.id));
          if (!pr.ok) continue;
          bar.value = pr.body.state === "running" ? 2 : 3;
          if (pr.body.state === "failed") { put(box, banner("bad", "The removal failed", pr.body.error)); return; }
          if (pr.body.state === "done") break;
        }
        flash("ok", `${f.name} is removed`, `${plural(p.indicators, "indicator")} left the matching.`);
        await load(); location.hash = "intel/feeds";
      });
      put(box, el("div", { class: "ti-confirm" },
        el("ul", { class: "ti-impact" },
          el("li", null, el("b", { text: fmtNum(p.indicators) }), " indicators listed by the feed"),
          el("li", null, el("b", { text: fmtNum(p.only_here || 0) }), " of them no other feed lists: they stop matching"),
          el("li", null, el("b", { text: fmtNum(p.matches_30d || 0) }), " matches in the last 30 days came from it")),
        field("Type the feed's id, " + f.id + ", to remove it", typed),
        el("div", { class: "ti-actions" }, go, btn("Keep it", { kind: "ghost", onclick: () => put(box, btn("Remove...", { kind: "danger", icon: "trash", onclick: () => removeFlow(f) })) }))));
      typed.focus();
    });
  }
  // A list feed's indicators: add, replace or remove by paste or file.
  function listEditor(f, say) {
    const sec = el("section", { class: "ti-psec" }, el("h4", null, icon("list", "sm"), "The list"));
    const tableBox = el("div");
    const q = el("input", { type: "search", placeholder: "Find in the list", "aria-label": "Find in the list" });
    let offset = 0;
    const draw = async () => {
      const r = await api(`/api/intel/feeds/${enc(f.id)}/list?limit=50&offset=${offset}&q=${enc(q.value.trim())}`);
      if (!r.ok) { put(tableBox, banner("bad", "The list did not load", r.body.error)); return; }
      const items = r.body.items || [];
      const remove = (v) => async () => {
        const res = await api(`/api/intel/feeds/${enc(f.id)}/list`, { method: "POST", body: { remove: [v] } });
        if (!res.ok) { say(false, res.body.error); return; }
        say(true, `${v} removed; the list is read again.`); draw();
      };
      put(tableBox, items.length ? el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table ti-list" },
        el("thead", null, el("tr", null, el("th", { text: "Indicator" }), el("th", { class: "opt", text: "Threat" }), el("th", { class: "opt", text: "Added" }), el("th", { "aria-label": "Remove" }))),
        el("tbody", null, ...items.map((it) => el("tr", null, el("td", null, el("div", { class: "ti-ind" }, typeChip(it.type), el("code", { text: it.value }))), el("td", { class: "opt", text: it.threat || "" }), el("td", { class: "opt" }, when(it.added)),
          el("td", null, writer() ? el("button", { type: "button", class: "ti-x", title: "Remove " + it.value, "aria-label": "Remove " + it.value, onclick: remove(it.value) }, icon("x", "sm")) : null)))))) : el("p", { class: "muted", text: q.value ? "Nothing in the list matches." : "The list is empty." }),
      r.body.total > 50 ? el("div", { class: "ti-pager" }, btn("Previous", { size: "sm", disabled: offset === 0, onclick: () => { offset = Math.max(0, offset - 50); draw(); } }),
        el("span", { class: "muted", text: `${fmtNum(offset + 1)} to ${fmtNum(Math.min(offset + 50, r.body.total))} of ${fmtNum(r.body.total)}` }),
        btn("Next", { size: "sm", disabled: offset + 50 >= r.body.total, onclick: () => { offset += 50; draw(); } })) : null);
    };
    q.addEventListener("input", () => { offset = 0; draw(); });
    if (writer()) {
      const text = el("textarea", { rows: "4", placeholder: "One indicator per line, or a CSV, JSON or STIX document", spellcheck: "false" });
      const file = el("input", { type: "file", accept: ".txt,.csv,.json,.tsv,.stix,text/*,application/json" });
      file.addEventListener("change", async () => { if (file.files[0]) text.value = await file.files[0].text(); });
      const threat = el("input", { type: "text", placeholder: "Threat or note for these (optional)" });
      const send = (replace) => async () => {
        if (!text.value.trim()) { say(false, "Paste or choose indicators first."); return; }
        const r = await api(`/api/intel/feeds/${enc(f.id)}/list`, { method: "POST", body: { text: text.value, replace, threat: threat.value.trim() } });
        if (!r.ok) { say(false, r.body.error); return; }
        const x = r.body.result;
        say(true, `${fmtNum(x.added)} added, ${fmtNum(x.updated)} updated${x.removed ? ", " + fmtNum(x.removed) + " removed" : ""}${x.skipped ? ", " + fmtNum(x.skipped) + " lines held no indicator" : ""}; ${fmtNum(x.total)} in the list.`);
        text.value = ""; draw(); load();
      };
      sec.append(el("div", { class: "ti-listadd" }, text, el("div", { class: "row" }, file, threat), el("div", { class: "ti-actions" }, btn("Add to the list", { kind: "primary", icon: "plus", onclick: send(false) }), btn("Replace the list", { icon: "refresh", onclick: send(true) }))));
    }
    sec.append(q, tableBox);
    draw();
    return sec;
  }

  // ---- the wizard ---------------------------------------------------------------------------
  // 1 the source, 2 read it (a preview), 3 the settings, 4 review and add.
  const SOURCES = [
    ["preset", "A preset", "star", "Free public feeds with their terms. Some want a key of yours."],
    ["url", "From a URL", "link", "Any text, CSV, JSON or STIX address, read on a schedule."],
    ["taxii", "A TAXII server", "server", "STIX 2.1 collections over TAXII 2.1, found by discovery."],
    ["upload", "Upload a file", "upload", "A file of indicators, kept here as a list."],
    ["paste", "Paste indicators", "paste", "Values from a report, kept here as a list."],
  ];
  function wizPick(kind) {
    st.wiz = { step: 2, source: kind, feed: { kind: kind === "upload" || kind === "paste" ? "list" : kind, enabled: true, auth: {}, every: 3600, confidence: 70, expire_days: 0 }, text: "", preview: null, terms: false, disc: null };
    if (st.view === "feeds" && st.sub === "new") renderWizard();
  }
  async function wizPreset(id) {
    if (!st.presets) { const r = await api("/api/intel/presets"); if (r.ok) st.presets = r.body; }
    const p = st.presets && st.presets.presets.find((x) => x.id === id);
    if (!p) return;
    st.wiz.preset = p;
    Object.assign(st.wiz.feed, { kind: "preset", preset: p.id, name: p.name, every: p.every, confidence: p.confidence, source_confidence: !!p.source_confidence, expire_days: p.expire_days || 0, keep: !!p.keep, auth: p.needs_key ? { kind: "key" } : {} });
    renderWizard();
  }
  async function renderWizard() {
    const box = body();
    if (!writer()) { put(box, banner("warn", "Adding feeds needs lookups.write", "Ask an administrator.")); return; }
    if (!st.wiz) st.wiz = { step: 1 };
    const w = st.wiz;
    const steps = [["Source", 1], ["Read it", 2], ["Settings", 3], ["Review", 4]];
    const stepper = el("ol", { class: "ti-steps" }, ...steps.map(([t, n]) => el("li", { class: n < w.step ? "done" : n === w.step ? "on" : "" }, el("span", { class: "n" }, n < w.step ? icon("check", "sm") : String(n)), el("span", { text: t }))));
    const head = el("div", { class: "ti-wiz-head" }, btn("Feeds", { kind: "ghost", icon: "back", href: "#intel/feeds", onclick: () => { st.wiz = null; } }), el("h3", { text: "Add a feed" }), el("span", { class: "spacer" }), stepper);
    const card = el("div", { class: "sv-card ti-wiz" });
    put(box, head, card);
    if (w.step === 1) return wizSource(card);
    if (w.step === 2) return wizRead(card);
    if (w.step === 3) return wizSettings(card);
    return wizReview(card);
  }
  function wizSource(card) {
    put(card, el("h4", { class: "ti-wiz-q", text: "Where do the indicators come from?" }),
      el("div", { class: "ti-sources" }, ...SOURCES.map(([k, t, ic, p]) => el("button", { type: "button", class: "ti-source", onclick: () => wizPick(k) },
        el("span", { class: "ic" }, icon(ic)), el("strong", { text: t }), el("span", { class: "muted", text: p }), el("span", { class: "go" }, icon("chevron", "sm"))))));
  }
  const nav = (back, next, nextText, disabled) => el("div", { class: "ti-wiz-nav" },
    back ? btn("Back", { kind: "ghost", icon: "back", onclick: back }) : el("span"), el("span", { class: "spacer" }),
    next ? btn(nextText || "Continue", { kind: "primary", icon: "chevron", onclick: next, disabled }) : null);

  async function wizRead(card) {
    const w = st.wiz;
    const back = () => { st.wiz = { step: 1 }; renderWizard(); };
    const out = el("div", { class: "ti-preview" });
    const go = () => { w.step = 3; renderWizard(); };
    const nextBtn = () => nav(back, go, "Continue to the settings", !(w.preview && w.preview.kept > 0) || (w.source === "preset" && !w.terms));
    const navBox = el("div");
    const redrawNav = () => put(navBox, nextBtn());
    const run = async () => {
      put(out, el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), w.source === "upload" || w.source === "paste" ? "Reading..." : "Fetching a sample from the source..."));
      const r = await api("/api/intel/preview", { method: "POST", body: { feed: w.feed, text: w.text || "" } });
      if (!r.ok) { w.preview = null; put(out, banner("bad", "The source did not read", r.body.error)); redrawNav(); return; }
      w.preview = r.body;
      if (r.body.mapping && !w.feed.mapping) w.feed.mapping = r.body.mapping;
      put(out, previewView(r.body, w, run));
      redrawNav();
    };
    if (w.source === "preset") {
      if (!st.presets) { const r = await api("/api/intel/presets"); if (r.ok) st.presets = r.body; }
      if (!w.preset) {
        const added = (st.presets && st.presets.added) || {};
        put(card, el("h4", { class: "ti-wiz-q", text: "Choose a preset" }),
          el("p", { class: "muted", text: "Each preset is a public feed whose terms allow an organization to fetch it for its own monitoring. Logline fetches it from the source; read its terms before you add it." }),
          el("div", { class: "ti-preset-grid" }, ...((st.presets && st.presets.presets) || []).map((p) => presetCard(p, added[p.id]))), nav(back));
        return;
      }
      const p = w.preset;
      const agree = el("input", { type: "checkbox" }); agree.checked = !!w.terms;
      agree.addEventListener("change", () => { w.terms = agree.checked; redrawNav(); });
      const key = p.needs_key ? el("input", { type: "password", autocomplete: "off", placeholder: "Your key", value: w.feed.auth.secret || "", "aria-label": "Your key" }) : null;
      if (key) key.addEventListener("input", () => { w.feed.auth = { kind: "key", secret: key.value.trim() }; });
      put(card, 
        el("div", { class: "ti-preset-head" }, el("span", { class: "ti-kind k-preset" }, icon("star")), el("div", null, el("div", { class: "sv-eyebrow", text: p.provider }), el("h4", { text: p.name }), el("p", { class: "muted", text: p.description })),
          btn("Another preset", { kind: "ghost", onclick: () => { w.preset = null; renderWizard(); } })),
        el("div", { class: "ti-terms big" }, el("strong", null, icon("file", "sm"), `Terms · ${p.license}`), el("p", { text: p.terms }), p.caution ? el("p", { class: "warn", text: p.caution }) : null,
          el("a", { href: p.terms_url, target: "_blank", rel: "noopener noreferrer" }, "Read the terms at the source ", icon("external", "sm")),
          el("label", { class: "ti-agree" }, agree, el("span", { text: "I have read the terms, and our use is within them." }))),
        key ? field("Your key", key, p.key_help + " It is sealed with the master key and never shown again.") : null,
        el("div", { class: "ti-actions" }, btn(p.needs_key ? "Test the key and read a sample" : "Read a sample", { icon: "play", onclick: () => { if (p.needs_key && !(key.value || "").trim()) { put(out, banner("warn", "The key is missing", p.key_help)); return; } run(); } })),
        out, navBox);
      redrawNav();
      if (w.preview) put(out, previewView(w.preview, w, run));
      return;
    }
    if (w.source === "url") {
      const url = el("input", { type: "url", placeholder: "https://feeds.example/blocklist.csv", value: w.feed.url || "", "aria-label": "URL" });
      const fmt = el("select", { "aria-label": "Format" }, ...[["", "Tell from the body"], ["text", "Text, one per line"], ["csv", "CSV"], ["json", "JSON"], ["stix", "STIX 2.1 bundle"]].map(([v, t]) => el("option", { value: v, text: t })));
      fmt.value = w.feed.format || "";
      const auth = authFields(w.feed, true);
      url.addEventListener("input", () => { w.feed.url = url.value.trim(); });
      fmt.addEventListener("change", () => { w.feed.format = fmt.value; w.feed.mapping = null; });
      put(card, el("h4", { class: "ti-wiz-q", text: "The feed's address" }),
        el("div", { class: "ti-form" }, field("URL", url, "HTTP or HTTPS. Put {key} where a key goes in the path.", "span"), field("Format", fmt), auth),
        el("div", { class: "ti-actions" }, btn("Fetch a sample", { icon: "play", onclick: () => { if (!w.feed.url) { put(out, banner("warn", "Type the URL first")); return; } w.feed.mapping = null; run(); } })),
        out, navBox);
      redrawNav();
      if (w.preview) put(out, previewView(w.preview, w, run));
      return;
    }
    if (w.source === "taxii") return wizTaxii(card, back, out, navBox, run, redrawNav);
    // upload or paste: a list
    const text = el("textarea", { rows: "10", spellcheck: "false", placeholder: "198.51.100.23\nbad.example\nhttps://bad.example/kit.zip\n0123456789abcdef0123456789abcdef\n\nOr a CSV, JSON or STIX document.", "aria-label": "Indicators" });
    text.value = w.text || "";
    text.addEventListener("input", () => { w.text = text.value; });
    const parts = [el("h4", { class: "ti-wiz-q", text: w.source === "upload" ? "Choose the file" : "Paste the indicators" })];
    if (w.source === "upload") {
      const file = el("input", { type: "file", accept: ".txt,.csv,.json,.tsv,.stix,text/*,application/json", "aria-label": "File" });
      const drop = el("div", { class: "ti-drop", tabindex: "0" }, icon("upload"), el("strong", { text: "Drop a file here, or choose one" }), el("span", { class: "muted", text: "Text, CSV, JSON or a STIX bundle, up to 200 MiB" }), file);
      const take = async (fl) => { if (!fl) return; w.text = await fl.text(); w.fileName = fl.name; text.value = w.text.slice(0, 20000); if (!w.feed.name) w.feed.name = fl.name.replace(/\.[a-z]+$/i, ""); run(); };
      file.addEventListener("change", () => take(file.files[0]));
      drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
      drop.addEventListener("dragleave", () => drop.classList.remove("over"));
      drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); take(e.dataTransfer.files[0]); });
      parts.push(drop);
    } else parts.push(text);
    parts.push(el("div", { class: "ti-actions" }, btn("Read them", { icon: "play", onclick: () => { if (!w.text.trim()) { put(out, banner("warn", "Nothing to read yet")); return; } w.feed.mapping = null; run(); } })), out, navBox);
    put(card, ...parts);
    redrawNav();
    if (w.preview) put(out, previewView(w.preview, w, run));
  }
  function presetCard(p, addedAs) {
    return el("button", { type: "button", class: "ti-preset", onclick: () => wizPreset(p.id), disabled: addedAs ? "disabled" : null },
      el("div", { class: "top" }, el("span", { class: "prov", text: p.provider }), p.needs_key ? el("span", { class: "sv-pill warn" }, icon("key", "sm"), "Your key") : el("span", { class: "sv-pill ok", text: "No account" }), p.informational ? el("span", { class: "sv-pill quiet", text: "Context" }) : null),
      el("span", { class: "ti-preset-name", text: p.name }),
      el("span", { class: "muted desc", text: p.description }),
      el("span", { class: "types" }, ...p.types.map(typeChip)),
      el("span", { class: "foot" }, el("span", { class: "lic", text: p.license }), el("span", { class: "muted", text: everyText(p.every) }), addedAs ? el("span", { class: "sv-pill quiet", text: "Added" }) : null));
  }
  function authFields(feed, allowKey) {
    const kind = el("select", { "aria-label": "Authentication" }, ...[["", "None"], ["header", "A header"], ["basic", "User and password"], ...(allowKey ? [["key", "A key in the URL ({key})"]] : [])].map(([v, t]) => el("option", { value: v, text: t })));
    kind.value = (feed.auth || {}).kind || "";
    const header = el("input", { type: "text", placeholder: "Authorization", value: (feed.auth || {}).header || "" });
    const user = el("input", { type: "text", value: (feed.auth || {}).user || "", autocomplete: "off" });
    const secret = el("input", { type: "password", value: (feed.auth || {}).secret || "", autocomplete: "off" });
    const hBox = field("Header", header), uBox = field("User", user), sBox = field("Secret", secret, "Sealed with the master key; never shown again.");
    const sync = () => {
      feed.auth = kind.value ? { kind: kind.value, header: header.value.trim(), user: user.value.trim(), secret: secret.value } : {};
      hBox.hidden = kind.value !== "header"; uBox.hidden = kind.value !== "basic"; sBox.hidden = !kind.value;
      sBox.querySelector(".lbl").textContent = kind.value === "basic" ? "Password" : kind.value === "key" ? "Key" : "Value";
    };
    for (const x of [kind, header, user, secret]) x.addEventListener("input", sync);
    kind.addEventListener("change", sync);
    sync();
    return el("div", { class: "ti-authbox span" }, field("Authentication", kind), hBox, uBox, sBox);
  }
  async function wizTaxii(card, back, out, navBox, run, redrawNav) {
    const w = st.wiz;
    const server = el("input", { type: "url", placeholder: "https://taxii.example/taxii2/", value: w.server || "", "aria-label": "TAXII server" });
    server.addEventListener("input", () => { w.server = server.value.trim(); });
    const auth = authFields(w.feed, false);
    const found = el("div", { class: "ti-collections" });
    const discover = async () => {
      if (!w.server) { put(found, banner("warn", "Type the server's address first")); return; }
      put(found, el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), "Asking the server for its API roots and collections..."));
      const r = await api("/api/intel/taxii/discover", { method: "POST", body: { url: w.server, auth: w.feed.auth } });
      if (!r.ok) { put(found, banner("bad", "Discovery did not work", r.body.error)); return; }
      w.disc = r.body;
      drawCollections();
    };
    const drawCollections = () => {
      const d = w.disc;
      if (!d) return;
      put(found, el("div", { class: "ti-disc-head" }, el("strong", { text: d.title || "The server" }), d.contact ? el("span", { class: "muted", text: " · " + d.contact }) : null),
        ...d.api_roots.map((r) => el("div", { class: "ti-root" }, el("div", { class: "muted" }, icon("server", "sm"), el("code", { text: r.url }), r.title ? " · " + r.title : ""),
          r.error ? banner("bad", "This root did not answer", r.error) : null,
          ...(r.collections || []).map((c) => {
            const on = w.feed.url === r.url && w.feed.collection === c.id;
            return el("button", { type: "button", class: "ti-coll" + (on ? " on" : ""), disabled: c.can_read ? null : "disabled", "aria-pressed": on ? "true" : "false",
              onclick: () => { Object.assign(w.feed, { kind: "taxii", url: r.url, collection: c.id, collection_title: c.title, name: w.feed.name || c.title, expire_days: w.feed.expire_days || 90 }); drawCollections(); run(); } },
              el("span", { class: "radio" }), el("span", { class: "t" }, el("strong", { text: c.title || c.id }), el("span", { class: "muted", text: c.description || c.id })), c.can_read ? null : el("span", { class: "sv-pill quiet", text: "Not readable" }));
          }),
          (r.collections || []).length ? null : el("p", { class: "muted", text: "No collections." }))));
    };
    put(card, el("h4", { class: "ti-wiz-q", text: "The TAXII 2.1 server" }),
      el("div", { class: "ti-form" }, field("Discovery or API root URL", server, "The discovery endpoint (…/taxii2/) or an API root.", "span"), auth),
      el("div", { class: "ti-actions" }, btn("Discover collections", { icon: "search", onclick: discover })), found, out, navBox);
    drawCollections();
    redrawNav();
    if (w.preview) put(out, previewView(w.preview, w, run));
  }
  // What a preview found: the counts, the notes, the column mapper and
  // the first indicators.
  function previewView(pv, w, rerun) {
    const types = Object.entries(pv.by_type || {}).sort((x, y) => y[1] - x[1]);
    const head = el("div", { class: "ti-pv-head" },
      el("span", { class: "ti-pv-big" }, el("b", { text: fmtNum(pv.count) }), " indicators"),
      el("span", { class: "muted", text: `in ${plural(pv.read, "row")} read as ${pv.format}${pv.bytes ? ", " + fmtBytes(pv.bytes) : ""}${pv.skipped ? `, ${fmtNum(pv.skipped)} without one` : ""}` }),
      el("span", { class: "spacer" }), el("div", { class: "ti-feed-types" }, ...types.map(([t, n]) => el("span", { class: "ti-mini ty-" + t }, icon((TYPES[t] || [0, "hash"])[1], "sm"), `${(TYPES[t] || [t])[0]} ${fmtNum(n)}`))));
    const notes = (pv.notes || []).length ? el("ul", { class: "ti-notes" }, ...pv.notes.map((n) => el("li", null, icon("info", "sm"), n))) : null;
    let mapper = null;
    if ((pv.format === "csv" || pv.format === "json") && (pv.columns || []).length) mapper = columnMapper(pv, w, rerun);
    const sample = (pv.sample || []).length ? el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table ti-sample" },
      el("thead", null, el("tr", null, el("th", { text: "Indicator" }), el("th", { class: "opt", text: "Threat" }), el("th", { class: "num opt", text: "Confidence" }))),
      el("tbody", null, ...pv.sample.slice(0, 12).map((s) => el("tr", null, el("td", null, el("div", { class: "ti-ind" }, typeChip(s.type), el("code", { text: s.value }))), el("td", { class: "opt", text: s.threat || "" }), el("td", { class: "num opt", text: s.confidence ? String(s.confidence) : "" })))))) : null;
    return el("div", { class: "ti-pv" }, head, notes, mapper, sample ? el("h5", { text: "The first indicators" }) : null, sample);
  }
  const ROLES = [["", "Not used"], ["value", "Value"], ["type", "Type"], ["confidence", "Confidence"], ["threat", "Threat"], ["tags", "Tags"], ["ref", "Reference"], ["first_seen", "First seen"], ["last_seen", "Last seen"], ["valid_until", "Valid until"]];
  function columnMapper(pv, w, rerun) {
    const m = Object.assign({}, w.feed.mapping || pv.mapping || {});
    const roleOf = (col) => (ROLES.find(([r]) => r && m[r] === col) || [""])[0];
    const heads = pv.columns.map((c) => {
      const sel = el("select", { "aria-label": "What column " + c + " holds" }, ...ROLES.map(([v, t]) => el("option", { value: v, text: t })));
      sel.value = roleOf(c);
      sel.addEventListener("change", () => {
        for (const [r] of ROLES) if (r && m[r] === c) delete m[r];
        if (sel.value) m[sel.value] = c;
        w.feed.mapping = m;
        apply.disabled = !m.value;
      });
      return el("th", null, el("div", { class: "col", text: c }), sel);
    });
    const apply = btn("Read again with this mapping", { size: "sm", icon: "refresh", onclick: () => { w.feed.mapping = m; rerun(); } });
    apply.disabled = !m.value;
    const rows = (pv.rows || []).slice(0, 6);
    return el("div", { class: "ti-mapper" }, el("div", { class: "ti-mapper-head" }, el("strong", null, icon("columns", "sm"), "Columns"), el("span", { class: "muted", text: "Say what each column holds; the value is required." }), el("span", { class: "spacer" }), apply),
      el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table ti-maptable" }, el("thead", null, el("tr", null, ...heads)),
        el("tbody", null, ...rows.map((r) => el("tr", null, ...pv.columns.map((c, i) => el("td", { text: r[i] == null ? "" : String(r[i]).slice(0, 80) }))))))));
  }
  function wizSettings(card) {
    const w = st.wiz, f = w.feed, p = w.preset;
    if (!f.name && f.url) f.name = hostOf(f.url);
    const name = el("input", { type: "text", value: f.name || "", maxlength: "80", placeholder: "Name the feed" });
    const desc = el("input", { type: "text", value: f.description || "", maxlength: "500", placeholder: "What it is, for the next person (optional)" });
    const every = el("select", null, ...EVERY.filter(([v]) => f.kind !== "list" || v === 0).map(([v, t]) => el("option", { value: String(v), text: t, disabled: p && v && v < p.min_every ? "disabled" : null })));
    every.value = String(f.kind === "list" ? 0 : f.every);
    const conf = el("input", { type: "range", min: "1", max: "100", value: String(f.confidence || 70), "aria-label": "Confidence" });
    const confOut = el("output", { text: conf.value });
    conf.addEventListener("input", () => { confOut.textContent = conf.value; });
    const src = el("input", { type: "checkbox" }); src.checked = !!f.source_confidence;
    const expire = el("input", { type: "number", min: "0", max: "3650", value: String(f.expire_days || 0) });
    const keep = el("input", { type: "checkbox" }); keep.checked = !!f.keep;
    const found = Object.keys((w.preview || {}).by_type || {});
    const typeBoxes = TYPE_ORDER.filter((t) => found.includes(t)).map((t) => { const c = el("input", { type: "checkbox", value: t }); c.checked = !(f.types || []).length || f.types.includes(t); return [t, c]; });
    const on = el("input", { type: "checkbox" }); on.checked = f.enabled !== false;
    const msg = el("div", { class: "ti-msg", role: "status" });
    const next = () => {
      if (!name.value.trim()) { msg.textContent = "Name the feed."; msg.className = "ti-msg bad"; name.focus(); return; }
      if (keep.checked && !Number(expire.value)) { msg.textContent = "Keeping what the feed stops listing needs an expiry."; msg.className = "ti-msg bad"; expire.focus(); return; }
      const types = typeBoxes.filter(([, c]) => c.checked).map(([t]) => t);
      Object.assign(f, { name: name.value.trim(), description: desc.value.trim(), every: Number(every.value), confidence: Number(conf.value), source_confidence: src.checked, expire_days: Number(expire.value), keep: keep.checked,
        types: types.length === typeBoxes.length ? [] : types, enabled: on.checked });
      w.step = 4; renderWizard();
    };
    put(card, el("h4", { class: "ti-wiz-q", text: "How the feed is kept" }),
      el("div", { class: "ti-form" },
        field("Name", name, null, "span"), field("Description", desc, null, "span"),
        field("Refresh", every, f.kind === "list" ? "A list changes when you change it." : p ? `The source's terms allow at most ${everyText(p.min_every).toLowerCase()}.` : null),
        field("Expire after (days)", expire, "0 keeps an indicator while the feed lists it."),
        field("Confidence", el("div", { class: "ti-range" }, conf, confOut), "How sure the feed is; the detection alerts from the matching settings' threshold.", "span"),
        el("label", { class: "sv-switch span" }, src, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "Use the source's own confidence where it gives one" }))),
        el("label", { class: "sv-switch span" }, keep, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "Keep what the feed stops listing until it expires" }), el("span", { class: "muted", text: "For feeds that list only recent additions." }))),
        typeBoxes.length > 1 ? el("fieldset", { class: "ti-typeset span" }, el("legend", { text: "Keep these types" }), ...typeBoxes.map(([t, c]) => el("label", null, c, typeChip(t)))) : null,
        el("label", { class: "sv-switch span" }, on, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "On: fetch it and match its indicators now" })))),
      msg, nav(() => { w.step = 2; renderWizard(); }, next, "Review"));
  }
  function wizReview(card) {
    const w = st.wiz, f = w.feed;
    const msg = el("div");
    const add = btn("Add the feed", { kind: "primary", icon: "plus" });
    add.addEventListener("click", async () => {
      add.disabled = true;
      const reqBody = { feed: Object.assign({}, f) };
      if (f.kind === "list") reqBody.list = { text: w.text, mapping: f.mapping || null };
      const r = await api("/api/intel/feeds", { method: "POST", body: reqBody });
      if (!r.ok) { add.disabled = false; put(msg, banner("bad", "The feed was not added", r.body.error)); return; }
      const made = r.body.feed;
      const bar = el("progress", { class: "ti-progress", max: "4", value: "0.5" }), text = el("span", { text: "Fetching..." });
      put(msg, el("div", { class: "ti-run big" }, el("span", { class: "sv-spinner" }), text, bar));
      const order = ["fetching", "reading", "writing", "building"];
      for (let i = 0; i < 900 && made.enabled; i++) {
        await new Promise((ok) => setTimeout(ok, 1000));
        const p = await api("/api/intel/progress/" + enc(made.id));
        if (!p.ok) continue;
        text.textContent = (PHASES[p.body.phase] || "Working") + (p.body.read ? ` · ${fmtNum(p.body.read)} rows` : "");
        bar.value = Math.max(0.5, order.indexOf(p.body.phase) + 0.5);
        if (p.body.state === "failed") { put(msg, banner("bad", "The feed was added, but its first refresh failed", p.body.error, btn("Open the feed", { size: "sm", href: "#intel/feeds/" + enc(made.id) }))); st.wiz = null; await load(); return; }
        if (p.body.state === "done") break;
      }
      st.wiz = null;
      await load();
      const got = (st.data.feeds || []).find((x) => x.id === made.id);
      flash("ok", `${made.name} is added`, got ? `${plural((got.status || {}).count || 0, "indicator")} fetched and matching.` : "");
      location.hash = "intel/feeds/" + enc(made.id);
    });
    const pv = w.preview || {};
    const rows = [
      ["Source", (SOURCES.find((s) => s[0] === w.source) || [0, w.source])[1] + (w.preset ? ` · ${w.preset.provider}` : "")],
      f.url ? ["Address", el("code", { text: f.url })] : null,
      f.collection ? ["Collection", `${f.collection_title || ""} (${f.collection})`] : null,
      ["Indicators", `${fmtNum(pv.kept != null ? pv.kept : pv.count || 0)} in the sample read`],
      ["Refresh", everyText(f.every)], ["Confidence", `${f.confidence}${f.source_confidence ? ", or the source's own" : ""}`],
      ["Expiry", f.expire_days ? `${f.expire_days} days after last listed${f.keep ? "; kept until then" : ""}` : "while listed"],
      ["Types", (f.types || []).length ? f.types.map((t) => (TYPES[t] || [t])[0]).join(", ") : "every type it lists"],
      f.auth && f.auth.kind ? ["Authentication", f.auth.kind === "key" ? "a key in the URL, sealed" : f.auth.kind === "basic" ? `user ${f.auth.user}, password sealed` : `header ${f.auth.header}, value sealed`] : null,
      ["State", f.enabled ? "on: fetched now, then on its schedule" : "off"],
    ].filter(Boolean);
    put(card, el("h4", { class: "ti-wiz-q", text: "Add " + f.name + "?" }),
      el("dl", { class: "sv-dl ti-review" }, ...rows.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", null, v)])),
      w.preset ? el("p", { class: "muted ti-small" }, "Under ", el("a", { href: w.preset.terms_url, target: "_blank", rel: "noopener noreferrer", text: w.preset.provider + "'s terms" }), ", which you have read.") : null,
      msg, el("div", { class: "ti-wiz-nav" }, btn("Back", { kind: "ghost", icon: "back", onclick: () => { w.step = 3; renderWizard(); } }), el("span", { class: "spacer" }), add));
  }

  // ---- the indicator browser ----------------------------------------------------------------
  async function renderIndicators() {
    const box = body();
    if (!(st.data.active || {}).version) {
      put(box, el("div", { class: "sv-empty" }, el("div", { class: "sv-empty-icon" }, icon("list")), el("h3", { text: "No indicators yet" }),
        el("p", { class: "muted", text: "Add a feed and its indicators show here, searchable and filtered by type, feed, confidence and expiry." }),
        writer() ? el("div", { class: "sv-empty-actions" }, btn("Add a feed", { kind: "primary", icon: "plus", href: "#intel/feeds/new" })) : null));
      return;
    }
    if (!document.getElementById("ti-ind-table")) {
      const q = el("input", { type: "search", value: st.ind.q, placeholder: "Search values, threats and tags", "aria-label": "Search the indicators" });
      let t = null;
      q.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => { st.ind.q = q.value.trim(); st.ind.offset = 0; drawIndicators(); }, 250); });
      const sort = el("select", { "aria-label": "Sort" }, ...[["value", "Value"], ["confidence", "Confidence"], ["last_seen", "Last listed"], ["first_seen", "First listed"], ["expires", "Expiry"], ["matches", "Matches"], ["type", "Type"]].map(([v, x]) => el("option", { value: v, text: x })));
      sort.value = st.ind.sort;
      sort.addEventListener("change", () => { st.ind.sort = sort.value; st.ind.desc = ["confidence", "last_seen", "first_seen", "matches"].includes(sort.value); st.ind.offset = 0; drawIndicators(); });
      const matched = el("input", { type: "checkbox" }); matched.checked = st.ind.matched;
      matched.addEventListener("change", () => { st.ind.matched = matched.checked; st.ind.offset = 0; drawIndicators(); });
      put(box, el("div", { class: "ti-browser" },
        el("aside", { id: "ti-facets", class: "ti-facets", "aria-label": "Filters" }),
        el("div", { class: "ti-results" },
          el("div", { class: "sv-toolbar" }, el("div", { class: "sv-searchbox" }, icon("search"), q), el("label", { class: "ti-inline" }, "Sort", sort),
            el("label", { class: "sv-switch" }, matched, el("span", { class: "track" }), el("span", { class: "text", text: "Matched in 30 days" })), el("span", { id: "ti-ind-count", class: "sv-shown muted" })),
          el("div", { id: "ti-ind-chips", class: "ti-active-chips" }),
          el("div", { id: "ti-ind-table" }), el("div", { id: "ti-ind-pager", class: "ti-pager" }))));
    }
    drawIndicators();
  }
  async function drawIndicators() {
    const i = st.ind;
    const qs = new URLSearchParams({ q: i.q, type: [...i.type].join(","), feed: [...i.feed].join(","), confidence: [...i.confidence].join(","), expiry: [...i.expiry].join(","), sort: i.sort, desc: i.desc ? "1" : "", matched: i.matched ? "1" : "", offset: String(i.offset), limit: String(i.limit) });
    const table = document.getElementById("ti-ind-table");
    if (!table) return;
    table.classList.add("loading");
    const r = await api("/api/intel/indicators?" + qs.toString());
    table.classList.remove("loading");
    if (!r.ok) { put(table, banner("bad", "The indicators did not load", r.body.error)); return; }
    const page = r.body;
    document.getElementById("ti-ind-count").textContent = `${fmtNum(page.total)} ${page.total === 1 ? "indicator" : "indicators"}`;
    drawFacets(page.facets || {});
    const chips = [];
    const chip = (label, clear) => el("button", { type: "button", class: "ti-fchip", onclick: () => { clear(); i.offset = 0; drawIndicators(); } }, label, icon("x", "sm"));
    for (const t of i.type) chips.push(chip((TYPES[t] || [t])[0], () => i.type.delete(t)));
    for (const f of i.feed) chips.push(chip(feedName(f), () => i.feed.delete(f)));
    for (const c of i.confidence) chips.push(chip("Confidence " + (CONF.find((x) => x[0] === c) || [0, c])[1].toLowerCase(), () => i.confidence.delete(c)));
    for (const e of i.expiry) chips.push(chip("Expires: " + (EXPIRY.find((x) => x[0] === e) || [0, e])[1].toLowerCase(), () => i.expiry.delete(e)));
    if (chips.length) chips.push(el("button", { type: "button", class: "sv-btn ghost sm", text: "Clear all", onclick: () => { i.type.clear(); i.feed.clear(); i.confidence.clear(); i.expiry.clear(); i.offset = 0; drawIndicators(); } }));
    document.getElementById("ti-ind-chips").replaceChildren(...chips);
    const sortHead = (key, text, cls) => {
      const on = i.sort === key;
      const b = el("button", { type: "button", class: "sv-sort" + (on ? " on" : "") + (on && i.desc ? " desc" : ""), onclick: () => { i.desc = on ? !i.desc : ["confidence", "last_seen", "matches"].includes(key); i.sort = key; i.offset = 0; drawIndicators(); } }, text, svgArrow());
      return el("th", { class: cls || null, "aria-sort": on ? (i.desc ? "descending" : "ascending") : null }, b);
    };
    if (!page.rows.length) { put(table, el("div", { class: "sv-empty compact" }, el("h3", { text: "Nothing matches" }), el("p", { class: "muted", text: "Loosen the search or the filters." }))); document.getElementById("ti-ind-pager").replaceChildren(); return; }
    put(table, el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table ti-indtable" },
      el("thead", null, el("tr", null, sortHead("value", "Indicator"), el("th", { class: "opt", text: "Feeds" }), sortHead("confidence", "Confidence", "c-conf"), sortHead("last_seen", "Last listed", "opt c-when"), sortHead("expires", "Expires", "opt c-when"), sortHead("matches", "Matches", "num c-num"))),
      el("tbody", null, ...page.rows.map((x) => el("tr", { class: "sv-row", tabindex: "0", onclick: () => { location.hash = "intel/indicator/" + enc(x.value); }, onkeydown: (e) => { if (e.key === "Enter") location.hash = "intel/indicator/" + enc(x.value); } },
        el("td", null, el("div", { class: "ti-ind" }, typeChip(x.type), el("span", { class: "mono val", text: x.value, title: x.value }), copyButton(x.value)), x.threat ? el("div", { class: "sv-sub", text: x.threat }) : null),
        el("td", { class: "opt" }, el("div", { class: "sv-tags" }, ...(x.feeds || []).map((f) => el("span", { class: "sv-tag", text: feedName(f) })))),
        el("td", { class: "c-conf" }, confMeter(x.confidence)),
        el("td", { class: "opt c-when" }, when(x.last_seen)),
        el("td", { class: "opt c-when" }, isSet(x.expires) ? el("span", { title: exact(x.expires), text: until(x.expires) }) : el("span", { class: "muted", text: "never" })),
        el("td", { class: "num c-num" }, x.matches ? el("b", { class: "hot", text: fmtNum(x.matches) }) : el("span", { class: "muted", text: "0" }))))))));
    const pager = document.getElementById("ti-ind-pager");
    put(pager, btn("Previous", { size: "sm", disabled: i.offset === 0, onclick: () => { i.offset = Math.max(0, i.offset - i.limit); drawIndicators(); } }),
      el("span", { class: "muted", text: `${fmtNum(i.offset + 1)} to ${fmtNum(Math.min(i.offset + i.limit, page.total))} of ${fmtNum(page.total)}` }),
      btn("Next", { size: "sm", disabled: i.offset + i.limit >= page.total, onclick: () => { i.offset += i.limit; drawIndicators(); } }));
  }
  function svgArrow() { return icon("chevron", "sm"); }
  function drawFacets(f) {
    const box = document.getElementById("ti-facets");
    if (!box) return;
    const i = st.ind;
    const group = (title, key, entries, labelOf, iconOf) => el("section", { class: "ti-facet" }, el("h5", { text: title }),
      ...entries.map(([v, n]) => {
        const c = el("input", { type: "checkbox" }); c.checked = i[key].has(v);
        c.addEventListener("change", () => { c.checked ? i[key].add(v) : i[key].delete(v); i.offset = 0; drawIndicators(); });
        return el("label", { class: "ti-fopt" + (n ? "" : " zero") }, c, iconOf ? iconOf(v) : null, el("span", { class: "t", text: labelOf(v) }), el("b", { text: short(n || 0) }));
      }));
    put(box, 
      group("Type", "type", TYPE_ORDER.filter((t) => (f.type || {})[t] || i.type.has(t)).map((t) => [t, (f.type || {})[t] || 0]), (t) => TYPES[t][0], (t) => el("i", { class: "sw ty-" + t })),
      group("Feed", "feed", Object.entries(f.feed || {}).sort((x, y) => y[1] - x[1]), feedName),
      group("Confidence", "confidence", CONF.map(([v]) => [v, (f.confidence || {})[v] || 0]), (v) => CONF.find((x) => x[0] === v)[1], (v) => el("i", { class: "sw " + confClass(Number(v) || 1) })),
      group("Expires", "expiry", EXPIRY.map(([v]) => [v, (f.expiry || {})[v] || 0]), (v) => EXPIRY.find((x) => x[0] === v)[1]));
  }

  // ---- an indicator's panel --------------------------------------------------------------------
  async function drawIndicatorPanel(panel) {
    const value = st.panel.id;
    const r = await api("/api/intel/indicator?value=" + enc(value));
    if (!r.ok) { put(panel, panelHead("Indicator", value), banner("bad", "It did not load", r.body.error)); return; }
    const v = r.body.verdict, seen = r.body.seen;
    const m = v.match;
    const verdict = !v.valid ? ["v-invalid", "Not an indicator", "info"] : m ? ["v-match", "Matches", "alert"] : v.allowed ? ["v-allowed", "Allowlisted", "shield"] : (v.inactive || []).length ? ["v-inactive", "Listed, not matching", "clock"] : ["v-clean", "No match", "shieldCheck"];
    const searchQ = `index=* | ioc only=true | search ioc_value="${(m ? m.value : v.value || value).replace(/"/g, '\\"')}"`;
    const searchHref = "#" + new URLSearchParams({ q: searchQ, earliest: "-7d", latest: "now" }).toString();
    const parts = [panelHead(m ? (TYPES[m.type] || [m.type])[0] : v.type ? (TYPES[v.type] || [v.type])[0] : "Value", value, copyButton(value)),
      el("div", { class: "ti-verdict-big " + verdict[0] }, icon(verdict[2]), el("div", null, el("strong", { text: verdict[1] }),
        el("span", { class: "muted", text: m ? `${v.how}${m.threat ? " · " + m.threat : ""}` : v.allowed ? `by ${v.allowed.value}${v.allowed.note ? " (" + v.allowed.note + ")" : ""}` : (v.inactive || []).length ? `${v.inactive.map(feedName).join(", ")} list it; the feed is off or it expired` : v.valid ? "No feed lists it." : "Not an address, network, domain, URL, hash or email address." }))),
      el("div", { class: "ti-panel-actions" },
        L.can("search") ? btn("Search the last 7 days", { kind: "primary", icon: "search", href: searchHref }) : null,
        writer() && v.valid && !v.allowed ? btn("Allowlist", { icon: "shieldCheck", onclick: () => allowOne(m ? m.value : v.value) }) : null)];
    if (m) {
      parts.push(el("div", { class: "ti-stats" }, stat("Confidence", null, null, confMeter(m.confidence)), stat("Feeds", String((m.feeds || []).length), (m.feeds || []).map(feedName).join(", ")),
        stat("Listed since", dateText(m.first_seen) || "—", isSet(m.last_seen) ? "last " + ago(m.last_seen) : ""), stat("Expires", isSet(m.expires) ? until(m.expires) : "never", isSet(m.expires) ? dateText(m.expires) : "")));
      if ((m.tags || []).length || m.ref) parts.push(el("div", { class: "ti-tagrow" }, ...(m.tags || []).map((t) => el("span", { class: "sv-tag", text: t })), m.ref ? el("a", { href: m.ref, target: "_blank", rel: "noopener noreferrer", class: "ti-ref" }, "Reference ", icon("external", "sm")) : null));
      parts.push(el("section", { class: "ti-psec" }, el("h4", null, icon("server", "sm"), "What each feed says"),
        el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table" }, el("thead", null, el("tr", null, el("th", { text: "Feed" }), el("th", { text: "Confidence" }), el("th", { class: "opt", text: "Threat" }), el("th", { class: "opt", text: "Listed" }))),
          el("tbody", null, ...(v.listings || []).map((l) => el("tr", null, el("td", null, el("a", { href: "#intel/feeds/" + enc(l.feed), text: l.name || l.feed })), el("td", null, confMeter(l.confidence)), el("td", { class: "opt", text: [l.threat, ...(l.tags || [])].filter(Boolean).join(" · ") }), el("td", { class: "opt", text: dateText(l.first_seen) + (isSet(l.last_seen) ? " to " + dateText(l.last_seen) : "") }))))))));
    }
    if (seen) {
      const days = new Array(30).fill(0);
      for (const d of seen.days || []) { const k = Math.floor((Date.now() - new Date(d.t).getTime()) / 86400000); if (k >= 0 && k < 30) days[29 - k] += d.n; }
      parts.push(el("section", { class: "ti-psec" }, el("h4", null, icon("pulse", "sm"), "Where it matched · 30 days"),
        seen.total ? el("div", null,
          el("div", { class: "ti-seenhead" }, el("span", { class: "ti-pv-big" }, el("b", { text: fmtNum(seen.total) }), seen.total === 1 ? " match" : " matches"), spark(days, "Matches per day, 30 days")),
          el("div", { class: "ti-tagrow" }, ...Object.entries(seen.by_index || {}).map(([k, n]) => el("span", { class: "sv-tag" }, "index=" + k, el("b", { text: " " + fmtNum(n) }))), ...Object.entries(seen.by_field || {}).map(([k, n]) => el("span", { class: "sv-tag" }, "in " + k, el("b", { text: " " + fmtNum(n) })))),
          el("h5", { text: "Entities" }),
          hbars(seen.entities.map((e) => ({ label: e.entity || "(no entity)", n: e.matches, cls: "ent", href: e.item && L.can("inbox.read") ? "#inbox/" + e.item : null, title: `last ${ago(e.last)}` }))),
          el("h5", { text: "Latest" }),
          el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table ti-latest" }, el("thead", null, el("tr", null, el("th", { text: "When" }), el("th", { text: "Entity" }), el("th", { class: "opt", text: "Where" }), el("th", { class: "num", text: "Events" }), el("th", { "aria-label": "Inbox item" }))),
            el("tbody", null, ...seen.latest.map((s) => el("tr", null, el("td", null, when(s.last)), el("td", { class: "mono", text: s.entity || "" }), el("td", { class: "opt muted", text: `${s.index} · ${s.sourcetype} · ${s.field}` }), el("td", { class: "num", text: fmtNum(s.count) }),
              el("td", null, s.item && L.can("inbox.read") ? el("a", { href: "#inbox/" + s.item, text: "#" + s.item }) : null)))))))
          : el("p", { class: "muted", text: "No match in the indexes you may read in the last 30 days. The detection records its matches; a search with ioc finds older ones." })));
    }
    put(panel, ...parts);
    const h = panel.querySelector("h3"); if (h) h.focus();
  }
  async function allowOne(value) {
    const cur = await api("/api/intel/allowlist");
    if (!cur.ok) { flash("bad", "The allowlist did not load", cur.body.error); return; }
    const entries = (cur.body.entries || []).concat([{ value, note: "added from the indicator's page" }]);
    const pv = await api("/api/intel/allowlist/preview", { method: "POST", body: { entries: [{ value }] } });
    const n = pv.ok ? pv.body.suppressed[0] : null;
    if (!window.confirm(`Allowlist ${value}? ${n != null ? `${plural(n, "indicator")} stop matching.` : ""} Matches already made stay.`)) return;
    const r = await api("/api/intel/allowlist", { method: "PUT", body: { entries } });
    if (!r.ok) { flash("bad", "The allowlist was not saved", r.body.error); return; }
    flash("ok", `${value} is allowlisted`, "The indicators are being built again without it.");
    await load(); renderPanel();
  }

  // ---- the allowlist -------------------------------------------------------------------------
  async function renderAllowlist() {
    const box = body();
    const r = await api("/api/intel/allowlist");
    if (st.view !== "allowlist") return;
    if (!r.ok) { put(box, banner("bad", "The allowlist did not load", r.body.error)); return; }
    const entries = r.body.entries || [], sup = r.body.suppressed || [];
    const w = writer();
    const draft = el("textarea", { rows: "4", spellcheck: "false", placeholder: "10.20.0.0/16\nbackup.corp.example\nhttps://updates.vendor.example/agent.msi", "aria-label": "Values to allowlist" });
    const note = el("input", { type: "text", maxlength: "200", placeholder: "Why: our scanner, a partner's range, a known-good update host" });
    const exp = el("select", { "aria-label": "Expires" }, ...[["", "Never"], ["1", "In a day"], ["7", "In a week"], ["30", "In 30 days"], ["90", "In 90 days"]].map(([v, t]) => el("option", { value: v, text: t })));
    const out = el("div");
    const pending = () => draft.value.split(/[\s,;]+/).filter(Boolean).map((v) => {
      const e = { value: v, note: note.value.trim() };
      if (exp.value) e.expires = new Date(Date.now() + Number(exp.value) * 86400000).toISOString();
      return e;
    });
    const save = async (list, what) => {
      const res = await api("/api/intel/allowlist", { method: "PUT", body: { entries: list } });
      if (!res.ok) { put(out, banner("bad", "The allowlist was not saved", res.body.error)); return; }
      flash("ok", what, "The indicators are being built again; the change reaches searches in a moment.");
      await load(); renderAllowlist();
    };
    const preview = async () => {
      const add = pending();
      if (!add.length) { put(out, banner("warn", "Type values to allowlist first")); return; }
      const res = await api("/api/intel/allowlist/preview", { method: "POST", body: { entries: add } });
      if (!res.ok) { put(out, banner("bad", "These do not read", res.body.error)); return; }
      const total = res.body.suppressed.reduce((x, y) => x + y, 0);
      put(out, el("div", { class: "ti-confirm" },
        el("strong", { text: `${plural(res.body.entries.length, "value")} to allowlist; ${plural(total, "indicator")} of the feeds stop matching` }),
        el("ul", { class: "ti-impact" }, ...res.body.entries.map((e, k) => el("li", null, typeChip(e.type), el("code", { text: e.value }), el("span", { class: "muted", text: ` · ${plural(res.body.suppressed[k], "indicator")}` })))),
        el("div", { class: "ti-actions" }, btn("Save to the allowlist", { kind: "primary", icon: "check", onclick: () => save(entries.concat(res.body.entries), `${plural(res.body.entries.length, "value")} allowlisted`) }), btn("Cancel", { kind: "ghost", onclick: () => put(out, ) }))));
    };
    const addCard = w ? el("section", { class: "sv-card ti-card" }, el("div", { class: "ti-card-head" }, el("h3", null, icon("plus"), "Add to the allowlist")),
      el("p", { class: "muted", text: "An allowlisted value never matches, whatever a feed says: an address or network covers the addresses in it, a domain its subdomains, URLs and email addresses on it." }),
      el("div", { class: "ti-form" }, field("Values", draft, "One per line; defanged values (hxxp, [.]) are read too.", "span"), field("Note", note, null), field("Expires", exp)),
      el("div", { class: "ti-actions" }, btn("Preview", { kind: "primary", icon: "search", onclick: preview })), out) : null;
    const rows = entries.map((e, k) => ({ e, n: sup[k] || 0 }));
    const table = entries.length ? el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table ti-allow" },
      el("thead", null, el("tr", null, el("th", { text: "Value" }), el("th", { class: "opt", text: "Note" }), el("th", { class: "num", text: "Suppressing" }), el("th", { class: "opt", text: "Added" }), el("th", { class: "opt", text: "Expires" }), el("th", { "aria-label": "Remove" }))),
      el("tbody", null, ...rows.map(({ e, n }) => el("tr", { class: isSet(e.expires) && new Date(e.expires) < new Date() ? "expired" : "" },
        el("td", null, el("div", { class: "ti-ind" }, typeChip(e.type), el("code", { text: e.value }))),
        el("td", { class: "opt", text: e.note || "" }),
        el("td", { class: "num" }, n ? el("b", { text: fmtNum(n) }) : el("span", { class: "muted", text: "0" })),
        el("td", { class: "opt" }, when(e.at), e.by ? el("div", { class: "sv-sub", text: e.by }) : null),
        el("td", { class: "opt" }, isSet(e.expires) ? el("span", { title: exact(e.expires), text: until(e.expires) }) : el("span", { class: "muted", text: "never" })),
        el("td", null, w ? el("button", { type: "button", class: "ti-x", title: "Remove " + e.value, "aria-label": "Remove " + e.value, onclick: () => { if (window.confirm(`Take ${e.value} off the allowlist? ${plural(n, "indicator")} match again.`)) save(entries.filter((x) => x !== e), `${e.value} is off the allowlist`); } }, icon("x", "sm")) : null)))))) :
      el("div", { class: "sv-empty compact" }, el("div", { class: "sv-empty-icon" }, icon("shieldCheck")), el("h3", { text: "The allowlist is empty" }), el("p", { class: "muted", text: "Add your own ranges, scanners and known-good hosts so a feed listing them never raises an alert." }));
    put(box, el("div", { class: "ti-cols" }, el("div", { class: "main" }, el("div", { class: "ti-card-head plain" }, el("h3", null, icon("shieldCheck"), `${plural(entries.length, "value")} allowlisted`), el("span", { class: "muted", text: ` · up to ${fmtNum(r.body.max)}` })), table), addCard ? el("div", { class: "side" }, addCard) : null));
  }

  // ---- the matching settings and the detection --------------------------------------------------
  async function renderSettings() {
    const box = body();
    const r = await api("/api/intel/settings");
    if (st.view !== "settings") return;
    if (!r.ok) { put(box, banner("bad", "The settings did not load", r.body.error)); return; }
    const set = r.body.settings, w = writer();
    let fields = (r.body.fields || []).slice();
    const chipBox = el("div", { class: "ti-fieldchips" });
    const drawChips = () => put(chipBox, ...fields.map((f) => el("span", { class: "ti-fieldchip" }, el("code", { text: f }), w ? el("button", { type: "button", "aria-label": "Remove " + f, title: "Remove", onclick: () => { fields = fields.filter((x) => x !== f); drawChips(); } }, icon("x", "sm")) : null)));
    drawChips();
    const addField = el("input", { type: "text", placeholder: "Add a field: src_host, email_from…", "aria-label": "Add a match field" });
    addField.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); const v = addField.value.trim(); if (v && !fields.includes(v)) { fields.push(v); drawChips(); } addField.value = ""; } });
    const auto = el("input", { type: "checkbox", disabled: w ? null : "disabled" }); auto.checked = r.body.auto;
    const conf = el("input", { type: "range", min: "0", max: "100", value: String(set.min_confidence), "aria-label": "Least confidence the detection alerts on", disabled: w ? null : "disabled" });
    const confOut = el("output", { text: conf.value });
    conf.addEventListener("input", () => { confOut.textContent = conf.value; });
    const typeBoxes = TYPE_ORDER.map((t) => { const c = el("input", { type: "checkbox", disabled: w ? null : "disabled" }); c.checked = !(set.types || []).length || set.types.includes(t); return [t, c]; });
    const msg = el("div", { class: "ti-msg", role: "status" });
    const save = btn("Save the settings", { kind: "primary", icon: "check", disabled: !w });
    save.addEventListener("click", async () => {
      const types = typeBoxes.filter(([, c]) => c.checked).map(([t]) => t);
      const res = await api("/api/intel/settings", { method: "PUT", body: { fields, auto: auto.checked, min_confidence: Number(conf.value), types: types.length === TYPE_ORDER.length ? [] : types } });
      if (!res.ok) { msg.textContent = res.body.error; msg.className = "ti-msg bad"; return; }
      msg.textContent = "Saved; the detection's search follows."; msg.className = "ti-msg ok";
      await load(); drawDetection();
    });
    const detBox = el("div");
    const drawDetection = () => {
      const d = st.data.detection;
      if (!d) { put(detBox, banner("warn", "The detection needs saved searches", "This engine has no saved-search store.")); return; }
      const canDet = L.can("searches.admin") || (L.can("alerts.write") && L.can("searches.schedule"));
      const problems = d.problems || [];
      const sw = el("input", { type: "checkbox", role: "switch", disabled: canDet && !problems.length ? null : "disabled" }); sw.checked = d.enabled;
      sw.addEventListener("change", async () => {
        const res = await api("/api/detections/" + enc(d.id), { method: "PUT", body: { enabled: sw.checked } });
        if (!res.ok) { sw.checked = !sw.checked; flash("bad", "The detection did not change", res.body.error); return; }
        await load(); drawDetection();
      });
      const e = d.effective || {};
      put(detBox, 
        el("div", { class: "ti-det-top" }, el("span", { class: "ti-det-mark" + (d.enabled ? " on" : "") }, icon("shield")),
          el("div", { class: "t" }, el("strong", { text: d.title }), el("span", { class: "muted", text: d.enabled ? `On · every ${e.every} minutes · ${e.severity} severity · held ${Math.round((e.throttle_s || 0) / 60)} min per ${(e.throttle_fields || []).join(", ") || "rule"}` : problems.length ? problems.join("; ") : "Off: matches are found only when someone searches" })),
          el("label", { class: "sv-switch" }, sw, el("span", { class: "track" }), el("span", { class: "sr", text: "On" }))),
        el("div", { class: "ti-stats" },
          stat("Last run", null, d.last_error ? d.last_error : d.last_run ? plural(d.last_count || 0, "match", "matches") : "", d.last_run ? when(d.last_run) : el("span", { class: "muted", text: "not yet" })),
          stat("Fired", d.runs_kept ? `${d.fired} of ${d.runs_kept}` : "—", d.runs_kept ? "of the runs kept" : ""),
          stat("Next", null, null, d.next_run && d.enabled ? when(d.next_run, true) : el("span", { class: "muted", text: "—" }))),
        d.query ? el("pre", { class: "sv-code", text: d.query }) : null,
        el("div", { class: "ti-actions" },
          btn("Schedule, severity, routing", { icon: "sliders", href: "#detections/" + enc(d.id) }),
          L.can("inbox.read") ? btn("Its inbox items", { kind: "ghost", icon: "inbox", href: "#inbox?status=all&snoozed=show&rule=" + enc(d.search_id || "intel-match") }) : null,
          d.query ? btn("Run the search", { kind: "ghost", icon: "play", href: "#" + new URLSearchParams({ q: d.query, earliest: "-24h", latest: "now" }).toString() }) : null));
    };
    drawDetection();
    const examples = [
      ["Every firewall event that met an indicator, by indicator", "index=fw | ioc only=true | stats count by ioc_value, ioc_threat, src, dest"],
      ["DNS lookups of listed domains, with the feeds", "index=dns | ioc query | where isnotnull(ioc_value) | table _time, src, query, ioc_value, ioc_feeds"],
      ["Strong matches only, addresses alone", "index=* | ioc only=true type=ip min_confidence=80 src_ip dest_ip"],
      ["A feed's matches, from one field", "index=web | ioc only=true feed=feodo-c2 clientip"],
    ];
    put(box, el("div", { class: "ti-cols" },
      el("div", { class: "main" },
        el("section", { class: "sv-card ti-card" }, el("div", { class: "ti-card-head" }, el("h3", null, icon("sliders"), "Matching")),
          el("div", { class: "ti-set" }, el("div", { class: "lbl" }, el("strong", { text: "Fields matched" }), el("span", { class: "muted", text: "Tried in order; the first that matches wins. Used by ioc without fields, by every events search and by the detection." })),
            chipBox, w ? el("div", { class: "ti-addfield" }, addField, btn("Add", { size: "sm", onclick: () => { const v = addField.value.trim(); if (v && !fields.includes(v)) { fields.push(v); drawChips(); } addField.value = ""; } }), btn("Back to the CIM fields", { size: "sm", kind: "ghost", onclick: () => { fields = (r.body.default_fields || []).slice(); drawChips(); } })) : null),
          el("label", { class: "sv-switch big ti-set" }, auto, el("span", { class: "track" }), el("span", { class: "text" }, el("span", { text: "Enrich every events search" }), el("span", { class: "muted", text: "Events that match carry the ioc_ fields in the field list, with no command. It reads only the events a search keeps, after its order and cap." }))),
          el("div", { class: "ti-set" }, el("div", { class: "lbl" }, el("strong", { text: "The detection alerts from confidence" }), el("span", { class: "muted", text: "Matches below it are left to searches." })), el("div", { class: "ti-range" }, conf, confOut)),
          el("fieldset", { class: "ti-typeset ti-setbox" }, el("legend", { text: "The detection alerts on these types" }), ...typeBoxes.map(([t, c]) => el("label", null, c, typeChip(t)))),
          el("div", { class: "ti-actions" }, save, msg)),
        el("section", { class: "sv-card ti-card" }, el("div", { class: "ti-card-head" }, el("h3", null, icon("search"), "In a search")),
          el("p", { class: "muted" }, el("code", { text: "ioc [field=...] [type=...] [min_confidence=N] [feed=...] [prefix=...] [only=true] [<field> ...]" }), " adds ioc_value, ioc_type, ioc_field, ioc_feeds, ioc_confidence, ioc_threat, ioc_tags, ioc_first_seen, ioc_last_seen, ioc_expires and ioc_ref."),
          el("ul", { class: "ti-examples" }, ...examples.map(([t, q]) => el("li", null, el("span", { class: "muted", text: t }), el("div", { class: "row" }, el("code", { text: q }), copyButton(q, "Copy the search"), btn("Run", { size: "sm", kind: "ghost", icon: "play", href: "#" + new URLSearchParams({ q, earliest: "-24h", latest: "now" }).toString() }))))))),
      el("div", { class: "side" }, el("section", { class: "sv-card ti-card" }, el("div", { class: "ti-card-head" }, el("h3", null, icon("shield"), "The built-in detection")), detBox))));
  }

  window.LoglineIntel = { route, teardown };
})();
