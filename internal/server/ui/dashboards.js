/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Logline dashboards: a grid of panels over base searches. Loaded after
   app.js, which hands over its helpers as window.Logline and routes
   #dashboards here. Charts are Apache ECharts, the grid is GridStack
   (both under /static/vendor). */
(function () {
  "use strict";
  const L = window.Logline;
  const { $, el, api, fmtNum, fmtTime, fmtCell, isTimeString, cmp, quoteValue, findFirstPipe } = L;

  const PRESETS = [["-15m", "Last 15 minutes"], ["-60m", "Last 60 minutes"], ["-4h", "Last 4 hours"], ["-24h", "Last 24 hours"],
    ["-7d", "Last 7 days"], ["-30d", "Last 30 days"], ["0", "All time"]];
  const REFRESH = [[0, "No auto-refresh"], [30, "Every 30 seconds"], [60, "Every minute"], [300, "Every 5 minutes"], [900, "Every 15 minutes"]];
  const MAX_TAGS = 10; // the server's dashboard.MaxTags
  const TYPES = [["line", "Line chart"], ["area", "Area chart"], ["bar", "Bar chart"], ["pie", "Pie chart"], ["table", "Table"], ["gauge", "Gauge"], ["single", "Single value"],
    ["scatter", "Scatter"], ["heatmap", "Heatmap"], ["map", "Map"], ["events", "Event list"]];
  const TYPE_NAME = Object.fromEntries(TYPES);
  const CELL = 64, MARGIN = 8;

  // ---- state -------------------------------------------------------------------
  // current is the dashboard on screen: the saved copy, the working copy
  // while editing, the grid, and per panel the node, the chart and the
  // last result (kept so a theme switch or a resize redraws without a
  // search).
  let current = null;
  let refreshTimer = null;
  let caps = null; // per-user search cap, read once
  let maxEvents = 0; // the event cap, what a shared base asks for

  const root = () => $("page-dashboards");
  const me = () => L.me();
  const canCreate = () => L.can("dashboards.write");
  // Without dashboards.share an account's dashboards are private: the
  // server refuses a shared one, so the UI makes and copies them private.
  const canShare = () => L.can("dashboards.share");
  const clone = (x) => JSON.parse(JSON.stringify(x));

  // ---- the dashboard's time zone ------------------------------------------------
  // A dashboard with tz runs its searches in that zone (the server snaps
  // and buckets by it) and shows times on its wall clock: charts draw
  // with ECharts' useUTC over dates whose UTC fields are that wall clock.
  const tzOf = () => (current && current.dash.tz) || "";
  const tzFormats = new Map();
  function tzParts(d, tz) {
    if (!tzFormats.has(tz)) tzFormats.set(tz, new Intl.DateTimeFormat("en-CA", { timeZone: tz, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }));
    const o = {};
    for (const x of tzFormats.get(tz).formatToParts(d)) o[x.type] = x.value;
    return o;
  }
  // fmtT is fmtTime on the dashboard's clock.
  function fmtT(iso) {
    const tz = tzOf();
    if (!tz) return fmtTime(iso);
    const d = new Date(iso);
    if (isNaN(d)) return iso;
    const o = tzParts(d, tz);
    return `${o.year}-${o.month}-${o.day} ${o.hour}:${o.minute}:${o.second}.${String(d.getUTCMilliseconds()).padStart(3, "0")}`;
  }
  // wall is an instant as a Date whose UTC fields are the dashboard's
  // wall clock (the instant itself without a zone); fmtWall formats one.
  function wall(iso) {
    const tz = tzOf(), d = new Date(iso);
    if (!tz || isNaN(d)) return d;
    const o = tzParts(d, tz);
    return new Date(Date.UTC(+o.year, +o.month - 1, +o.day, +o.hour, +o.minute, +o.second, d.getUTCMilliseconds()));
  }
  const fmtWall = (v) => tzOf() ? new Date(v).toISOString().replace("T", " ").slice(0, 23) : fmtTime(v);
  let zones = null;
  function zoneList() {
    if (!zones) { try { zones = Intl.supportedValuesOf("timeZone"); } catch (e) { zones = ["UTC", "Europe/London", "Europe/Berlin", "America/New_York", "America/Chicago", "America/Los_Angeles", "Asia/Tokyo", "Asia/Kolkata", "Australia/Sydney"]; } }
    return zones;
  }
  // dashList is the dashboards the viewer can see, for a drilldown
  // target; loaded once per page.
  let dashList = null;
  async function dashboardsList() {
    if (!dashList) { const r = await api("/api/dashboards"); dashList = r.ok ? r.body.dashboards || [] : []; }
    return dashList;
  }

  // ---- routing ---------------------------------------------------------------
  // #dashboards            the account's home dashboard, else the list
  // #dashboards?all=1      the list
  // #dashboards/new        a new dashboard in the editor
  // #dashboards/<id>       view; ?earliest=&latest= override the range
  // #dashboards/<id>/edit  the editor
  function parseHash(hash) {
    const h = hash.replace(/^#/, "");
    const [pathPart, query] = h.split("?");
    const parts = pathPart.split("/").filter(Boolean);
    const q = new URLSearchParams(query || "");
    const values = {};
    for (const [k, v] of q) if (k.startsWith("in.")) values[k.slice(3)] = v;
    return { id: parts[1] || "", all: q.get("all") === "1", edit: parts[2] === "edit", earliest: q.get("earliest") || "", latest: q.get("latest") || "", values, kiosk: q.get("kiosk") === "1" };
  }
  async function route(hash) {
    const r = parseHash(hash);
    clearTimeout(refreshTimer);
    if (!r.id) {
      teardown();
      // Dashboards in the top bar opens the account's home, when it has
      // one it can still see; the list is ?all=1.
      if (!r.all) {
        const h = await api("/api/dashboard-home", { noAuthRedirect: true });
        if (h.ok && h.body.id && location.hash.replace(/^#/, "").split("?")[0] === "dashboards") {
          history.replaceState(null, "", "#dashboards/" + encodeURIComponent(h.body.id));
          return route(location.hash);
        }
      }
      return renderList();
    }
    if (r.id === "new") {
      if (!canCreate()) { location.hash = "#dashboards?all=1"; return; }
      teardown();
      const d = { id: "", title: "New dashboard", description: "", private: !canShare(), earliest: "-24h", latest: "now", refresh_s: 0, inputs: [], searches: [], panels: [] };
      current = { dash: d, saved: null, canEdit: true, editing: true, isNew: true, panels: new Map(), baseRuns: new Map(), kept: new Map(), view: {}, values: {} };
      return renderDashboard();
    }
    if (current && current.dash.id === r.id && !current.isNew) {
      // Same dashboard: switch between view and edit without reloading.
      if (current.editing !== r.edit) { current.editing = r.edit && current.canEdit; if (r.edit && !current.canEdit) { location.hash = "#dashboards/" + r.id; return; } }
      current.view = { earliest: r.earliest, latest: r.latest, kiosk: r.kiosk };
      if (Object.keys(r.values).length) current.values = r.values;
      return renderDashboard();
    }
    teardown();
    const res = await api("/api/dashboards/" + encodeURIComponent(r.id));
    if (!res.ok) { root().replaceChildren(el("div", { class: "empty", text: res.body.error || "dashboard not found" }), backLink()); return; }
    const d = res.body.dashboard;
    // A drilldown from another dashboard carries its inputs along; the
    // ones this dashboard does not have are dropped.
    for (const k of Object.keys(r.values)) if (!(d.inputs || []).some((x) => x.id === k)) delete r.values[k];
    current = { dash: clone(d), saved: d, canEdit: res.body.can_edit, ownerProblem: res.body.owner_problem || null, editing: r.edit && res.body.can_edit, isNew: false, panels: new Map(), baseRuns: new Map(), kept: new Map(), view: { earliest: r.earliest, latest: r.latest, kiosk: r.kiosk }, values: r.values };
    renderDashboard();
  }
  const backLink = () => el("p", null, el("a", { href: "#dashboards?all=1", text: "All dashboards" }));

  // loadCaps reads the account's concurrent-search cap and the event cap
  // once: the pool sizes of the dashboard's searches and the list's
  // sparklines.
  let capsLoading = null;
  function loadCaps() {
    if (caps) return Promise.resolve();
    if (!capsLoading) capsLoading = api("/api/searches", { noAuthRedirect: true }).then((r) => {
      caps = r.ok && r.body.per_user ? Math.max(1, r.body.per_user) : 2;
      maxEvents = (r.ok && r.body.max_events) || 0;
    });
    return capsLoading;
  }

  function teardown() {
    clearTimeout(refreshTimer);
    if (current) {
      for (const p of current.panels.values()) if (p.chart) p.chart.dispose();
      if (current.grid) current.grid.destroy(false);
      dropKept();
    }
    current = null;
    window.onbeforeunload = null;
    document.body.classList.remove("kiosk");
  }

  // ---- list ---------------------------------------------------------------------
  // Two sections: the dashboards Logline ships for watching itself
  // (read-only, updated with the engine, Clone to edit), and the tenant's
  // own, with owner, last change, tags and favorites. One search box,
  // a scope (all, mine, favorites) and a tag filter apply to both. Each
  // card has a picture of its layout, which costs no search.
  const listState = { q: "", scope: "all", tag: "", folder: "" };
  // Sparklines on the cards run a search each, so they are the viewer's
  // choice, remembered in this browser.
  const SPARK_KEY = "logline.dashboards.sparklines";
  const sparksOn = () => { try { return localStorage.getItem(SPARK_KEY) === "1"; } catch (e) { return false; } };
  const setSparks = (on) => { try { localStorage.setItem(SPARK_KEY, on ? "1" : "0"); } catch (e) { /* the switch still works for this visit */ } };
  const SVG = "http://www.w3.org/2000/svg";
  function thumbnail(panels) {
    const rows = Math.max(4, ...panels.map((p) => p.y + p.h));
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", `0 0 12 ${rows}`);
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("aria-hidden", "true");
    for (const p of panels) {
      const r = document.createElementNS(SVG, "rect");
      for (const [k, v] of Object.entries({ x: p.x + 0.12, y: p.y + 0.12, width: Math.max(0.2, p.w - 0.24), height: Math.max(0.2, p.h - 0.24), rx: 0.25 })) r.setAttribute(k, v);
      r.setAttribute("class", "th-" + (p.type === "table" || p.type === "events" ? "table" : p.type === "single" || p.type === "gauge" ? "single" : "chart"));
      svg.append(r);
    }
    return svg;
  }
  const mark = () => el("span", { class: "logline-mark", text: "Logline" });
  const since = (iso) => {
    const s = Math.max(0, (Date.now() - Date.parse(iso)) / 1000);
    if (s < 3600) return `${Math.max(1, Math.round(s / 60))} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    if (s < 86400 * 30) return `${Math.round(s / 86400)} d ago`;
    return fmtTime(iso).slice(0, 10);
  };
  async function renderList() {
    const page = root();
    const search = el("input", { class: "small filter", placeholder: "Search title, description, owner, tag", type: "search", value: listState.q });
    const scope = el("select", { class: "small", title: "which dashboards" },
      el("option", { value: "all", text: "All" }), el("option", { value: "mine", text: "Mine" }), el("option", { value: "fav", text: "Favorites" }), el("option", { value: "shared", text: "Shared with me" }));
    scope.value = listState.scope;
    const sparks = check("Sparklines", sparksOn());
    sparks.title = "Draw each card's first panel when it is a time series; runs one search per card as it comes into view";
    page.replaceChildren(el("div", { class: "dash-head" }, el("h2", { text: "Dashboards" }), search, scope, sparks, el("span", { class: "spacer" }),
      canCreate() ? el("button", { class: "button", text: "Import JSON", onclick: importDashboard }) : null,
      canCreate() ? el("a", { class: "button primary", href: "#dashboards/new", text: "New dashboard" }) : null));
    const res = await api("/api/dashboards");
    if (!res.ok) { page.append(el("div", { class: "error", text: res.body.error || "failed to load dashboards" })); return; }
    const list = res.body.dashboards || [];
    dashList = list;
    const tagRow = el("div", { class: "tag-row" });
    const folders = el("nav", { class: "dash-folders", "aria-label": "Folders" });
    const shipped = el("section", { class: "dash-section" });
    const mine = el("section", { class: "dash-section" });
    const tagButton = (t) => el("button", { class: "tag" + (listState.tag === t ? " on" : ""), text: t, onclick: (e) => { e.preventDefault(); listState.tag = listState.tag === t ? "" : t; fill(); } });
    const star = (d) => el("button", { class: "star" + (d.favorite ? " on" : ""), text: d.favorite ? "\u2605" : "\u2606", title: d.favorite ? "Remove from favorites" : "Add to favorites",
      "aria-pressed": String(!!d.favorite), onclick: async (e) => {
        e.preventDefault();
        const r = await api(`/api/dashboards/${encodeURIComponent(d.id)}/favorite`, { method: "PUT", body: { favorite: !d.favorite } });
        if (r.ok) { d.favorite = !d.favorite; fill(); }
      } });
    const card = (d) => {
      const href = "#dashboards/" + encodeURIComponent(d.id);
      const folder = d.folder && !d.builtin && !listState.folder ? d.folder + " · " : "";
      const meta = d.builtin ? `${d.panels} panels · reads ${(d.reads || []).map((r) => "index=" + r).join(", ")}`
        : `${folder}${d.panels} panel${d.panels === 1 ? "" : "s"} · ${d.owner}${d.updated_at && !d.updated_at.startsWith("0001") ? " · changed " + since(d.updated_at) + (d.updated_by && d.updated_by !== d.owner ? " by " + d.updated_by : "") : ""}`;
      const sw = d.shared_with ? [...(d.shared_with.users || []), ...(d.shared_with.roles || []).map((r) => "role " + r)] : [];
      const privacy = !d.private ? null
        : d.shared ? el("span", { class: "muted private", text: "shared with you", title: `${d.owner}'s private dashboard, shared with you or one of your roles` })
          : el("span", { class: "muted private", text: sw.length ? `private, shared with ${sw.length}` : "private", title: sw.length ? "Also visible to " + sw.join(", ") : "Only you and admins see it" });
      const box = el("div", { class: "dash-card" + (d.builtin ? " builtin" : "") },
        el("a", { class: "thumb", href, tabindex: "-1" }, thumbnail(d.thumbnail || [])),
        el("div", { class: "card-head" }, el("a", { class: "title", href, text: d.title }), d.builtin ? mark() : null, d.home ? el("span", { class: "muted private home", text: "home", title: "Your home dashboard: Dashboards in the top bar opens it" }) : null, privacy, star(d)),
        d.description ? el("div", { class: "desc", text: d.description }) : null,
        el("div", { class: "meta", text: meta }),
        (d.tags || []).length ? el("div", { class: "tags" }, ...d.tags.filter((t) => t !== "logline").map(tagButton)) : null);
      if (listState.sparks && d.first) watchSpark(box, d);
      return box;
    };
    // Sparklines: a card's first panel runs when the card comes into
    // view, four at a time, and draws only when it is a time series.
    const sparkCache = new Map();
    // As many at a time as the account's search cap allows, at most four,
    // and a busy answer waits, so the list never trips the 429 itself.
    let sparkQueue = [], sparkBusy = 0;
    const sparkObserver = "IntersectionObserver" in window ? new IntersectionObserver((entries) => {
      for (const e of entries) if (e.isIntersecting) { sparkObserver.unobserve(e.target); sparkQueue.push(e.target); pumpSparks(); }
    }) : null;
    function watchSpark(box, d) {
      box.sparkFor = d;
      if (sparkCache.has(d.id)) { drawSpark(box, sparkCache.get(d.id)); return; }
      if (sparkObserver) sparkObserver.observe(box);
    }
    async function pumpSparks() {
      await loadCaps();
      while (sparkBusy < Math.min(4, caps) && sparkQueue.length) {
        const box = sparkQueue.shift(), d = box.sparkFor;
        sparkBusy++;
        retrying(() => api("/api/search", { body: { query: d.first.query, earliest: d.first.earliest, latest: d.first.latest, tz: d.first.tz || "", limit: 1000 }, noAuthRedirect: true }))
          .then((r) => { const v = r.ok ? r.body : null; sparkCache.set(d.id, v); if (box.isConnected) drawSpark(box, v); })
          .finally(() => { sparkBusy--; pumpSparks(); });
      }
    }
    function drawSpark(box, res) {
      if (!res || !res.columns || res.columns[0] !== "_time" || (res.rows || []).length < 2) return;
      const col = res.columns.find((c) => c !== "_time" && res.rows.some((r) => typeof r[c] === "number"));
      if (!col) return;
      const vals = res.rows.map((r) => Number(r[col]) || 0);
      const max = Math.max(...vals), min = Math.min(0, ...vals), span = max - min || 1;
      const pts = vals.map((v, i) => `${(i / (vals.length - 1)) * 100},${30 - ((v - min) / span) * 28}`).join(" ");
      const svg = document.createElementNS(SVG, "svg");
      svg.setAttribute("viewBox", "0 0 100 31"); svg.setAttribute("preserveAspectRatio", "none"); svg.setAttribute("class", "spark");
      const line = document.createElementNS(SVG, "polyline");
      line.setAttribute("points", pts); line.setAttribute("vector-effect", "non-scaling-stroke");
      svg.append(line);
      const t = el("title", { text: `${col} over ${res.rows.length} buckets` });
      svg.append(t);
      const old = box.querySelector("svg.spark"); if (old) old.remove();
      box.querySelector(".meta").before(svg);
    }
    const matches = (d) => {
      const q = listState.q.trim().toLowerCase();
      if (q && ![d.title, d.description || "", d.owner, ...(d.tags || [])].join(" ").toLowerCase().includes(q)) return false;
      if (listState.scope === "mine" && (d.builtin || d.owner !== (me() || {}).name)) return false;
      if (listState.scope === "fav" && !d.favorite) return false;
      if (listState.scope === "shared" && !d.shared) return false;
      if (listState.tag && !(d.tags || []).includes(listState.tag)) return false;
      if (listState.folder && d.folder !== listState.folder && !(d.folder || "").startsWith(listState.folder + "/")) return false;
      return true;
    };
    // The folder column: every folder of the dashboards the viewer can
    // see, with how many sit in it and under it.
    function fillFolders() {
      const count = new Map();
      for (const d of list) {
        const parts = (d.folder || "").split("/").filter(Boolean);
        for (let i = 1; i <= parts.length; i++) { const f = parts.slice(0, i).join("/"); count.set(f, (count.get(f) || 0) + 1); }
      }
      const names = [...count.keys()].sort((a, b) => (a === "Logline") - (b === "Logline") || a.localeCompare(b));
      const item = (f, label, depth, n) => el("button", { class: "folder" + (listState.folder === f ? " on" : ""), style: `--depth:${depth}`, title: f || "Every dashboard",
        onclick: () => { listState.folder = f; fill(); } }, el("span", { class: "name", text: label }), el("span", { class: "muted n", text: String(n) }));
      folders.replaceChildren(el("div", { class: "muted folders-head", text: "Folders" }), item("", "All", 0, list.length),
        ...names.map((f) => { const parts = f.split("/"); return item(f, parts[parts.length - 1], parts.length - 1, count.get(f)); }));
      folders.hidden = !names.length || (names.length === 1 && names[0] === "Logline");
    }
    const byFavorite = (a, b) => (b.favorite - a.favorite) || a.title.localeCompare(b.title);
    function fill() {
      fillFolders();
      const tags = [...new Set(list.flatMap((d) => d.tags || []))].filter((t) => t !== "logline").sort();
      tagRow.replaceChildren(...(tags.length ? [el("span", { class: "muted", text: "Tags" }), ...tags.map(tagButton)] : []));
      const b = list.filter((d) => d.builtin && matches(d)).sort(byFavorite);
      const t = list.filter((d) => !d.builtin && matches(d)).sort(byFavorite);
      shipped.replaceChildren(...[
        el("div", { class: "section-head" }, mark(), el("h3", { text: "Built in" }),
          el("span", { class: "muted", text: "Logline watching itself: read-only and updated with the engine. Clone one to change it." })),
        b.length ? el("div", { class: "dash-cards" }, ...b.map(card)) : el("p", { class: "muted", text: "None match." })]);
      shipped.hidden = listState.scope === "mine" || (!b.length && (listState.q || listState.tag || listState.scope !== "all"));
      const anyTenant = list.some((d) => !d.builtin);
      mine.replaceChildren(...[
        el("div", { class: "section-head" }, el("h3", { text: "Your dashboards" }), el("span", { class: "muted", text: anyTenant ? `${t.length} of ${list.filter((d) => !d.builtin).length}` : "" })),
        t.length ? el("div", { class: "dash-cards" }, ...t.map(card))
          : !anyTenant ? el("div", { class: "empty" }, el("p", { text: "No dashboards of your own yet." }),
            canCreate() ? el("p", { class: "muted", text: "Create one, clone a built-in, or import a JSON export: base searches at the top, panels on the grid." })
              : el("p", { class: "muted", text: "An account with the dashboards.write capability can create one." }))
          : el("p", { class: "muted", text: "None match." })]);
    }
    search.addEventListener("input", () => { listState.q = search.value; fill(); });
    scope.addEventListener("change", () => { listState.scope = scope.value; fill(); });
    listState.sparks = sparksOn();
    sparks.querySelector("input").addEventListener("change", (e) => { listState.sparks = e.target.checked; setSparks(listState.sparks); fill(); });
    fill();
    page.append(el("div", { class: "dash-list" }, folders, el("div", { class: "dash-list-main" }, tagRow, mine, shipped)));
  }

  // ---- export, import, duplicate ------------------------------------------------
  // The exported document is the dashboard without its ownership and
  // times; importing or duplicating creates a new one from it.
  function exportable(d) {
    const { owner, created_at, updated_at, updated_by, builtin, reads, ...rest } = d;
    return rest;
  }
  function download(name, text, type) {
    const a = el("a", { href: URL.createObjectURL(new Blob([text], { type })), download: name });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }
  function exportDashboard() {
    const d = current.dash;
    download((d.id || "dashboard") + ".json", JSON.stringify(exportable(d), null, 2) + "\n", "application/json");
  }
  async function createFrom(doc, title) {
    const body = exportable(doc);
    if (title) body.title = title;
    if (!canShare()) body.private = true;
    let res = await api("/api/dashboards", { body });
    // A taken id, or a built-in's (an export of one keeps it), gives way
    // to one made from the title.
    if (!res.ok && body.id && (res.status === 409 || res.body.kind === "reserved")) { delete body.id; res = await api("/api/dashboards", { body }); }
    if (!res.ok) { alert(res.body.error || "could not create the dashboard"); return null; }
    return res.body.dashboard;
  }
  function importDashboard() {
    const pick = el("input", { type: "file", accept: ".json,application/json" });
    pick.addEventListener("change", async () => {
      const file = pick.files[0];
      if (!file) return;
      let doc;
      try { doc = JSON.parse(await file.text()); } catch (e) { alert("That file is not JSON."); return; }
      if (!doc || typeof doc !== "object" || !doc.title) { alert("That file is not a dashboard: it has no title."); return; }
      const d = await createFrom(doc);
      if (d) location.hash = "#dashboards/" + encodeURIComponent(d.id);
    });
    pick.click();
  }
  async function duplicateDashboard() {
    // A copy gets an id of its own from its title.
    const d = await createFrom({ ...current.dash, id: "" }, current.dash.title + " (copy)");
    if (d) { teardown(); location.hash = "#dashboards/" + encodeURIComponent(d.id) + "/edit"; }
  }
  function panelCSV(p) {
    const entry = current.panels.get(p.id);
    if (!entry || !entry.result) return;
    const { columns, rows } = entry.result;
    const cell = (v) => { const s = v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v); return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    const lines = [columns.map(cell).join(",")];
    for (const r of rows) lines.push(columns.map((c) => cell(r[c])).join(","));
    download((p.id || "panel") + ".csv", lines.join("\n") + "\n", "text/csv");
  }

  // ---- present mode -------------------------------------------------------------
  // The dashboard alone, full screen: for a wall display. ?kiosk=1 in the
  // URL does the same without the full-screen request a page cannot make
  // on its own.
  function present() {
    document.body.classList.add("kiosk");
    if (document.documentElement.requestFullscreen) document.documentElement.requestFullscreen().catch(() => {});
  }
  document.addEventListener("fullscreenchange", () => {
    if (!document.fullscreenElement && current && !current.view.kiosk) document.body.classList.remove("kiosk");
  });

  // ---- dashboard page ----------------------------------------------------------
  function renderDashboard() {
    const page = root();
    const c = current, d = c.dash;
    for (const p of c.panels.values()) if (p.chart) p.chart.dispose();
    if (c.grid) c.grid.destroy(false);
    c.panels = new Map();
    c.baseRuns = new Map();
    page.replaceChildren();
    page.append(c.editing ? editToolbar() : viewToolbar());
    // Reports and embed links draw as the owner; one who no longer may
    // stops them, and the page says why.
    if (c.ownerProblem && c.canEdit) page.append(el("p", { class: "error", text: "Its reports and embed links do not draw as its owner now: " + c.ownerProblem.message + "." }));
    page.append(inputsBar());
    page.append(basesSection());
    document.body.classList.toggle("kiosk", !!c.view.kiosk && !c.editing);
    const gridEl = el("div", { class: "grid-stack", id: "dash-grid" });
    page.append(gridEl);
    for (const p of d.panels) gridEl.append(panelNode(p));
    c.grid = GridStack.init({
      column: 12, cellHeight: CELL, margin: MARGIN, float: false, animate: true, staticGrid: !c.editing,
      handle: ".panel-head", resizable: { handles: "e,se,s,sw,w" }, minRow: 1,
      columnOpts: { breakpoints: [{ w: 760, c: 1 }] },
    }, gridEl);
    c.grid.on("change", (e, items) => {
      for (const n of items || []) {
        const p = d.panels.find((x) => x.id === n.id);
        if (p) { p.layout = { x: n.x, y: n.y, w: n.w, h: n.h }; dirty(); }
      }
    });
    if (!d.panels.length) {
      page.append(el("div", { class: "empty" }, el("p", { text: c.editing ? "No panels yet. Add one." : "This dashboard has no panels." }),
        c.editing ? el("button", { class: "button primary", text: "Add panel", onclick: () => openPanelEditor(null) }) : null));
    }
    if (!c.editing) window.onbeforeunload = null;
    runAll();
  }

  // Effective time range of a panel: its own, else its base search's,
  // else the dashboard's, which the view's time picker overrides. A
  // range of $id$ follows the time input of that id.
  function rangeOf(p) {
    const c = current, d = c.dash;
    const base = p.base ? d.searches.find((s) => s.id === p.base) : null;
    const dash = dashRange();
    const own = (e, l) => !e ? null : e.startsWith("$") ? timeRange(e.slice(1, -1)) : { earliest: e, latest: l || dash.latest };
    return own(p.earliest, p.latest) || (base && own(base.earliest, base.latest)) || dash;
  }
  function dashRange() {
    const c = current, d = c.dash;
    return { earliest: (!c.editing && c.view.earliest) || d.earliest || "-24h", latest: (!c.editing && c.view.latest) || d.latest || "now" };
  }
  // A time input's range: what the viewer picked ("earliest,latest" in
  // the values), else the input's default, else the dashboard's range.
  function timeRange(id) {
    const c = current, inp = (c.dash.inputs || []).find((x) => x.id === id && x.type === "time");
    const v = c.values[id];
    if (v) { const i = v.indexOf(","); if (i > 0) return { earliest: v.slice(0, i), latest: v.slice(i + 1) || "now" }; }
    return inp && inp.earliest ? { earliest: inp.earliest, latest: inp.latest || "now" } : dashRange();
  }
  const listOf = (v) => (v || "").split(",").map((x) => x.trim()).filter(Boolean);
  // A multi-select's token: its chosen values, each between the value
  // prefix and suffix, joined by the delimiter (OR), the whole between
  // the prefix and suffix; nothing chosen is the one value *.
  function joinValues(inp, values) {
    if (!values.length || values.includes("*")) values = ["*"];
    return (inp.prefix || "") + values.map((v) => (inp.value_prefix || "") + v + (inp.value_suffix || "")).join(inp.delimiter || " OR ") + (inp.suffix || "");
  }
  // rawQueryOf is the panel's search as saved, tokens included; queryOf
  // is what runs, with the inputs' values in place of their tokens.
  function rawQueryOf(p) {
    if (!p.base) return (p.query || "").trim();
    const base = current.dash.searches.find((s) => s.id === p.base);
    const q = base ? base.query.trim() : "";
    const post = (p.query || "").trim();
    return post ? q + " " + post : q;
  }
  const queryOf = (p) => subst(rawQueryOf(p));
  const TOKEN = /\$([a-z0-9_]+)\$/g;
  function subst(q) {
    const c = current;
    return q.replace(TOKEN, (tok, id) => {
      const inp = (c.dash.inputs || []).find((x) => x.id === id);
      if (!inp || inp.type === "time") return tok;
      let v = c.values[id];
      if (v == null) v = inp.default || "";
      if (inp.type === "multiselect") return joinValues(inp, listOf(v));
      return v === "" ? "*" : v;
    });
  }
  function setValue(id, v) {
    const c = current;
    const inp = (c.dash.inputs || []).find((x) => x.id === id);
    if (!inp) return;
    c.values[id] = v;
    const ctl = document.querySelector(`#page-dashboards [data-input="${id}"]`);
    if (ctl && ctl.sync) ctl.sync();
    else if (ctl && (ctl.tagName === "SELECT" || ctl.tagName === "INPUT") && ctl.value !== v) {
      if (ctl.tagName === "SELECT" && ![...ctl.options].some((o) => o.value === v)) ctl.append(el("option", { value: v, text: v }));
      ctl.value = v;
    }
    if (!c.editing) writeViewHash();
    const own = inp.panel && c.dash.panels.find((x) => x.id === inp.panel);
    if (own) { runPanels([own]); return; }
    runAll();
  }

  // ---- inputs ----------------------------------------------------------------------
  // The bar under the head: one control per input. A dropdown fed by a
  // search loads its choices when the page renders.
  function inputsBar() {
    const c = current, d = c.dash;
    d.inputs = d.inputs || [];
    const box = el("div", { class: "dash-inputs", id: "dash-inputs" });
    const fill = () => {
      box.replaceChildren();
      const shown = c.editing ? d.inputs : d.inputs.filter((x) => !x.panel);
      box.hidden = !shown.length && !c.editing;
      for (const inp of shown) box.append(c.editing ? inputEditor(inp, fill) : inputControl(inp));
      if (c.editing) box.append(el("div", { class: "input-add" }, el("button", { class: "small", text: "Add input", onclick: () => {
        let n = d.inputs.length + 1, id = "input" + n;
        while (d.inputs.some((x) => x.id === id)) id = "input" + (++n);
        d.inputs.push({ id, label: "", type: "text", default: "" }); dirty(); fill();
      } }), el("span", { class: "muted hint", text: d.inputs.length ? "" : "An input's value replaces $id$ in the searches." })));
    };
    fill();
    c.refillInputs = fill;
    return box;
  }
  // The choices of a dropdown or multi-select fed by a search: the rows
  // of the search over the dashboard's range (or the input's own).
  function loadChoices(inp, put, failed) {
    const c = current;
    const range = { earliest: inp.earliest || c.view.earliest || c.dash.earliest, latest: inp.latest || c.view.latest || c.dash.latest };
    runSearch({ query: subst(inp.search), range, panels: [{ type: "table", options: { rows: 200 } }] }).then((res) => {
      if (!res.ok) { put([]); failed(res.body.error || "the choice search failed"); return; }
      const cols = res.body.columns || [];
      const vf = inp.value_field && cols.includes(inp.value_field) ? inp.value_field : cols[0];
      const lf = inp.label_field && cols.includes(inp.label_field) ? inp.label_field : vf;
      put(res.body.rows.filter((r) => r[vf] != null).map((r) => ({ value: String(r[vf]), label: String(r[lf]) })));
    });
  }
  function inputControl(inp) {
    const c = current;
    const value = c.values[inp.id] != null ? c.values[inp.id] : (inp.default || "");
    let ctl;
    if (inp.type === "time") {
      // A range picker; its value travels as "earliest,latest".
      const r = timeRange(inp.id);
      ctl = rangeSelect(r.earliest, r.latest, (ne, nl) => setValue(inp.id, ne + "," + nl), false);
      ctl.setAttribute("data-input", inp.id);
      return el("div", { class: "dash-input" }, el("span", { class: "muted", text: inp.label || inp.id }), ctl);
    }
    if (inp.type === "multiselect") {
      // A box of checkboxes under a summary of what is chosen; nothing
      // chosen is All. The values travel comma-separated.
      ctl = el("details", { class: "multi", "data-input": inp.id });
      const sum = el("summary", { text: "All" });
      const list = el("div", { class: "multi-list" });
      ctl.append(sum, list);
      let choices = [];
      const chosen = () => listOf(c.values[inp.id] != null ? c.values[inp.id] : (inp.default || ""));
      const put = () => {
        const v = chosen();
        const all = choices.slice();
        for (const x of v) if (x !== "*" && !all.some((ch) => ch.value === x)) all.push({ value: x, label: x });
        list.replaceChildren();
        for (const ch of all) {
          const box = check(ch.label || ch.value, v.includes(ch.value));
          box.querySelector("input").value = ch.value;
          list.append(box);
        }
        sum.textContent = !v.length || v.includes("*") ? "All" : all.filter((ch) => v.includes(ch.value)).map((ch) => ch.label || ch.value).join(", ");
        sum.title = sum.textContent;
      };
      list.addEventListener("change", () => { setValue(inp.id, [...list.querySelectorAll("input:checked")].map((b) => b.value).join(",")); });
      ctl.sync = put;
      document.addEventListener("click", (e) => { if (!ctl.contains(e.target)) ctl.open = false; });
      if (inp.search) { sum.textContent = "loading"; loadChoices(inp, (rows) => { choices = rows; put(); }, (err) => { ctl.title = err; }); }
      else { choices = (inp.choices || []).slice(); put(); }
      return el("div", { class: "dash-input" }, el("span", { class: "muted", text: inp.label || inp.id }), ctl);
    }
    if (inp.type === "dropdown") {
      ctl = el("select", { class: "small", "data-input": inp.id });
      const put = (choices) => {
        ctl.replaceChildren();
        if (inp.all) ctl.append(el("option", { value: "*", text: "All" }));
        for (const ch of choices) ctl.append(el("option", { value: ch.value, text: ch.label || ch.value }));
        if (value !== "" && ![...ctl.options].some((o) => o.value === value)) ctl.append(el("option", { value, text: value }));
        ctl.value = value === "" && inp.all ? "*" : value;
      };
      if (inp.search) {
        ctl.append(el("option", { value, text: "loading" }));
        loadChoices(inp, put, (err) => { ctl.title = err; });
      } else put(inp.choices || []);
      ctl.addEventListener("change", () => setValue(inp.id, ctl.value));
    } else {
      ctl = el("input", { class: "small", "data-input": inp.id, value, placeholder: "*" });
      ctl.addEventListener("change", () => setValue(inp.id, ctl.value.trim()));
      ctl.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); ctl.blur(); } });
    }
    return el("label", { class: "dash-input" }, el("span", { class: "muted", text: inp.label || inp.id }), ctl);
  }
  function inputEditor(inp, refill) {
    const d = current.dash;
    const id = el("input", { class: "small id", value: inp.id, pattern: "[a-z0-9][a-z0-9_]*", title: "lower-case letters, digits, underscores: $id$ in a search" });
    id.addEventListener("change", () => {
      const nid = id.value.trim();
      if (!/^[a-z0-9][a-z0-9_]*$/.test(nid) || d.inputs.some((x) => x !== inp && x.id === nid)) { id.value = inp.id; return; }
      const re = new RegExp("\\$" + inp.id + "\\$", "g");
      const tok = "$" + inp.id + "$", ntok = "$" + nid + "$";
      for (const s of d.searches) { s.query = s.query.replace(re, ntok); if (s.earliest === tok) s.earliest = s.latest = ntok; }
      for (const p of d.panels) {
        p.query = (p.query || "").replace(re, ntok);
        if (p.earliest === tok) p.earliest = p.latest = ntok;
        if (p.options && p.options.drilldown_token === inp.id) p.options.drilldown_token = nid;
      }
      delete current.values[inp.id];
      inp.id = nid; dirty(); refill(); current.refillBases(); redrawEditor();
    });
    const label = el("input", { class: "small", value: inp.label || "", placeholder: "Label" });
    label.addEventListener("input", () => { inp.label = label.value; dirty(); });
    const type = el("select", { class: "small" }, el("option", { value: "text", text: "Text box" }), el("option", { value: "dropdown", text: "Dropdown" }),
      el("option", { value: "multiselect", text: "Multi-select" }), el("option", { value: "time", text: "Time range" }));
    type.value = inp.type || "text";
    const def = el("input", { class: "small", value: inp.default || "", placeholder: "Default (empty: *)" });
    def.addEventListener("input", () => { inp.default = def.value; dirty(); });
    // An input of one panel sits in that panel's head, and only that
    // panel's own commands may mention it.
    const where = el("select", { class: "small", title: "Where the input shows, and which searches may use it" }, el("option", { value: "", text: "Whole dashboard" }));
    for (const x of d.panels) where.append(el("option", { value: x.id, text: `Panel: ${x.title || x.id}` }));
    if (inp.panel && !d.panels.some((x) => x.id === inp.panel)) inp.panel = "";
    where.value = inp.panel || "";
    where.addEventListener("change", () => { inp.panel = where.value; if (!inp.panel) delete inp.panel; dirty(); });
    // A multi-select's token is built from its values: the fixes.
    const fix = (key, ph) => { const i = el("input", { class: "small fix", value: inp[key] || "", placeholder: ph, spellcheck: "false" }); i.addEventListener("input", () => { inp[key] = i.value; dirty(); }); return i; };
    const fixRow = el("div", { class: "row fixes" }, el("span", { class: "muted", text: "Token: prefix, before each value, after each, between (OR), suffix" }),
      fix("prefix", "("), fix("value_prefix", "host=\""), fix("value_suffix", "\""), fix("delimiter", " OR "), fix("suffix", ")"));
    // A time input's default range; base searches and panels follow the
    // input from their own range pickers.
    const timeRow = el("div", { class: "input-time" }, el("span", { class: "muted", text: "Default range" }),
      rangeSelect(inp.earliest, inp.latest, (ne, nl) => { inp.earliest = ne; inp.latest = nl; dirty(); }, true),
      el("span", { class: "muted hint", text: `A base search or panel follows it: pick "Follows input" in its time range.` }));
    const choices = el("textarea", { class: "q choices", rows: "3", placeholder: "One choice per line: value, or Label=value" });
    choices.value = (inp.choices || []).map((ch) => ch.label && ch.label !== ch.value ? `${ch.label}=${ch.value}` : ch.value).join("\n");
    choices.addEventListener("input", () => {
      inp.choices = choices.value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => { const i = l.indexOf("="); return i > 0 ? { label: l.slice(0, i).trim(), value: l.slice(i + 1).trim() } : { label: l, value: l }; });
      dirty();
    });
    const search = el("textarea", { class: "q", rows: "1", spellcheck: "false", placeholder: "Or a search for the choices: index=app | stats count by service" });
    search.value = inp.search || "";
    const searchEd = window.LoglineEditor.attach(search);
    autosize(search);
    search.addEventListener("input", () => { inp.search = search.value; autosize(search); dirty(); });
    const vf = el("input", { class: "small", value: inp.value_field || "", placeholder: "value field (first column)" });
    vf.addEventListener("input", () => { inp.value_field = vf.value.trim(); dirty(); });
    const lf = el("input", { class: "small", value: inp.label_field || "", placeholder: "label field" });
    lf.addEventListener("input", () => { inp.label_field = lf.value.trim(); dirty(); });
    const all = check("All choice (*)", inp.all);
    all.querySelector("input").addEventListener("change", (e) => { inp.all = e.target.checked; dirty(); });
    const dropdownRow = el("div", { class: "input-dropdown" }, choices, searchEd.el, el("div", { class: "row" }, vf, lf, all));
    const syncType = () => {
      inp.type = type.value;
      dropdownRow.hidden = type.value !== "dropdown" && type.value !== "multiselect";
      all.hidden = type.value !== "dropdown";
      fixRow.hidden = type.value !== "multiselect";
      timeRow.hidden = type.value !== "time";
      def.hidden = type.value === "time";
      def.placeholder = type.value === "multiselect" ? "Defaults, comma separated (empty: *)" : "Default (empty: *)";
    };
    syncType();
    // A change to or from a time input changes what the range pickers of
    // the base searches offer.
    type.addEventListener("change", () => { syncType(); dirty(); if (current.refillBases) current.refillBases(); });
    const rm = el("button", { class: "small danger", text: "Remove", onclick: () => {
      const re = new RegExp("\\$" + inp.id + "\\$");
      const tok = "$" + inp.id + "$";
      const used = d.searches.some((s) => re.test(s.query) || s.earliest === tok) || d.panels.some((p) => re.test(p.query || "") || p.earliest === tok);
      if (used && !confirm(`Searches still mention $${inp.id}$. Remove the input anyway? Those searches will not run until the token goes.`)) return;
      d.inputs.splice(d.inputs.indexOf(inp), 1); dirty(); refill(); if (current.refillBases) current.refillBases();
    } });
    return el("div", { class: "input-edit" }, el("div", { class: "row" }, el("span", { class: "muted tok", text: "$" }), id, el("span", { class: "muted tok", text: "$" }), label, type, def, where, rm), dropdownRow, fixRow, timeRow);
  }
  // After an input id changes, panels that referenced the old token
  // need their searches run again.
  function redrawEditor() { runAll(); }
  const timeInputs = () => (current.dash.inputs || []).filter((x) => x.type === "time");

  // ---- toolbars ----------------------------------------------------------------
  // timeInputs, when given, adds a "Follows input" choice per time input
  // of the dashboard: the range is then $id$, both ends.
  function rangeSelect(value, latest, onChange, allowDefault, timeInputs) {
    const sel = el("select", { class: "small" });
    if (allowDefault) sel.append(el("option", { value: "", text: "Dashboard range" }));
    for (const t of timeInputs || []) sel.append(el("option", { value: "$" + t.id + "$", text: `Follows input "${t.label || t.id}"` }));
    for (const [v, label] of PRESETS) sel.append(el("option", { value: v, text: label }));
    sel.append(el("option", { value: "custom", text: "Custom" }));
    const custom = el("span", { class: "custom-range" }, el("input", { class: "small", placeholder: "earliest, e.g. -7d@d" }), el("input", { class: "small", placeholder: "latest, e.g. now" }));
    const [eIn, lIn] = custom.querySelectorAll("input");
    const sync = (earliest, lat) => {
      if (earliest === "-1h") earliest = "-60m";
      const preset = PRESETS.find(([v]) => v === earliest && (lat === "now" || !lat));
      if (!earliest && allowDefault) sel.value = "";
      else if (earliest && earliest.startsWith("$") && [...sel.options].some((o) => o.value === earliest)) sel.value = earliest;
      else if (preset) sel.value = preset[0];
      else sel.value = "custom";
      custom.hidden = sel.value !== "custom";
      eIn.value = earliest || ""; lIn.value = lat || "";
    };
    sync(value, latest);
    sel.addEventListener("change", () => {
      if (sel.value === "custom") { custom.hidden = false; eIn.focus(); return; }
      custom.hidden = true;
      if (sel.value.startsWith("$")) { onChange(sel.value, sel.value); return; }
      onChange(sel.value, sel.value === "" ? "" : "now");
    });
    const applyCustom = () => { if (sel.value === "custom") onChange(eIn.value.trim(), lIn.value.trim() || "now"); };
    eIn.addEventListener("change", applyCustom); lIn.addEventListener("change", applyCustom);
    return el("span", { class: "range" }, sel, custom);
  }

  function viewToolbar() {
    const c = current, d = c.dash;
    const e = c.view.earliest || d.earliest, l = c.view.latest || d.latest;
    const refresh = el("select", { class: "small", title: "auto-refresh" });
    for (const [s, label] of REFRESH) refresh.append(el("option", { value: s, text: label }));
    refresh.value = String(d.refresh_s || 0);
    refresh.addEventListener("change", () => { c.view.refresh = Number(refresh.value); scheduleRefresh(); });
    c.view.refresh = d.refresh_s || 0;
    return el("div", { class: "dash-head" },
      el("div", { class: "dash-title" }, el("h2", null, d.title, d.builtin ? " " : null, d.builtin ? mark() : null, d.private ? el("span", { class: "muted private", text: "private", title: "Only you and admins see it" }) : null), d.description ? el("p", { class: "muted", text: d.description }) : null),
      el("span", { class: "spacer" }),
      d.builtin && canCreate() ? el("button", { class: "small primary", text: "Clone to edit", title: "A copy of your own that you can change; this one stays as it ships", onclick: duplicateDashboard }) : null,
      rangeSelect(e, l, (ne, nl) => { c.view.earliest = ne; c.view.latest = nl; writeViewHash(); runAll({ fresh: true }); }),
      d.tz ? el("span", { class: "muted tz", text: d.tz, title: "The searches run, and times show, in this time zone" }) : null,
      refresh,
      el("button", { class: "small", text: "Refresh", onclick: () => runAll({ fresh: true }) }),
      el("span", { class: "muted ran", id: "dash-ran" }),
      c.canEdit ? el("a", { class: "button small", href: `#dashboards/${encodeURIComponent(d.id)}/edit`, text: "Edit" }) : null,
      el("button", { class: "small", text: "Present", title: "Full screen, the dashboard alone", onclick: present }),
      moreMenu(),
      el("a", { class: "button small", href: "#dashboards?all=1", text: "All dashboards" }));
  }
  // The overflow menu of the view: export, duplicate.
  function moreMenu() {
    // The home dashboard: Dashboards in the top bar opens it.
    const homeBtn = el("button", { class: "item", text: "Make this my home dashboard", onclick: async () => {
      const on = homeBtn.dataset.home !== "1";
      const r = await api("/api/dashboard-home", { method: "PUT", body: { id: on ? current.dash.id : "" } });
      if (r.ok) { homeBtn.dataset.home = on ? "1" : "0"; homeBtn.textContent = on ? "Stop using as home" : "Make this my home dashboard"; }
    } });
    if (!current.isNew) api("/api/dashboard-home", { noAuthRedirect: true }).then((r) => {
      if (r.ok && current && r.body.id === current.dash.id) { homeBtn.dataset.home = "1"; homeBtn.textContent = "Stop using as home"; }
    });
    // A PDF or SVG of the dashboard as you see it now, drawn by the engine.
    const exportHref = (format) => {
      const q = new URLSearchParams({ format });
      const v = current.view || {};
      if (v.earliest) q.set("earliest", v.earliest);
      if (v.latest) q.set("latest", v.latest);
      for (const [k, val] of Object.entries(current.values || {})) if (val !== "") q.set("in." + k, val);
      return `/api/dashboards/${encodeURIComponent(current.dash.id)}/export?${q}`;
    };
    const menu = el("div", { class: "menu", hidden: "" },
      el("a", { class: "item", text: "Download PDF", href: exportHref("pdf"), download: "", title: "Drawn by the engine over this range and these inputs" }),
      el("a", { class: "item", text: "Download SVG", href: exportHref("svg"), download: "" }),
      el("button", { class: "item", text: "Export JSON", onclick: exportDashboard }),
      canCreate() ? el("button", { class: "item", text: "Duplicate", onclick: duplicateDashboard }) : null,
      current.canEdit && !current.dash.builtin && !current.isNew ? el("button", { class: "item", text: "Reports and embed links", onclick: openSharingDialog }) : null,
      homeBtn);
    const btn = el("button", { class: "small", text: "⋯", title: "More", onclick: (e) => { e.stopPropagation(); menu.hidden = !menu.hidden; } });
    document.addEventListener("click", () => { menu.hidden = true; });
    return el("span", { class: "menu-wrap" }, btn, menu);
  }
  function setRan(text) { const r = $("dash-ran"); if (r) r.textContent = text; }
  function writeViewHash() {
    const c = current;
    const q = new URLSearchParams();
    if (c.view.earliest) q.set("earliest", c.view.earliest);
    if (c.view.latest) q.set("latest", c.view.latest);
    for (const [k, v] of Object.entries(c.values || {})) if (v !== "") q.set("in." + k, v);
    if (c.view.kiosk) q.set("kiosk", "1");
    const s = q.toString();
    history.replaceState(null, "", "#dashboards/" + encodeURIComponent(c.dash.id) + (s ? "?" + s : ""));
  }
  function scheduleRefresh() {
    clearTimeout(refreshTimer);
    const c = current;
    if (!c || c.editing || !c.view.refresh) return;
    refreshTimer = setTimeout(() => { if (current === c && !root().hidden) runAll({ fresh: true }); else scheduleRefresh(); }, c.view.refresh * 1000);
  }

  function editToolbar() {
    const c = current, d = c.dash;
    const title = el("input", { class: "title-input", value: d.title, placeholder: "Dashboard title", maxlength: "200" });
    title.addEventListener("input", () => { d.title = title.value; dirty(); });
    const desc = el("input", { class: "desc-input", value: d.description || "", placeholder: "Description (optional)", maxlength: "2000" });
    desc.addEventListener("input", () => { d.description = desc.value; dirty(); });
    const tags = el("input", { class: "tags-input", value: (d.tags || []).join(", "), placeholder: "Tags, comma separated (optional)" });
    // The server keeps at most MAX_TAGS distinct tags; the editor stops
    // there too and says so, instead of a refused save.
    const tagNote = el("span", { class: "muted tag-note", hidden: "", text: `At most ${MAX_TAGS} tags: the first ${MAX_TAGS} are kept.` });
    tags.addEventListener("input", () => {
      const all = [...new Set(tags.value.split(/[\s,]+/).map((x) => x.trim().toLowerCase()).filter(Boolean))];
      d.tags = all.slice(0, MAX_TAGS);
      tagNote.hidden = all.length <= MAX_TAGS;
      dirty();
    });
    // The time zone: the searches snap and bucket by it, and times show
    // on its clock. Empty is UTC.
    const tz = el("input", { class: "small tz-input", value: d.tz || "", placeholder: "Time zone: UTC", list: "dash-zones", title: "IANA time zone the searches run in, such as Europe/Berlin" });
    const zonesList = el("datalist", { id: "dash-zones" }, ...zoneList().map((z) => el("option", { value: z })));
    tz.addEventListener("change", () => { d.tz = tz.value.trim(); if (!d.tz || d.tz.toUpperCase() === "UTC") delete d.tz; dirty(); runAll(); });
    const refresh = el("select", { class: "small", title: "auto-refresh when viewed" });
    for (const [s, label] of REFRESH) refresh.append(el("option", { value: s, text: label }));
    refresh.value = String(d.refresh_s || 0);
    refresh.addEventListener("change", () => { d.refresh_s = Number(refresh.value); dirty(); });
    // Private: only the owner and admins see it. Sharing needs
    // dashboards.share; without it the box is locked on, except on a
    // dashboard that is already shared, which its owner may keep so.
    const priv = check("Private: only you and admins see it", d.private);
    const privBox = priv.querySelector("input");
    const locked = !canShare() && !(c.saved && !c.saved.private);
    if (locked) { privBox.checked = true; d.private = true; privBox.disabled = true; priv.title = "Sharing a dashboard needs the dashboards.share capability"; }
    privBox.addEventListener("change", () => { d.private = privBox.checked; shareRow.hidden = !d.private; dirty(); });
    // A private dashboard can also be shown to chosen accounts and roles;
    // adding names takes dashboards.share, removing them does not.
    const names = (v) => [...new Set(v.split(",").map((x) => x.trim()).filter(Boolean))];
    const sw = d.shared_with || {};
    const users = el("input", { class: "small share-users", value: (sw.users || []).join(", "), placeholder: "accounts, comma separated", list: "dash-users" });
    const roles = el("input", { class: "small share-roles", value: (sw.roles || []).join(", "), placeholder: "roles, comma separated", list: "dash-roles" });
    const syncShare = () => {
      const u = names(users.value), r = names(roles.value);
      if (u.length || r.length) d.shared_with = { users: u, roles: r }; else delete d.shared_with;
      dirty();
    };
    users.addEventListener("change", syncShare); roles.addEventListener("change", syncShare);
    const userList = el("datalist", { id: "dash-users" }), roleList = el("datalist", { id: "dash-roles" });
    api("/api/users", { noAuthRedirect: true }).then((r) => { if (r.ok) userList.replaceChildren(...(r.body.users || []).map((u) => el("option", { value: u.name }))); });
    api("/api/roles", { noAuthRedirect: true }).then((r) => { if (r.ok) roleList.replaceChildren(...(r.body.roles || []).map((x) => el("option", { value: x.name || x.id || x }))); });
    const shareRow = el("div", { class: "share-row", title: canShare() ? "" : "Adding accounts or roles needs the dashboards.share capability; removing them does not" },
      el("span", { class: "muted", text: "Also visible to" }), users, roles, userList, roleList);
    shareRow.hidden = !d.private;
    // The folder: up to three names separated by /.
    const folder = el("input", { class: "small folder-input", value: d.folder || "", placeholder: "Folder, such as Ops/Web (optional)", list: "dash-folders" });
    const folderList = el("datalist", { id: "dash-folders" });
    dashboardsList().then((l) => folderList.replaceChildren(...[...new Set(l.filter((x) => !x.builtin && x.folder).map((x) => x.folder))].sort().map((f) => el("option", { value: f }))));
    folder.addEventListener("change", () => { d.folder = folder.value.split("/").map((x) => x.trim()).filter(Boolean).join("/"); if (!d.folder) delete d.folder; folder.value = d.folder || ""; dirty(); });
    const msg = el("span", { class: "msg", id: "dash-msg" });
    return el("div", { class: "dash-head editing" },
      el("div", { class: "dash-title" }, title, desc, tags, tagNote, folder, folderList, priv, shareRow),
      el("span", { class: "spacer" }),
      el("span", { class: "muted small-label", text: "Default range" }),
      rangeSelect(d.earliest, d.latest, (ne, nl) => { d.earliest = ne || "-24h"; d.latest = nl || "now"; dirty(); }),
      tz, zonesList,
      refresh,
      el("button", { class: "small", text: "Add panel", onclick: () => openPanelEditor(null) }),
      el("button", { class: "small", text: "Export JSON", onclick: exportDashboard }),
      el("button", { class: "small primary", text: "Save", onclick: save }),
      el("button", { class: "small", text: c.isNew ? "Discard" : "Cancel", onclick: cancelEdit }),
      c.isNew ? null : el("button", { class: "small danger", text: "Delete", onclick: deleteDashboard }),
      msg);
  }
  function dirty() {
    const c = current;
    if (!c || !c.editing) return;
    c.dirty = true;
    window.onbeforeunload = () => "unsaved";
  }
  function showMsg(text, bad) {
    const m = $("dash-msg");
    if (!m) return;
    m.textContent = text; m.className = "msg " + (bad ? "bad" : "ok");
  }
  async function save() {
    const c = current, d = c.dash;
    const body = clone(d);
    const res = c.isNew ? await api("/api/dashboards", { body }) : await api("/api/dashboards/" + encodeURIComponent(d.id), { method: "PUT", body });
    if (!res.ok) {
      showMsg(res.body.error || "save failed", true);
      if (res.status === 409 && confirm(res.body.error + "\n\nReload the saved copy? Your changes here would be lost.")) { teardown(); location.hash = "#dashboards/" + encodeURIComponent(d.id) + "/edit"; }
      return;
    }
    const saved = res.body.dashboard;
    c.saved = saved; c.dash = clone(saved); c.dirty = false; c.isNew = false; c.editing = false; c.canEdit = true;
    window.onbeforeunload = null;
    history.replaceState(null, "", "#dashboards/" + encodeURIComponent(saved.id));
    renderDashboard();
  }
  function cancelEdit() {
    const c = current;
    if (c.dirty && !confirm("Discard your changes?")) return;
    window.onbeforeunload = null;
    if (c.isNew) { teardown(); location.hash = "#dashboards?all=1"; return; }
    c.dash = clone(c.saved); c.dirty = false; c.editing = false;
    location.hash = "#dashboards/" + encodeURIComponent(c.dash.id);
    renderDashboard();
  }
  async function deleteDashboard() {
    const c = current;
    if (!confirm(`Delete the dashboard "${c.dash.title}"? This cannot be undone.`)) return;
    const res = await api("/api/dashboards/" + encodeURIComponent(c.dash.id), { method: "DELETE" });
    if (!res.ok) { showMsg(res.body.error, true); return; }
    window.onbeforeunload = null;
    teardown();
    location.hash = "#dashboards?all=1";
  }

  // ---- base searches ------------------------------------------------------------
  // The strip at the top: each base search with its query and range, and
  // in the view what the panels extending it saw (rows, time, errors).
  function basesSection() {
    const c = current, d = c.dash;
    const box = el("details", { class: "dash-bases", id: "dash-bases" });
    const sum = el("summary");
    box.append(sum);
    const body = el("div", { class: "bases" });
    box.append(body);
    const fill = () => {
      sum.replaceChildren(el("b", { text: "Base searches" }), el("span", { class: "muted", text: ` (${d.searches.length})` }),
        el("span", { class: "muted hint", text: c.editing ? " — defined once, extended by the panels that reference them" : "" }));
      body.replaceChildren();
      for (const s of d.searches) body.append(c.editing ? baseEditor(s, fill) : baseRow(s));
      if (c.editing) body.append(el("div", { class: "base-add" }, el("button", { class: "small", text: "Add base search", onclick: () => {
        let n = d.searches.length + 1, id = "base" + n;
        while (d.searches.some((x) => x.id === id)) id = "base" + (++n);
        d.searches.push({ id, query: "index=*", earliest: "", latest: "" }); dirty(); fill();
        const last = body.querySelector(".base-edit:last-of-type textarea"); if (last) last.focus();
      } })));
      else if (!d.searches.length) body.append(el("p", { class: "muted", text: "None. Each panel runs its own search." }));
    };
    fill();
    box.open = c.editing || d.searches.length > 0;
    c.refillBases = fill;
    return box;
  }
  function baseRow(s) {
    const users = current.dash.panels.filter((p) => p.base === s.id);
    const status = el("span", { class: "status muted", id: "base-status-" + s.id, text: users.length ? `used by ${users.length} panel${users.length === 1 ? "" : "s"}` : "not used" });
    return el("div", { class: "base" },
      el("code", { class: "id", text: s.id }),
      el("code", { class: "q", text: s.query, title: s.query }),
      el("span", { class: "muted range-label", text: (!s.earliest ? "dashboard range" : s.earliest.startsWith("$") ? `follows ${s.earliest}` : `${s.earliest} to ${s.latest || "now"}`) + (s.reuse_s ? `, reused up to ${s.reuse_s >= 60 ? Math.round(s.reuse_s / 60) + " min" : s.reuse_s + " s"}` : "") }),
      status,
      el("a", { class: "linkish", href: searchHash(s.query, rangeOf({ base: s.id })), title: "open in search", text: "↗" }));
  }
  function baseEditor(s, refill) {
    const d = current.dash;
    const id = el("input", { class: "small id", value: s.id, placeholder: "id", pattern: "[a-z0-9][a-z0-9_-]*", title: "lower-case letters, digits, dashes, underscores" });
    id.addEventListener("change", () => {
      const nid = id.value.trim();
      if (!nid || d.searches.some((x) => x !== s && x.id === nid)) { id.value = s.id; return; }
      for (const p of d.panels) if (p.base === s.id) p.base = nid;
      s.id = nid; dirty(); refill();
    });
    const q = el("textarea", { class: "q", rows: "1", spellcheck: "false", placeholder: "index=web sourcetype=nginx:access" });
    q.value = s.query;
    const qEd = window.LoglineEditor.attach(q);
    autosize(q);
    q.addEventListener("input", () => { s.query = q.value; autosize(q); dirty(); });
    const range = rangeSelect(s.earliest, s.latest, (ne, nl) => { s.earliest = ne; s.latest = nl; dirty(); }, true, timeInputs());
    // How old a result of this base may be and still be used: by a
    // refresh, another dashboard with the same base, another tab.
    const reuse = el("select", { class: "small", title: "Reuse your own result of this search up to this old, instead of searching again" },
      ...[[0, "Fresh every run"], [60, "Reuse up to 1 min"], [300, "Reuse up to 5 min"], [900, "Reuse up to 15 min"], [3600, "Reuse up to 1 hour"]].map(([v, t]) => el("option", { value: v, text: t })));
    if (s.reuse_s && ![...reuse.options].some((o) => Number(o.value) === s.reuse_s)) reuse.append(el("option", { value: s.reuse_s, text: `Reuse up to ${s.reuse_s} s` }));
    reuse.value = String(s.reuse_s || 0);
    reuse.addEventListener("change", () => { s.reuse_s = Number(reuse.value); if (!s.reuse_s) delete s.reuse_s; dirty(); });
    const rm = el("button", { class: "small danger", text: "Remove", onclick: () => {
      const users = d.panels.filter((p) => p.base === s.id);
      if (users.length && !confirm(`${users.length} panel${users.length === 1 ? " extends" : "s extend"} "${s.id}". Remove it anyway? Those panels keep its query as their own.`)) return;
      for (const p of users) { p.query = rawQueryOf(p); p.base = ""; }
      d.searches.splice(d.searches.indexOf(s), 1); dirty(); refill();
    } });
    return el("div", { class: "base base-edit" }, id, qEd.el, range, reuse, rm);
  }
  function autosize(t) { t.style.height = "auto"; t.style.height = Math.min(t.scrollHeight + 2, 200) + "px"; }

  // ---- panels --------------------------------------------------------------------
  function panelNode(p) {
    const c = current;
    const tools = el("span", { class: "panel-tools" });
    tools.append(el("a", { class: "tool", title: "Open in search", text: "↗", href: "#", onclick: (e) => { e.preventDefault(); openInSearch(p); } }));
    tools.append(el("button", { class: "tool", title: "Download the result as CSV", text: "⤓", onclick: () => panelCSV(p) }));
    // A stats or timechart panel can be kept as a summary, so it reads
    // per-bucket rows over a long range (summaries.js, docs/SUMMARIES.md).
    if (window.LoglineSummaries && !c.editing && /\|\s*(stats|timechart)\b/i.test(rawQueryOf(p))) {
      tools.append(el("button", { class: "tool sm-speed", title: "Speed this up: keep this panel's search in a summary", "aria-label": "Speed this panel up with a summary",
        onclick: () => window.LoglineSummaries.speedUp({ query: queryOf(p), ...rangeOf(p), tz: tzOf(), title: p.title || "", from: `dashboard:${c.dash.id}/${p.id}` }) }, window.LoglineSummaries.icon("bolt")));
    }
    if (c.editing) {
      tools.append(el("button", { class: "tool", title: "Edit panel", text: "✎", onclick: () => openPanelEditor(p) }));
      tools.append(el("button", { class: "tool", title: "Duplicate panel", text: "⧉", onclick: () => duplicatePanel(p) }));
      tools.append(el("button", { class: "tool danger", title: "Remove panel", text: "×", onclick: () => removePanel(p) }));
    } else if (c.canEdit && !c.dash.builtin) {
      // From the view the panel editor saves the dashboard at once.
      tools.append(el("button", { class: "tool", title: "Edit this panel: its search, visualization and range; the change is saved at once", text: "✎", onclick: () => openPanelEditor(p) }));
    }
    const head = el("div", { class: "panel-head" }, el("span", { class: "panel-title", text: p.title || TYPE_NAME[p.type] || p.type }), el("span", { class: "panel-meta muted" }), tools);
    const body = el("div", { class: "panel-body" });
    const own = c.editing ? [] : (c.dash.inputs || []).filter((x) => x.panel === p.id);
    const inputs = own.length ? el("div", { class: "panel-inputs" }, ...own.map(inputControl)) : null;
    const content = el("div", { class: "grid-stack-item-content panel" }, head, inputs, body);
    const node = el("div", { class: "grid-stack-item", "gs-x": p.layout.x, "gs-y": p.layout.y, "gs-w": p.layout.w, "gs-h": p.layout.h, "gs-id": p.id, "gs-min-w": "2", "gs-min-h": "2" }, content);
    const entry = { node, head, body, chart: null, result: null, error: null };
    c.panels.set(p.id, entry);
    new ResizeObserver(() => { if (entry.chart) entry.chart.resize(); }).observe(body);
    return node;
  }
  function removePanel(p) {
    const c = current;
    if (!confirm(`Remove the panel "${p.title || p.id}"?`)) return;
    const entry = c.panels.get(p.id);
    if (entry) { if (entry.chart) entry.chart.dispose(); c.grid.removeWidget(entry.node, true); c.panels.delete(p.id); }
    c.dash.panels.splice(c.dash.panels.indexOf(p), 1);
    // Its inputs stay, for the whole dashboard.
    for (const inp of c.dash.inputs || []) if (inp.panel === p.id) delete inp.panel;
    if (c.refillInputs) c.refillInputs();
    dirty();
    if (!c.dash.panels.length) renderDashboard();
  }
  function duplicatePanel(p) {
    const np = clone(p);
    np.id = newPanelId();
    np.title = p.title ? p.title + " (copy)" : "";
    np.layout = { ...p.layout, y: maxY() };
    // The copy gets copies of the panel's own inputs, renamed in its search.
    const d = current.dash;
    for (const inp of (d.inputs || []).filter((x) => x.panel === p.id)) {
      let nid = inp.id + "_" + np.id;
      while (d.inputs.some((x) => x.id === nid)) nid += "x";
      d.inputs.push({ ...clone(inp), id: nid, panel: np.id });
      np.query = (np.query || "").replace(new RegExp("\\$" + inp.id + "\\$", "g"), "$" + nid + "$");
      if (np.earliest === "$" + inp.id + "$") np.earliest = np.latest = "$" + nid + "$";
    }
    if (current.refillInputs) current.refillInputs();
    addPanel(np);
  }
  function newPanelId() {
    let n = current.dash.panels.length + 1, id = "p" + n;
    while (current.dash.panels.some((x) => x.id === id)) id = "p" + (++n);
    return id;
  }
  const maxY = () => current.dash.panels.reduce((m, p) => Math.max(m, p.layout.y + p.layout.h), 0);
  function addPanel(p) {
    const c = current;
    const wasEmpty = !c.dash.panels.length;
    c.dash.panels.push(p);
    dirty();
    if (wasEmpty) { renderDashboard(); return; }
    const node = panelNode(p);
    $("dash-grid").append(node);
    c.grid.makeWidget(node);
    runPanels([p]);
  }

  function openInSearch(p) {
    location.hash = searchHash(queryOf(p), rangeOf(p));
  }
  function searchHash(query, range) {
    const q = new URLSearchParams();
    q.set("q", query); q.set("earliest", range.earliest); q.set("latest", range.latest);
    return "#" + q.toString();
  }
  // A click on a slice or a bar opens the search with that value added
  // to the search terms, when the category is a field the events have.
  function drilldown(p, field, value) {
    const opt = p.options || {};
    if (opt.drilldown === "none") return;
    if (opt.drilldown === "token") { if (opt.drilldown_token && value != null) setValue(opt.drilldown_token, String(value)); return; }
    if (opt.drilldown === "dashboard") {
      // The target opens over this panel's range with this dashboard's
      // chosen inputs (those it has keep their values) and the clicked
      // value in the input named.
      if (!opt.drilldown_dashboard) return;
      const range = rangeOf(p), q = new URLSearchParams();
      q.set("earliest", range.earliest); q.set("latest", range.latest);
      for (const [k, v] of Object.entries(current.values || {})) if (v !== "") q.set("in." + k, v);
      if (opt.drilldown_input && value != null) q.set("in." + opt.drilldown_input, String(value));
      location.hash = "#dashboards/" + encodeURIComponent(opt.drilldown_dashboard) + "?" + q.toString();
      return;
    }
    if (!field || value == null || field === "_time" || field.startsWith("_")) { openInSearch(p); return; }
    const query = queryOf(p);
    const term = `${field}=${quoteValue(value)}`;
    const idx = findFirstPipe(query);
    const q = idx < 0 ? `${query.trim()} ${term}` : `${query.slice(0, idx).trim()} ${term} ${query.slice(idx)}`;
    location.hash = searchHash(q, rangeOf(p));
  }

  // ---- running the searches ------------------------------------------------------
  // Panels on the same base search with the same range share one run of
  // it: the base runs once as a job, and each panel's own commands run
  // over the job's result in the engine (POST /api/v1/jobs/{id}/search),
  // so the dashboard costs one ClickHouse search per base, not one per
  // panel. A panel whose commands cannot run in the engine runs its own
  // search instead; so does every panel of a base that returns raw events
  // when the event cap cut them (the panels would see part of the data),
  // and a panel alone on its base, since one search beats a job and a
  // slice. Other panels with the same query
  // and range share one request. Requests run through a pool the size of
  // the account's search cap, so a dashboard never trips the 429 on its
  // own; a busy answer waits and retries.
  //
  // A base's job is kept once its panels are drawn (for the engine's job
  // TTL), and a later run that is not a refresh slices the kept result
  // again when the base's query (inputs in place) and range are the ones
  // it ran with: an input only the panels mention, a panel edited, added
  // or duplicated, a drilldown that sets such an input, all cost no new
  // base search. Refresh, the auto-refresh and the time picker run fresh
  // and drop the kept jobs; so does leaving the dashboard.
  async function runAll(opts) {
    const c = current;
    if (!c) return;
    clearTimeout(refreshTimer);
    setRan("running");
    await runPanels(c.dash.panels, opts);
    if (current !== c) return;
    setRan("ran " + fmtT(new Date().toISOString()).slice(11, 19));
    scheduleRefresh();
  }
  const keptKey = (base, query, range) => `${base.id}\u0000${query}\u0000${range.earliest}\u0000${range.latest}`;
  function dropKept() {
    for (const k of current.kept.values()) if (!k.reuse) dropJob(k.job);
    current.kept.clear();
  }
  async function runPanels(panels, opts) {
    const c = current;
    const fresh = !!(opts && opts.fresh);
    await loadCaps();
    const direct = new Map(), shared = new Map();
    const addDirect = (p, query, range) => {
      // A panel whose summary badge was turned off reads the events.
      const noSummary = !!(c.bypass && c.bypass.has(p.id));
      const key = `${query}\u0000${range.earliest}\u0000${range.latest}\u0000${noSummary}`;
      if (!direct.has(key)) direct.set(key, { query, range, panels: [], noSummary });
      direct.get(key).panels.push(p);
    };
    for (const p of panels) {
      const query = queryOf(p), range = rangeOf(p);
      const entry = c.panels.get(p.id);
      if (!entry) continue;
      if (!query) { showPanelError(p, { error: "This panel has no search." }); continue; }
      if (c.bypass && c.bypass.has(p.id)) {
        entry.head.querySelector(".panel-meta").textContent = "running";
        entry.node.classList.add("loading");
        addDirect(p, query, range);
        continue;
      }
      entry.head.querySelector(".panel-meta").textContent = "running";
      entry.node.classList.add("loading");
      const base = p.base ? c.dash.searches.find((s) => s.id === p.base) : null;
      if (base) c.baseRuns.delete(base.id);
      const own = subst((p.query || "").trim());
      if (base && (own === "" || own.startsWith("|"))) {
        const bq = subst(base.query.trim());
        const key = keptKey(base, bq, range);
        if (!shared.has(key)) shared.set(key, { base, query: bq, range, key, panels: [], own: new Map() });
        shared.get(key).panels.push(p);
        shared.get(key).own.set(p.id, own);
      } else {
        addDirect(p, query, range);
      }
    }
    // Kept jobs of the bases in this run go when the run is fresh or the
    // base's query or range moved on; the rest stay for their TTL.
    const bases = new Set([...shared.values()].map((g) => g.base.id));
    // A base that reuses results keeps its job for its TTL: a fresh run
    // asks the engine again, which answers it while it is young enough.
    for (const [key, k] of c.kept) if (bases.has(k.base) && (fresh || !shared.has(key))) { c.kept.delete(key); if (!k.reuse) dropJob(k.job); }
    const queue = [];
    for (const g of shared.values()) {
      // A panel alone on its base runs its own search, unless the base's
      // result is kept: slicing that costs no search at all.
      if (g.panels.length > 1 || c.kept.has(g.key) || g.base.reuse_s) queue.push(() => runShared(g));
      else addDirect(g.panels[0], queryOf(g.panels[0]), g.range);
    }
    for (const job of direct.values()) queue.push(() => runDirect(job));
    const worker = async () => {
      while (queue.length) {
        if (current !== c) return;
        await queue.shift()();
      }
    };
    await Promise.all(Array.from({ length: Math.min(caps, Math.max(1, queue.length)) }, worker));
    updateBaseStatus();
  }
  function showResult(p, body) {
    const entry = current.panels.get(p.id);
    if (!entry) return;
    entry.node.classList.remove("loading");
    if (!body) { showPanelError(p, { error: "search failed" }); return; }
    entry.error = null; entry.result = body;
    drawPanel(p);
  }
  async function runDirect(job) {
    const c = current;
    const res = await runSearch(job);
    if (current !== c) return;
    for (const p of job.panels) {
      if (!res.ok) showPanelError(p, res.body); else showResult(p, res.body);
    }
  }
  // One run of a base for the panels that share it: the base as a job,
  // waited for, then sliced per panel; the job is kept for the next run
  // that can use it. Panels the slice cannot serve run their own search,
  // one request per distinct query, still inside this worker's slot of
  // the pool.
  async function runShared(g) {
    const c = current;
    const ownSearch = [];
    const fail = (body) => { for (const p of g.panels) showPanelError(p, body); };
    let job = null, kept = c.kept.get(g.key), reused = false;
    if (kept) {
      // The kept job serves again, unless the engine has dropped it
      // (its TTL ran out, or the account's cap pushed it out).
      const r = await api(`/api/v1/jobs/${kept.job.id}`, { noAuthRedirect: true });
      if (current !== c) return;
      if (r.ok && r.body.job.state === "done") job = r.body.job;
      else { c.kept.delete(g.key); kept = null; }
    }
    if (!job) {
      const submit = await retrying(() => api("/api/v1/jobs", { body: { query: g.query, earliest: g.range.earliest, latest: g.range.latest, tz: tzOf(), limit: maxEvents, wait_s: 30, reuse_s: g.base.reuse_s || 0 } }));
      if (current !== c) return;
      job = submit.ok ? submit.body.job : null;
      reused = !!(submit.ok && submit.body.reused);
      if (!submit.ok) {
        if (submit.status === 400 && submit.body.kind !== "invalid") { fail(submit.body); return; } // the base itself is wrong
        ownSearch.push(...g.panels);
      }
    }
    if (job && !kept) {
      for (let polls = 0; (job.state === "queued" || job.state === "running") && polls < 8; polls++) {
        const r = await api(`/api/v1/jobs/${job.id}?wait=30`, { noAuthRedirect: true });
        if (current !== c) return;
        if (!r.ok) break;
        job = r.body.job;
      }
      if (job.state === "failed") { fail(job.error || { error: "the base search failed" }); dropJob(job); return; }
      if (job.state !== "done") { dropJob(job); fail({ error: "The base search did not finish in time.", kind: "timeout" }); return; }
      if (job.result.events && job.result.limited) { ownSearch.push(...g.panels); dropJob(job); job = null; }
      else { kept = { base: g.base.id, job, at: reused ? job.created : new Date().toISOString(), fresh: !reused, reused, reuse: !!g.base.reuse_s }; c.kept.set(g.key, kept); }
    }
    if (!ownSearch.length) {
      let sliced = 0;
      for (const p of g.panels) {
        const own = g.own.get(p.id);
        const r = own ? await api(`/api/v1/jobs/${job.id}/search`, { body: { query: own } }) : await api(`/api/v1/jobs/${job.id}/results`, { noAuthRedirect: true });
        if (current !== c) return;
        if (r.ok) { r.body.shared = true; showResult(p, r.body); sliced++; }
        else if (r.status === 400) ownSearch.push(p); // its commands cannot run over a result
        else showPanelError(p, r.body);
      }
      const runs = c.baseRuns.get(g.base.id) || [];
      runs.push({ elapsed_ms: job.result.elapsed_ms, count: job.result.count, limited: job.result.limited, panels: g.panels.length, sliced, kept: !kept.fresh, reused: kept.reused, at: kept.at });
      c.baseRuns.set(g.base.id, runs);
      kept.fresh = false;
    }
    const direct = new Map();
    for (const p of ownSearch) {
      const query = queryOf(p), key = query;
      if (!direct.has(key)) direct.set(key, { query, range: g.range, panels: [] });
      direct.get(key).panels.push(p);
    }
    for (const job of direct.values()) {
      await runDirect(job);
      if (current !== c) return;
    }
  }
  function dropJob(job) {
    if (job && job.id) api("/api/v1/jobs/" + job.id, { method: "DELETE", noAuthRedirect: true });
  }
  // A busy answer waits as long as the server asks and tries again, up to
  // four times.
  async function retrying(call) {
    for (let attempt = 0; ; attempt++) {
      const res = await call();
      if (res.status !== 429 || attempt === 3) return res;
      await new Promise((r) => setTimeout(r, 1000 * Math.max(1, res.body.retry_after_s || 1)));
    }
  }
  function runSearch(job) {
    const limit = Math.max(...job.panels.map((p) => p.type === "table" ? Number(p.options && p.options.rows) || 200 : p.type === "events" ? Number(p.options && p.options.rows) || 50 : 1000));
    return retrying(() => api("/api/search", { body: { query: job.query, earliest: job.range.earliest, latest: job.range.latest, tz: tzOf(), limit, no_summary: !!job.noSummary } }));
  }
  function showPanelError(p, body) {
    const entry = current.panels.get(p.id);
    if (!entry) return;
    entry.error = body; entry.result = null;
    if (entry.chart) { entry.chart.dispose(); entry.chart = null; }
    entry.node.classList.remove("loading");
    entry.head.querySelector(".panel-meta").textContent = "error";
    let text = body.error || "search failed";
    if (body.kind === "busy" && body.retry_after_s) text += `; try again in ${body.retry_after_s} s`;
    entry.body.replaceChildren(el("div", { class: "panel-error", text }));
  }
  function updateBaseStatus() {
    const c = current;
    if (!c || c.editing) return;
    for (const s of c.dash.searches) {
      const box = $("base-status-" + s.id);
      if (!box) continue;
      const users = c.dash.panels.filter((p) => p.base === s.id);
      const errors = users.map((p) => c.panels.get(p.id)).filter((e) => e && e.error);
      const done = users.map((p) => c.panels.get(p.id)).filter((e) => e && e.result);
      const runs = c.baseRuns.get(s.id) || [];
      const failed = errors.length ? `${errors.length} of ${users.length} panels failed: ${errors[0].error.error}` : "";
      if (runs.length) {
        const sliced = runs.reduce((n, r) => n + r.sliced, 0), own = users.length - sliced - errors.length;
        const parts = [runs.every((r) => r.reused) ? `reused from ${fmtT(runs[0].at).slice(11, 19)}` : runs.every((r) => r.kept) ? `kept from ${fmtT(runs[0].at).slice(11, 19)}` : `ran ${runs.length === 1 ? "once" : runs.length + " times (the ranges differ)"} in ${fmtMs(Math.max(...runs.map((r) => r.elapsed_ms)))}`,
          `${fmtNum(runs[0].count)} rows`, `sliced for ${sliced} panel${sliced === 1 ? "" : "s"}`];
        if (own > 0) parts.push(`${own} ran ${own === 1 ? "its" : "their"} own search`);
        if (runs.some((r) => r.limited)) parts.push("capped: the panels see part of the result");
        if (failed) parts.push(failed);
        box.textContent = parts.join(", ");
        box.className = failed ? "status bad" : runs.some((r) => r.limited) ? "status warn" : "status muted";
      } else if (failed) { box.textContent = failed; box.className = "status bad"; }
      else if (done.length) {
        const ms = Math.max(...done.map((e) => e.result.elapsed_ms));
        box.textContent = `${users.length} panel${users.length === 1 ? "" : "s"}, ${fmtT(done[0].result.earliest).slice(0, 16)} to ${fmtT(done[0].result.latest).slice(0, 16)}, slowest ${fmtMs(ms)}`;
        box.className = "status muted";
      }
    }
  }

  // ---- drawing -------------------------------------------------------------------
  // The result is shaped once: the category column (the first that is
  // not a number, _time first; the first column when every column is a
  // number, as `stats count by status` with numeric statuses; none when
  // there is only one, as `stats perc95(x)`), the numeric columns, and
  // whether the rows are a time series. Panel options can pick the fields
  // instead.
  function shape(res, opt) {
    const cols = res.columns || [];
    const rows = res.rows || [];
    const numeric = new Set(cols.filter((c) => rows.length && rows.every((r) => r[c] == null || typeof r[c] === "number")));
    const timed = cols[0] === "_time" && rows.every((r) => isTimeString(r._time));
    let x = opt.x && cols.includes(opt.x) ? opt.x : (timed ? "_time" : cols.find((c) => !numeric.has(c)) || (cols.length > 1 ? cols[0] : null));
    let series = Array.isArray(opt.series) && opt.series.length ? opt.series.filter((s) => cols.includes(s)) : cols.filter((c) => numeric.has(c) && c !== x);
    if (!series.length) series = cols.filter((c) => c !== x).slice(0, 1);
    return { cols, rows, x, series, timed: x === "_time" && timed, numeric };
  }
  function themeColors() {
    const cs = getComputedStyle(document.documentElement);
    const v = (n) => cs.getPropertyValue(n).trim();
    const palette = [];
    for (let i = 1; i <= 10; i++) { const c = v("--chart-" + i); if (c) palette.push(c); }
    return { text: v("--text"), muted: v("--muted"), border: v("--border"), panel: v("--panel"), ok: v("--ok"), warn: v("--warn"), bad: v("--bad"), accent: v("--accent"), palette };
  }
  const fmtMs = (ms) => ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(1) + " s";
  const fmtVal = (v, opt) => {
    if (v == null || v === "") return "—";
    if (typeof v !== "number") return String(v);
    const dec = opt.decimals != null && opt.decimals !== "" ? Number(opt.decimals) : (Number.isInteger(v) ? 0 : 2);
    return v.toLocaleString(undefined, { maximumFractionDigits: dec, minimumFractionDigits: 0 }) + (opt.unit ? " " + opt.unit : "");
  };
  function drawPanel(p) {
    const entry = current.panels.get(p.id);
    if (!entry || !entry.result) return;
    const res = entry.result, opt = p.options || {};
    const meta = entry.head.querySelector(".panel-meta");
    meta.textContent = `${fmtNum(res.count)} ${res.events ? "events" : "rows"}${res.limited ? " (capped)" : ""} · ${fmtMs(res.elapsed_ms)}${res.shared ? " from the base" : ""}`;
    // The summary badge: the panel read a summary (or was told not to);
    // a click reads the events instead, or summaries again.
    const bypassed = !!(current.bypass && current.bypass.has(p.id));
    if (window.LoglineSummaries && (res.summary || bypassed)) {
      const s = res.summary;
      const pct = s ? window.LoglineSummaries.share(s, res.earliest, res.latest) : 0;
      meta.append(" ", el("button", { type: "button", class: "sm-pbadge" + (s ? "" : " off"),
        title: s ? `From the summary ${s.name}: ${pct}% of the range. Click to read the events instead.` : "Reading the events; click to read summaries again.",
        "aria-label": s ? "Read from a summary; read the events instead" : "Read the events; use summaries again",
        onclick: () => { current.bypass = current.bypass || new Set(); if (bypassed) current.bypass.delete(p.id); else current.bypass.add(p.id); runPanels([p], { fresh: true }); } },
      window.LoglineSummaries.icon(s ? "bolt" : "layers")));
    }
    if (entry.chart) { entry.chart.dispose(); entry.chart = null; }
    entry.body.replaceChildren();
    if (!res.count) { entry.body.append(el("div", { class: "panel-empty muted", text: "No results in this time range." })); return; }
    try {
      switch (p.type) {
        case "table": return drawTable(entry, res, opt);
        case "single": return drawSingle(p, entry, res, opt);
        case "gauge": return drawGauge(p, entry, res, opt, themeColors());
        case "scatter": return drawScatter(p, entry, res, opt);
        case "heatmap": return drawHeatmap(p, entry, res, opt);
        case "map": return drawMap(p, entry, res, opt);
        case "events": return drawEvents(entry, res, opt);
        default: return drawChart(p, entry, res, opt);
      }
    } catch (err) {
      entry.body.replaceChildren(el("div", { class: "panel-error", text: "cannot draw: " + err }));
    }
  }
  function chartFor(entry) {
    const box = el("div", { class: "chart-box" });
    entry.body.append(box);
    entry.chart = echarts.init(box, null, { renderer: "canvas" });
    return entry.chart;
  }
  function baseOption(t) {
    return {
      color: t.palette, backgroundColor: "transparent", animationDuration: 500, useUTC: !!tzOf(),
      textStyle: { color: t.text, fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif" },
      tooltip: { backgroundColor: t.panel, borderColor: t.border, textStyle: { color: t.text }, confine: true },
      legend: { textStyle: { color: t.muted }, type: "scroll", bottom: 0, icon: "circle", itemWidth: 9, itemHeight: 9, pageTextStyle: { color: t.muted }, pageIconColor: t.muted, pageIconInactiveColor: t.border },
    };
  }
  const axisStyle = (t) => ({ axisLine: { lineStyle: { color: t.border } }, axisTick: { show: false }, axisLabel: { color: t.muted }, splitLine: { lineStyle: { color: t.border, type: "dashed" } } });
  const gradient = (color, vertical, a1, a2) => new echarts.graphic.LinearGradient(0, 0, vertical ? 0 : 1, vertical ? 1 : 0, [{ offset: 0, color: withAlpha(color, a1) }, { offset: 1, color: withAlpha(color, a2) }]);
  function withAlpha(hex, a) {
    const m = /^#([0-9a-f]{6})$/i.exec(hex.trim());
    if (!m) return hex;
    const n = parseInt(m[1], 16);
    return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
  }

  function drawChart(p, entry, res, opt) {
    const t = themeColors();
    const s = shape(res, opt);
    const chart = chartFor(entry);
    const legend = opt.legend !== false && (s.series.length > 1 || p.type === "pie");
    const option = baseOption(t);
    option.legend.show = legend;
    const w = entry.body.clientWidth, h = entry.body.clientHeight;
    if (p.type === "pie") {
      const limit = Number(opt.limit) || 10;
      const val = s.series[0];
      let data = s.rows.map((r) => ({ name: r[s.x] == null ? "null" : String(r[s.x]), value: Number(r[val]) || 0 }));
      if (data.length > limit) {
        const rest = data.slice(limit).reduce((a, d) => a + d.value, 0);
        data = data.slice(0, limit); if (rest > 0) data.push({ name: "other", value: rest });
      }
      const total = data.reduce((a, d) => a + d.value, 0);
      const donut = opt.donut !== false;
      const labels = opt.labels !== false && w > 420;
      option.tooltip.trigger = "item";
      option.tooltip.formatter = (x) => `${x.marker} ${x.name}: <b>${fmtVal(x.value, opt)}</b> (${x.percent}%)`;
      option.legend.orient = "vertical"; option.legend.right = 0; option.legend.top = "middle"; option.legend.bottom = null;
      option.series = [{
        type: "pie", data, radius: donut ? ["46%", "74%"] : ["0%", "74%"], center: [legend ? "40%" : "50%", "50%"],
        roseType: opt.rose ? "radius" : false, avoidLabelOverlap: true, padAngle: donut ? 1.5 : 0,
        itemStyle: { borderRadius: donut ? 6 : 2, borderColor: t.panel, borderWidth: 2 },
        label: { show: labels, color: t.muted, formatter: "{b}\n{d}%", fontSize: 11 }, labelLine: { show: labels, lineStyle: { color: t.border } },
        emphasis: { scale: true, scaleSize: 6, itemStyle: { shadowBlur: 16, shadowColor: "rgba(0,0,0,0.35)" } },
      }];
      if (donut) option.graphic = [{ type: "text", left: legend ? "40%" : "center", top: "middle", style: { text: fmtVal(total, opt), fill: t.text, font: "600 20px system-ui, sans-serif", textAlign: "center" } },
        { type: "text", left: legend ? "40%" : "center", top: "58%", style: { text: val, fill: t.muted, font: "11px system-ui, sans-serif", textAlign: "center" } }];
      if (donut && legend) option.graphic.forEach((g) => { g.left = null; g.x = w * 0.4; g.style.textAlign = "center"; });
      chart.setOption(L.canvasTooltip(option));
      chart.on("click", (x) => drilldown(p, s.x, x.name === "other" ? null : x.name));
      return;
    }
    const horizontal = p.type === "bar" && opt.horizontal;
    const stacked = !!opt.stacked;
    const cat = (r) => r[s.x] == null ? "null" : String(r[s.x]);
    const catAxis = { type: "category", data: s.timed ? undefined : s.rows.map(cat), ...axisStyle(t), axisLabel: { color: t.muted, hideOverlap: true, overflow: "truncate", width: horizontal ? 120 : undefined } };
    const timeAxis = { type: "time", ...axisStyle(t), axisLabel: { color: t.muted, hideOverlap: true }, splitLine: { show: false } };
    const valAxis = { type: "value", ...axisStyle(t), axisLine: { show: false }, min: opt.zero === false ? null : 0, axisLabel: { color: t.muted, formatter: (v) => fmtNum(v) } };
    const xAxis = horizontal ? valAxis : (s.timed ? timeAxis : catAxis);
    const yAxis = horizontal ? { ...catAxis, inverse: true } : valAxis;
    option.grid = { left: 8, right: 16, top: 16, bottom: legend ? 30 : 8, containLabel: true };
    option.tooltip.trigger = "axis";
    option.tooltip.axisPointer = { type: p.type === "bar" ? "shadow" : "line", lineStyle: { color: t.muted } };
    option.tooltip.valueFormatter = (v) => fmtVal(v, opt);
    if (s.timed) option.tooltip.formatter = (items) => fmtWall(items[0].axisValue) + items.map((i) => `<br>${i.marker} ${i.seriesName}: <b>${fmtVal(i.value[1], opt)}</b>`).join("");
    option.xAxis = xAxis; option.yAxis = yAxis;
    option.series = s.series.map((name, i) => {
      const color = t.palette[i % t.palette.length];
      const data = s.rows.map((r) => s.timed ? [wall(r._time), r[name] == null ? null : Number(r[name])] : (r[name] == null ? null : Number(r[name])));
      if (p.type === "bar") {
        return { name, type: "bar", data, stack: stacked ? "all" : undefined, barMaxWidth: 36,
          itemStyle: { borderRadius: horizontal ? [0, 4, 4, 0] : [4, 4, 0, 0], color: gradient(color, !horizontal, 1, 0.55) },
          label: opt.labels ? { show: true, position: horizontal ? "right" : "top", color: t.muted, fontSize: 10, formatter: (x) => fmtVal(x.value, opt) } : undefined,
          emphasis: { focus: "series" } };
      }
      const area = p.type === "area";
      return { name, type: "line", data, smooth: opt.smooth !== false ? 0.35 : false, showSymbol: !!opt.points, symbol: "circle", symbolSize: 6,
        stack: stacked ? "all" : undefined, connectNulls: false, lineStyle: { width: 2.2, color }, itemStyle: { color },
        areaStyle: area ? { color: gradient(color, true, 0.45, 0.02) } : undefined, emphasis: { focus: "series" } };
    });
    chart.setOption(L.canvasTooltip(option));
    chart.on("click", (x) => { if (!s.timed && x.componentType === "series") drilldown(p, s.x, x.name); });
  }

  function drawTable(entry, res, opt) {
    const cols = res.columns, rows = res.rows;
    const numeric = cols.map((c) => rows.every((r) => r[c] == null || typeof r[c] === "number"));
    const wrap = el("div", { class: "table-wrap panel-table" });
    const table = el("table", { class: "grid" });
    const tr = el("tr"); let sortCol = null, sortAsc = true;
    const tbody = el("tbody");
    const limit = Number(opt.rows) || 200;
    const fill = () => {
      tbody.replaceChildren();
      let list = rows.slice();
      if (sortCol != null) list.sort((a, b) => cmp(a[sortCol], b[sortCol]) * (sortAsc ? 1 : -1));
      for (const r of list.slice(0, limit)) {
        const x = el("tr");
        cols.forEach((c, i) => x.append(el("td", { class: numeric[i] ? "num" : isTimeString(r[c]) ? "time" : "", text: isTimeString(r[c]) && tzOf() ? fmtT(r[c]) : fmtCell(r[c]) })));
        tbody.append(x);
      }
    };
    cols.forEach((c, i) => {
      const th = el("th", { class: numeric[i] ? "num" : "", text: c, onclick: () => {
        if (sortCol === c) sortAsc = !sortAsc; else { sortCol = c; sortAsc = true; }
        [...tr.children].forEach((h) => h.classList.remove("sorted", "asc"));
        th.classList.add("sorted"); if (sortAsc) th.classList.add("asc");
        fill();
      } });
      tr.append(th);
    });
    table.append(el("thead", null, tr), tbody); wrap.append(table);
    fill();
    entry.body.append(wrap);
    if (rows.length > limit) entry.body.append(el("div", { class: "muted panel-note", text: `First ${fmtNum(limit)} of ${fmtNum(rows.length)} rows.` }));
  }

  // The number a single-value or gauge panel shows: the chosen field, or
  // the first numeric column, of the first row (a stats result) or, for
  // a time series, of the newest bucket. The newest bucket of a timechart
  // is usually still filling, so by default the one before it counts as
  // current (the "complete" option), and the one before that as previous.
  function pickValue(res, opt) {
    const s = shape(res, opt);
    const field = opt.value && s.cols.includes(opt.value) ? opt.value : (s.series.find((c) => s.numeric.has(c)) || s.series[0]);
    if (!s.timed) return { field, value: s.rows[0] ? s.rows[0][field] : null, prev: null, s };
    const rows = s.rows.filter((r) => r[field] != null);
    const skip = opt.complete !== false && rows.length > 2 ? 1 : 0;
    const row = rows[rows.length - 1 - skip], before = rows[rows.length - 2 - skip];
    return { field, value: row ? row[field] : null, prev: before ? before[field] : null, s };
  }
  const colorFor = (v, opt, t) => {
    if (typeof v !== "number") return t.accent;
    const warn = opt.warn !== "" && opt.warn != null ? Number(opt.warn) : null, bad = opt.bad !== "" && opt.bad != null ? Number(opt.bad) : null;
    const invert = !!opt.invert; // lower is worse
    if (bad != null && (invert ? v <= bad : v >= bad)) return t.bad;
    if (warn != null && (invert ? v <= warn : v >= warn)) return t.warn;
    return warn != null || bad != null ? t.ok : t.accent;
  };

  function drawSingle(p, entry, res, opt) {
    const t = themeColors();
    const { field, value, prev, s } = pickValue(res, opt);
    const color = colorFor(value, opt, t);
    const spark = s.timed && s.rows.length > 1 && opt.sparkline !== false;
    const box = el("div", { class: "single" + (spark ? " has-spark" : "") });
    const num = el("div", { class: "single-value", text: fmtVal(value, { decimals: opt.decimals }) });
    num.style.color = color;
    if (opt.unit) num.append(el("span", { class: "unit", text: opt.unit }));
    box.append(num, el("div", { class: "single-label muted", text: opt.label || field }));
    if (s.timed && typeof value === "number" && typeof prev === "number") {
      const diff = value - prev, pct = prev ? (100 * diff) / Math.abs(prev) : null;
      const up = diff > 0;
      const good = opt.invert ? !up : up;
      const delta = el("div", { class: "single-delta " + (diff === 0 ? "flat" : good ? "good" : "worse"), text: `${diff === 0 ? "→" : up ? "▲" : "▼"} ${fmtVal(Math.abs(diff), { decimals: opt.decimals })}${pct != null ? ` (${Math.abs(pct).toFixed(1)}%)` : ""} vs previous bucket` });
      box.append(delta);
    }
    entry.body.append(box);
    if (spark) {
      const sparkBox = el("div", { class: "single-spark" });
      entry.body.append(sparkBox);
      entry.chart = echarts.init(sparkBox, null, { renderer: "canvas" });
      entry.chart.setOption(L.canvasTooltip({
        backgroundColor: "transparent", animationDuration: 400, useUTC: !!tzOf(), grid: { left: 0, right: 0, top: 4, bottom: 0 },
        xAxis: { type: "time", show: false }, yAxis: { type: "value", show: false, min: opt.zero === false ? null : 0 },
        tooltip: { trigger: "axis", backgroundColor: t.panel, borderColor: t.border, textStyle: { color: t.text }, formatter: (i) => `${fmtWall(i[0].axisValue)}<br>${fmtVal(i[0].value[1], opt)}` },
        series: [{ type: "line", data: s.rows.map((r) => [wall(r._time), r[field] == null ? null : Number(r[field])]), smooth: 0.35, showSymbol: false,
          lineStyle: { width: 2, color }, areaStyle: { color: gradient(color, true, 0.4, 0.02) } }],
      }));
    }
  }

  function drawGauge(p, entry, res, opt, t) {
    const { field, value } = pickValue(res, opt);
    const v = typeof value === "number" ? value : 0;
    const min = opt.min !== "" && opt.min != null ? Number(opt.min) : 0;
    let max = opt.max !== "" && opt.max != null ? Number(opt.max) : 100;
    if (max <= min) max = min + 1;
    if (v > max && (opt.max === "" || opt.max == null)) max = Math.ceil(v * 1.2);
    const warn = opt.warn !== "" && opt.warn != null ? Number(opt.warn) : null, bad = opt.bad !== "" && opt.bad != null ? Number(opt.bad) : null;
    const frac = (x) => Math.min(1, Math.max(0, (x - min) / (max - min)));
    let bands;
    if (warn == null && bad == null) bands = [[1, withAlpha(t.border, 1)]];
    else if (opt.invert) bands = [[frac(bad != null ? bad : min), t.bad], [frac(warn != null ? warn : min), t.warn], [1, t.ok]].filter((b, i, a) => i === 0 || b[0] > a[i - 1][0]);
    else bands = [[frac(warn != null ? warn : bad), t.ok], [frac(bad != null ? bad : max), t.warn], [1, t.bad]].filter((b, i, a) => i === 0 || b[0] > a[i - 1][0]);
    const color = colorFor(v, opt, t);
    const chart = chartFor(entry);
    const size = Math.min(entry.body.clientWidth, entry.body.clientHeight * 1.5);
    const ring = Math.max(10, size * 0.05);
    chart.setOption({
      backgroundColor: "transparent", animationDuration: 700, animationEasing: "cubicOut",
      series: [{
        type: "gauge", min, max, startAngle: 210, endAngle: -30, radius: "92%", center: ["50%", "60%"], splitNumber: 5,
        axisLine: { roundCap: true, lineStyle: { width: ring, color: bands.map(([f, c]) => [f, withAlpha(c, 0.3)]) } },
        progress: { show: true, width: ring, roundCap: true, itemStyle: { color: gradient(color, false, 1, 0.7) } },
        pointer: { show: true, length: "60%", width: Math.max(4, size * 0.014), offsetCenter: [0, "6%"], icon: "path://M2,0 L-2,0 L-1,-100 L1,-100 Z", itemStyle: { color: t.text } },
        anchor: { show: true, size: ring, itemStyle: { color: t.panel, borderColor: t.text, borderWidth: 2 } },
        axisTick: { distance: -ring - 8, length: 5, lineStyle: { color: t.muted, width: 1 } },
        splitLine: { distance: -ring - 8, length: 9, lineStyle: { color: t.muted, width: 2 } },
        axisLabel: { distance: ring + 20, color: t.muted, fontSize: Math.max(9, size * 0.04), formatter: (x) => fmtNum(Math.round(x)) },
        title: { show: true, offsetCenter: [0, "56%"], color: t.muted, fontSize: Math.max(10, size * 0.045) },
        detail: { valueAnimation: true, offsetCenter: [0, "32%"], color, fontSize: Math.max(16, size * 0.12), fontWeight: 600, formatter: (x) => fmtVal(x, opt) },
        data: [{ value: v, name: opt.label || field }],
      }],
    });
  }
  // ---- scatter, heatmap, map, event list (D132-9) ---------------------------------
  const numCols = (res) => (res.columns || []).filter((c) => (res.rows || []).length && res.rows.every((r) => r[c] == null || typeof r[c] === "number"));
  const textCols = (res) => (res.columns || []).filter((c) => !numCols(res).includes(c));
  const pickCol = (res, want, fallback) => want && (res.columns || []).includes(want) ? want : fallback;

  // A scatter: x and y from two numeric columns (named, or the first two),
  // one series per value of a text column when there is one, and the
  // points sized by a third numeric column when named.
  function drawScatter(p, entry, res, opt) {
    const t = themeColors(), nums = numCols(res);
    const x = pickCol(res, opt.x, nums[0]), y = pickCol(res, opt.y, nums.find((c) => c !== x));
    if (!x || !y) throw new Error("a scatter needs two numeric columns");
    const group = pickCol(res, opt.group, textCols(res).find((c) => c !== "_time"));
    const size = pickCol(res, opt.size, "");
    const sizes = size ? res.rows.map((r) => Number(r[size]) || 0) : [];
    const smax = Math.max(1, ...sizes);
    const groups = new Map();
    for (const r of res.rows) {
      const g = group ? String(r[group] ?? "null") : y;
      if (!groups.has(g)) groups.set(g, []);
      groups.get(g).push([Number(r[x]), Number(r[y]), size ? Number(r[size]) || 0 : null, group ? r[group] : null]);
    }
    const chart = chartFor(entry), option = baseOption(t);
    option.legend.show = opt.legend !== false && groups.size > 1;
    option.grid = { left: 8, right: 16, top: 16, bottom: option.legend.show ? 30 : 8, containLabel: true };
    const valAxis = (name) => ({ type: "value", name, nameLocation: "middle", nameGap: 26, nameTextStyle: { color: t.muted }, scale: opt.zero === false, ...axisStyle(t), axisLabel: { color: t.muted, formatter: (v) => fmtNum(v) } });
    option.xAxis = valAxis(x); option.yAxis = { ...valAxis(y), nameGap: 40 };
    option.tooltip.trigger = "item";
    option.tooltip.formatter = (i) => `${i.marker} ${group ? i.seriesName + "<br>" : ""}${x}: <b>${fmtVal(i.value[0], opt)}</b><br>${y}: <b>${fmtVal(i.value[1], opt)}</b>${size ? `<br>${size}: <b>${fmtVal(i.value[2], opt)}</b>` : ""}`;
    option.series = [...groups].map(([name, data]) => ({ name, type: "scatter", data, symbolSize: size ? (v) => 6 + 26 * Math.sqrt(Math.max(0, v[2]) / smax) : 8,
      itemStyle: { opacity: 0.8 }, emphasis: { focus: "series" } }));
    chart.setOption(L.canvasTooltip(option));
    chart.on("click", (i) => { if (group && i.value) drilldown(p, group, i.value[3]); });
  }

  // A heatmap: from `stats count by a, b` (two text columns and a number)
  // or from `chart count over a by b` (a row column and one numeric
  // column per value of b).
  function drawHeatmap(p, entry, res, opt) {
    const t = themeColors(), nums = numCols(res), texts = textCols(res);
    let xs = [], ys = [], cells = [], xName, yName;
    const label = (v) => isTimeString(v) ? fmtT(v).slice(0, 16) : v == null ? "null" : String(v);
    const long = (opt.x && opt.y && opt.value) || (texts.length >= 2 && nums.length >= 1 && !(opt.x && !opt.y));
    if (long) {
      xName = pickCol(res, opt.x, texts[0]); yName = pickCol(res, opt.y, texts.find((c) => c !== xName));
      const vName = pickCol(res, opt.value, nums[0]);
      const xi = new Map(), yi = new Map();
      for (const r of res.rows) {
        const a = label(r[xName]), b = label(r[yName]);
        if (!xi.has(a)) { xi.set(a, xs.length); xs.push(a); }
        if (!yi.has(b)) { yi.set(b, ys.length); ys.push(b); }
        cells.push([xi.get(a), yi.get(b), r[vName] == null ? null : Number(r[vName]), r[xName]]);
      }
    } else {
      xName = pickCol(res, opt.x, res.columns[0]);
      ys = res.columns.filter((c) => c !== xName && nums.includes(c));
      yName = null;
      res.rows.forEach((r, i) => { xs.push(label(r[xName])); ys.forEach((c, j) => cells.push([i, j, r[c] == null ? null : Number(r[c]), r[xName]])); });
    }
    if (!xs.length || !ys.length) throw new Error("a heatmap needs two categories and a number");
    const vals = cells.map((c) => c[2]).filter((v) => v != null);
    const chart = chartFor(entry), option = baseOption(t);
    option.legend.show = false;
    option.grid = { left: 8, right: 16, top: 12, bottom: 44, containLabel: true };
    option.xAxis = { type: "category", data: xs, ...axisStyle(t), splitArea: { show: false }, axisLabel: { color: t.muted, hideOverlap: true } };
    option.yAxis = { type: "category", data: ys, ...axisStyle(t), axisLabel: { color: t.muted, overflow: "truncate", width: 120 } };
    option.visualMap = { min: Math.min(0, ...vals), max: Math.max(1, ...vals), calculable: false, orient: "horizontal", left: "center", bottom: 0, itemHeight: 120, itemWidth: 10,
      textStyle: { color: t.muted }, inRange: { color: [withAlpha(t.accent, 0.08), t.accent, t.warn, t.bad] } };
    option.tooltip.trigger = "item";
    option.tooltip.formatter = (i) => `${xs[i.value[0]]} · ${ys[i.value[1]]}<br><b>${fmtVal(i.value[2], opt)}</b>`;
    option.series = [{ type: "heatmap", data: cells, label: { show: !!opt.labels, color: t.text, fontSize: 10, formatter: (i) => fmtVal(i.value[2], { decimals: opt.decimals }) },
      itemStyle: { borderColor: t.panel, borderWidth: 1, borderRadius: 2 }, emphasis: { itemStyle: { borderColor: t.text } } }];
    chart.setOption(L.canvasTooltip(option));
    chart.on("click", (i) => { if (i.value) drilldown(p, xName, i.value[3]); });
  }

  // A map over Natural Earth's 110 m countries: points where the result
  // has latitude and longitude, else countries shaded by a value where a
  // column holds country names.
  let worldLoading = null;
  function loadWorld() {
    if (!worldLoading) worldLoading = fetch("/static/vendor/world-110m.json").then((r) => r.json()).then((geo) => { echarts.registerMap("world", geo); return geo; });
    return worldLoading;
  }
  const COUNTRY_ALIASES = {
    "united states": "United States of America", "usa": "United States of America", "us": "United States of America", "u.s.": "United States of America",
    "uk": "United Kingdom", "great britain": "United Kingdom", "britain": "United Kingdom", "czech republic": "Czechia",
    "ivory coast": "Côte d'Ivoire", "cote d'ivoire": "Côte d'Ivoire", "republic of korea": "South Korea", "korea, republic of": "South Korea", "korea": "South Korea",
    "russian federation": "Russia", "viet nam": "Vietnam", "iran, islamic republic of": "Iran", "bosnia and herzegovina": "Bosnia and Herz.",
    "central african republic": "Central African Rep.", "democratic republic of the congo": "Dem. Rep. Congo", "dr congo": "Dem. Rep. Congo",
    "republic of the congo": "Congo", "dominican republic": "Dominican Rep.", "equatorial guinea": "Eq. Guinea", "south sudan": "S. Sudan",
    "north macedonia": "Macedonia", "eswatini": "eSwatini", "swaziland": "eSwatini", "solomon islands": "Solomon Is.", "falkland islands": "Falkland Is.",
    "western sahara": "W. Sahara", "lao pdr": "Laos", "syrian arab republic": "Syria", "turkiye": "Turkey", "türkiye": "Turkey", "holland": "Netherlands",
  };
  function drawMap(p, entry, res, opt) {
    const box = el("div", { class: "chart-box" });
    entry.body.append(box);
    loadWorld().then((geo) => {
      if (!box.isConnected) return;
      const t = themeColors(), cols = res.columns || [], nums = numCols(res);
      const find = (want, names) => pickCol(res, want, cols.find((c) => names.includes(c.toLowerCase())));
      const lat = find(opt.lat, ["lat", "latitude"]), lon = find(opt.lon, ["lon", "lng", "long", "longitude"]);
      const value = pickCol(res, opt.value, nums.find((c) => c !== lat && c !== lon));
      const points = opt.mode === "points" || (opt.mode !== "countries" && lat && lon);
      entry.chart = echarts.init(box, null, { renderer: "canvas" });
      const option = baseOption(t);
      option.legend.show = false;
      option.tooltip.trigger = "item";
      const geoStyle = { itemStyle: { areaColor: withAlpha(t.border, 0.6), borderColor: t.panel, borderWidth: 0.6 }, emphasis: { itemStyle: { areaColor: withAlpha(t.accent, 0.35) }, label: { show: false } } };
      if (points) {
        if (!lat || !lon) throw new Error("points need latitude and longitude columns");
        const vals = value ? res.rows.map((r) => Number(r[value]) || 0) : [];
        const vmax = Math.max(1, ...vals);
        const label = textCols(res).find((c) => c !== lat && c !== lon && c !== "_time");
        option.geo = { map: "world", roam: true, ...geoStyle, select: { disabled: true } };
        option.tooltip.formatter = (i) => `${label ? i.data.name + "<br>" : ""}${i.value[1].toFixed(2)}, ${i.value[0].toFixed(2)}${value ? `<br>${value}: <b>${fmtVal(i.value[2], opt)}</b>` : ""}`;
        option.series = [{ type: "scatter", coordinateSystem: "geo",
          data: res.rows.filter((r) => r[lat] != null && r[lon] != null).map((r) => ({ name: label ? String(r[label]) : "", value: [Number(r[lon]), Number(r[lat]), value ? Number(r[value]) || 0 : 1], raw: label ? r[label] : null })),
          symbolSize: (v) => value ? 5 + 22 * Math.sqrt(Math.max(0, v[2]) / vmax) : 7, itemStyle: { color: t.accent, opacity: 0.75, borderColor: t.panel, borderWidth: 1 } }];
        entry.chart.setOption(L.canvasTooltip(option));
        entry.chart.on("click", (i) => { if (label && i.data) drilldown(p, label, i.data.raw); });
        return;
      }
      const names = new Map(geo.features.map((f) => [f.properties.name.toLowerCase(), f.properties.name]));
      const country = pickCol(res, opt.country, textCols(res).find((c) => c !== "_time"));
      if (!country || !value) throw new Error("countries need a column of country names and a number");
      const unknown = [];
      const data = [];
      for (const r of res.rows) {
        const raw = r[country] == null ? "" : String(r[country]).trim(), k = raw.toLowerCase();
        const name = names.get(k) || COUNTRY_ALIASES[k];
        if (!name) { if (raw) unknown.push(raw); continue; }
        data.push({ name, value: Number(r[value]) || 0, raw: r[country] });
      }
      const vals = data.map((d) => d.value);
      option.visualMap = { min: Math.min(0, ...vals), max: Math.max(1, ...vals), orient: "horizontal", left: "center", bottom: 0, itemHeight: 120, itemWidth: 10,
        textStyle: { color: t.muted }, inRange: { color: [withAlpha(t.accent, 0.15), t.accent, t.warn, t.bad] }, calculable: false };
      option.tooltip.formatter = (i) => `${i.name}: <b>${i.value == null || isNaN(i.value) ? "—" : fmtVal(i.value, opt)}</b>`;
      option.series = [{ type: "map", map: "world", roam: true, data, nameProperty: "name", ...geoStyle, select: { disabled: true } }];
      entry.chart.setOption(L.canvasTooltip(option));
      entry.chart.on("click", (i) => { if (i.data) drilldown(p, country, i.data.raw); });
      if (unknown.length) entry.body.append(el("div", { class: "muted panel-note", text: `Not on the map: ${unknown.slice(0, 5).join(", ")}${unknown.length > 5 ? ` and ${unknown.length - 5} more` : ""}` }));
    }).catch((err) => { entry.body.replaceChildren(el("div", { class: "panel-error", text: "cannot draw: " + err.message })); });
  }

  // An event list: raw events, newest first, as the search page shows
  // them, with chosen fields under each.
  function drawEvents(entry, res, opt) {
    const rows = (res.rows || []).slice();
    if (rows.length && rows[0]._time) rows.sort((a, b) => String(b._time).localeCompare(String(a._time)));
    const limit = Number(opt.rows) || 50;
    const fields = (opt.fields || "").split(",").map((x) => x.trim()).filter(Boolean);
    const list = el("div", { class: "event-list" + (opt.wrap === false ? " nowrap" : "") });
    for (const r of rows.slice(0, limit)) {
      const raw = r._raw != null ? String(r._raw) : Object.entries(r).filter(([k]) => k !== "_time").map(([k, v]) => `${k}=${fmtCell(v)}`).join(" ");
      list.append(el("div", { class: "event" },
        el("span", { class: "time muted", text: r._time ? fmtT(r._time) : "" }),
        el("span", { class: "raw", text: raw }),
        fields.length ? el("span", { class: "fields" }, ...fields.filter((f) => r[f] != null).map((f) => el("span", { class: "kv" }, el("span", { class: "muted", text: f + "=" }), el("span", { text: fmtCell(r[f]) })))) : null));
    }
    entry.body.append(list);
    if (rows.length > limit) entry.body.append(el("div", { class: "muted panel-note", text: `Newest ${fmtNum(limit)} of ${fmtNum(rows.length)} events.` }));
  }

  // ---- the panel editor -------------------------------------------------------
  // A dialog: the panel's search and settings on the left, a live preview
  // on the right. In the editor, Apply puts the panel on the grid and
  // nothing is saved until the dashboard is; from the view, where there
  // is no Save, Apply saves the dashboard at once, with the same
  // conflict check as the editor's Save.
  function field(label, input, hint) {
    return el("label", null, label, input, hint ? el("span", { class: "hint muted", text: hint }) : null);
  }
  function numInput(value, placeholder) {
    return el("input", { class: "small", type: "number", step: "any", value: value == null ? "" : value, placeholder: placeholder || "" });
  }
  function check(label, checked) {
    const c = el("input", { type: "checkbox" });
    c.checked = !!checked;
    return el("label", { class: "check" }, c, label);
  }
  function optionFields(type, opt) {
    const f = {};
    const rows = [];
    const add = (key, node) => { f[key] = node.querySelector("input, select, textarea") || node; rows.push(node); };
    if (type === "pie") {
      add("donut", check("Donut", opt.donut !== false));
      add("rose", check("Rose (radius by value)", opt.rose));
      add("labels", check("Labels on slices", opt.labels !== false));
      add("limit", field("Slices before \"other\"", numInput(opt.limit != null ? opt.limit : 10)));
    } else if (type === "bar") {
      add("horizontal", check("Horizontal bars", opt.horizontal));
      add("stacked", check("Stacked", opt.stacked));
      add("labels", check("Value labels", opt.labels));
      add("zero", check("Axis starts at zero", opt.zero !== false));
    } else if (type === "line" || type === "area") {
      add("smooth", check("Smooth lines", opt.smooth !== false));
      add("stacked", check("Stacked", opt.stacked));
      add("points", check("Show points", opt.points));
      add("zero", check("Axis starts at zero", opt.zero !== false));
    } else if (type === "table") {
      add("rows", field("Rows shown", numInput(opt.rows != null ? opt.rows : 200)));
    } else if (type === "scatter") {
      add("x", field("X field", el("input", { class: "small", value: opt.x || "", placeholder: "first numeric column" })));
      add("y", field("Y field", el("input", { class: "small", value: opt.y || "", placeholder: "second numeric column" })));
      add("group", field("Series field", el("input", { class: "small", value: opt.group || "", placeholder: "first text column, if any" })));
      add("size", field("Size field", el("input", { class: "small", value: opt.size || "", placeholder: "none: every point the same" })));
      add("zero", check("Axes start at zero", opt.zero !== false));
      add("legend", check("Legend", opt.legend !== false));
    } else if (type === "heatmap") {
      add("x", field("Columns (x)", el("input", { class: "small", value: opt.x || "", placeholder: "first text column" })));
      add("y", field("Rows (y)", el("input", { class: "small", value: opt.y || "", placeholder: "second text column, or the numeric columns" })));
      add("value", field("Value field", el("input", { class: "small", value: opt.value || "", placeholder: "first numeric column" })));
      add("labels", check("Values in the cells", opt.labels));
      add("decimals", field("Decimals", numInput(opt.decimals, "auto")));
    } else if (type === "map") {
      const mode = el("select", { class: "small" }, el("option", { value: "", text: "Points where there are coordinates, else countries" }), el("option", { value: "points", text: "Points (latitude and longitude)" }), el("option", { value: "countries", text: "Countries shaded by a value" }));
      mode.value = opt.mode || "";
      add("mode", field("Draw", mode));
      add("lat", field("Latitude field", el("input", { class: "small", value: opt.lat || "", placeholder: "lat or latitude" })));
      add("lon", field("Longitude field", el("input", { class: "small", value: opt.lon || "", placeholder: "lon, lng or longitude" })));
      add("country", field("Country field", el("input", { class: "small", value: opt.country || "", placeholder: "first text column" }), "country names, such as Germany or United States"));
      add("value", field("Value field", el("input", { class: "small", value: opt.value || "", placeholder: "first numeric column" })));
      add("decimals", field("Decimals", numInput(opt.decimals, "auto")));
    } else if (type === "events") {
      add("rows", field("Events shown", numInput(opt.rows != null ? opt.rows : 50)));
      add("fields", field("Fields under each event", el("input", { class: "small", value: opt.fields || "", placeholder: "host, status (optional)" }), "comma-separated"));
      add("wrap", check("Wrap long events", opt.wrap !== false));
    } else if (type === "gauge" || type === "single") {
      add("value", field("Value field", el("input", { class: "small", value: opt.value || "", placeholder: "first numeric column" })));
      add("label", field("Caption", el("input", { class: "small", value: opt.label || "", placeholder: "the field name" })));
      add("unit", field("Unit", el("input", { class: "small", value: opt.unit || "", placeholder: "ms, %, GB" })));
      add("decimals", field("Decimals", numInput(opt.decimals, "auto")));
      if (type === "gauge") {
        add("min", field("Minimum", numInput(opt.min != null ? opt.min : 0)));
        add("max", field("Maximum", numInput(opt.max != null ? opt.max : 100)));
      }
      add("warn", field("Amber from", numInput(opt.warn, "none")));
      add("bad", field("Red from", numInput(opt.bad, "none")));
      add("invert", check("Lower is worse", opt.invert));
      add("complete", check("Skip the newest, still-filling bucket of a time series", opt.complete !== false));
      if (type === "single") { add("sparkline", check("Sparkline for time series", opt.sparkline !== false)); add("zero", check("Sparkline starts at zero", opt.zero !== false)); }
    }
    if (["pie", "bar", "line", "area"].includes(type)) {
      add("x", field("Category field", el("input", { class: "small", value: opt.x || "", placeholder: "auto: _time or the first text column" })));
      add("series", field("Value fields", el("input", { class: "small", value: Array.isArray(opt.series) ? opt.series.join(", ") : "", placeholder: "auto: every numeric column" }), "comma-separated"));
      add("legend", check("Legend", opt.legend !== false));
    }
    if (type === "pie" || type === "bar" || type === "line" || type === "area") {
      add("decimals", field("Decimals", numInput(opt.decimals, "auto")));
      add("unit", field("Unit", el("input", { class: "small", value: opt.unit || "", placeholder: "" })));
    }
    if (["pie", "bar", "heatmap", "map", "scatter"].includes(type)) {
      const dd = el("select", { class: "small" }, el("option", { value: "search", text: "Open in search with the value added" }), el("option", { value: "token", text: "Set a dashboard input to the value" }),
        el("option", { value: "dashboard", text: "Open another dashboard with the value" }), el("option", { value: "none", text: "Nothing" }));
      dd.value = opt.drilldown || "search";
      add("drilldown", field(type === "pie" || type === "bar" ? "Click on a slice or bar" : type === "map" ? "Click on a country or point" : type === "heatmap" ? "Click on a cell (its column's value)" : "Click on a point (its series' value)", dd));
      const tok = el("select", { class: "small" });
      for (const inp of current.dash.inputs || []) tok.append(el("option", { value: inp.id, text: `$${inp.id}$${inp.label ? " (" + inp.label + ")" : ""}` }));
      if (!tok.options.length) tok.append(el("option", { value: "", text: "no inputs defined yet" }));
      tok.value = opt.drilldown_token || (tok.options[0] ? tok.options[0].value : "");
      const tokField = field("Input to set", tok);
      add("drilldown_token", tokField);
      // Another dashboard: the target and its input that takes the value.
      const target = el("select", { class: "small" }, el("option", { value: opt.drilldown_dashboard || "", text: opt.drilldown_dashboard || "loading" }));
      dashboardsList().then((list) => {
        const keep = target.value;
        target.replaceChildren(...list.filter((x) => x.id !== current.dash.id).map((x) => el("option", { value: x.id, text: x.title })));
        if (keep && ![...target.options].some((o) => o.value === keep)) target.append(el("option", { value: keep, text: keep + " (not found)" }));
        target.value = keep || (target.options[0] ? target.options[0].value : "");
      });
      const targetField = field("Dashboard to open", target, "with this panel's range and the inputs it shares with this one");
      add("drilldown_dashboard", targetField);
      const targetInput = field("Its input that takes the value", el("input", { class: "small", value: opt.drilldown_input || "", placeholder: "input id there, such as host" }));
      add("drilldown_input", targetInput);
      const syncDD = () => { tokField.hidden = dd.value !== "token"; targetField.hidden = targetInput.hidden = dd.value !== "dashboard"; };
      syncDD();
      dd.addEventListener("change", syncDD);
    }
    const read = () => {
      const o = {};
      for (const [k, input] of Object.entries(f)) {
        if (input.type === "checkbox") o[k] = input.checked;
        else if (input.type === "number") o[k] = input.value === "" ? "" : Number(input.value);
        else if (k === "series") o[k] = input.value.split(",").map((x) => x.trim()).filter(Boolean);
        else o[k] = input.value.trim();
      }
      return o;
    };
    return { rows, read };
  }

  function openPanelEditor(existing) {
    const c = current, d = c.dash;
    const p = existing ? clone(existing) : { id: newPanelId(), title: "", type: "line", base: d.searches[0] ? d.searches[0].id : "", query: d.searches[0] ? "| timechart count" : "index=* | timechart count", earliest: "", latest: "", layout: { x: 0, y: maxY(), w: 6, h: 4 }, options: {} };
    p.options = p.options || {};
    const overlay = el("div", { class: "modal-overlay" });
    const form = el("div", { class: "panel-form" });
    const preview = el("div", { class: "panel-preview" });
    const dialog = el("div", { class: "modal" }, form, preview);
    overlay.append(dialog);

    const title = el("input", { class: "small", value: p.title, placeholder: TYPE_NAME[p.type], maxlength: "200" });
    const type = el("select", { class: "small" });
    for (const [v, label] of TYPES) type.append(el("option", { value: v, text: label }));
    type.value = p.type;
    const source = el("select", { class: "small" });
    source.append(el("option", { value: "", text: "Its own search" }));
    for (const s of d.searches) source.append(el("option", { value: s.id, text: `Extend base search "${s.id}"` }));
    source.value = p.base && d.searches.some((s) => s.id === p.base) ? p.base : "";
    const query = el("textarea", { class: "q", rows: "3", spellcheck: "false" });
    query.value = p.query || "";
    // The editor over the box, completing the columns of the last preview.
    const queryEd = window.LoglineEditor.attach(query, { fields: () => (previewEntry.result && previewEntry.result.columns) || [] });
    const baseHint = el("div", { class: "base-hint muted" });
    const tokHint = el("div", { class: "hint muted" });
    const syncSource = () => {
      const base = d.searches.find((s) => s.id === source.value);
      baseHint.textContent = base ? base.query : "";
      baseHint.hidden = !base;
      query.placeholder = base ? "| stats count by status   (commands added to the base search; empty for the base result)" : "index=web | timechart count";
      const toks = (d.inputs || []).filter((x) => x.type !== "time" && (!x.panel || x.panel === p.id)).map((x) => "$" + x.id + "$");
      tokHint.textContent = toks.length ? "Inputs: " + toks.join(" ") : "";
      tokHint.hidden = !toks.length;
    };
    syncSource();
    source.addEventListener("change", () => {
      const wasBase = !!p.base, base = d.searches.find((s) => s.id === source.value);
      if (base && !wasBase) { const q = query.value.trim(); const i = findFirstPipe(q); query.value = i >= 0 ? q.slice(i) : ""; }
      else if (!base && wasBase) { const prev = d.searches.find((s) => s.id === p.base); query.value = ((prev ? prev.query : "") + " " + query.value).trim(); }
      p.base = source.value;
      syncSource();
    });
    let rangeVal = { earliest: p.earliest || "", latest: p.latest || "" };
    const range = rangeSelect(rangeVal.earliest, rangeVal.latest, (ne, nl) => { rangeVal = { earliest: ne, latest: nl }; }, true, timeInputs());
    const optBox = el("div", { class: "options" });
    let opts = optionFields(p.type, p.options);
    const fillOpts = () => { opts = optionFields(type.value, type.value === p.type ? p.options : {}); optBox.replaceChildren(el("h4", { text: TYPE_NAME[type.value] + " settings" }), ...opts.rows); };
    fillOpts();
    type.addEventListener("change", () => { fillOpts(); if (title.placeholder) title.placeholder = TYPE_NAME[type.value]; });
    const msg = el("div", { class: "msg bad", hidden: "" });

    const readPanel = () => {
      const np = clone(p);
      np.title = title.value.trim(); np.type = type.value; np.base = source.value; np.query = query.value.trim();
      np.earliest = rangeVal.earliest; np.latest = rangeVal.latest; np.options = opts.read();
      return np;
    };
    // The preview draws through the same code as the grid, with a stand-in
    // entry that is not in the panel map.
    const previewEntry = { node: el("div"), head: el("div", { class: "panel-head" }, el("span", { class: "panel-title" }), el("span", { class: "panel-meta muted" })), body: el("div", { class: "panel-body" }), chart: null, result: null };
    preview.append(el("div", { class: "panel preview-panel" }, previewEntry.head, previewEntry.body));
    new ResizeObserver(() => { if (previewEntry.chart) previewEntry.chart.resize(); }).observe(previewEntry.body);
    let previewTimer = null;
    const runPreview = async () => {
      const np = readPanel();
      msg.hidden = true;
      previewEntry.head.querySelector(".panel-title").textContent = np.title || TYPE_NAME[np.type];
      const q = queryOf(np);
      if (!q) { previewEntry.body.replaceChildren(el("div", { class: "panel-error", text: "Enter a search." })); return; }
      previewEntry.head.querySelector(".panel-meta").textContent = "running";
      const res = await runSearch({ query: q, range: rangeOf(np), panels: [np] });
      if (!overlay.isConnected) return;
      if (!res.ok) { previewEntry.head.querySelector(".panel-meta").textContent = "error"; previewEntry.body.replaceChildren(el("div", { class: "panel-error", text: res.body.error || "search failed" })); return; }
      previewEntry.result = res.body;
      const saveMap = c.panels.get(np.id);
      c.panels.set(np.id, previewEntry);
      try { drawPanel(np); } finally { if (saveMap) c.panels.set(np.id, saveMap); else c.panels.delete(np.id); }
    };
    const redraw = () => {
      // Settings change: redraw from the last preview result without a search.
      if (!previewEntry.result) return;
      const np = readPanel();
      const saveMap = c.panels.get(np.id);
      c.panels.set(np.id, previewEntry);
      try { drawPanel(np); } finally { if (saveMap) c.panels.set(np.id, saveMap); else c.panels.delete(np.id); }
    };
    optBox.addEventListener("change", redraw);
    optBox.addEventListener("input", () => { clearTimeout(previewTimer); previewTimer = setTimeout(redraw, 400); });
    type.addEventListener("change", redraw);
    title.addEventListener("input", () => { previewEntry.head.querySelector(".panel-title").textContent = title.value || TYPE_NAME[type.value]; });
    query.addEventListener("keydown", (e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); runPreview(); } });

    const close = () => { if (previewEntry.chart) previewEntry.chart.dispose(); overlay.remove(); document.removeEventListener("keydown", onKey); };
    const onKey = (e) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
    const applyBtn = el("button", { class: "small primary", text: existing ? (c.editing ? "Apply" : "Apply and save") : "Add to dashboard" });
    const apply = async () => {
      const np = readPanel();
      if (!queryOf(np)) { msg.textContent = "Enter a search."; msg.hidden = false; return; }
      if (np.base && np.query && !np.query.startsWith("|")) { msg.textContent = "Commands added to a base search start with a pipe."; msg.hidden = false; return; }
      if (!c.editing) {
        const before = clone(existing);
        Object.assign(existing, np);
        applyBtn.disabled = true;
        const res = await api("/api/dashboards/" + encodeURIComponent(d.id), { method: "PUT", body: clone(d) });
        applyBtn.disabled = false;
        if (current !== c) return;
        if (!res.ok) {
          Object.assign(existing, before);
          msg.textContent = res.body.error || "save failed"; msg.hidden = false;
          if (res.status === 409 && confirm(res.body.error + "\n\nReload the saved copy? Your change here would be lost.")) { close(); teardown(); route(location.hash); }
          return;
        }
        const saved = res.body.dashboard;
        c.saved = saved; d.updated_at = saved.updated_at; d.updated_by = saved.updated_by;
      }
      close();
      if (existing) {
        Object.assign(existing, np);
        const entry = c.panels.get(existing.id);
        if (entry) entry.head.querySelector(".panel-title").textContent = existing.title || TYPE_NAME[existing.type];
        dirty();
        runPanels([existing]);
      } else addPanel(np);
    };
    applyBtn.addEventListener("click", apply);
    form.append(
      el("h3", { text: existing ? "Edit panel" : "New panel" }),
      c.editing ? "" : el("div", { class: "hint muted", text: "Apply and save stores the dashboard with this change and reruns the panel." }),
      field("Title", title),
      field("Visualization", type),
      field("Search", source),
      baseHint,
      queryEd.el,
      tokHint,
      el("div", { class: "row" }, field("Time range", range)),
      optBox,
      msg,
      el("div", { class: "actions" },
        el("button", { class: "small", text: "Preview", onclick: runPreview }),
        el("span", { class: "spacer" }),
        applyBtn,
        el("button", { class: "small", text: "Cancel", onclick: close })));
    overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
    document.body.append(overlay);
    query.focus();
    if (queryOf(p)) runPreview();
  }

  // ---- reports and embed links (D132-12, 13) ----------------------------------------
  // A dialog for those who can edit the dashboard: its scheduled reports
  // (saved with the dashboard) and its embed links (made and revoked at
  // once; a link is shown only when it is made).
  async function openSharingDialog() {
    const c = current, d = c.dash;
    const overlay = el("div", { class: "modal-overlay" });
    const close = () => { overlay.remove(); document.removeEventListener("keydown", onKey); };
    const onKey = (e) => { if (e.key === "Escape") close(); };
    document.addEventListener("keydown", onKey);
    const reports = clone(d.reports || []);
    const repBox = el("div", { class: "reports" });
    const repMsg = el("div", { class: "msg", hidden: "" });
    let states = {};
    const stateLine = (r) => {
      const s = states[r.id];
      if (!s) return "Not saved yet.";
      const parts = [];
      if (r.paused) parts.push("paused");
      else if (s.next) parts.push(`next ${fmtT(s.next).slice(0, 16)}${s.schedule ? " (" + s.schedule + ")" : ""}`);
      if (s.last) parts.push(s.last.ok ? `last sent ${fmtT(s.last.last_run).slice(0, 16)}, ${fmtNum(s.last.bytes || 0)} bytes` : `last run failed ${fmtT(s.last.last_run).slice(0, 16)}: ${s.last.error}`);
      return parts.join("; ") || "Not run yet.";
    };
    const fillReports = () => {
      repBox.replaceChildren();
      reports.forEach((r, i) => {
        const cron = el("input", { class: "small mono", value: r.cron || "", placeholder: "0 8 * * 1-5", title: "minute hour day month weekday, in the dashboard's time zone" });
        cron.addEventListener("input", () => { r.cron = cron.value.trim(); });
        const to = el("input", { class: "small to", value: (r.to || []).join(", "), placeholder: "ops@example.com, lead@example.com" });
        to.addEventListener("input", () => { r.to = to.value.split(",").map((x) => x.trim()).filter(Boolean); });
        const fmt = el("select", { class: "small" }, el("option", { value: "pdf", text: "PDF" }), el("option", { value: "svg", text: "SVG image" }));
        fmt.value = r.format || "pdf";
        fmt.addEventListener("change", () => { r.format = fmt.value; });
        const range = rangeSelect(r.earliest || "", r.latest || "", (ne, nl) => { r.earliest = ne; r.latest = nl; }, true);
        const subject = el("input", { class: "small", value: r.subject || "", placeholder: `Subject (Logline report: ${d.title})` });
        subject.addEventListener("input", () => { r.subject = subject.value; });
        const paused = check("Paused", r.paused);
        paused.querySelector("input").addEventListener("change", (e) => { r.paused = e.target.checked; });
        repBox.append(el("div", { class: "report-edit" },
          el("div", { class: "row" }, field("Schedule", cron), field("To", to), field("As", fmt), field("Range", range)),
          el("div", { class: "row" }, field("Subject", subject), paused,
            el("button", { class: "small danger", text: "Remove", onclick: () => { reports.splice(i, 1); fillReports(); } })),
          el("div", { class: "muted hint", text: stateLine(r) })));
      });
      if (!reports.length) repBox.append(el("p", { class: "muted", text: "No reports. A report mails this dashboard, drawn as you would see it with its default inputs, to the addresses you give on a schedule." }));
    };
    const saveReports = async () => {
      const body = clone(c.saved || d);
      body.reports = reports.map((r) => ({ ...r }));
      const res = await api("/api/dashboards/" + encodeURIComponent(d.id), { method: "PUT", body });
      repMsg.hidden = false;
      if (!res.ok) { repMsg.className = "msg bad"; repMsg.textContent = res.body.error || "save failed"; return; }
      c.saved = res.body.dashboard; d.reports = clone(c.saved.reports || []); d.updated_at = c.saved.updated_at;
      reports.splice(0, reports.length, ...clone(d.reports));
      repMsg.className = "msg ok"; repMsg.textContent = "Saved.";
      await loadStates(); fillReports();
    };
    const loadStates = async () => {
      const r = await api(`/api/dashboards/${encodeURIComponent(d.id)}/reports`, { noAuthRedirect: true });
      states = r.ok ? r.body.reports || {} : {};
    };
    await loadStates();
    fillReports();

    const embBox = el("div", { class: "embeds" });
    const made = el("div", { class: "embed-made", hidden: "" });
    const fillEmbeds = async () => {
      const r = await api(`/api/dashboards/${encodeURIComponent(d.id)}/embeds`, { noAuthRedirect: true });
      const list = r.ok ? r.body.embeds || [] : [];
      embBox.replaceChildren(...(list.length ? list.map((e) => el("div", { class: "embed-row" },
        el("span", { text: e.panel_title || e.panel }),
        el("span", { class: "muted", text: `made by ${e.created_by} ${fmtT(e.created).slice(0, 16)} · ${fmtNum(e.draws)} draw${e.draws === 1 ? "" : "s"}${e.last_draw && !e.last_draw.startsWith("0001") ? ", last " + fmtT(e.last_draw).slice(0, 16) : ""}` }),
        el("button", { class: "small danger", text: "Revoke", onclick: async () => {
          if (!confirm("Revoke this link? Pages that show it will show an error.")) return;
          const del = await api(`/api/dashboards/${encodeURIComponent(d.id)}/embeds/${encodeURIComponent(e.id)}`, { method: "DELETE" });
          if (del.ok) fillEmbeds();
        } })))
        : [el("p", { class: "muted", text: "No embed links." })]));
    };
    const panelPick = el("select", { class: "small" }, ...d.panels.map((p) => el("option", { value: p.id, text: p.title || p.id })));
    const makeLink = el("button", { class: "small primary", text: "Make a link", disabled: !canShare() || !d.panels.length ? "" : null, title: canShare() ? "" : "Making a link needs the dashboards.share capability", onclick: async () => {
      const r = await api(`/api/dashboards/${encodeURIComponent(d.id)}/embeds`, { body: { panel: panelPick.value } });
      if (!r.ok) { made.hidden = false; made.replaceChildren(el("div", { class: "msg bad", text: r.body.error || "could not make the link" })); return; }
      const url = location.origin + r.body.url;
      const link = el("input", { class: "small mono", value: url, readonly: "" });
      const frame = el("input", { class: "small mono", value: `<iframe src="${url}" width="800" height="400" style="border:0"></iframe>`, readonly: "" });
      const copy = (input) => el("button", { class: "small", text: "Copy", onclick: () => { input.select(); navigator.clipboard && navigator.clipboard.writeText(input.value); } });
      made.hidden = false;
      made.replaceChildren(el("div", { class: "msg ok", text: "This link is shown once. Anyone who has it sees this panel as the dashboard's owner sees it, without signing in." }),
        field("Link", el("div", { class: "row" }, link, copy(link))), field("To frame it", el("div", { class: "row" }, frame, copy(frame))),
        field("The image alone", el("div", { class: "row" }, el("input", { class: "small mono", value: url + ".svg", readonly: "" }))));
      fillEmbeds();
    } });
    await fillEmbeds();

    overlay.append(el("div", { class: "modal small-modal sharing-modal" }, el("div", { class: "panel-form" },
      el("h3", { text: "Reports and embed links" }),
      el("h4", { text: "Scheduled reports" }),
      el("div", { class: "muted hint", text: `Run as ${d.owner}, over the dashboard's range unless a report sets its own, in ${d.tz || "UTC"}; mailed through Settings, Email. Scheduling needs the searches.schedule and alerts.write capabilities.` }),
      repBox,
      el("div", { class: "actions" }, el("button", { class: "small", text: "Add report", onclick: () => { reports.push({ cron: "0 8 * * 1-5", to: [], format: "pdf" }); fillReports(); } }),
        el("span", { class: "spacer" }), repMsg, el("button", { class: "small primary", text: "Save reports", onclick: saveReports })),
      el("h4", { text: "Embed links" }),
      el("div", { class: "muted hint", text: "A secret link that draws one panel on another page, without signing in, refreshed at most once a minute." }),
      embBox,
      el("div", { class: "row" }, panelPick, makeLink),
      made,
      el("div", { class: "actions" }, el("span", { class: "spacer" }), el("button", { class: "small", text: "Close", onclick: close })))));
    overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
    document.body.append(overlay);
  }

  // ---- theme and exports -------------------------------------------------------
  L.theme.listeners.push(() => {
    if (!current) return;
    for (const p of current.dash.panels) if (current.panels.get(p.id) && current.panels.get(p.id).result) drawPanel(p);
  });
  // ---- add a search-page result as a panel ---------------------------------------
  async function addFromSearch(q, range, res) {
    if (!canCreate()) return;
    const list = await api("/api/dashboards");
    const mine = ((list.ok && list.body.dashboards) || []).filter((d) => d.can_edit);
    const overlay = el("div", { class: "modal-overlay" });
    const pick = el("select", { class: "small" });
    for (const d of mine) pick.append(el("option", { value: d.id, text: d.title }));
    pick.append(el("option", { value: "", text: "A new dashboard" }));
    const title = el("input", { class: "small", placeholder: "Panel title" });
    const dashTitle = el("input", { class: "small", placeholder: "New dashboard" });
    const dashTitleField = field("Dashboard title", dashTitle);
    const syncPick = () => { dashTitleField.hidden = pick.value !== ""; };
    pick.addEventListener("change", syncPick);
    const type = el("select", { class: "small" });
    for (const [v, label] of TYPES) type.append(el("option", { value: v, text: label }));
    const timed = res.columns && res.columns[0] === "_time";
    type.value = res.events ? "table" : timed ? (res.columns.length > 2 ? "line" : "area") : (res.columns.length === 2 && res.rows.length <= 12 ? "pie" : res.columns.length <= 3 ? "bar" : "table");
    const msg = el("div", { class: "msg bad", hidden: "" });
    const close = () => overlay.remove();
    const add = async () => {
      const panel = { id: "", title: title.value.trim(), type: type.value, query: q, earliest: "", latest: "", layout: { x: 0, y: 0, w: 6, h: 4 }, options: {} };
      let d;
      if (pick.value) {
        const got = await api("/api/dashboards/" + encodeURIComponent(pick.value));
        if (!got.ok) { msg.textContent = got.body.error; msg.hidden = false; return; }
        d = got.body.dashboard;
        panel.layout.y = d.panels.reduce((m, p) => Math.max(m, p.layout.y + p.layout.h), 0);
        d.panels.push(panel);
        const put = await api("/api/dashboards/" + encodeURIComponent(d.id), { method: "PUT", body: d });
        if (!put.ok) { msg.textContent = put.body.error; msg.hidden = false; return; }
      } else {
        const made = await createFrom({ title: dashTitle.value.trim() || "New dashboard", earliest: range.earliest, latest: range.latest, searches: [], panels: [panel] });
        if (!made) return;
        d = made;
      }
      close();
      location.hash = "#dashboards/" + encodeURIComponent(d.id);
    };
    overlay.append(el("div", { class: "modal small-modal" }, el("div", { class: "panel-form" },
      el("h3", { text: "Add to a dashboard" }),
      el("div", { class: "base-hint muted", text: q }),
      field("Dashboard", pick), dashTitleField, field("Title", title), field("Visualization", type), msg,
      el("div", { class: "actions" }, el("span", { class: "spacer" }), el("button", { class: "small primary", text: "Add", onclick: add }), el("button", { class: "small", text: "Cancel", onclick: close })))));
    overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
    document.body.append(overlay);
    syncPick();
    title.focus();
  }

  window.LoglineDashboards = { route, teardown, addFromSearch };
})();
