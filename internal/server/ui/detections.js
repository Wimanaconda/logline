/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The Detections page (docs/DETECTIONS.md): Sigma rules imported by
   dropping files, a folder or a zip, picking them, pasting YAML or
   giving a URL; one review screen with each rule's search and its
   problems in words before anything is stored; the rules with their
   state, last run and firings, enabled, disabled, tested and deleted
   one at a time or in bulk; a side panel for a rule's schedule,
   severity, throttle, index scope, field renames and notes; and the
   logsource table. Loaded after app.js, which hands over its helpers as
   window.Logline and routes #detections here. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtTime, ago, failed } = L;
  const can = (c) => L.can(c);
  const root = () => document.getElementById("page-detections");
  const enc = encodeURIComponent;
  const plural = (n, word, words) => `${fmtNum(n)} ${n === 1 ? word : (words || word + "s")}`;
  const isSet = (t) => t && !String(t).startsWith("0001-");

  const EVERY = [[5, "Every 5 minutes"], [10, "Every 10 minutes"], [15, "Every 15 minutes"], [30, "Every 30 minutes"], [60, "Every hour"], [240, "Every 4 hours"], [1440, "Once a day"]];
  const THROTTLES = [[0, "Not held: every run that matches alerts"], [900, "15 minutes"], [3600, "An hour"], [21600, "6 hours"], [86400, "A day"]];
  const HOURS = [[1, "the last hour"], [4, "the last 4 hours"], [24, "the last 24 hours"], [72, "the last 3 days"], [168, "the last 7 days"]];
  const SEVERITY_OF = { informational: "info", low: "low", medium: "medium", high: "high", critical: "critical" };
  const LEVEL_KIND = { critical: "fail", high: "fail", medium: "warn", low: "quiet", informational: "quiet" };
  const everyText = (n) => (EVERY.find((e) => e[0] === n) || [n, `Every ${n} minutes`])[1];
  const throttleText = (s) => s === 0 ? "not held" : (THROTTLES.find((t) => t[0] === s) || [s, `${fmtNum(s)} seconds`])[1].toLowerCase();
  const badge = (kind, text, title) => el("span", { class: "badge " + (kind || "quiet"), text, title: title || null });
  const levelBadge = (lv) => badge(LEVEL_KIND[lv] || "quiet", lv || "no level");
  // A correlation rule in words: "event_count >= 10 within 5m by src
  // over failed_logon" (docs/DETECTIONS.md, "Correlation rules").
  const corrText = (c) => [c.type, c.type === "value_count" && c.field ? "of " + c.field : "", c.op ? (c.op === "gt" ? "> " : ">= ") + c.value : "",
    c.timespan ? "within " + c.timespan : "", (c.group_by || []).length ? "by " + c.group_by.join(", ") : "", (c.rules || []).length ? "over " + c.rules.join(", ") : ""].filter(Boolean).join(" ");
  const sourceText = (d) => {
    if (d.correlation) return "correlation: " + corrText(d.correlation);
    const ls = d.logsource || {};
    return [ls.product, ls.category, ls.service].filter(Boolean).join(" / ") || "none";
  };

  // The page's state: the last list, the selection, the filter, a review
  // under way, and the rule open in the side panel.
  const st = { data: null, sel: new Set(), q: "", state: "", level: "", review: null, flash: null, panel: "", bulk: null, timer: null, view: "" };
  const writer = () => !!(st.data && st.data.can_edit);

  // ---- routing ------------------------------------------------------------------
  // #detections             the rules (or the empty-state guidance)
  // #detections/import      the import area, then the review
  // #detections/logsources  the logsource table
  // #detections/<id>        the rules with that rule's side panel open
  function route(hash) {
    const parts = (hash || location.hash).replace(/^#/, "").split("/");
    const sub = decodeURIComponent(parts[1] || "");
    const view = sub === "import" || sub === "logsources" ? sub : "rules";
    st.panel = view === "rules" ? sub : "";
    if (!root().firstChild) shell();
    showView(view);
  }
  function teardown() {
    if (st.timer) clearInterval(st.timer);
    st.timer = null;
    document.removeEventListener("keydown", onKey);
  }
  function onKey(e) { if (e.key === "Escape" && st.panel) location.hash = "detections"; }

  function shell() {
    const tabs = el("div", { class: "views det-tabs", role: "tablist", "aria-label": "Detections" },
      ...[["rules", "Rules", "#detections"], ["import", "Import rules", "#detections/import"], ["logsources", "Logsources", "#detections/logsources"], ["unusual", "Unusual activity", "#unusual"]]
        .map(([v, text, href]) => el("button", { type: "button", "data-view": v, role: "tab", text, onclick: () => { location.hash = href.slice(1); } })));
    // The header says what the page is (the Content menu's line), then
    // how a detection differs from a saved search (contentmenu.js).
    const CM = window.LoglineContentMenu;
    root().replaceChildren(
      L.pageHeader({ title: "Detections", icon: "shield", docs: "DETECTIONS.md",
        lead: [el("span", { text: "Rules that watch for threats and raise alerts in the Inbox with a severity. They are Sigma rules, a shared, vendor-neutral format: each one you turn on runs as a scheduled alert over your events, and every match also writes an alert to " }),
          el("code", { text: "index=_alerts" }), el("span", { text: " with the rule's ATT&CK tags." }), el("span", { id: "det-summary", class: "cm-page-summary" })] }),
      CM ? CM.compare("detections") : "",
      tabs, el("div", { id: "det-flash" }), el("div", { id: "det-body" }),
      el("div", { id: "det-scrim", class: "det-scrim", hidden: "hidden", onclick: () => { location.hash = "detections"; } }),
      el("aside", { id: "det-panel", class: "det-panel", hidden: "hidden", role: "dialog", "aria-modal": "false", "aria-label": "Rule" }));
    document.addEventListener("keydown", onKey);
  }

  async function showView(view) {
    for (const b of root().querySelectorAll(".det-tabs button")) {
      b.classList.toggle("active", b.dataset.view === view);
      b.setAttribute("aria-selected", b.dataset.view === view ? "true" : "false");
    }
    const changed = st.view !== view;
    st.view = view;
    if (!st.data || changed) await load();
    if (view === "import") renderImport();
    else if (view === "logsources") renderLogsources();
    else if (changed || !document.getElementById("det-table-box")) renderRules();
    else drawRules();
    renderPanel();
    if (!st.timer) st.timer = setInterval(async () => { if (st.view === "rules" && !document.hidden) { await load(); drawRules(); if (st.panel) refreshPanelState(); } }, 30000);
  }

  async function load() {
    const res = await api("/api/detections");
    if (!res.ok) { failed(document.getElementById("det-body"), res.body.error); return; }
    st.data = res.body;
    const all = st.data.detections || [];
    const on = all.filter((d) => d.enabled).length;
    const broken = all.filter((d) => (d.problems || []).length).length;
    const fired = all.filter((d) => isSet(d.last_fired) && d.last_fired === d.last_run).length;
    document.getElementById("det-summary").textContent = all.length
      ? `${plural(all.length, "rule")}: ${fmtNum(on)} on${fired ? `, ${fmtNum(fired)} fired on the last run` : ""}${broken ? `, ${fmtNum(broken)} cannot run here` : ""}`
      : "";
    for (const id of [...st.sel]) if (!all.some((d) => d.id === id)) st.sel.delete(id);
  }

  function flash(kind, ...parts) {
    st.flash = parts.length ? { kind, parts } : null;
    const box = document.getElementById("det-flash");
    if (!box) return;
    box.replaceChildren(st.flash ? el("div", { class: "det-flash " + kind }, ...st.flash.parts, el("button", { type: "button", class: "linkish", text: "Dismiss", onclick: () => flash() })) : "");
  }

  // ---- the rules ------------------------------------------------------------------
  function stateOf(d) {
    if ((d.problems || []).length && d.kind) return ["quiet", "waiting", d.problems.join(" ")];
    if ((d.problems || []).length) return ["fail", "cannot run", d.problems.join(" ")];
    if (!d.enabled) return ["quiet", "off", "Not running. Turn it on to run it on its schedule."];
    if (d.search_missing) return ["warn", "search gone", "Its saved search was deleted on the Saved searches page; turn the rule off and on to make it again."];
    if (d.running) return ["warn", "running", ""];
    if (d.last_error) return ["fail", "failing", d.last_error];
    if (isSet(d.last_fired) && d.last_fired === d.last_run) return ["fail", "fired", "The last run matched and alerted"];
    return ["ok", "on", ""];
  }
  function matchesFilter(d) {
    const [, s] = stateOf(d);
    if (st.state === "on" && !d.enabled) return false;
    if (st.state === "off" && (d.enabled || (d.problems || []).length)) return false;
    if (st.state === "broken" && !(d.problems || []).length) return false;
    if (st.state === "fired" && !d.fired) return false;
    if (st.state === "failing" && s !== "failing") return false;
    if (st.level && d.level !== st.level) return false;
    if (!st.q) return true;
    return [d.title, d.id, d.description, d.source, sourceText(d), ...(d.tags || [])].join(" ").toLowerCase().includes(st.q);
  }

  function renderRules() {
    const body = document.getElementById("det-body");
    const all = (st.data && st.data.detections) || [];
    flash(st.flash ? st.flash.kind : "", ...(st.flash ? st.flash.parts : []));
    if (!all.length) { body.replaceChildren(emptyState()); return; }
    const q = el("input", { type: "search", value: st.q, placeholder: "title, technique (t1059), logsource, tag", "aria-label": "Filter the rules" });
    q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); drawRules(); });
    const stateSel = el("select", { "aria-label": "State" }, ...[["", "Every state"], ["on", "On"], ["off", "Off"], ["fired", "Fired lately"], ["failing", "Failing"], ["broken", "Cannot run here"]]
      .map(([v, t]) => el("option", { value: v, text: t })));
    stateSel.value = st.state;
    stateSel.addEventListener("change", () => { st.state = stateSel.value; drawRules(); });
    const levelSel = el("select", { "aria-label": "Level" }, el("option", { value: "", text: "Every level" }), ...(st.data.levels || []).map((l) => el("option", { value: l, text: l })));
    levelSel.value = st.level;
    levelSel.addEventListener("change", () => { st.level = levelSel.value; drawRules(); });
    body.replaceChildren(
      el("div", { class: "form inline det-tools" }, el("label", { class: "grow" }, "Filter", q), el("label", null, "State", stateSel), el("label", null, "Level", levelSel),
        el("button", { type: "button", text: "Unusual activity templates", title: "Alerts that compare each user, host or address with its own past: spikes, drops, first time seen, rare values", onclick: () => { location.hash = "unusual"; } }),
        writer() ? el("button", { type: "button", class: "primary", text: "Import rules", onclick: () => { location.hash = "detections/import"; } }) : null),
      el("div", { id: "det-selbar", class: "det-selbar", hidden: "hidden", role: "region", "aria-label": "Selected rules" }),
      el("div", { id: "det-bulk" }),
      el("div", { id: "det-table-box" }));
    drawRules();
  }

  function drawRules() {
    const box = document.getElementById("det-table-box");
    if (!box || !st.data) return;
    const all = st.data.detections || [];
    const rows = all.filter(matchesFilter);
    if (!rows.length) { box.replaceChildren(el("p", { class: "muted", text: "No rule matches the filter." })); drawSelbar(); return; }
    const w = writer();
    const head = el("tr");
    if (w) {
      const cb = el("input", { type: "checkbox", "aria-label": "Select every rule shown" });
      cb.checked = rows.every((d) => st.sel.has(d.id));
      cb.addEventListener("change", () => { rows.forEach((d) => (cb.checked ? st.sel.add(d.id) : st.sel.delete(d.id))); drawRules(); });
      head.append(el("th", { class: "det-check" }, cb));
    }
    for (const [t, cls] of [["Rule", ""], ["Level", ""], ["State", ""], ["Logsource", "opt"], ["Schedule", "opt"], ["Last run", ""], ["Fired", "num opt"]]) head.append(el("th", { class: cls || null, text: t, scope: "col" }));
    const tb = el("tbody");
    for (const d of rows) {
      const tr = el("tr", { class: st.sel.has(d.id) ? "selected" : null });
      if (w) {
        const cb = el("input", { type: "checkbox", "aria-label": "Select " + d.title });
        cb.checked = st.sel.has(d.id);
        cb.addEventListener("change", () => { cb.checked ? st.sel.add(d.id) : st.sel.delete(d.id); tr.classList.toggle("selected", cb.checked); drawSelbar(); });
        tr.append(el("td", { class: "det-check" }, cb));
      }
      const [kind, text, title] = stateOf(d);
      const lsText = sourceText(d);
      tr.append(
        el("td", { class: "name" }, el("a", { href: "#detections/" + enc(d.id), text: d.title }), d.kind ? el("span", { class: "tag det-builtin", text: "built in", title: "Provided by Logline; tuned here, never deleted" }) : null,
          (d.attack || []).length ? el("span", { class: "det-attack muted", text: " " + (d.attack || []).filter((a) => /^attack\.t\d/.test(a)).map((a) => a.slice(7).toUpperCase()).join(" ") }) : null),
        el("td", null, levelBadge(d.level)),
        el("td", null, badge(kind, text, title)),
        el("td", { class: "opt", text: lsText }),
        el("td", { class: "opt", text: d.enabled ? everyText(d.effective.every).replace("Every ", "every ") : "" }),
        el("td", { text: isSet(d.last_run) ? `${ago(d.last_run)}, ${plural(d.last_count, "match", "matches")}` : d.enabled ? "not yet" : "", title: d.last_error || (isSet(d.last_run) ? fmtTime(d.last_run) : null) }),
        el("td", { class: "num opt", text: d.runs_kept ? fmtNum(d.fired) : "", title: d.runs_kept ? `fired in ${fmtNum(d.fired)} of its last ${fmtNum(d.runs_kept)} runs, ${plural(d.hits, "match", "matches")} in all` : null }));
      tb.append(tr);
    }
    box.replaceChildren(el("div", { class: "table-wrap" }, el("table", { class: "grid det-rules" }, el("thead", null, head), tb)));
    drawSelbar();
  }

  function drawSelbar() {
    const bar = document.getElementById("det-selbar");
    if (!bar) return;
    const ids = [...st.sel];
    if (!writer() || !ids.length) { bar.hidden = true; return; }
    bar.hidden = false;
    const hours = hoursSelect(24);
    bar.replaceChildren(el("strong", { text: plural(ids.length, "rule") + " selected" }),
      el("button", { type: "button", class: "small", text: "Turn on", onclick: () => bulk("enable", ids) }),
      el("button", { type: "button", class: "small", text: "Turn off", onclick: () => bulk("disable", ids) }),
      el("span", { class: "det-inline" }, el("button", { type: "button", class: "small", text: "Test against", onclick: () => bulkTest(ids, Number(hours.value)) }), hours),
      el("button", { type: "button", class: "small danger", text: "Delete", onclick: () => { const del = ids.filter((id) => !((st.data.detections || []).find((d) => d.id === id) || {}).kind); if (!del.length) { flash("bad", "Built-in detections are turned off, not deleted."); return; } if (confirm(`Delete ${plural(del.length, "rule")}? Their saved searches go with them; the alerts they wrote stay in index=_alerts.`)) bulk("delete", del); } }),
      el("button", { type: "button", class: "linkish", text: "Clear the selection", onclick: () => { st.sel.clear(); drawRules(); } }));
  }

  function hoursSelect(def) {
    const s = el("select", { "aria-label": "How far back" }, ...HOURS.map(([h, t]) => el("option", { value: h, text: t })));
    s.value = String(def);
    return s;
  }

  async function bulk(action, ids) {
    const res = await api("/api/detections/bulk", { body: { action, ids } });
    if (!res.ok) { flash("bad", res.body.error); return; }
    const bad = (res.body.results || []).filter((r) => !r.ok);
    const done = (res.body.results || []).length - bad.length;
    const verb = { enable: "Turned on", disable: "Turned off", delete: "Deleted" }[action];
    flash(bad.length ? "bad" : "ok", `${verb} ${plural(done, "rule")}.`, ...bad.slice(0, 8).map((r) => el("div", { class: "det-problem", text: `${r.title || r.id}: ${r.error}` })));
    if (action === "delete") st.sel.clear();
    await load();
    drawRules();
  }

  async function bulkTest(ids, hours) {
    const box = document.getElementById("det-bulk");
    const chunk = ids.slice(0, 50);
    box.replaceChildren(el("p", { class: "muted", text: `Testing ${plural(chunk.length, "rule")} against ${HOURS.find((h) => h[0] === hours)[1]}...` }));
    const res = await api("/api/detections/test", { body: { ids: chunk, hours } });
    if (!res.ok) { box.replaceChildren(el("p", { class: "error", text: res.body.error })); return; }
    const out = res.body.results || [];
    const hit = out.filter((r) => r.count > 0);
    box.replaceChildren(el("div", { class: "det-testbox" },
      el("div", { class: "det-testhead" }, el("strong", { text: `${plural(hit.length, "rule")} of ${fmtNum(out.length)} matched events in ${HOURS.find((h) => h[0] === hours)[1]}` }),
        ids.length > 50 ? el("span", { class: "muted", text: ` (the first 50 of the ${fmtNum(ids.length)} selected)` }) : null,
        el("button", { type: "button", class: "linkish", text: "Close", onclick: () => box.replaceChildren() })),
      el("ul", { class: "det-testlist" }, ...out.map((r) => el("li", null, el("a", { href: "#detections/" + enc(r.id), text: r.title || r.id }), " ",
        r.error ? el("span", { class: "msg bad", text: r.error }) : (r.problems || []).length ? el("span", { class: "muted", text: "cannot run here" })
          : el("span", { class: r.count ? "msg bad" : "muted", text: plural(r.count, "match", "matches") }))))));
  }

  // ---- empty state and import --------------------------------------------------------
  function emptyState() {
    const box = el("div", { class: "det-empty" },
      el("h3", { text: "No detection rules yet" }),
      el("p", null, "Bring Sigma rules in from wherever you keep them: a rule file or a folder of them, a zip of a rule set, a rule copied from a page, or the link to a raw rule or a zip. You see every rule's search and anything that keeps it from running before anything is stored; the defaults run a rule every 15 minutes with the severity of its level."),
      el("p", { class: "muted" }, "Rules need events: a rule for Windows process creation reads Sysmon's events from the Logline collector, a rule for CloudTrail reads the aws-cloudtrail app's. The ",
        el("a", { href: "#detections/logsources", text: "Logsources" }), " tab says which events each kind of rule searches."));
    if (writer()) box.append(importArea());
    else box.append(el("p", { class: "muted", text: "Importing rules needs the alerts.write and searches.schedule capabilities (power and admin roles)." }));
    return box;
  }

  function renderImport() {
    const body = document.getElementById("det-body");
    flash(st.flash ? st.flash.kind : "", ...(st.flash ? st.flash.parts : []));
    if (!writer()) { body.replaceChildren(el("p", { class: "muted", text: "Importing rules needs the alerts.write and searches.schedule capabilities (power and admin roles)." })); return; }
    if (st.review) { renderReview(); return; }
    body.replaceChildren(importArea());
  }

  function importArea() {
    const status = el("p", { class: "muted det-status", role: "status" });
    const files = el("input", { type: "file", multiple: "multiple", accept: ".yml,.yaml,.zip", class: "det-file", "aria-label": "Choose rule files or a zip" });
    const folder = el("input", { type: "file", multiple: "multiple", class: "det-file", "aria-label": "Choose a folder of rules" });
    folder.setAttribute("webkitdirectory", "");
    files.addEventListener("change", () => fromFiles([...files.files], status));
    folder.addEventListener("change", () => fromFiles([...folder.files], status));
    const drop = el("div", { class: "det-drop", tabindex: "0", role: "button", "aria-label": "Drop rule files, a folder or a zip here, or press Enter to choose files" },
      el("strong", { text: "Drop rule files, a folder or a zip here" }),
      el("span", { class: "muted", text: ".yml and .yaml files are read wherever they sit; anything else is skipped." }),
      el("span", { class: "det-drop-buttons" },
        el("button", { type: "button", class: "small", text: "Choose files or a zip", onclick: (e) => { e.stopPropagation(); files.click(); } }),
        el("button", { type: "button", class: "small", text: "Choose a folder", onclick: (e) => { e.stopPropagation(); folder.click(); } })),
      files, folder);
    drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); files.click(); } });
    drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
    drop.addEventListener("dragleave", () => drop.classList.remove("over"));
    drop.addEventListener("drop", async (e) => {
      e.preventDefault();
      drop.classList.remove("over");
      status.textContent = "Reading...";
      fromFiles(await droppedFiles(e.dataTransfer), status);
    });
    const paste = el("textarea", { class: "det-paste", rows: "8", spellcheck: "false", placeholder: "title: ...\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n  ...\n\nSeveral rules: put a line of --- between them.", "aria-label": "Paste Sigma rules" });
    const url = el("input", { type: "url", placeholder: "https://raw.githubusercontent.com/.../rule.yml, or a .zip", "aria-label": "The URL of a raw rule or a zip" });
    return el("div", { class: "det-import" },
      drop,
      el("div", { class: "det-import-row" },
        el("div", { class: "det-import-col" }, el("h4", { text: "Paste a rule" }), paste,
          el("button", { type: "button", class: "small primary", text: "Review the pasted rules", onclick: () => { if (paste.value.trim()) preview({ text: paste.value }, status); else status.textContent = "Paste a rule first."; } })),
        el("div", { class: "det-import-col" }, el("h4", { text: "From a URL" }),
          el("form", { class: "det-url", onsubmit: (e) => { e.preventDefault(); if (url.value.trim()) preview({ url: url.value.trim() }, status); else status.textContent = "Give the link to a raw rule or a zip."; } },
            url, el("button", { type: "submit", class: "small primary", text: "Fetch and review" })),
          el("p", { class: "muted small-note", text: "A raw rule file, or a zip of rules such as a rule set's release. A GitHub file page is fetched as its raw file. The engine fetches it, so it must reach the address." }))),
      status);
  }

  // droppedFiles walks what was dropped: files, and folders through the
  // entries API, keeping .yml, .yaml and .zip.
  async function droppedFiles(dt) {
    const out = [];
    const items = [...(dt.items || [])].map((i) => i.webkitGetAsEntry && i.webkitGetAsEntry()).filter(Boolean);
    if (!items.length) return [...(dt.files || [])];
    const walk = async (entry, path) => {
      if (out.length > 6000) return;
      if (entry.isFile) {
        const f = await new Promise((ok) => entry.file(ok, () => ok(null)));
        if (f) { f.relPath = path + f.name; out.push(f); }
        return;
      }
      if (!entry.isDirectory) return;
      const reader = entry.createReader();
      for (;;) {
        const batch = await new Promise((ok) => reader.readEntries(ok, () => ok([])));
        if (!batch.length) break;
        for (const e of batch) await walk(e, path + entry.name + "/");
      }
    };
    for (const e of items) await walk(e, "");
    return out;
  }

  function toBase64(buf) {
    const bytes = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    return btoa(s);
  }

  async function fromFiles(list, status) {
    const ruleFiles = list.filter((f) => /\.ya?ml$/i.test(f.name) && !f.name.startsWith("."));
    const zips = list.filter((f) => /\.zip$/i.test(f.name));
    if (!ruleFiles.length && !zips.length) { status.textContent = "Nothing to read there: no .yml, .yaml or .zip file."; return; }
    if (zips.length > 1) { status.textContent = "One zip at a time, please."; return; }
    status.textContent = `Reading ${plural(ruleFiles.length + zips.length, "file")}...`;
    const files = [];
    let size = 0;
    for (const f of ruleFiles) {
      size += f.size;
      if (size > 20 << 20) { status.textContent = "More than 20 MiB of rules at once; import them in parts, or as a zip."; return; }
      files.push({ name: f.relPath || f.webkitRelativePath || f.name, text: await f.text() });
    }
    const req = { files };
    if (zips.length) {
      if (zips[0].size > 16 << 20) { status.textContent = "The zip is larger than 16 MiB."; return; }
      req.zip = toBase64(await zips[0].arrayBuffer());
      req.zip_name = zips[0].name;
    }
    preview(req, status);
  }

  async function preview(req, status) {
    status.textContent = req.url ? "Fetching and reading..." : "Reading the rules...";
    const res = await api("/api/detections/preview", { body: req });
    if (!res.ok) { status.textContent = ""; status.append(el("span", { class: "msg bad", text: res.body.error })); return; }
    const rules = res.body.rules || [];
    st.review = { rules, enable: true, hours: 24, tests: {} };
    rules.forEach((r, i) => { r._i = i; r._sel = !r.error && !(r.problems || []).length && r.action !== "unchanged"; });
    if (location.hash !== "#detections/import") location.hash = "detections/import";
    else renderImport();
  }

  // ---- the review ------------------------------------------------------------------
  function renderReview() {
    const body = document.getElementById("det-body");
    const rv = st.review;
    const rules = rv.rules;
    const ready = rules.filter((r) => !r.error && !(r.problems || []).length);
    const broken = rules.filter((r) => !r.error && (r.problems || []).length);
    const notRules = rules.filter((r) => r.error);
    const existing = rules.filter((r) => r.existing);
    const selected = () => rules.filter((r) => r._sel && !r.error);
    const importBtn = el("button", { type: "button", class: "primary" });
    const testBtn = el("button", { type: "button", class: "small" });
    const hours = hoursSelect(rv.hours);
    hours.addEventListener("change", () => { rv.hours = Number(hours.value); });
    const enable = el("input", { type: "checkbox" });
    enable.checked = rv.enable;
    enable.addEventListener("change", () => { rv.enable = enable.checked; sync(); });
    const sync = () => {
      const n = selected().length;
      importBtn.textContent = n ? `Import ${plural(n, "rule")}${rv.enable ? (n === 1 ? " and turn it on" : " and turn them on") : ""}` : "Select rules to import";
      importBtn.disabled = !n;
      testBtn.textContent = `Test ${n > 1 ? "the " + fmtNum(Math.min(n, 50)) + " selected" : "the selected"} against`;
      testBtn.disabled = !n;
    };
    importBtn.addEventListener("click", () => doImport(selected(), rv.enable));
    testBtn.addEventListener("click", () => testReview(selected().slice(0, 50), rv.hours));
    const pick = (f) => () => { rules.forEach((r) => { r._sel = !r.error && f(r); }); drawCards(); sync(); };
    const list = el("div", { class: "det-cards" });
    const drawCards = () => list.replaceChildren(...rules.map((r) => reviewCard(r, sync)));
    rv.draw = drawCards;
    const parts = [`${plural(rules.length, "document")} read: ${fmtNum(ready.length)} ready to run`];
    if (broken.length) parts.push(`${fmtNum(broken.length)} cannot run here`);
    if (notRules.length) parts.push(`${plural(notRules.length, "is not a rule", "are not rules")}`);
    if (existing.length) parts.push(`${fmtNum(existing.length)} already imported`);
    body.replaceChildren(
      el("div", { class: "det-review-head" },
        el("h3", { text: "Review before importing" }),
        el("p", null, parts.join(", ") + ". Nothing is stored until you import. Each rule shows the search it becomes; a rule that cannot run here says why and is not selected, and you may still import it to fix later (a missing logsource row, say)."),
        el("label", { class: "inline-check det-enable" }, enable, el("span", null, "Turn the imported rules on now, with the defaults: ", el("strong", { text: "every 15 minutes" }), ", the severity of each rule's level, and an alert held for an hour per host once it fires (a correlation rule per its group-by fields; the rules it names stay off unless it says they alert on their own). Change any rule later in its panel.")),
        el("div", { class: "det-review-tools" },
          importBtn,
          el("span", { class: "det-inline" }, testBtn, hours),
          el("span", { class: "det-pick" }, "Select: ", el("button", { type: "button", class: "linkish", text: "ready ones", onclick: pick((r) => !(r.problems || []).length && r.action !== "unchanged") }),
            el("button", { type: "button", class: "linkish", text: "all", onclick: pick(() => true) }), el("button", { type: "button", class: "linkish", text: "none", onclick: pick(() => false) })),
          el("button", { type: "button", class: "linkish", text: "Start over", onclick: () => { st.review = null; renderImport(); } }))),
      list);
    drawCards();
    sync();
  }

  function reviewCard(r, sync) {
    if (r.error) {
      return el("div", { class: "det-card notrule" },
        el("div", { class: "det-card-title" }, el("strong", { text: r.source + (r.line > 1 ? `, line ${r.line}` : "") })),
        el("div", { class: "det-problem", text: "Not a rule this engine can read: " + r.error }));
    }
    const cb = el("input", { type: "checkbox", "aria-label": "Import " + r.title });
    cb.checked = !!r._sel;
    cb.addEventListener("change", () => { r._sel = cb.checked; sync(); });
    const ls = r.logsource || {};
    const action = r.action === "unchanged" ? badge("quiet", "already imported, unchanged") : r.action === "replace" ? badge("warn", "replaces the imported copy") : badge("ok", "new");
    const test = st.review.tests[r._i];
    return el("div", { class: "det-card" + ((r.problems || []).length ? " broken" : "") },
      el("label", { class: "det-card-title" }, cb, el("strong", { text: r.title }), levelBadge(r.level), action),
      el("div", { class: "det-meta muted" },
        r.correlation ? "correlation: " + r.correlation : `${[ls.product, ls.category, ls.service].filter(Boolean).join(" / ") || "no logsource"}`,
        r.mapping && !r.correlation ? ` (searched as the ${r.mapping} row)` : "",
        ` · ${r.source}${r.line > 1 ? ", line " + r.line : ""}`,
        (r.attack || []).length ? el("span", { class: "det-chips" }, ...r.attack.map((a) => el("span", { class: "tag", text: a.slice(7) }))) : null),
      r.description ? el("p", { class: "det-desc", text: r.description }) : null,
      (r.problems || []).length
        ? el("div", { class: "det-problem" }, el("strong", { text: "Cannot run here: " }), ...r.problems.flatMap((p, i) => [i ? el("br") : null, p]))
        : el("pre", { class: "det-query", text: r.query }),
      test ? testLine(test, !!r.correlation) : null);
  }

  // testLine says what a test found: events for a rule, groups whose
  // count crossed the threshold for a correlation rule.
  function testLine(t, corr) {
    if (t.pending) return el("div", { class: "muted det-testline", text: "Testing..." });
    if (t.error) return el("div", { class: "msg bad det-testline", text: t.error });
    if ((t.problems || []).length) return null;
    const found = corr
      ? t.count ? `${plural(t.count, "group")} crossed the threshold in ${t.span}: it would have alerted.` : `No group crossed the threshold in ${t.span}.`
      : t.count ? `${plural(t.count, "event")} matched in ${t.span}: it would have alerted.` : `No event matched in ${t.span}.`;
    return el("div", { class: "det-testline" },
      el("span", { class: t.count ? "msg bad" : "msg ok", text: found }),
      t.sample && t.sample.length ? sampleTable(t, corr) : null);
  }

  function sampleTable(t, corr) {
    const cols = corr ? (t.columns || []).slice(0, 8) : ["_time", "host", "sourcetype"].concat((t.columns || []).filter((c) => !c.startsWith("_") && !["host", "sourcetype", "source", "index", "index_name", "punct", "linecount"].includes(c)).slice(0, 4));
    return el("div", { class: "table-wrap det-sample" }, L.grid(cols, t.sample.map((row) => {
      const o = {};
      cols.forEach((c) => { o[c] = c === "_time" && row[c] ? fmtTime(row[c]) : row[c] == null ? "" : typeof row[c] === "object" ? JSON.stringify(row[c]) : String(row[c]); });
      return o;
    })));
  }

  // testReview tests the selected rules of the review one after another,
  // from their text, before they are imported.
  async function testReview(list, hours) {
    const rv = st.review;
    const span = HOURS.find((h) => h[0] === hours)[1];
    for (const r of list) rv.tests[r._i] = { pending: true };
    rv.draw();
    for (const r of list) {
      if (st.review !== rv) return; // the review was left
      const res = await api("/api/detections/test", { body: { yaml: r.yaml, hours } });
      const out = res.ok ? (res.body.results || [])[0] || {} : { error: res.body.error };
      rv.tests[r._i] = { ...out, span };
      rv.draw();
    }
  }

  async function doImport(list, enable) {
    const body = document.getElementById("det-body");
    const rules = list.map((r) => ({ yaml: r.yaml, source: r.source === "pasted" ? "pasted" : r.source.startsWith("http") ? "url " + r.source : "file " + r.source }));
    body.querySelectorAll("button").forEach((b) => { b.disabled = true; });
    const res = await api("/api/detections", { body: { rules, enable } });
    if (!res.ok) { flash("bad", "The import failed: " + res.body.error); body.querySelectorAll("button").forEach((b) => { b.disabled = false; }); return; }
    const out = res.body.results || [];
    const count = (a) => out.filter((r) => r.action === a).length;
    const on = out.filter((r) => r.enabled).length;
    const problems = out.filter((r) => r.error);
    const parts = [`Imported ${plural(count("created") + count("replaced"), "rule")}`];
    if (count("replaced")) parts.push(`${fmtNum(count("replaced"))} replacing the copies here`);
    if (count("unchanged")) parts.push(`${fmtNum(count("unchanged"))} already here unchanged`);
    parts.push(enable ? `${fmtNum(on)} running` : "all off until you turn them on");
    st.review = null;
    flash(problems.length ? "bad" : "ok", parts.join(", ") + ".", ...problems.slice(0, 10).map((r) => el("div", { class: "det-problem", text: `${r.title || r.id || "a rule"}: ${r.error}` })),
      problems.length > 10 ? el("div", { class: "muted", text: `and ${fmtNum(problems.length - 10)} more` }) : null);
    st.view = "";
    location.hash = "detections";
  }

  // ---- the side panel -------------------------------------------------------------
  let panelDetail = null;
  async function renderPanel() {
    const panel = document.getElementById("det-panel"), scrim = document.getElementById("det-scrim");
    if (!panel) return;
    if (!st.panel) { panel.hidden = true; scrim.hidden = true; panelDetail = null; return; }
    panel.hidden = false; scrim.hidden = false;
    if (!panelDetail || panelDetail.id !== st.panel) panel.replaceChildren(el("p", { class: "muted", text: "Loading..." }));
    const res = await api("/api/detections/" + enc(st.panel));
    if (!res.ok) { panel.replaceChildren(panelClose(), el("p", { class: "error", text: res.body.error })); return; }
    panelDetail = res.body.detection;
    drawPanel(panel, panelDetail);
  }
  async function refreshPanelState() {
    const res = await api("/api/detections/" + enc(st.panel));
    if (!res.ok || !panelDetail || res.body.detection.id !== panelDetail.id) return;
    const runs = document.getElementById("det-runs");
    if (runs) runs.replaceChildren(runsTable(res.body.detection));
  }
  const panelClose = () => el("button", { type: "button", class: "icon det-close", title: "Close (Esc)", "aria-label": "Close", text: "✕", onclick: () => { location.hash = "detections"; } });

  function drawPanel(panel, d) {
    const w = writer();
    const [kind, text, title] = stateOf(d);
    const msg = el("div", { class: "msg", role: "status" });
    const say = (ok, t) => { msg.textContent = t; msg.className = "msg " + (ok ? "ok" : "bad"); };
    const reload = async (note) => { await load(); drawRules(); await renderPanel(); if (note) { const m = panel.querySelector(".det-panel-msg"); if (m) { m.textContent = note; m.className = "msg ok det-panel-msg"; } } };
    const onoff = el("input", { type: "checkbox", disabled: !w || (d.problems || []).length ? "disabled" : null });
    onoff.checked = d.enabled;
    onoff.addEventListener("change", async () => {
      const res = await api("/api/detections/" + enc(d.id), { method: "PUT", body: { enabled: onoff.checked, updated_at: d.updated_at } });
      if (!res.ok) { onoff.checked = !onoff.checked; say(false, res.body.error); return; }
      reload(onoff.checked ? "On: it runs " + everyText(d.effective.every).toLowerCase() + "." : "Off: its saved search keeps its runs and stops.");
    });
    const searchHref = "#" + new URLSearchParams({ q: d.query || "", earliest: "-24h", latest: "now" }).toString();
    const parts = [
      el("div", { class: "det-panel-head" }, el("h3", { text: d.title }), panelClose()),
      el("div", { class: "det-panel-badges" }, levelBadge(d.level), badge(kind, text, title), d.status ? badge("quiet", d.status) : null,
        ...(d.attack || []).map((a) => el("span", { class: "tag", text: a.slice(7) }))),
      el("label", { class: "inline-check det-switch" }, onoff, el("span", { text: (d.problems || []).length ? "This rule cannot run until its problems are fixed" : d.enabled ? `On: runs ${everyText(d.effective.every).toLowerCase()}` : "Off: turn on to run it on its schedule" })),
      el("div", { class: "msg det-panel-msg", role: "status" }), msg,
    ];
    if (d.kind === "intel") {
      parts.push(el("div", { class: "det-builtin-note" }, el("strong", { text: "Built in. " }), "It matches your events against the indicators of the ",
        el("a", { href: "#intel", text: "Threat Intel" }), " page's feeds; the fields it reads, the least confidence and the types it alerts on are set on that page's ",
        el("a", { href: "#intel/settings", text: "Matching" }), " tab. Each indicator and entity it finds is one item in the alert inbox."));
    }
    if ((d.problems || []).length) {
      parts.push(el("div", { class: "det-problem" }, el("strong", { text: d.kind ? "Why it cannot run yet: " : "Why it cannot run here: " }), ...d.problems.flatMap((p, i) => [i ? el("br") : null, p]),
        d.kind ? null : d.correlation
          ? el("div", { class: "muted" }, "The rules a correlation names are imported in the same file or before it, and found by their Sigma name or id.")
          : el("div", { class: "muted" }, "A missing logsource row is added on the ", el("a", { href: "#detections/logsources", text: "Logsources" }), " tab; a field name is renamed below.")));
    } else {
      const eventsHref = d.events ? "#" + new URLSearchParams({ q: d.events, earliest: "-24h", latest: "now" }).toString() : "";
      parts.push(section("Search", el("pre", { class: "det-query", text: d.query }),
        el("div", { class: "det-links" }, el("a", { href: searchHref, text: "Open in the search page" }), d.search ? el("a", { href: "#saved/" + enc(d.search), text: "Its saved search and alert" }) : null),
        d.correlation ? el("p", { class: "muted small-note" }, `Each run counts, per ${(d.correlation.group_by || []).length ? d.correlation.group_by.join(", ") : "the rule as a whole"}, the matches within ${d.correlation.timespan} that end in the minutes since the last run, reading the ${d.correlation.timespan} before them too, so a window across two runs is caught once. An alert says the group, the count and the window, and links to the events.`) : null,
        d.events ? el("div", null, el("span", { class: "det-label", text: "The events it counts" }), el("pre", { class: "det-query", text: d.events }), el("a", { href: eventsHref, text: "Search the events" })) : null,
        d.fields && d.fields.length ? el("p", { class: "muted small-note", text: "Reads the fields " + d.fields.join(", ") + (d.mapping && !d.correlation ? `, from the events the ${d.mapping} row selects.` : ".") }) : null));
      if (w) parts.push(section("Test against recent data", testForm(d)));
    }
    parts.push(section("Settings", settingsForm(d, w, say, reload)));
    if (window.LoglineNotify && (w || (d.actions || []).length)) parts.push(section("Chat and paging", window.LoglineNotify.detectionSection(d, w, (note) => reload(note))));
    parts.push(section("Last runs", el("div", { id: "det-runs" }, runsTable(d))));
    if (!d.kind) parts.push(section("The rule", ruleFacts(d)));
    if (w && !d.kind) {
      parts.push(el("div", { class: "det-panel-foot" }, el("button", { type: "button", class: "small danger", text: "Delete this rule", onclick: async () => {
        if (!confirm(`Delete "${d.title}"? Its saved search goes with it; the alerts it wrote stay in index=_alerts.`)) return;
        const res = await api("/api/detections/" + enc(d.id), { method: "DELETE" });
        if (!res.ok) { say(false, res.body.error); return; }
        st.sel.delete(d.id);
        flash("ok", `Deleted ${d.title}.`);
        await load();
        location.hash = "detections";
        drawRules();
      } })));
    }
    panel.replaceChildren(...parts);
    const h = panel.querySelector("h3");
    if (h) { h.tabIndex = -1; h.focus({ preventScroll: true }); }
  }

  const section = (title, ...children) => el("section", { class: "det-section" }, el("h4", { text: title }), ...children);

  function testForm(d) {
    const out = el("div");
    const hours = hoursSelect(24);
    const btn = el("button", { type: "button", class: "small primary", text: "Test" });
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      const span = HOURS.find((h) => h[0] === Number(hours.value))[1];
      out.replaceChildren(el("p", { class: "muted", text: "Searching " + span + "..." }));
      const res = await api("/api/detections/test", { body: { ids: [d.id], hours: Number(hours.value) } });
      btn.disabled = false;
      const r = res.ok ? (res.body.results || [])[0] || {} : { error: res.body.error };
      out.replaceChildren(testLine({ ...r, span }, !!d.correlation) || "");
    });
    return el("div", null, el("div", { class: "det-inline" }, el("span", { class: "muted", text: "Run the search over" }), hours, btn),
      el("p", { class: "muted small-note", text: "A test only searches: it fires no alert. It reads the indexes you may read." }), out);
  }

  function settingsForm(d, w, say, reload) {
    const s = d.settings || {};
    const e = d.effective;
    const every = el("select", { "aria-label": "Schedule" }, ...EVERY.map(([n, t]) => el("option", { value: n, text: t + (n === 15 ? " (default)" : "") })));
    every.value = String(e.every);
    const sevFromLevel = SEVERITY_OF[d.level] || "medium";
    const sev = el("select", { "aria-label": "Severity" }, el("option", { value: "", text: `From the level: ${sevFromLevel}` }), ...(st.data.severities || []).map((x) => el("option", { value: x, text: x })));
    sev.value = s.severity || "";
    const corr = d.correlation;
    const throttle = el("select", { "aria-label": "Suppression window" }, ...THROTTLES.map(([n, t]) => el("option", { value: n, text: t + (n === 3600 ? " (default)" : "") })));
    if (!THROTTLES.some((t) => t[0] === e.throttle_s)) throttle.append(el("option", { value: e.throttle_s, text: `${fmtNum(e.throttle_s)} seconds` }));
    throttle.value = String(e.throttle_s);
    const per = el("input", { value: (e.throttle_fields || []).join(", "), placeholder: "the rule as a whole", "aria-label": "Held per value of" });
    const index = el("input", { value: s.index || "", placeholder: "every index (index=*)", "aria-label": "Index scope" });
    // How the rule's firings group in the alert inbox (docs/INBOX.md).
    const ig = e.inbox_group_by;
    const inboxMode = el("select", { "aria-label": "In the alert inbox" }, el("option", { value: "", text: corr ? "By its group-by fields (default)" : "By the CIM fields: user, then host or address (default)" }),
      el("option", { value: "fields", text: "By these fields" }), el("option", { value: "whole", text: "One item for the rule" }));
    inboxMode.value = ig == null || (corr && s.inbox_group_by == null) ? "" : ig.length ? "fields" : "whole";
    const inboxFields = el("input", { value: (ig || []).join(", "), placeholder: "user, host", "aria-label": "Inbox group fields" });
    inboxFields.hidden = inboxMode.value !== "fields";
    inboxMode.addEventListener("change", () => { inboxFields.hidden = inboxMode.value !== "fields"; if (!inboxFields.hidden) inboxFields.focus(); });
    const notes = el("textarea", { rows: "3", class: "det-notes", placeholder: "What you saw and tuned: a backup job that matches nightly, say", "aria-label": "False-positive notes" });
    notes.value = d.notes || "";
    const renames = el("div", { class: "det-renames" });
    const rows = Object.entries(s.fields || {}).map(([k, v]) => ({ k, v }));
    const drawRenames = () => {
      renames.replaceChildren(...rows.map((r, i) => {
        const a = el("input", { value: r.k, placeholder: "rule's field (Image)", "aria-label": "The rule's field name" });
        const b = el("input", { value: r.v, placeholder: "event field (process_path)", "aria-label": "The event's field name" });
        a.addEventListener("input", () => { r.k = a.value.trim(); });
        b.addEventListener("input", () => { r.v = b.value.trim(); });
        return el("div", { class: "det-rename" }, a, el("span", { class: "muted", text: "→" }), b,
          w ? el("button", { type: "button", class: "icon", title: "Remove", "aria-label": "Remove this rename", text: "✕", onclick: () => { rows.splice(i, 1); drawRenames(); } }) : null);
      }), w ? el("button", { type: "button", class: "linkish", text: "+ Rename a field", onclick: () => { rows.push({ k: "", v: "" }); drawRenames(); } }) : "");
    };
    drawRenames();
    const fps = (d.falsepositives || []).filter((x) => x && x.toLowerCase() !== "unknown");
    const form = el("form", { class: "form det-settings", onsubmit: async (ev) => {
      ev.preventDefault();
      const fields = {};
      for (const r of rows) if (r.k && r.v) fields[r.k] = r.v;
      const tf = per.value.split(",").map((x) => x.trim()).filter(Boolean);
      const igf = inboxMode.value === "" ? null : inboxMode.value === "whole" ? [] : inboxFields.value.split(",").map((x) => x.trim()).filter(Boolean);
      const body = { settings: { every: Number(every.value) === 15 ? 0 : Number(every.value), severity: sev.value, throttle_s: Number(throttle.value), throttle_fields: tf, index: index.value.trim(), fields, inbox_group_by: igf },
        notes: notes.value, updated_at: d.updated_at };
      const res = await api("/api/detections/" + enc(d.id), { method: "PUT", body });
      if (!res.ok) { say(false, res.body.error + (res.body.kind === "conflict" ? "" : "")); return; }
      reload("Saved." + (d.enabled ? " The saved search took the change." : ""));
    } },
      el("label", null, "Schedule", every, el("span", { class: "muted small-note", text: "Each run reads the minutes since the last one, a minute behind now so late events are in." })),
      el("label", null, "Severity of the alert", sev),
      el("label", null, "Suppression window: once it fires, stay quiet for", throttle,
        el("span", { class: "muted small-note", text: "Matches inside the window are counted, not lost: the next alert says how many were held since the last." })),
      el("label", null, "Per value of", per, el("span", { class: "muted small-note", text: corr
        ? "Field names, by default the correlation's group-by fields: another group crossing the threshold inside the window still alerts."
        : "Field names, by default host: a second host matching inside the hour still alerts." })),
      corr ? null : el("label", null, "Index scope", index, el("span", { class: "muted small-note", text: "Index names or patterns, separated by commas." })),
      el("label", null, "In the alert inbox, group firings", inboxMode, inboxFields, el("span", { class: "muted small-note" }, "Every firing becomes an item to triage; repeats for the same entity count on one item, held ones too. ",
        L.can("inbox.read") ? el("a", { href: "#inbox?status=all&snoozed=show&rule=" + enc(d.search_id || "sigma-" + d.id), text: "This rule's items" }) : null)),
      d.kind || corr ? null : el("div", { class: "det-field-block" }, el("span", { class: "det-label", text: "Field renames for this rule" }),
        el("span", { class: "muted small-note", text: "Over the logsource table's: when your events name a field differently from the rule." }), renames),
      el("label", null, "False-positive notes", notes),
      fps.length ? el("div", { class: "muted small-note" }, "The rule's author expects false positives from: " + fps.join("; ") + ".") : null,
      w ? el("div", { class: "actions" }, el("button", { type: "submit", class: "primary", text: "Save" })) : null);
    if (!w) form.querySelectorAll("input, select, textarea").forEach((x) => { x.disabled = true; });
    return form;
  }

  function runsTable(d) {
    const runs = d.runs || [];
    if (!runs.length) return el("p", { class: "muted", text: d.enabled ? `Not run yet${d.next_run ? "; next at " + fmtTime(d.next_run).slice(0, 16) : ""}.` : "It has not run." });
    return el("div", { class: "table-wrap" }, L.grid(["when", "how", "matches", "outcome"], runs.slice(0, 20).map((r) => ({
      when: fmtTime(r.at).slice(0, 19), how: r.via === "manual" ? "run by " + (r.by || "someone") : r.via,
      matches: fmtNum(r.count), outcome: r.error ? "failed: " + r.error : r.fired ? "fired" + (r.groups ? ` (${plural(r.groups, "group")})` : "") + (r.held_matches ? `; ${plural(r.held_matches, "match", "matches")} held` : "")
        : r.suppressed || r.held ? `held by the suppression window${r.held_matches ? ` (${plural(r.held_matches, "match", "matches")} counted for the next alert)` : ""}` : "quiet",
    }))));
  }

  function ruleFacts(d) {
    const ls = d.logsource || {};
    const kv = (pairs) => el("dl", { class: "kv" }, ...pairs.filter((p) => p && p[1] != null && p[1] !== "").flatMap(([k, v]) => [el("dt", { text: k }), el("dd", null, v)]));
    return el("div", null,
      d.description ? el("p", { class: "det-desc", text: d.description }) : null,
      kv([d.correlation ? ["Correlation", corrText(d.correlation)] : ["Logsource", [ls.product, ls.category, ls.service].filter(Boolean).join(" / ") || "none"],
        ["Sigma name", d.name], ["Named by", (d.used_by || []).join("; ")], ["Sigma id", d.rule_id], ["Status", d.status], ["Author", d.author],
        ["Tags", (d.tags || []).join(", ")], ["From", d.source + (d.app ? "" : "")], ["Imported", `${fmtTime(d.created_at).slice(0, 16)} by ${d.created_by || "?"}`],
        ["Changed", d.updated_at !== d.created_at ? `${fmtTime(d.updated_at).slice(0, 16)} by ${d.updated_by || "?"}` : ""],
        ["References", (d.references || []).length ? el("span", null, ...d.references.flatMap((r, i) => [i ? el("br") : null, /^https?:\/\//.test(r) ? el("a", { href: r, target: "_blank", rel: "noopener noreferrer", text: r }) : r])) : ""]]),
      el("details", { class: "det-yaml" }, el("summary", { text: "The rule as imported" }), el("pre", { text: d.yaml || "" })));
  }

  // ---- the logsource table ---------------------------------------------------------
  let mapping = null;
  async function renderLogsources(note) {
    const body = document.getElementById("det-body");
    flash(st.flash ? st.flash.kind : "", ...(st.flash ? st.flash.parts : []));
    const res = await api("/api/detections/mapping");
    if (!res.ok) { failed(body, res.body.error); return; }
    mapping = res.body;
    const w = mapping.can_edit;
    const filter = el("input", { type: "search", placeholder: "windows, sysmon, cloudtrail, sourcetype...", "aria-label": "Filter the rows" });
    const tableBox = el("div");
    const editor = el("div", { id: "det-row-editor" });
    const draw = () => {
      const q = filter.value.trim().toLowerCase();
      const rows = (mapping.rows || []).filter((r) => !q || JSON.stringify(r).toLowerCase().includes(q));
      const tb = el("tbody");
      for (const r of rows) {
        const renames = Object.entries(r.fields || {});
        tb.append(el("tr", null,
          el("td", { class: "name" }, [r.product, r.category, r.service].filter(Boolean).join(" / "), r.note ? el("div", { class: "muted small-note", text: r.note }) : null),
          el("td", null, el("code", { class: "det-code", text: r.search })),
          el("td", { class: "opt" }, renames.length ? el("span", { class: "det-renames-list", text: renames.map(([k, v]) => `${k} → ${v}`).join(", ") }) : el("span", { class: "muted", text: "none" })),
          el("td", null, badge(r.origin === "builtin" ? "quiet" : "ok", r.origin === "builtin" ? "built in" : r.origin === "replaces" ? "yours, in place of the built-in" : "yours")),
          w ? el("td", null, el("button", { type: "button", class: "small", text: r.origin === "builtin" ? "Change" : "Edit", onclick: () => editRow(editor, r) }),
            r.origin !== "builtin" ? el("button", { type: "button", class: "small danger", text: r.origin === "replaces" ? "Back to built-in" : "Remove", onclick: () => saveRows(own().filter((o) => key(o) !== key(r)), "Removed the row.") }) : null) : null));
      }
      const head = el("tr", null, ...["Logsource", "Search", "Field renames", "From"].map((t, i) => el("th", { class: i === 2 ? "opt" : null, text: t })), w ? el("th", { text: "" }) : null);
      tableBox.replaceChildren(rows.length ? el("div", { class: "table-wrap" }, el("table", { class: "grid det-map" }, el("thead", null, head), tb)) : el("p", { class: "muted", text: "No row matches." }));
    };
    filter.addEventListener("input", draw);
    body.replaceChildren(
      el("p", null, "A rule names the kind of log it is written for (its logsource: a product, a category, a service). This table says which events each kind is searched in, and renames the rule's field names to the fields those events carry. The most specific row that matches a rule wins. Built-in rows cover the sourcetypes Logline ships; a row of your own replaces the built-in one for the same logsource. Rules that are on take a changed row at once."),
      note ? el("p", { class: "msg ok", text: note }) : "",
      el("div", { class: "form inline det-tools" }, el("label", { class: "grow" }, "Filter", filter),
        w ? el("button", { type: "button", class: "primary", text: "Add a row", onclick: () => editRow(editor, null) }) : null),
      editor, tableBox);
    draw();
  }
  const key = (r) => [r.product || "", r.category || "", r.service || ""].join("/");
  const own = () => (mapping && mapping.own) || [];

  function editRow(box, r) {
    const f = (name, label, value, ph) => { const i = el("input", { value: value || "", placeholder: ph || "" }); i.name = name; return [i, el("label", null, label, i)]; };
    const [product, lp] = f("product", "Product", r && r.product, "windows");
    const [category, lc] = f("category", "Category", r && r.category, "process_creation");
    const [service, lsv] = f("service", "Service", r && r.service, "sysmon");
    const search = el("textarea", { rows: "2", class: "det-paste", spellcheck: "false", placeholder: 'sourcetype="windows:event:json" Channel="Security"' });
    search.value = (r && r.search) || "";
    const fields = el("textarea", { rows: "4", class: "det-paste", spellcheck: "false", placeholder: "Image = process_path\nCommandLine = process_command_line" });
    fields.value = Object.entries((r && r.fields) || {}).map(([k, v]) => `${k} = ${v}`).join("\n");
    const [note, ln] = f("note", "Note", r && r.note, "where these events come from");
    const msg = el("div", { class: "msg" });
    box.replaceChildren(el("form", { class: "form wide panel det-row-form", onsubmit: (e) => {
      e.preventDefault();
      const map = {};
      for (const line of fields.value.split("\n")) {
        const t = line.trim();
        if (!t) continue;
        const m = t.match(/^(\S+)\s*(?:=|->|→)\s*(\S+)$/);
        if (!m) { msg.textContent = `"${t}": write a rename as RuleField = event_field`; msg.className = "msg bad"; return; }
        map[m[1]] = m[2];
      }
      const row = { product: product.value.trim().toLowerCase(), category: category.value.trim().toLowerCase(), service: service.value.trim().toLowerCase(), search: search.value.trim(), fields: map, note: note.value.trim() };
      const next = own().filter((o) => key(o) !== key(row) && (!r || r.origin === "builtin" || key(o) !== key(r)));
      next.push(row);
      saveRows(next, "Saved the row.", msg);
    } },
      el("h4", { text: r ? (r.origin === "builtin" ? "Your row in place of the built-in one" : "Edit your row") : "A row of your own" }),
      el("div", { class: "form inline" }, lp, lc, lsv),
      el("label", null, "Search: the terms that select these events (no index, no pipe)", search),
      el("label", null, "Field renames, one a line: the rule's field = the event's field", fields),
      ln, msg,
      el("div", { class: "actions" }, el("button", { type: "submit", class: "primary", text: "Save the row" }), el("button", { type: "button", text: "Cancel", onclick: () => box.replaceChildren() }))));
    box.scrollIntoView({ block: "nearest" });
  }

  async function saveRows(rows, note, msg) {
    const res = await api("/api/detections/mapping", { method: "PUT", body: { rows } });
    if (!res.ok) {
      if (msg) { msg.textContent = res.body.error; msg.className = "msg bad"; } else flash("bad", res.body.error);
      return;
    }
    st.data = null;
    await load();
    renderLogsources(note);
  }

  window.LoglineDetections = { route, teardown };
})();
