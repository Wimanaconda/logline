/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Logline saved searches, schedules and alerts (docs/ALERTS.md). Loaded
   after app.js, which hands over its helpers as window.Logline and
   routes #saved here. Three views: the list (kind chips, a filter bar
   and a sortable table that stacks into cards on a phone), one search's
   overview (a header with its actions, a summary strip, the search,
   the condition, the actions and the run history), and the editor (a
   card per section, segmented controls for the presets, action cards,
   inline validation and a save bar that shows unsaved changes). The
   styles are the sv-* rules in app.css. */
(function () {
  "use strict";
  const L = window.Logline;
  const { $, el, api, fmtNum, fmtTime, ago, failed } = L;

  const PRESETS = [["-15m", "Last 15 minutes"], ["-60m", "Last 60 minutes"], ["-4h", "Last 4 hours"], ["-24h", "Last 24 hours"], ["-7d", "Last 7 days"], ["-30d", "Last 30 days"]];
  const SCHEDULES = [["*/5 * * * *", "Every 5 minutes"], ["*/15 * * * *", "Every 15 minutes"], ["0 * * * *", "Every hour"], ["0 */6 * * *", "Every 6 hours"],
    ["0 6 * * *", "Daily at 06:00"], ["0 9 * * 1-5", "Weekdays at 09:00"], ["0 9 * * 1", "Mondays at 09:00"], ["", "Custom"]];
  const CONDITIONS = [["results", "There are results", "Any row the search returns fires it."], ["no_results", "There are no results", "Fires when something expected went missing."],
    ["count", "The number of results is…", "Compare the count to a threshold."], ["always", "Every run (a report)", "Acts on every run, rows or not."]];
  const STATUSES = [["warn", "Warning or worse"], ["fail", "Failing"]];
  const THROTTLES = [["0", "Every run it holds"], ["300", "5 minutes"], ["900", "15 minutes"], ["3600", "1 hour"], ["21600", "6 hours"], ["86400", "1 day"]];
  const KINDS = { alert: ["Alert", "bell", "Alerts"], report: ["Report", "report", "Reports"], scheduled: ["Scheduled", "clock", "Scheduled"], saved: ["Saved", "bookmark", "Saved only"] };
  const KIND_ORDER = ["alert", "report", "scheduled", "saved"];
  const SEVERITIES = ["info", "low", "medium", "high", "critical"];
  const ACTIONS = {
    index: ["Write an event to index=_alerts", "Every firing becomes an event with the alert, its severity, the count and the first rows.", "database"],
    webhook: ["Post JSON to a webhook", "Sends the firing as JSON to a URL of your own service.", "link"],
    email: ["Send an email", "Mails the firing to people, with the rows as a CSV file if you like.", "mail"],
    // The chat and paging actions (notify.js, docs/NOTIFICATIONS.md).
    slack: ["Post to Slack", "A message in a channel with the severity's colour, the inbox items and buttons back.", "slack"],
    teams: ["Post to Microsoft Teams", "An Adaptive Card in a channel, through a Teams workflow.", "teams"],
    pagerduty: ["Page with PagerDuty", "An incident per inbox item, resolved when the item closes.", "pagerduty"],
    chat: ["Post to a chat webhook", "Mattermost, Rocket.Chat, Google Chat: Slack-like or plain text.", "chat"],
  };
  const DEST = (t) => !!(window.LoglineNotify && window.LoglineNotify.TYPES[t]);
  const OPS_TEXT = { ">": "greater than", ">=": "at least", "<": "less than", "<=": "at most", "=": "exactly", "!=": "not" };

  const root = () => $("page-saved");
  const me = () => L.me();
  const can = (c) => L.can(c);
  const enc = encodeURIComponent;
  const isSet = (t) => !!t && !String(t).startsWith("0001-");
  const plural = (n, word, words) => `${fmtNum(n)} ${n === 1 ? word : (words || word + "s")}`;
  const cap = (t) => t ? t.charAt(0).toUpperCase() + t.slice(1) : t;
  let meta = null; // conditions, severities, ops, mail_configured from the list
  let uid = 0;
  const nid = (p) => `sv-${p}-${++uid}`;
  // Scrolls glide unless the reader asked for less motion.
  const smooth = () => window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth";

  // ---- small parts ----------------------------------------------------------------
  // Icons are stroked 24-unit outlines drawn here, coloured by the text
  // around them; a string is a path, an object a circle, rect or ellipse.
  const ICONS = {
    bell: ["M6 9a6 6 0 0 1 12 0c0 6 2.5 8 2.5 8h-17S6 15 6 9z", "M10 20.5a2.2 2.2 0 0 0 4 0"],
    report: ["M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z", "M14 3v5h5", "M9 13h6", "M9 17h4"],
    clock: [{ c: [12, 12, 9] }, "M12 7.5V12l3 2"],
    bookmark: ["M7 3.5h10a1 1 0 0 1 1 1V21l-6-4-6 4V4.5a1 1 0 0 1 1-1z"],
    database: [{ e: [12, 5.5, 7.5, 2.8] }, "M4.5 5.5v13c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8v-13", "M4.5 12c0 1.5 3.4 2.8 7.5 2.8s7.5-1.3 7.5-2.8"],
    link: ["M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1", "M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"],
    mail: [{ r: [3, 5, 18, 14, 2] }, "M3.5 7l8.5 6 8.5-6"],
    play: ["M8 5.5v13l10.5-6.5z"],
    pencil: ["M4 20h4L19 9l-4-4L4 16z", "M13.5 6.5l4 4"],
    trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 13h10l1-13", "M9 7V4h6v3"],
    search: [{ c: [11, 11, 6.5] }, "M20 20l-4.2-4.2"],
    plus: ["M12 5v14", "M5 12h14"],
    power: ["M12 3.5v8", "M6.6 6.6a7.5 7.5 0 1 0 10.8 0"],
    shield: ["M12 3l7.5 3v5.5c0 4.7-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.8-7.5-9.5V6z"],
    alert: ["M12 3.5L2.5 20h19z", "M12 10v4.5", "M12 17.4v.1"],
    info: [{ c: [12, 12, 9] }, "M12 11v5.5", "M12 7.6v.1"],
    pulse: ["M3 12h4l2.5-6 5 12 2.5-6h4"],
    chevron: ["M6 9l6 6 6-6"],
    sortUp: ["M8 14l4-4 4 4"],
    copy: [{ r: [9, 9, 11, 11, 2] }, "M5 15V6a2 2 0 0 1 2-2h8"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    lock: [{ r: [5, 11, 14, 9.5, 2] }, "M8 11V8a4 4 0 0 1 8 0v3"],
    users: [{ c: [9, 8, 3.5] }, "M2.5 20a6.5 6.5 0 0 1 13 0", "M16 4.6a3.5 3.5 0 0 1 0 6.8", "M18 14.2a6.5 6.5 0 0 1 3.5 5.8"],
    tag: ["M3.5 12.5V4.5a1 1 0 0 1 1-1h8l8 8-9 9z", { c: [8, 8, 1.3] }],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    eye: ["M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12z", { c: [12, 12, 3] }],
    external: ["M14 4h6v6", "M20 4l-9 9", "M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"],
    filter: ["M3.5 5h17l-6.5 8v6l-4 1.5V13z"],
    slack: ["M9.5 3.5l-2 17", "M16.5 3.5l-2 17", "M4 9h16.5", "M3.5 15H20"],
    teams: [{ r: [3, 6, 12, 12, 2] }, "M6.5 9.5h5", "M9 9.5v6", { c: [18.5, 8.5, 2] }, "M16 13h3.5a1.5 1.5 0 0 1 1.5 1.5V17a3 3 0 0 1-5 2.2"],
    pagerduty: ["M6 17V11a6 6 0 0 1 12 0v6", "M4 17h16v3H4z", "M12 2.5v2", "M3.5 6l1.5 1.2", "M20.5 6L19 7.2"],
    chat: ["M4 5.5h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H10l-5 3.5v-3.5H4a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1z", "M7.5 10h9", "M7.5 13.5h6"],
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
      else if (part.e) { n = document.createElementNS(NS, "ellipse"); ["cx", "cy", "rx", "ry"].forEach((k, i) => n.setAttribute(k, part.e[i])); }
      else if (part.r) { n = document.createElementNS(NS, "rect"); ["x", "y", "width", "height", "rx"].forEach((k, i) => n.setAttribute(k, part.r[i])); }
      svg.append(n);
    }
    return svg;
  }
  // A button or a link styled as one: kind is primary, ghost, danger or "".
  function btn(text, opts = {}) {
    const cls = ["sv-btn", opts.kind || "", opts.size || ""].filter(Boolean).join(" ");
    const attrs = { class: cls, title: opts.title || null, "aria-label": opts.label || null };
    const kids = [opts.icon ? icon(opts.icon) : null, text ? el("span", { text }) : null];
    if (opts.href) return el("a", { ...attrs, href: opts.href }, ...kids);
    return el("button", { ...attrs, type: opts.type || "button", onclick: opts.onclick || null, disabled: opts.disabled ? "disabled" : null }, ...kids);
  }
  // Times read as "4 min ago" or "in 11 min", the exact time on hover.
  function until(iso) {
    const s = (new Date(iso).getTime() - Date.now()) / 1000;
    if (s <= 0) return ago(iso);
    if (s < 3600) return `in ${Math.max(1, Math.round(s / 60))} min`;
    if (s < 86400) return `in ${Math.round(s / 3600)} h`;
    return `in ${Math.round(s / 86400)} d`;
  }
  const exact = (iso) => fmtTime(iso).slice(0, 19);
  const when = (iso, future) => isSet(iso) ? el("time", { datetime: iso, title: exact(iso), text: future ? until(iso) : ago(iso) }) : null;
  const tookText = (ms) => ms == null ? "" : ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(1) + " s";
  const durText = (s) => s % 86400 === 0 ? `${s / 86400} day${s === 86400 ? "" : "s"}` : s % 3600 === 0 ? `${s / 3600} hour${s === 3600 ? "" : "s"}` : s % 60 === 0 ? `${s / 60} minutes` : `${s} seconds`;
  const rangeText = (e, l) => { const p = PRESETS.find(([v]) => v === e); return p && (l || "now") === "now" ? p[1] : `${e || "-24h"} to ${l || "now"}`; };

  function kindTag(kind) {
    const [label, ic] = KINDS[kind] || [cap(kind), "bookmark"];
    return el("span", { class: "sv-kind k-" + kind }, icon(ic), el("span", { text: label }));
  }
  const sevPill = (sev) => el("span", { class: "sv-sev sev-" + sev, title: `Severity: ${sev}` }, el("i", { class: "dot", "aria-hidden": "true" }), cap(sev));
  // The state a search is in, worst first: [key, label, detail].
  function stateOf(s) {
    const st = s.state || {};
    if (s.running) return ["running", "Running", "A run is under way"];
    if (!s.schedule) return ["none", "On demand", "Not scheduled: it runs when someone opens it"];
    if (!s.schedule.enabled) return ["off", "Disabled", "The schedule is off"];
    if (st.last_error) return ["fail", "Failing", st.last_error];
    if (!isSet(st.last_run)) return ["new", "Not run yet", "Waits for its first scheduled minute"];
    if (s.alert && isSet(st.last_fired) && st.last_fired === st.last_run) return ["fired", "Fired", "The last run fired"];
    return ["ok", "Enabled", "Runs on its schedule"];
  }
  const STATE_ORDER = ["fail", "running", "fired", "ok", "new", "off", "none"];
  const statePill = (s) => { const [k, t, d] = stateOf(s); return el("span", { class: "sv-state st-" + k, title: d }, el("i", { class: "dot", "aria-hidden": "true" }), t); };
  const searchHash = (s) => "#" + new URLSearchParams({ q: s.query || "", earliest: s.earliest || "-24h", latest: s.latest || "now" }).toString();
  const avatar = (name) => el("span", { class: "sv-avatar", "aria-hidden": "true", text: (name || "?").charAt(0).toUpperCase() });
  function banner(kind, ic, title, ...body) {
    return el("div", { class: "sv-banner " + kind, role: kind === "bad" ? "alert" : null }, icon(ic), el("div", { class: "sv-banner-text" }, title ? el("strong", { text: title }) : null, el("div", null, ...body)));
  }

  // ---- routing ---------------------------------------------------------------
  // #saved                   the list
  // #saved/new?q=&earliest=&latest=   a new one from the search page
  // #saved/<id>              one search, its runs
  // #saved/<id>/edit         the editor
  function parseHash(hash) {
    const h = hash.replace(/^#/, "");
    const [pathPart, query] = h.split("?");
    const parts = pathPart.split("/").filter(Boolean);
    const q = new URLSearchParams(query || "");
    if (parts.length < 2) return { view: "list" };
    if (parts[1] === "new") return { view: "edit", id: "", q: q.get("q") || "", earliest: q.get("earliest") || "", latest: q.get("latest") || "" };
    return { view: parts[2] === "edit" ? "edit" : "show", id: decodeURIComponent(parts[1]) };
  }
  function route(hash) {
    const r = parseHash(hash);
    if (r.view === "list") renderList();
    else if (r.view === "show") renderShow(r.id);
    else renderEditor(r);
  }
  const go = (h) => { location.hash = h; };
  const loading = (box) => box.replaceChildren(el("div", { class: "sv-loading" }, el("span", { class: "sv-spinner", "aria-hidden": "true" }), el("span", { class: "muted", text: "Loading…" })));

  // ---- the list ---------------------------------------------------------------
  // The filters live as long as the page, so coming back from a search
  // finds the list as it was left.
  const lf = { q: "", kind: "", state: "", sev: "", mine: false, sort: "title", dir: 1 };
  const SORTS = {
    title: (s) => s.title.toLowerCase(),
    kind: (s) => KIND_ORDER.indexOf(s.kind),
    severity: (s) => s.kind === "alert" && s.alert ? -SEVERITIES.indexOf(s.alert.severity) : 99,
    state: (s) => STATE_ORDER.indexOf(stateOf(s)[0]),
    last: (s) => s.state && isSet(s.state.last_run) ? -new Date(s.state.last_run).getTime() : Infinity,
    next: (s) => s.next_run && s.schedule && s.schedule.enabled ? new Date(s.next_run).getTime() : Infinity,
    owner: (s) => (s.owner || "").toLowerCase(),
  };
  function matches(s) {
    if (lf.kind && s.kind !== lf.kind) return false;
    if (lf.mine && s.owner !== me().name) return false;
    if (lf.sev && !(s.kind === "alert" && s.alert && s.alert.severity === lf.sev)) return false;
    if (lf.state) {
      const k = stateOf(s)[0];
      if (lf.state === "enabled" ? !["ok", "fired", "new", "running"].includes(k) : lf.state === "failing" ? k !== "fail" : lf.state === "disabled" ? k !== "off" : lf.state === "fired" ? k !== "fired" : k !== "none") return false;
    }
    if (!lf.q) return true;
    return [s.title, s.description, s.owner, s.query, s.health, ...(s.tags || [])].join(" ").toLowerCase().includes(lf.q);
  }

  async function renderList() {
    const box = root();
    loading(box);
    const res = await api("/api/saved");
    if (!res.ok) return failed(box, res.body.error);
    meta = res.body;
    const all = res.body.searches || [];
    const mayCreate = can("searches.save") || can("searches.admin");
    const flash = el("div", { class: "sv-flash", "aria-live": "polite" });

    // The header: what the page is (the Content menu's line), its actions,
    // then how it differs from a detection (contentmenu.js).
    const CM = window.LoglineContentMenu;
    const head = L.pageHeader({ title: "Saved searches", icon: "search", docs: "ALERTS.md",
      lead: "A search you keep, run again or on a schedule, and send as a report. A schedule runs it on its own; make it an alert and it checks each run for a condition and acts when it holds.",
      actions: [
        can("searches.admin") ? btn("Restore the built-in alerts", { kind: "ghost", title: "Puts back any built-in alert that was deleted; changed ones are left as they are",
          onclick: async (e) => {
            e.currentTarget.disabled = true;
            const r = await api("/api/saved/builtins", { method: "POST" });
            e.currentTarget.disabled = false;
            if (!r.ok) { flash.replaceChildren(banner("bad", "alert", "", r.body.error)); return; }
            if (!(r.body.added || []).length) flash.replaceChildren(banner("ok", "check", "", "Every built-in alert is present."));
            else renderList();
          } }) : null,
        btn("Unusual activity", { icon: "pulse", title: "Alerts that compare each user, host or address with its own past", onclick: () => go("#unusual") }),
        mayCreate ? btn("New saved search", { kind: "primary", icon: "plus", onclick: () => go("#saved/new") }) : null] });
    if (CM) CM.headerIcon(head, "bookmark");
    const which = CM ? CM.compare("saved") : null;

    const mailWarn = meta.mail_configured === false && all.some((s) => s.alert && (s.alert.actions || []).some((a) => a.type === "email")) && can("settings.write")
      ? banner("warn", "mail", "Email is not set up", "An alert sends email, but no mail server is set. Set one under ", el("a", { href: "#settings/mail", text: "Settings, Email" }), ".") : null;

    // Counts by kind and the states worth a look, as chips that filter.
    const count = (f) => all.filter(f).length;
    const chips = el("div", { class: "sv-chips", role: "group", "aria-label": "Show" });
    const chip = (label, n, active, onclick, cls) => el("button", { type: "button", class: "sv-chip" + (cls ? " " + cls : ""), "aria-pressed": active ? "true" : "false", onclick },
      cls ? el("i", { class: "dot", "aria-hidden": "true" }) : null, el("span", { text: label }), el("b", { text: fmtNum(n) }));
    const drawChips = () => {
      const failing = count((s) => stateOf(s)[0] === "fail"), off = count((s) => stateOf(s)[0] === "off");
      chips.replaceChildren(
        chip("All", all.length, !lf.kind && !lf.state, () => { lf.kind = ""; lf.state = ""; sync(); }),
        ...KIND_ORDER.filter((k) => count((s) => s.kind === k)).map((k) => chip(KINDS[k][2], count((s) => s.kind === k), lf.kind === k, () => { lf.kind = lf.kind === k ? "" : k; sync(); })),
        failing || off ? el("span", { class: "sv-chips-sep", "aria-hidden": "true" }) : "",
        failing ? chip("Failing", failing, lf.state === "failing", () => { lf.state = lf.state === "failing" ? "" : "failing"; sync(); }, "st-fail") : "",
        off ? chip("Disabled", off, lf.state === "disabled", () => { lf.state = lf.state === "disabled" ? "" : "disabled"; sync(); }, "st-off") : "");
    };

    // The filter bar.
    const q = el("input", { type: "search", value: lf.q, placeholder: "Filter by title, tag, owner or query", "aria-label": "Filter the saved searches" });
    q.addEventListener("input", () => { lf.q = q.value.trim().toLowerCase(); draw(); });
    const sel = (label, opts, key) => {
      const s = el("select", { "aria-label": label }, ...opts.map(([v, t]) => el("option", { value: v, text: t })));
      s.value = lf[key];
      s.addEventListener("change", () => { lf[key] = s.value; sync(); });
      return s;
    };
    const stateSel = sel("State", [["", "Any state"], ["enabled", "Enabled"], ["failing", "Failing"], ["fired", "Fired on the last run"], ["disabled", "Disabled"], ["none", "On demand"]], "state");
    const sevSel = sel("Severity", [["", "Any severity"], ...SEVERITIES.slice().reverse().map((x) => [x, cap(x)])], "sev");
    const mine = el("input", { type: "checkbox", role: "switch" });
    mine.checked = lf.mine;
    mine.addEventListener("change", () => { lf.mine = mine.checked; draw(); });
    const shown = el("span", { class: "sv-shown muted", "aria-live": "polite" });
    const toolbar = el("div", { class: "sv-toolbar" },
      el("div", { class: "sv-searchbox" }, icon("search"), q), stateSel, sevSel,
      el("label", { class: "sv-switch" }, mine, el("span", { class: "track", "aria-hidden": "true" }), el("span", { class: "text", text: "Mine only" })),
      shown);

    const list = el("div", { class: "sv-listbox" });
    const sync = () => { stateSel.value = lf.state; sevSel.value = lf.sev; draw(); };
    const COLS = [["title", "Name"], ["kind", "Kind"], ["severity", "Severity"], ["state", "State"], ["schedule", "Schedule", true], ["last", "Last run"], ["next", "Next run"], ["owner", "Owner"]];
    const draw = () => {
      drawChips();
      const key = SORTS[lf.sort];
      const rows = all.filter(matches).sort((a, b) => { const x = key(a), y = key(b); return (x < y ? -1 : x > y ? 1 : a.title.localeCompare(b.title)) * lf.dir; });
      const filtered = lf.q || lf.kind || lf.state || lf.sev || lf.mine;
      shown.textContent = filtered ? `${fmtNum(rows.length)} of ${plural(all.length, "search", "searches")}` : plural(all.length, "search", "searches");
      if (!all.length) {
        list.replaceChildren(el("div", { class: "sv-empty" }, el("div", { class: "sv-empty-icon" }, icon("bookmark")), el("h3", { text: "No saved searches yet" }),
          el("p", { class: "muted", text: "Run a search and press \"Save search\" under its results, or start one here. Give it a schedule to run it on its own, and an alert to act on what it finds." }),
          el("div", { class: "sv-empty-actions" }, btn("Go to search", { href: "#", icon: "search" }), mayCreate ? btn("New saved search", { kind: "primary", icon: "plus", onclick: () => go("#saved/new") }) : null)));
        return;
      }
      if (!rows.length) {
        list.replaceChildren(el("div", { class: "sv-empty" }, el("div", { class: "sv-empty-icon" }, icon("filter")), el("h3", { text: "Nothing matches" }),
          el("p", { class: "muted", text: "No saved search fits these filters." }),
          el("div", { class: "sv-empty-actions" }, btn("Clear the filters", { onclick: () => { Object.assign(lf, { q: "", kind: "", state: "", sev: "", mine: false }); q.value = ""; mine.checked = false; sync(); } }))));
        return;
      }
      const head = el("tr", null, ...COLS.map(([k, label, nosort]) => {
        if (nosort) return el("th", { scope: "col", class: "c-" + k, text: label });
        const on = lf.sort === k;
        return el("th", { scope: "col", class: "c-" + k, "aria-sort": on ? (lf.dir > 0 ? "ascending" : "descending") : null },
          el("button", { type: "button", class: "sv-sort" + (on ? " on" + (lf.dir < 0 ? " desc" : "") : ""), onclick: () => { if (lf.sort === k) lf.dir = -lf.dir; else { lf.sort = k; lf.dir = 1; } draw(); } },
            el("span", { text: label }), icon("sortUp")));
      }));
      const body = el("tbody", null, ...rows.map((s) => {
        const href = "#saved/" + enc(s.id);
        const st = s.state || {};
        const second = s.description ? el("div", { class: "sv-sub", text: s.description })
          : s.query ? el("div", { class: "sv-sub mono", text: s.query })
            : s.health ? el("div", { class: "sv-sub", text: "Health check: " + s.health }) : null;
        const marks = [
          s.shared ? null : el("span", { class: "sv-mark", title: "Private: only the owner and administrators see it" }, icon("lock"), el("span", { class: "sr", text: "private" })),
          s.builtin ? el("span", { class: "sv-tag quiet", text: "built-in" }) : null,
          s.detection ? el("span", { class: "sv-tag quiet", title: "Runs a Sigma rule from the Detections page" }, icon("shield"), "detection") : null,
          s.baseline ? el("span", { class: "sv-tag quiet", title: "Runs an Unusual activity alert" }, icon("pulse"), "unusual activity") : null,
          ...(s.tags || []).map((t) => el("span", { class: "sv-tag", text: t }))];
        const tr = el("tr", { class: "sv-row" },
          el("td", { class: "c-title", "data-label": "Name" }, el("div", { class: "sv-name" }, el("a", { href, text: s.title }), ...marks.filter(Boolean)), second),
          el("td", { class: "c-kind", "data-label": "Kind" }, kindTag(s.kind)),
          el("td", { class: "c-severity", "data-label": "Severity" }, s.kind === "alert" && s.alert ? sevPill(s.alert.severity) : null),
          el("td", { class: "c-state", "data-label": "State" }, statePill(s)),
          el("td", { class: "c-schedule", "data-label": "Schedule" }, s.schedule ? el("span", { text: cap(s.schedule_text) }) : null),
          el("td", { class: "c-last", "data-label": "Last run" }, isSet(st.last_run) ? el("div", null, when(st.last_run), el("div", { class: "sv-sub", text: st.last_error ? "failed" : plural(st.last_count || 0, "result") })) : null),
          el("td", { class: "c-next", "data-label": "Next run" }, s.next_run && s.schedule && s.schedule.enabled ? when(s.next_run, true) : null),
          el("td", { class: "c-owner", "data-label": "Owner" }, el("span", { class: "sv-owner" }, avatar(s.owner), el("span", { text: s.owner }))));
        // The whole row opens the search; the title is the keyboard's way in.
        tr.addEventListener("click", (e) => { if (!e.target.closest("a, button") && !String(window.getSelection() || "")) go(href); });
        return tr;
      }));
      list.replaceChildren(el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table" }, el("thead", null, head), body)));
    };
    box.replaceChildren(el("div", { class: "sv-page" }, head, which, mailWarn, flash, chips, toolbar, list));
    draw();
  }

  // A saved search a Sigma rule runs says so: the Detections page sets
  // its search, schedule, severity and throttle; its actions are yours.
  function detectionNote(s) {
    if (s.baseline) {
      return banner("info", "pulse", "Managed by the Unusual activity page",
        "This saved search compares with the baseline of ", el("a", { href: "#unusual/" + enc(s.baseline), text: s.title }),
        ". Its search, schedule, severity and hold are set on the Unusual activity page and a change to them here is replaced from there; actions you add here (an email, a chat or paging message) stay.");
    }
    if (!s.detection) return null;
    return banner("info", "shield", "Managed by the Detections page",
      "This saved search runs the Sigma rule ", el("a", { href: "#detections/" + enc(s.detection), text: s.title }),
      ". Its search, schedule, severity and throttle are set on the Detections page and a change to them here is replaced from there; actions you add here (an email, a webhook) stay.");
  }

  // ---- one search --------------------------------------------------------------
  function conditionText(a) {
    if (a.condition === "results") return "there are results";
    if (a.condition === "no_results") return "there are no results";
    if (a.condition === "count") return `the number of results is ${OPS_TEXT[a.op] || a.op} ${fmtNum(a.value)}`;
    if (a.condition === "health") return `the check is ${a.status === "fail" ? "failing" : "warning or worse"}`;
    return "every run";
  }
  function throttleText(a) {
    const per = (a.throttle_fields || []).length ? ` for each ${a.throttle_fields.join(", ")}` : "";
    if (a.throttle_s) return `At most once every ${durText(a.throttle_s)}${per}`;
    return per ? `Once${per} on every run` : "Every run the condition holds";
  }
  function actionRow(x, dests, sent) {
    const [title, , ic] = ACTIONS[x.type] || [x.type, "", "bell"];
    let detail;
    if (x.type === "index") detail = el("span", null, "Searchable as ", el("code", { text: "index=_alerts" }));
    else if (DEST(x.type)) detail = el("span", { text: window.LoglineNotify.describe(x, dests) });
    else if (x.type === "webhook") detail = el("span", { text: x.url_set ? "URL set; kept encrypted and never shown" : "No URL set" });
    else detail = el("span", { text: `To ${(x.to || []).join(", ") || "nobody yet"}${(x.cc || []).length ? ", copies to " + x.cc.join(", ") : ""}${x.attach_csv ? ", with the rows as CSV" : ""}` });
    const how = sendText(x, sent);
    return el("li", { class: "sv-act-row" }, el("span", { class: "sv-act-icon t-" + x.type }, icon(ic)), el("div", null, el("div", { class: "sv-act-title", text: title }), el("div", { class: "sv-sub" }, detail),
      how ? el("div", { class: "sv-sub sv-act-how", text: how }) : null));
  }
  // How an action sends: once or for each row, its limits, and what it
  // sent lately (docs/ALERTS.md, "Tokens, modes and limits").
  function sendText(x, sent) {
    if (x.type === "index") return "";
    const lim = x.limits || {}, bits = [];
    const each = x.mode === "each_row";
    const def = (meta && meta.limits && meta.limits.each_row_default) || 25;
    bits.push(each ? "For each result row" : "Once per firing");
    if (lim.max_per_run) bits.push(`at most ${fmtNum(lim.max_per_run)} a run`);
    else if (each) bits.push(`at most ${fmtNum(def)} a run (the default)`);
    if (lim.max_per_hour) bits.push(`${fmtNum(lim.max_per_hour)} an hour`);
    if (lim.max_per_day) bits.push(`${fmtNum(lim.max_per_day)} a day`);
    if ((lim.allowed_domains || []).length) bits.push("addresses from the results only in " + lim.allowed_domains.join(", "));
    if (x.message) bits.push("with a message of its own");
    if (sent && (sent.hour || sent.day)) bits.push(`sent ${fmtNum(sent.hour)} in the last hour, ${fmtNum(sent.day)} in the last day`);
    if (bits.length === 1 && !each) return "";
    return bits.join(" · ");
  }
  // One action's outcome in a run, as a chip: where it went, and the
  // sends it made or held back.
  function runActChip(a) {
    const bits = [];
    if (a.mode === "each_row" || (a.sent || 0) > 1 || a.limited || a.duplicates || a.empty || a.refused) bits.push(`${fmtNum(a.sent || 0)} sent`);
    if (a.failed && (a.sent || a.failed > 1)) bits.push(`${fmtNum(a.failed)} failed`);
    if (a.limited) bits.push(`${fmtNum(a.limited)} held back`);
    if (a.duplicates) bits.push(`${fmtNum(a.duplicates)} the same`);
    if (a.empty) bits.push(`${fmtNum(a.empty)} without a recipient`);
    if (a.refused) bits.push(`${fmtNum(a.refused)} refused`);
    const title = [a.error, a.skipped, a.limit ? "Limit: " + a.limit : "", ...(a.notes || []), (a.to || []).length ? "To " + a.to.join(", ") : ""].filter(Boolean).join("\n");
    return el("span", { class: "sv-run-act" + (a.error ? " bad" : a.limited ? " warn" : ""), title },
      icon((ACTIONS[a.type] || [])[2] || "bell"), a.group ? a.group + ": " : "", a.target || a.type,
      bits.length ? el("span", { text: " · " + bits.join(", ") }) : "",
      a.error ? el("span", { text: ": " + a.error }) : a.skipped && !a.sent ? el("span", { text: ": skipped" }) : "");
  }
  // A strip of the kept runs, oldest on the left: fired, quiet, held, failed.
  function runStrip(runs, alert) {
    const cells = runs.slice().reverse().map((r) => {
      const k = r.error ? "fail" : !alert ? "ok" : r.suppressed ? "held" : r.fired ? "fired" : "quiet";
      return el("i", { class: "r-" + k, title: `${exact(r.at)}: ${r.error ? "failed" : k === "ok" ? "ran" : k}` });
    });
    return el("div", { class: "sv-strip", "aria-hidden": "true" }, ...cells);
  }

  async function renderShow(id) {
    const box = root();
    loading(box);
    const res = await api("/api/saved/" + enc(id));
    if (!res.ok) return failed(box, res.body.error);
    const s = res.body.search, st = s.state || {}, runs = st.runs || [];
    const sentBy = res.body.sent || {}, tokenWarns = res.body.warnings || [];
    const msg = el("div", { class: "sv-flash", "aria-live": "polite" });
    const act = async (label, method, path, body, after) => {
      msg.replaceChildren(el("div", { class: "sv-working" }, el("span", { class: "sv-spinner", "aria-hidden": "true" }), label + "…"));
      const r = await api(path, { method, body });
      if (!r.ok) { msg.replaceChildren(banner("bad", "alert", "", r.body.error)); return; }
      after(r.body);
    };
    const [stateKey] = stateOf(s);
    const isAlert = s.kind === "alert" && s.alert;

    // The header: what it is, its badges, its actions.
    const actions = [];
    if (s.query) actions.push(btn("Open in search", { kind: "ghost", icon: "search", href: searchHash(s) }));
    if (s.alert && can("inbox.read")) actions.push(btn("Inbox items", { kind: "ghost", icon: "bell", title: "This alert's items in the alert inbox", href: "#inbox?status=all&snoozed=show&rule=" + enc(id) }));
    // A copy of one's own: the search and its time range, without the
    // schedule and actions, which the copy's page adds.
    if (can("searches.save") && s.query) {
      actions.push(btn("Duplicate", { kind: "ghost", icon: "copy", title: "A copy you own, to change as you like",
        onclick: () => act("Copying", "POST", "/api/saved", { title: ("Copy of " + s.title).slice(0, 200), description: s.description || "", tags: s.tags || [], query: s.query, earliest: s.earliest || "", latest: s.latest || "", shared: false },
          (b) => go("#saved/" + enc(b.search.id) + "/edit")) }));
    }
    if (s.can_edit) {
      actions.push(btn("Delete", { kind: "ghost danger", icon: "trash", onclick: () => {
        if (!confirm(`Delete the saved search "${s.title}"?${s.builtin ? " It is a built-in alert; \"Restore the built-in alerts\" on the list brings it back." : ""}`)) return;
        act("Deleting", "DELETE", "/api/saved/" + enc(id), undefined, () => go("#saved"));
      } }));
      if (s.schedule) actions.push(btn(s.schedule.enabled ? "Disable" : "Enable", { kind: "ghost", icon: "power", title: s.schedule.enabled ? "Disable the schedule" : "Enable the schedule",
        onclick: () => act("Saving", "PUT", "/api/saved/" + enc(id), { ...s, schedule: { ...s.schedule, enabled: !s.schedule.enabled } }, () => renderShow(id)) }));
      actions.push(btn("Edit", { icon: "pencil", onclick: () => go("#saved/" + enc(id) + "/edit") }));
      actions.push(btn("Run now", { kind: "primary", icon: "play", disabled: s.running, title: s.alert ? "Runs it now, with its actions" : "Runs it now" ,
        onclick: () => act("Running", "POST", "/api/saved/" + enc(id) + "/run", undefined, () => renderShow(id)) }));
    }
    const kindIc = (KINDS[s.kind] || [])[1] || "bookmark";
    const hero = el("header", { class: "sv-hero" },
      el("div", { class: "sv-hero-main" },
        el("div", { class: "sv-hero-icon k-" + s.kind }, icon(kindIc)),
        el("div", { class: "sv-hero-text" },
          el("h2", { text: s.title }),
          el("div", { class: "sv-badges" }, kindTag(s.kind), isAlert ? sevPill(s.alert.severity) : null, statePill(s),
            el("span", { class: "sv-meta" }, icon(s.shared ? "users" : "lock"), s.shared ? "Shared" : "Private"),
            s.builtin ? el("span", { class: "sv-tag quiet", text: "built-in" }) : null),
          s.description ? el("p", { class: "sv-desc", text: s.description }) : null)),
      actions.length ? el("div", { class: "sv-hero-actions" }, ...actions) : null);

    // What went wrong lately, said once at the top.
    const failNote = st.last_error ? banner("bad", "alert", st.failures > 1 ? `The last ${st.failures} runs failed` : "The last run failed", el("code", { class: "sv-errtext", text: st.last_error })) : null;
    // A search whose owner is gone, disabled or without access does not
    // run as them; the run fails with the same words.
    const ownerNote = s.owner_problem ? banner("bad", "alert", "This search does not run as its owner", s.owner_problem.message) : null;
    const tokenNote = tokenWarns.length ? banner("warn", "alert", "Check the actions' tokens", el("ul", { class: "sv-warn-list" }, ...tokenWarns.map((t) => el("li", { text: t })))) : null;

    // The summary strip.
    const tiles = [];
    const tile = (label, value, sub, extra) => el("div", { class: "sv-stat" }, el("div", { class: "sv-stat-label", text: label }), el("div", { class: "sv-stat-value" }, value || el("span", { class: "muted", text: "—" })), sub ? el("div", { class: "sv-stat-sub" }, sub) : null, extra || null);
    if (s.schedule) {
      tiles.push(tile("Schedule", el("span", { text: cap(s.schedule_text) }), el("span", null, el("code", { text: s.schedule.cron }), s.schedule.enabled ? "" : el("span", { class: "sv-off-note", text: " · disabled" }))));
      const last = runs[0];
      tiles.push(tile("Last run", when(st.last_run), isSet(st.last_run) ? (st.last_error ? el("span", { class: "bad", text: "failed" }) : `${plural(st.last_count || 0, "result")}${last && last.elapsed_ms != null ? " · " + tookText(last.elapsed_ms) : ""}`) : "Waits for its first minute"));
      tiles.push(tile("Next run", s.schedule.enabled && s.next_run ? when(s.next_run, true) : null, s.schedule.enabled && s.next_run ? exact(s.next_run).slice(0, 16) : "The schedule is off"));
      if (s.alert) {
        const fired = runs.filter((r) => r.fired).length;
        tiles.push(tile("Last fired", when(st.last_fired), isSet(st.last_fired) ? exact(st.last_fired).slice(0, 16) : "Not in its kept runs"));
        tiles.push(tile(s.kind === "report" ? "Sent" : "Fired", runs.length ? el("span", null, el("b", { text: fmtNum(fired) }), el("span", { class: "muted", text: ` of ${plural(runs.length, "run")}` })) : null, null, runs.length ? runStrip(runs, true) : null));
      } else {
        const bad = runs.filter((r) => r.error).length;
        tiles.push(tile("Recent runs", runs.length ? el("span", null, el("b", { text: fmtNum(runs.length - bad) }), el("span", { class: "muted", text: ` of ${fmtNum(runs.length)} ok` })) : null, null, runs.length ? runStrip(runs, false) : null));
      }
    } else {
      tiles.push(tile("Schedule", el("span", { text: "On demand" }), "Runs when someone opens it"));
      tiles.push(tile("Time range", el("span", { text: rangeText(s.earliest, s.latest) }), el("code", { text: `${s.earliest} to ${s.latest}` })));
      tiles.push(tile("Owner", el("span", { class: "sv-owner" }, avatar(s.owner), el("span", { text: s.owner })), s.shared ? "Shared with everyone who can search" : "Private"));
      tiles.push(tile("Last changed", when(s.updated_at), isSet(s.updated_at) ? `by ${s.updated_by || s.owner}` : null));
    }
    const stats = el("section", { class: "sv-stats", "aria-label": "Summary" }, ...tiles);

    // The search.
    const card = (title, ic, ...kids) => el("section", { class: "sv-card" }, el("header", { class: "sv-card-head" }, ic ? icon(ic) : null, el("h3", { text: title })), ...kids);
    const copyBtn = s.query ? btn("Copy", { kind: "ghost", size: "sm", icon: "copy", label: "Copy the search", onclick: async (e) => {
      const b = e.currentTarget;
      try { await navigator.clipboard.writeText(s.query); b.lastChild.textContent = "Copied"; setTimeout(() => { b.lastChild.textContent = "Copy"; }, 1500); } catch (err) { /* no clipboard here: the text can be selected by hand */ }
    } }) : null;
    const searchCard = s.query
      ? el("section", { class: "sv-card" }, el("header", { class: "sv-card-head" }, icon("search"), el("h3", { text: "Search" }),
        el("span", { class: "sv-chip static", title: `${s.earliest} to ${s.latest}` }, icon("clock"), rangeText(s.earliest, s.latest)), el("span", { class: "spacer" }), copyBtn),
      el("pre", { class: "sv-code", tabindex: "0", "aria-label": "The search" }, el("code", { text: s.query })))
      : s.health ? card("Health check", "pulse", el("p", { class: "sv-lead" }, "Watches the Health page's ", el("code", { text: s.health }), " check."), el("p", { class: "muted sv-small", text: "The alert fires on the check's status; it has no rows." })) : null;

    // The run history, newest first.
    const outcome = (run) => {
      if (run.error) return el("div", null, el("span", { class: "sv-pill bad", text: "Failed" }), el("div", { class: "sv-run-err", text: run.error }));
      if (!s.alert) return el("span", { class: "sv-pill ok", text: "Ran" });
      if (run.suppressed) {
        const counted = run.held_matches ? `; ${fmtNum(run.held_matches)} ${run.held_matches === 1 ? "match" : "matches"} counted for the next alert` : "";
        return el("div", null, el("span", { class: "sv-pill quiet", text: "Held" }), el("span", { class: "sv-run-msg muted", text: (run.held ? `The throttle held all ${fmtNum(run.held)} of its values` : "Held by the throttle: it fired recently") + counted }));
      }
      if (!run.fired) return el("span", { class: "sv-pill quiet", text: "Quiet" });
      const acts = (run.actions || []).map(runActChip);
      return el("div", null, el("span", { class: "sv-pill warn", text: s.kind === "report" ? "Sent" : "Fired" }), run.limited ? el("span", { class: "sv-pill bad", title: "The actions' limits held these sends back; the alert inbox has a notice", text: `${fmtNum(run.limited)} held back` }) : null,
        run.message ? el("span", { class: "sv-run-msg", text: run.message }) : null, acts.length ? el("div", { class: "sv-run-acts" }, ...acts) : null);
    };
    const via = (r) => r.via === "manual" ? `Run now${r.by ? " by " + r.by : ""}` : r.via === "catchup" ? `Catch-up${isSet(r.due) ? " for " + exact(r.due).slice(11, 16) : ""}` : cap(r.via);
    const history = card("Run history", "clock",
      runs.length ? el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table sv-runs" },
        el("thead", null, el("tr", null, ...[["When", "c-when"], ["Trigger", "c-trig"], ["Results", "num c-res"], ["Took", "num c-took"], ["Outcome", "c-outcome"]].map(([t, c]) => el("th", { scope: "col", class: c, text: t })))),
        el("tbody", null, ...runs.map((r) => el("tr", { class: r.error ? "is-bad" : r.fired ? "is-fired" : null },
          el("td", { "data-label": "When" }, when(r.at), el("div", { class: "sv-sub", text: exact(r.at).slice(0, 16) })),
          el("td", { "data-label": "Trigger", text: via(r) }),
          el("td", { class: "num", "data-label": "Results", text: r.error ? "" : fmtNum(r.count) }),
          el("td", { class: "num", "data-label": "Took", text: tookText(r.elapsed_ms) }),
          el("td", { class: "c-outcome", "data-label": "Outcome" }, outcome(r)))))))
        : el("p", { class: "muted sv-small", text: s.schedule ? "No run recorded yet. The last 20 are kept here." : "Not scheduled; add a schedule to run it on its own and keep its runs here." }),
      s.alert && (s.alert.actions || []).some((a) => a.type === "index") ? el("p", { class: "muted sv-small" }, "Fired alerts are events: ", el("a", { href: "#" + new URLSearchParams({ q: `index=_alerts alert=${s.id}`, earliest: "-7d", latest: "now" }).toString(), text: `index=_alerts alert=${s.id}` }), ".") : null);

    // The side: the condition, the actions, the details.
    const side = [];
    if (s.alert) {
      const a = s.alert;
      side.push(card(s.kind === "report" ? "Report" : "Condition", "bell",
        el("p", { class: "sv-lead" }, a.condition === "always" ? "Acts on every run, with rows or without." : el("span", null, "Fires when ", el("b", { text: conditionText(a) }), ".")),
        el("dl", { class: "sv-dl" },
          el("dt", { text: "Severity" }), el("dd", null, sevPill(a.severity)),
          a.condition === "always" ? null : el("dt", { text: "Throttle" }), a.condition === "always" ? null : el("dd", { text: throttleText(a) }))));
      const dests = (a.actions || []).some((x) => DEST(x.type)) ? ((await window.LoglineNotify.load()).destinations || []) : [];
      side.push(card("Actions", "external", (a.actions || []).length ? el("ul", { class: "sv-act-list" }, ...a.actions.map((x, i) => actionRow(x, dests, sentBy[String(i + 1)]))) : el("p", { class: "muted sv-small", text: "No actions: a firing is recorded in the runs and nothing else." })));
    }
    const dl = el("dl", { class: "sv-dl" });
    const kv = (k, v) => { if (v !== "" && v != null) dl.append(el("dt", { text: k }), el("dd", null, typeof v === "string" ? document.createTextNode(v) : v)); };
    kv("Owner", el("span", { class: "sv-owner" }, avatar(s.owner), el("span", { text: s.owner + (s.builtin ? " (built-in)" : "") })));
    kv("Sharing", s.shared ? "Shared with everyone who can search" : "Private: the owner and administrators");
    if (s.tags && s.tags.length) kv("Tags", el("span", { class: "sv-tags" }, ...s.tags.map((t) => el("span", { class: "sv-tag", text: t }))));
    if (s.query) kv("Time range", el("span", null, rangeText(s.earliest, s.latest), " ", el("code", { class: "muted", text: `${s.earliest} to ${s.latest}` })));
    if (s.schedule && s.schedule.tz) kv("Time zone", s.schedule.tz);
    if (isSet(s.created_at)) kv("Created", el("span", { title: exact(s.created_at), text: exact(s.created_at).slice(0, 16) }));
    kv("Changed", el("span", null, el("span", { title: exact(s.updated_at), text: exact(s.updated_at).slice(0, 16) }), ` by ${s.updated_by || s.owner}`));
    kv("Id", el("code", { text: s.id }));
    side.push(card("Details", "info", dl));

    box.replaceChildren(el("div", { class: "sv-page sv-show" + (stateKey === "off" ? " is-off" : "") },
      el("nav", { class: "sv-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#saved", text: "Saved searches" }), el("span", { "aria-hidden": "true", text: "/" }), el("span", { "aria-current": "page", text: s.title })),
      hero, detectionNote(s), ownerNote, failNote, tokenNote, msg, stats,
      el("div", { class: "sv-cols" }, el("div", { class: "sv-col-main" }, searchCard, history), el("div", { class: "sv-col-side" }, ...side))));
  }

  // ---- the editor ----------------------------------------------------------------
  // A field: its label, the control, a line of help and a place for the
  // inline error. opts.span takes the whole row of the grid; opts.group
  // labels a radio group (a div, not a label element).
  function field(label, control, hint, opts = {}) {
    const hintId = nid("hint"), errId = nid("err");
    const target = opts.input || control;
    const lab = opts.group ? el("div", { class: "sv-label", id: nid("lbl"), text: label }) : el("label", { class: "sv-label", for: target.id || (target.id = nid("f")), text: label });
    if (opts.group) control.setAttribute("aria-labelledby", lab.id);
    const err = el("p", { class: "sv-err", id: errId, hidden: "hidden" }, icon("alert"), el("span"));
    target.setAttribute("aria-describedby", [hint ? hintId : null, errId].filter(Boolean).join(" "));
    const wrap = el("div", { class: "sv-field" + (opts.span ? " span" : "") + (opts.cls ? " " + opts.cls : "") }, lab, control, hint ? el("p", { class: "sv-hint", id: hintId, text: hint }) : null, err);
    wrap.setError = (m) => {
      err.hidden = !m;
      err.lastChild.textContent = m || "";
      wrap.classList.toggle("invalid", !!m);
      if (m) target.setAttribute("aria-invalid", "true"); else target.removeAttribute("aria-invalid");
    };
    wrap.focusTarget = target;
    return wrap;
  }
  function select(options, value) {
    const sel = el("select");
    options.forEach(([v, t]) => sel.append(el("option", { value: v, text: t })));
    sel.value = value;
    return sel;
  }
  // A switch: a real checkbox, so Space toggles it and a label reads it.
  function toggle(label, checked, hint) {
    const c = el("input", { type: "checkbox", role: "switch", id: nid("sw") });
    c.checked = !!checked;
    const hintEl = el("span", { class: "sv-hint", text: hint || "" });
    const lab = el("label", { class: "sv-switch big", for: c.id }, c, el("span", { class: "track", "aria-hidden": "true" }), el("span", { class: "text" }, el("span", { text: label }), hint ? hintEl : null));
    lab.setHint = (t) => { hintEl.textContent = t; if (!hintEl.parentNode && t) lab.lastChild.append(hintEl); };
    return [c, lab];
  }
  // Radios drawn as a segmented control or as choice cards. Native radio
  // inputs, so the arrow keys move between them; the group answers
  // .value and .disabled like a select.
  function radios(name, options, value, cls) {
    const group = el("div", { class: "sv-seg " + (cls || ""), role: "radiogroup" });
    const n = nid(name);
    options.forEach(([v, t, sub, extra]) => {
      const inp = el("input", { type: "radio", name: n, value: v, id: nid(name) });
      if (v === value) inp.checked = true;
      group.append(el("label", { class: "sv-seg-opt" + (typeof extra === "string" ? " sev-" + extra : ""), for: inp.id }, inp,
        el("span", { class: "sv-seg-face" }, extra ? (typeof extra === "string" ? el("i", { class: "dot", "aria-hidden": "true" }) : extra) : null,
          el("span", { class: "sv-seg-title", text: t }), sub ? el("span", { class: "sv-seg-sub", text: sub }) : null)));
    });
    if (!group.querySelector("input:checked") && group.querySelector("input")) group.querySelector("input").checked = true;
    Object.defineProperty(group, "value", {
      get: () => { const c = group.querySelector("input:checked"); return c ? c.value : ""; },
      set: (v) => { for (const i of group.querySelectorAll("input")) i.checked = i.value === v; },
    });
    Object.defineProperty(group, "disabled", {
      get: () => group.classList.contains("disabled"),
      set: (d) => { group.classList.toggle("disabled", !!d); for (const i of group.querySelectorAll("input")) i.disabled = !!d; },
    });
    return group;
  }
  // The five-field cron in words, for the common shapes; "" otherwise.
  function cronWords(c) {
    const f = c.trim().split(/\s+/);
    if (f.length !== 5) return "";
    const p = SCHEDULES.find(([v]) => v && v === f.join(" "));
    if (p) return p[1];
    const [mi, h, dom, mon, dow] = f;
    const hhmm = /^\d+$/.test(mi) && /^\d+$/.test(h) ? `${h.padStart(2, "0")}:${mi.padStart(2, "0")}` : "";
    if (dom === "*" && mon === "*") {
      if (/^\*\/\d+$/.test(mi) && h === "*" && dow === "*") return `Every ${mi.slice(2)} minutes`;
      if (/^\d+$/.test(mi) && h === "*" && dow === "*") return `Every hour at :${mi.padStart(2, "0")}`;
      if (/^\d+$/.test(mi) && /^\*\/\d+$/.test(h) && dow === "*") return `Every ${h.slice(2)} hours at :${mi.padStart(2, "0")}`;
      if (hhmm && dow === "*") return `Every day at ${hhmm}`;
      if (hhmm && dow === "1-5") return `Weekdays at ${hhmm}`;
      const days = ["Sundays", "Mondays", "Tuesdays", "Wednesdays", "Thursdays", "Fridays", "Saturdays", "Sundays"];
      if (hhmm && /^[0-7]$/.test(dow)) return `${days[+dow]} at ${hhmm}`;
    }
    return "";
  }
  // The browser's time zones for the time zone box, made once.
  function tzList() {
    if ($("tz-list")) return;
    let zones = [];
    try { zones = Intl.supportedValuesOf("timeZone"); } catch (e) { zones = ["UTC", "Europe/London", "Europe/Berlin", "America/New_York", "America/Chicago", "America/Los_Angeles", "Asia/Tokyo"]; }
    document.body.append(el("datalist", { id: "tz-list" }, el("option", { value: "UTC" }), ...zones.map((z) => el("option", { value: z }))));
  }

  // What the actions would send (POST /api/saved/preview): per action its
  // counts, then its first sends as they would go out.
  function previewView(b) {
    const src = b.source === "run" ? `The search ran now, as you: ${plural(b.count, "row")}.` : b.source === "check" ? (b.count ? "The check is not ok now: one row." : "The check is ok now: no rows.") : `${plural(b.count, "row")} given.`;
    const kv = (k, v) => v ? el("div", { class: "sv-pv-kv" }, el("span", { class: "k", text: k }), el("span", { class: "v", text: v })) : null;
    const sendView = (sd) => el("div", { class: "sv-pv-send" },
      sd.row || sd.group ? el("div", { class: "sv-pv-row", text: [sd.row ? `Row ${sd.row}` : "", sd.group || ""].filter(Boolean).join(" · ") }) : null,
      kv("To", (sd.to || []).join(", ")), kv("Cc", (sd.cc || []).join(", ")), kv("Subject", sd.subject), kv("URL", sd.url),
      sd.fields ? el("pre", { class: "sv-code sm", text: JSON.stringify(sd.fields, null, 2) }) : null,
      sd.body ? el("pre", { class: "sv-code sm", text: sd.body }) : null,
      sd.text ? el("pre", { class: "sv-code sm", text: sd.text }) : null);
    const acts = (b.actions || []).map((a) => {
      const [title, , ic] = ACTIONS[a.type] || [a.type, "", "bell"];
      const counts = [`${a.type === "index" ? "would write" : "would send"} ${fmtNum(a.would_send)}`];
      if (a.limited) counts.push(`${fmtNum(a.limited)} held back at ${a.limit}`);
      if (a.duplicates) counts.push(`${fmtNum(a.duplicates)} the same as another`);
      if (a.empty) counts.push(`${fmtNum(a.empty)} with no recipient`);
      if (a.refused) counts.push(`${fmtNum(a.refused)} refused`);
      const how = `${a.mode === "each_row" ? "For each result row" : "Once per firing"} · at most ${fmtNum(a.run_limit)} a run` + (a.sent_last_hour || a.sent_last_day ? ` · sent ${fmtNum(a.sent_last_hour)} in the last hour, ${fmtNum(a.sent_last_day)} in the last day` : "");
      return el("section", { class: "sv-pv-act" },
        el("header", { class: "sv-pv-head" }, el("span", { class: "sv-act-icon t-" + a.type }, icon(ic)), el("div", null, el("div", { class: "sv-act-title", text: `${a.action}. ${title}` }), el("div", { class: "sv-sub", text: how }))),
        el("p", { class: "sv-pv-counts" + (a.limited ? " warn" : ""), text: counts.join(" · ") }),
        (a.notes || []).length ? el("ul", { class: "sv-warn-list" }, ...a.notes.map((n) => el("li", { text: n }))) : null,
        ...(a.sends || []).map(sendView),
        a.would_send > (a.sends || []).length ? el("p", { class: "sv-hint", text: `And ${fmtNum(a.would_send - a.sends.length)} more.` }) : null);
    });
    return el("div", { class: "sv-pv-in" },
      el("div", { class: "sv-pv-top" }, el("strong", { text: "Preview: nothing was sent." }), " ", src),
      (b.warnings || []).length ? banner("warn", "alert", "Check the tokens", el("ul", { class: "sv-warn-list" }, ...b.warnings.map((w) => el("li", { text: w })))) : null,
      ...(b.notes || []).map((n) => el("p", { class: "sv-hint", text: n })),
      ...acts);
  }

  async function renderEditor(r) {
    const box = root();
    loading(box);
    let s = { title: "", description: "", tags: [], shared: false, query: r.q || "", earliest: r.earliest || "-24h", latest: r.latest || "now", health: "", schedule: null, alert: null };
    if (r.id) {
      const res = await api("/api/saved/" + enc(r.id));
      if (!res.ok) return failed(box, res.body.error);
      s = res.body.search;
      if (!s.can_edit) return failed(box, "Only the owner or an admin can change this saved search.");
    }
    if (!meta) { const m = await api("/api/saved"); if (m.ok) meta = m.body; }
    const admin = can("searches.admin");
    const mayShare = admin || can("searches.share"), maySchedule = admin || can("searches.schedule"), mayAlert = admin || can("alerts.write");
    const checksRes = mayAlert ? await api("/api/saved/checks") : { ok: false };
    const checks = checksRes.ok ? checksRes.body.checks || [] : [];
    tzList();
    const rules = []; // [field wrapper, () => error text or ""]

    // ---- Name and sharing.
    const title = el("input", { value: s.title, required: "required", maxlength: "200", placeholder: "Web errors by status", autocomplete: "off" });
    const description = el("textarea", { rows: "2", maxlength: "2000", placeholder: "What it is for, who looks at it" }); description.value = s.description || "";
    const tags = el("input", { value: (s.tags || []).join(", "), placeholder: "web, errors", autocomplete: "off" });
    const [sharedBox, sharedLabel] = toggle("Shared with everyone who can search", s.shared, mayShare ? "They can see it and run it; only you and administrators change it." : "Sharing needs the searches.share capability.");
    if (!mayShare) sharedBox.disabled = true;
    const titleF = field("Title", title, null, { span: true });
    const tagsF = field("Tags", tags, "Comma-separated, up to 10.");
    rules.push([titleF, () => title.value.trim() ? "" : "Give it a title."]);
    rules.push([tagsF, () => tags.value.split(",").map((t) => t.trim()).filter(Boolean).length > 10 ? "Up to 10 tags." : ""]);

    // ---- What to search: a query, or (for an alert) a health check.
    const watch = radios("watch", [["query", "A search", "SPL over your events", icon("search")], ["health", "A health check", "One of the Health page's checks", icon("pulse")]], s.health ? "health" : "query", "cards two");
    const query = el("textarea", { rows: "4", class: "mono", placeholder: "index=web status>=500 | stats count by status" }); query.value = s.query || "";
    const queryEd = window.LoglineEditor.attach(query); // the search editor: colours, live parse, completion
    const earliestSel = select([...PRESETS, ["custom", "Custom range"]], PRESETS.some(([v]) => v === s.earliest) && s.latest === "now" ? s.earliest : "custom");
    const earliest = el("input", { value: s.earliest || "-24h", placeholder: "-24h", class: "mono", autocomplete: "off" });
    const latest = el("input", { value: s.latest || "now", placeholder: "now", class: "mono", autocomplete: "off" });
    const custom = el("div", { class: "sv-grid sv-inner" }, field("Earliest", earliest, "Relative (-24h, -1d@d) or a date."), field("Latest", latest, "now, @d, or a date."));
    const syncRange = () => { custom.hidden = earliestSel.value !== "custom"; if (earliestSel.value !== "custom") { earliest.value = earliestSel.value; latest.value = "now"; } };
    earliestSel.addEventListener("change", syncRange); syncRange();
    const health = select(checks.length ? checks.map((c) => [c, c]) : [[s.health || "", s.health || "(no checks known)"]], s.health || (checks[0] || ""));
    // A built-in's search is the platform's: read-only here and on the
    // server; Duplicate makes a copy to change.
    if (s.builtin) {
      query.readOnly = true; earliest.readOnly = true; latest.readOnly = true; earliestSel.disabled = true; health.disabled = true;
      watch.querySelectorAll("input").forEach((i) => { i.disabled = true; });
    }
    const queryF = field("Query", queryEd.el, "SPL as on the search page; what it returns is what the alert counts.", { span: true, input: query });
    rules.push([queryF, () => watch.value === "query" && !query.value.trim() ? "A saved search needs a query." : ""]);
    const queryBlock = el("div", { class: "sv-grid" }, queryF, field("Time range", earliestSel), el("div", { class: "sv-field span sv-flush" }, custom));
    const healthBlock = el("div", { class: "sv-grid" }, field("Health check", health, "The alert fires on this check's status."));
    const watchF = field("Watches", watch, null, { span: true, group: true });
    const watchNote = el("p", { class: "sv-hint sv-note", text: "A health check is something only an alert watches: turn on the alert under When to alert to pick one." });
    const syncWatch = () => { queryBlock.hidden = watch.value !== "query"; healthBlock.hidden = watch.value !== "health"; watchNote.hidden = !watch.disabled; };
    watch.addEventListener("change", syncWatch);

    // ---- When to run.
    const [schedOn, schedLabel] = toggle("Run on a schedule", !!s.schedule, maySchedule ? "The engine runs it as you, on its own, and keeps its last 20 runs." : "A schedule needs the searches.schedule capability.");
    if (!maySchedule) schedOn.disabled = true;
    const cronPreset = radios("cron", SCHEDULES.map(([v, t]) => [v, t]), s.schedule && SCHEDULES.some(([v]) => v === s.schedule.cron) ? s.schedule.cron : "", "chips");
    const cron = el("input", { value: s.schedule ? s.schedule.cron : "*/5 * * * *", placeholder: "*/5 * * * *", class: "mono", autocomplete: "off", spellcheck: "false" });
    const tz = el("input", { value: s.schedule && s.schedule.tz ? s.schedule.tz : "UTC", placeholder: "UTC", list: "tz-list", autocomplete: "off" });
    const [enabledBox, enabledLabel] = toggle("Enabled", s.schedule ? s.schedule.enabled : true, "Off keeps the schedule but stops the runs.");
    const words = el("span", { class: "sv-words" });
    const cronF = field("Cron", cron, "minute hour day month weekday");
    cronF.querySelector(".sv-hint").append(" · ", words);
    const tzF = field("Time zone", tz, "An IANA name such as America/New_York.");
    const syncWords = () => { const w = cronWords(cron.value); words.textContent = w ? w + (tz.value.trim() && tz.value.trim() !== "UTC" ? `, ${tz.value.trim()}` : ", UTC") : "a custom schedule"; };
    const syncCron = () => { if (cronPreset.value) cron.value = cronPreset.value; syncWords(); };
    cronPreset.addEventListener("change", syncCron);
    cron.addEventListener("input", () => { const t = cron.value.trim().split(/\s+/).join(" "); cronPreset.value = SCHEDULES.some(([v]) => v && v === t) ? t : ""; syncWords(); });
    tz.addEventListener("input", syncWords);
    syncWords();
    rules.push([cronF, () => schedOn.checked && cron.value.trim().split(/\s+/).length !== 5 ? "A cron schedule has five fields: minute hour day month weekday." : ""]);
    const schedBlock = el("div", { class: "sv-grid sv-sub-block" }, field("How often", cronPreset, null, { span: true, group: true }), cronF, tzF, el("div", { class: "sv-field span" }, enabledLabel));

    // ---- When to alert.
    const [alertOn, alertLabel] = toggle("Alert when a condition holds", !!s.alert, mayAlert ? "Checks each run and acts when the condition holds." : "An alert needs the alerts.write capability.");
    if (!mayAlert) alertOn.disabled = true;
    const a = s.alert || { condition: "results", op: ">=", value: 1, status: "warn", severity: "medium", throttle_s: 3600, actions: [{ type: "index" }] };
    const condition = radios("cond", CONDITIONS, a.condition === "health" ? "results" : a.condition, "cards");
    const op = select((meta && meta.ops || [">", ">=", "<", "<=", "=", "!="]).map((o) => [o, `${o}  ${OPS_TEXT[o] || ""}`]), a.op || ">=");
    const value = el("input", { type: "number", step: "any", value: a.value != null ? a.value : 1, inputmode: "decimal" });
    const valueF = field("Value", value);
    const countRow = el("div", { class: "sv-grid sv-inner" }, field("Compared", op), valueF);
    rules.push([valueF, () => condition.value === "count" && watch.value !== "health" && (value.value.trim() === "" || isNaN(Number(value.value))) ? "Enter a number to compare the count to." : ""]);
    const status = radios("status", STATUSES, a.status || "warn", "");
    const severities = (meta && meta.severities) || SEVERITIES;
    const severity = radios("sev", severities.map((x) => [x, cap(x), null, x]), a.severity || "medium", "sev");
    const throttles = THROTTLES.slice();
    if (!throttles.some(([v]) => v === String(a.throttle_s || 0))) throttles.push([String(a.throttle_s), durText(a.throttle_s)]);
    const throttle = radios("thr", throttles, String(a.throttle_s || 0), "chips");
    const throttleFields = el("input", { value: (a.throttle_fields || []).join(", "), placeholder: "host", autocomplete: "off", class: "mono" });
    const condBlock = el("div", { class: "sv-grid" }, field("Fires when", condition, null, { span: true, group: true }), el("div", { class: "sv-field span sv-flush" }, countRow));
    const statusBlock = el("div", { class: "sv-grid" }, field("Fires when the check is", status, null, { span: true, group: true }));
    const throttleF = field("Throttle", throttle, "Once fired, the alert stays quiet this long even if the condition keeps holding.", { span: true, group: true });
    const perF = field("Per value of", throttleFields, "Optional, up to 5 fields: act once for each value (each host, say) with its rows, each throttled on its own.");
    rules.push([perF, () => throttleFields.value.split(",").map((t) => t.trim()).filter(Boolean).length > 5 ? "Up to 5 fields." : ""]);
    // The alert inbox (docs/INBOX.md): how the firings become items.
    const ib = a.inbox || {};
    const inboxMode = radios("ibx", [["default", "By the CIM fields", "user, then host or address"], ["fields", "By these fields"], ["whole", "One item", "for the alert as a whole"], ["off", "Keep out"]],
      ib.off ? "off" : ib.whole ? "whole" : (ib.group_by || []).length ? "fields" : "default", "chips");
    const inboxFields = el("input", { value: (ib.group_by || []).join(", "), placeholder: "user, host", autocomplete: "off", class: "mono" });
    const inboxF = field("In the alert inbox", inboxMode, "Every firing becomes an item to triage, repeats for the same entity counted on one item, held ones too. By default the entity is the first of user, src_user... and the first of src_ip, src, dest, host... the rows carry.", { span: true, group: true });
    const inboxFieldsF = field("Group by", inboxFields, "Up to 5 fields.");
    rules.push([inboxFieldsF, () => { const n = inboxFields.value.split(",").map((t) => t.trim()).filter(Boolean).length; return inboxMode.value === "fields" && (n === 0 || n > 5) ? "One to five fields." : ""; }]);
    inboxMode.addEventListener("change", () => { inboxFieldsF.hidden = inboxMode.value !== "fields"; });
    inboxFieldsF.hidden = inboxMode.value !== "fields";
    const syncCond = () => { countRow.hidden = condition.value !== "count"; condBlock.hidden = watch.value === "health"; statusBlock.hidden = watch.value !== "health"; const report = watch.value !== "health" && condition.value === "always"; perF.hidden = watch.value === "health" || report; throttleF.hidden = report; };
    condition.addEventListener("change", syncCond); watch.addEventListener("change", syncCond);

    // ---- Actions.
    const actions = (a.actions || []).map((x) => ({ ...x }));
    const LIM = (meta && meta.limits) || { each_row_default: 25, ceiling: 1000, window_max: 100000, allowed_domains: 20 };
    const ALERT_TOKENS = (meta && meta.alert_tokens) || ["title", "severity", "count", "link", "time", "group", "message"];
    const hasToken = (t) => /\$[A-Za-z_][A-Za-z0-9_.:@-]*(\|[^$\r\n]*)?\$/.test(String(t || "").replace(/\$\$/g, ""));
    // Inserts a token where the cursor is in the card's last text field.
    const insertAt = (inp, text) => {
      if (!inp) return;
      const a0 = inp.selectionStart ?? inp.value.length, b0 = inp.selectionEnd ?? inp.value.length;
      inp.value = inp.value.slice(0, a0) + text + inp.value.slice(b0);
      const at = text.endsWith(".$") ? a0 + text.length - 1 : a0 + text.length;
      inp.focus(); inp.setSelectionRange(at, at);
      inp.dispatchEvent(new Event("input", { bubbles: true }));
    };
    // The panel under an action's own fields: how often it sends, its
    // text of its own, its limits, and the tokens to put in them.
    function sendPanel(x, card) {
      const rules = [], kids = [];
      let last = null;
      card.addEventListener("focusin", (e) => { if (e.target.matches && e.target.matches("input[data-tokens], textarea[data-tokens]")) last = e.target; });
      const each = () => x.mode === "each_row";
      if (x.type !== "pagerduty") {
        const mode = radios("mode", [["once", "Once per firing", "Tokens read the first row (of each value under Per value of)"], ["each_row", "For each result row", "Tokens read that row; one send per row, the same ones once"]], each() ? "each_row" : "once", "cards");
        mode.addEventListener("change", () => { x.mode = mode.value === "each_row" ? "each_row" : ""; perRun.placeholder = runPlaceholder(); dirty(); });
        kids.push(field("Send", mode, null, { span: true, group: true }));
      }
      if (x.type === "email") {
        const cc = el("input", { value: (x.cc || []).join(", "), placeholder: "Optional", autocomplete: "off", "data-tokens": "1" });
        cc.addEventListener("input", () => { x.cc = cc.value.split(",").map((t) => t.trim()).filter(Boolean); });
        const ccF = field("Cc", cc, "Copies, comma-separated; tokens as in To.", { span: true });
        rules.push([ccF, () => { const bad = (x.cc || []).find((t) => !hasToken(t) && !/^[^\s@]+@[^\s@]+$/.test(t)); return bad ? `"${bad}" is not an email address.` : (x.to || []).length + (x.cc || []).length > 20 ? "Up to 20 recipients, copies included." : ""; }]);
        const msg = el("textarea", { rows: "4", maxlength: "4000", placeholder: "Optional: your own text instead of the alert's summary. Hi $result.user$, …", "data-tokens": "1" }); msg.value = x.message || "";
        msg.addEventListener("input", () => { x.message = msg.value; });
        kids.push(ccF, field("Message", msg, "Replaces the body's summary and rows; $alert.details$ puts the summary back.", { span: true }));
      } else if (DEST(x.type)) {
        const msg = el("textarea", { rows: "2", maxlength: "4000", placeholder: "Optional: the message's line, say $result.user$ on $result.host$", "data-tokens": "1" }); msg.value = x.message || "";
        msg.addEventListener("input", () => { x.message = msg.value; });
        kids.push(field("Message", msg, "In place of the line that counts the results.", { span: true }));
      } else if (x.type === "webhook") {
        const lines = el("textarea", { rows: "3", class: "mono", placeholder: "ticket_owner=$result.owner$\nsummary=$alert.title$ on $result.host$", "data-tokens": "1" });
        lines.value = Object.entries(x.body_fields || {}).map(([k, v]) => `${k}=${v}`).join("\n");
        const parse = () => { const out = {}; for (const l of lines.value.split("\n")) { if (!l.trim()) continue; const i = l.indexOf("="); if (i < 1) return null; out[l.slice(0, i).trim()] = l.slice(i + 1); } return out; };
        lines.addEventListener("input", () => { const f = parse(); x.body_fields = f && Object.keys(f).length ? f : undefined; });
        const bf = field("Added body fields", lines, "One name=value a line, added to the JSON body; a value that is one token keeps its type.", { span: true });
        rules.push([bf, () => { const f = parse(); if (!f) return "Each line is name=value."; const k = Object.keys(f).find((n) => !/^[A-Za-z_][A-Za-z0-9_.:@-]*$/.test(n)); return k ? `"${k}" is not a field name.` : Object.keys(f).length > 20 ? "Up to 20 fields." : ""; }]);
        kids.push(bf);
      }
      // The tokens, pressed into the field the cursor was in.
      const chips = el("div", { class: "sv-tokens", role: "group", "aria-label": "Insert a token" },
        el("button", { type: "button", class: "sv-token", title: "A field of the row: type its name before the closing $", onclick: () => insertAt(last, "$result.$") }, "$result.field$"),
        ...ALERT_TOKENS.map((n) => el("button", { type: "button", class: "sv-token", onclick: () => insertAt(last, `$alert.${n}$`) }, `$alert.${n}$`)));
      kids.push(el("div", { class: "sv-field span" }, el("div", { class: "sv-label", text: "Tokens" }), chips,
        el("p", { class: "sv-hint", text: "$result.email$ (or $email$) is that field of the row; $result.user|someone$ falls back when it is missing; $$ is a dollar sign. Values are encoded for where they land." })));
      // The limits: per run, per hour, per day, and the allowed domains.
      const lim = x.limits || {};
      const num = (v, max) => el("input", { type: "number", min: "1", max: String(max), step: "1", inputmode: "numeric", value: v || "" });
      const runPlaceholder = () => each() ? `${LIM.each_row_default} (the default for each row)` : "None but the ceiling";
      const perRun = num(lim.max_per_run, LIM.ceiling); perRun.placeholder = runPlaceholder();
      const perHour = num(lim.max_per_hour, LIM.window_max); perHour.placeholder = "No limit";
      const perDay = num(lim.max_per_day, LIM.window_max); perDay.placeholder = "No limit";
      const domains = x.type === "email" ? el("input", { value: (lim.allowed_domains || []).join(", "), placeholder: "example.com", autocomplete: "off", class: "mono" }) : null;
      const syncLimits = () => {
        const l = { max_per_run: Number(perRun.value) || 0, max_per_hour: Number(perHour.value) || 0, max_per_day: Number(perDay.value) || 0, allowed_domains: domains ? domains.value.split(/[\s,]+/).map((t) => t.trim()).filter(Boolean) : [] };
        x.limits = l.max_per_run || l.max_per_hour || l.max_per_day || l.allowed_domains.length ? l : undefined;
      };
      [perRun, perHour, perDay, domains].forEach((n) => n && n.addEventListener("input", syncLimits));
      const intRule = (inp, max, what) => () => { const v = inp.value.trim(); if (!v) return ""; const n = Number(v); return Number.isInteger(n) && n >= 1 && n <= max ? "" : `${what} is a whole number from 1 to ${fmtNum(max)}.`; };
      const runF = field("Most sends a run", perRun, `No setting passes ${fmtNum(LIM.ceiling)}.`);
      const hourF = field("Most sends an hour", perHour, "Counted over the last 60 minutes.");
      const dayF = field("Most sends a day", perDay, "Counted over the last 24 hours.");
      rules.push([runF, intRule(perRun, LIM.ceiling, "The most a run")], [hourF, intRule(perHour, LIM.window_max, "The most an hour")], [dayF, intRule(perDay, LIM.window_max, "The most a day")]);
      const limKids = [runF, hourF, dayF];
      if (domains) {
        const domF = field("Allowed domains", domains, "Optional: an address taken from the results must be in one of these (or below one); others are refused, not sent.", { span: true });
        rules.push([domF, () => { const bad = domains.value.split(/[\s,]+/).map((t) => t.trim()).filter(Boolean).find((d) => !/^@?[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(d)); return bad ? `"${bad}" is not a domain name.` : ""; }]);
        limKids.push(domF);
      }
      const limOpen = !!(lim.max_per_run || lim.max_per_hour || lim.max_per_day || (lim.allowed_domains || []).length);
      const limits = el("details", { class: "sv-limits", open: limOpen || each() ? "open" : null },
        el("summary", null, el("span", { text: "Limits" }), el("span", { class: "sv-hint", text: " · when one is reached the rest are not sent, the run says how many, and the alert inbox gets one notice" })),
        el("div", { class: "sv-grid" }, ...limKids));
      kids.push(el("div", { class: "sv-field span" }, limits));
      return { kids, rules };
    }
    const actionsBox = el("div", { class: "sv-actions" });
    let actionRules = [];
    const drawActions = () => {
      actionRules = [];
      if (!actions.length) { actionsBox.replaceChildren(el("div", { class: "sv-act-empty" }, icon("bell"), el("span", { text: "No actions yet: a firing is recorded in the runs and nothing else. Add one below." }))); return; }
      actionsBox.replaceChildren(...actions.map((x, i) => {
        const [heading, blurb, ic] = ACTIONS[x.type] || [x.type, "", "bell"];
        const remove = el("button", { type: "button", class: "sv-icon-btn", "aria-label": `Remove the action: ${heading}`, title: "Remove", onclick: () => { actions.splice(i, 1); drawActions(); dirty(); addBtn.focus(); } }, icon("x"));
        const head = el("div", { class: "sv-act-head" }, el("span", { class: "sv-act-icon t-" + x.type }, icon(ic)), el("div", { class: "sv-act-text" }, el("div", { class: "sv-act-title", text: heading }), el("div", { class: "sv-sub", text: blurb })), remove);
        if (x.type === "index") return el("div", { class: "sv-act-card" }, head);
        if (DEST(x.type)) {
          const ed = window.LoglineNotify.actionEditor(x, { onChange: () => dirty(), alertId: r.id || "", alert: () => buildBody() });
          actionRules.push(...ed.rules);
          const card = el("div", { class: "sv-act-card" }, head);
          const sp = sendPanel(x, card);
          actionRules.push(...sp.rules);
          card.append(el("div", { class: "sv-act-body" }, ed.body, el("div", { class: "sv-grid sv-send" }, ...sp.kids)));
          return card;
        }
        if (x.type === "webhook") {
          const url = el("input", { type: "url", value: x.url || "", placeholder: x.url_set ? "Set; leave empty to keep it" : "https://hooks.example.com/…?user=$result.user$", autocomplete: "off", "data-tokens": "1" });
          url.addEventListener("input", () => { x.url = url.value.trim(); });
          const urlF = field("URL", url, "Kept encrypted with the master key; never shown again, left out of the configuration history. Tokens only in the query's values, URL-encoded.", { span: true });
          actionRules.push([urlF, () => { const u = (x.url || "").trim(); if (!u) return x.url_set ? "" : "A webhook needs a URL."; if (!/^https?:\/\/\S+$/i.test(u)) return "The URL starts with https:// or http://."; return hasToken(u.split("?")[0]) ? "Tokens go after the ?, in the query's values; never in the host or the path." : ""; }]);
          const card = el("div", { class: "sv-act-card" }, head);
          const sp = sendPanel(x, card);
          actionRules.push(...sp.rules);
          card.append(el("div", { class: "sv-grid sv-act-body" }, urlF, ...sp.kids));
          return card;
        }
        const to = el("input", { value: (x.to || []).join(", "), placeholder: "ops@example.com, $result.email$", autocomplete: "off", "data-tokens": "1" });
        to.addEventListener("input", () => { x.to = to.value.split(",").map((t) => t.trim()).filter(Boolean); });
        const subject = el("input", { value: x.subject || "", placeholder: "[Logline] <severity>: <title>", autocomplete: "off", "data-tokens": "1" });
        subject.addEventListener("input", () => { x.subject = subject.value; });
        const [csvBox, csvLabel] = toggle("Attach the rows as a CSV file", !!x.attach_csv, "Every row, up to 10,000 rows and 5 MiB; for each result row, that row alone.");
        csvBox.addEventListener("change", () => { x.attach_csv = csvBox.checked; });
        const toF = field("To", to, "Comma-separated addresses, or a token: $result.email$ sends to the address in that field.", { span: true });
        actionRules.push([toF, () => { const list = x.to || []; if (!list.length) return "Add at least one address."; const bad = list.find((t) => !hasToken(t) && !/^[^\s@]+@[^\s@]+$/.test(t)); return bad ? `"${bad}" is not an email address.` : ""; }]);
        const card = el("div", { class: "sv-act-card" }, head);
        const sp = sendPanel(x, card);
        actionRules.push(...sp.rules);
        card.append(el("div", { class: "sv-grid sv-act-body" }, toF, field("Subject", subject, "Optional; tokens work here, kept on one line.", { span: true }), ...sp.kids, el("div", { class: "sv-field span" }, csvLabel),
          meta && meta.mail_configured === false ? el("div", { class: "sv-field span" }, banner("warn", "mail", "", "No mail server is set up yet", can("settings.write") ? el("span", null, ": ", el("a", { href: "#settings/mail", text: "Settings, Email" })) : "; ask an administrator", ".")) : null));
        return card;
      }));
    };
    // The Add action menu: a button that opens a short menu, arrow keys
    // and Escape as in any menu.
    const addBtn = el("button", { type: "button", class: "sv-btn", "aria-haspopup": "menu", "aria-expanded": "false", id: nid("add") }, icon("plus"), el("span", { text: "Add action" }), icon("chevron", "sm"));
    const menu = el("div", { class: "sv-menu", role: "menu", hidden: "hidden", "aria-labelledby": addBtn.id });
    const closeMenu = (focus) => { menu.hidden = true; addBtn.setAttribute("aria-expanded", "false"); if (focus) addBtn.focus(); };
    const addAction = (type) => { if (actions.length >= 10) return; actions.push(type === "email" ? { type, to: [] } : DEST(type) ? { type, rows: 5, fields: [] } : { type }); drawActions(); dirty(); const cards = actionsBox.querySelectorAll(".sv-act-card"); const last = cards[cards.length - 1]; const inp = last && last.querySelector("select, input"); (inp || addBtn).focus(); };
    for (const t of ["index", "slack", "teams", "pagerduty", "chat", "email", "webhook"]) {
      if (!ACTIONS[t] || (!DEST(t) && !["index", "webhook", "email"].includes(t))) continue;
      const [h, b, ic] = ACTIONS[t];
      menu.append(el("button", { type: "button", role: "menuitem", tabindex: "-1", class: "sv-menu-item", onclick: () => { closeMenu(false); addAction(t); } },
        el("span", { class: "sv-act-icon t-" + t }, icon(ic)), el("span", null, el("span", { class: "sv-act-title", text: h }), el("span", { class: "sv-sub", text: b }))));
    }
    const items = () => [...menu.querySelectorAll("[role=menuitem]")];
    // It opens upward when the room under the button (above the save bar) is short.
    const openMenu = () => { const b = addBtn.getBoundingClientRect(); menu.classList.toggle("up", b.bottom + 300 > window.innerHeight && b.top > 300); menu.hidden = false; addBtn.setAttribute("aria-expanded", "true"); items()[0].focus(); };
    addBtn.addEventListener("click", () => { if (menu.hidden) openMenu(); else closeMenu(true); });
    addBtn.addEventListener("keydown", (e) => { if (e.key === "ArrowDown") { e.preventDefault(); openMenu(); } });
    menu.addEventListener("keydown", (e) => {
      const list = items(), i = list.indexOf(document.activeElement);
      if (e.key === "ArrowDown") { e.preventDefault(); list[(i + 1) % list.length].focus(); }
      else if (e.key === "ArrowUp") { e.preventDefault(); list[(i - 1 + list.length) % list.length].focus(); }
      else if (e.key === "Home") { e.preventDefault(); list[0].focus(); }
      else if (e.key === "End") { e.preventDefault(); list[list.length - 1].focus(); }
      else if (e.key === "Escape") { e.preventDefault(); closeMenu(true); }
      else if (e.key === "Tab") closeMenu(false);
    });
    const outside = (e) => { if (!menu.hidden && !menu.contains(e.target) && e.target !== addBtn && !addBtn.contains(e.target)) closeMenu(false); };
    document.addEventListener("mousedown", outside);
    const addLimit = el("span", { class: "sv-hint", text: "Up to 10 actions." });
    const pvBox = el("div", { class: "sv-pv", "aria-live": "polite" });
    const pvBtn = btn("Preview what they send", { icon: "eye", title: "Runs the search now, as you, and shows what each action would send; nothing is sent", onclick: async () => {
      if (!actions.length) { pvBox.replaceChildren(el("p", { class: "sv-hint", text: "Add an action first." })); return; }
      pvBtn.disabled = true;
      pvBox.replaceChildren(el("div", { class: "sv-working" }, el("span", { class: "sv-spinner", "aria-hidden": "true" }), "Running the search and rendering the actions…"));
      const res = await api("/api/saved/preview", { method: "POST", body: { id: r.id || "", search: buildBody() } });
      pvBtn.disabled = false;
      pvBox.replaceChildren(res.ok ? previewView(res.body) : banner("bad", "alert", "No preview", res.body.error));
    } });
    const addRow = el("div", { class: "sv-add" }, el("div", { class: "sv-menu-wrap" }, addBtn, menu), addLimit, el("span", { class: "spacer" }), pvBtn);
    drawActions();

    // The sections. The alert's three hide behind a line when it is off.
    const offLine = (t) => el("p", { class: "sv-offline" }, icon("info"), el("span", { text: t }));
    const condBody = el("div", { class: "sv-section-body" }, condBlock, statusBlock);
    const sevBody = el("div", { class: "sv-section-body" }, el("div", { class: "sv-grid" }, field("Severity", severity, "Carried by every firing; the list and index=_alerts show it.", { span: true, group: true }), throttleF, perF,
      can("inbox.read") || ib.off || ib.whole || (ib.group_by || []).length ? inboxF : null, can("inbox.read") || (ib.group_by || []).length ? inboxFieldsF : null));
    const actBody = el("div", { class: "sv-section-body" }, actionsBox, addRow, pvBox);
    const sevOff = offLine("Turn on the alert under When to alert to set its severity and throttle.");
    const actOff = offLine("Turn on the alert under When to alert to choose what it does.");
    const syncAlert = () => {
      condBody.hidden = !alertOn.checked; sevBody.hidden = !alertOn.checked; actBody.hidden = !alertOn.checked; sevOff.hidden = alertOn.checked; actOff.hidden = alertOn.checked;
      watch.disabled = !alertOn.checked; if (!alertOn.checked && watch.value === "health") { watch.value = "query"; } syncWatch(); syncCond();
    };
    const syncSched = () => {
      schedBlock.hidden = !schedOn.checked; alertOn.disabled = !mayAlert || !schedOn.checked;
      if (!schedOn.checked) { alertOn.checked = false; syncAlert(); }
      if (mayAlert) alertLabel.setHint(schedOn.checked ? "Checks each run and acts when the condition holds." : "An alert runs on a schedule: turn on When to run first.");
    };
    alertOn.addEventListener("change", syncAlert); schedOn.addEventListener("change", syncSched);
    syncSched(); syncAlert(); syncWatch(); syncCond();

    const SECTIONS = [];
    const section = (key, heading, help, ...body) => {
      const h = el("h3", { id: nid("h"), tabindex: "-1", text: heading });
      const sec = el("section", { class: "sv-card sv-section", "aria-labelledby": h.id, "data-key": key },
        el("header", { class: "sv-section-head" }, el("span", { class: "sv-step", "aria-hidden": "true", text: String(SECTIONS.length + 1) }), el("div", null, h, el("p", { class: "muted", text: help }))), ...body);
      SECTIONS.push([key, heading, sec, h]);
      return sec;
    };
    const sections = [
      section("about", "Name and sharing", "How it shows on the list, and who else sees it.",
        el("div", { class: "sv-grid" }, titleF, field("Description", description, "Optional.", { span: true }), tagsF, el("div", { class: "sv-field sv-switch-field" }, sharedLabel))),
      section("search", "What to search", "The search it runs and the time range it covers.",
        el("div", { class: "sv-grid" }, mayAlert ? watchF : null, mayAlert ? el("div", { class: "sv-field span sv-flush" }, watchNote) : null), queryBlock, healthBlock),
      section("when", "When to run", "A schedule runs it on the engine; without one it runs when someone opens it.",
        el("div", { class: "sv-grid" }, el("div", { class: "sv-field span" }, schedLabel)), schedBlock),
      section("alert", "When to alert", "The condition each run is checked for.",
        el("div", { class: "sv-grid" }, el("div", { class: "sv-field span" }, alertLabel)), condBody),
      section("severity", "Severity and throttle", "How loud a firing is, and how often it may repeat.", sevOff, sevBody),
      section("actions", "Actions", "What happens when it fires.", actOff, actBody),
    ];

    // The save bar: unsaved changes, the error from the server, Save.
    const buildBody = () => {
      const body = { ...s, title: title.value.trim(), description: description.value.trim(), tags: tags.value.split(",").map((t) => t.trim()).filter(Boolean), shared: sharedBox.checked };
      if (alertOn.checked && watch.value === "health") { body.health = health.value; body.query = ""; body.earliest = ""; body.latest = ""; }
      else { body.health = ""; body.query = query.value.trim(); body.earliest = earliest.value.trim() || "-24h"; body.latest = latest.value.trim() || "now"; }
      body.schedule = schedOn.checked ? { cron: cron.value.trim(), tz: tz.value.trim() || "UTC", enabled: enabledBox.checked } : null;
      body.alert = alertOn.checked ? { condition: watch.value === "health" ? "health" : condition.value, op: op.value, value: Number(value.value) || 0, status: status.value, severity: severity.value, throttle_s: Number(throttle.value) || 0,
        throttle_fields: watch.value === "health" ? [] : throttleFields.value.split(",").map((t) => t.trim()).filter(Boolean),
        inbox: (() => {
          const report = watch.value !== "health" && condition.value === "always";
          switch (inboxMode.value) {
            case "off": return { off: true };
            case "whole": return { whole: true, on: report || undefined };
            case "fields": return { group_by: inboxFields.value.split(",").map((t) => t.trim()).filter(Boolean), on: report || undefined };
            default: return undefined;
          }
        })(),
        actions: actions.map((x) => {
          const how = x.type === "index" ? {} : { mode: x.mode || "", limits: x.limits || undefined };
          return x.type === "webhook" ? { type: x.type, url: x.url || "", body_fields: x.body_fields || undefined, ...how }
            : x.type === "email" ? { type: x.type, to: x.to || [], cc: x.cc || [], subject: x.subject || "", message: x.message || "", attach_csv: !!x.attach_csv, ...how }
            : DEST(x.type) ? { type: x.type, destination: x.destination || "", mention: x.mention || "", fields: x.fields || [], rows: x.rows || 0, severities: x.severities || [], resolve: x.resolve || "", message: x.message || "", ...how } : { type: x.type };
        }) } : null;
      return body;
    };
    const initial = JSON.stringify(buildBody());
    let isDirty = false, tried = false, saving = false;
    const statusText = el("span", { class: "sv-save-state", "aria-live": "polite" });
    const saveMsg = el("div", { class: "sv-save-msg", role: "alert" });
    const saveBtn = btn(r.id ? "Save changes" : "Save search", { kind: "primary", type: "submit", icon: "check" });
    const cancel = btn("Cancel", { kind: "ghost", onclick: () => { if (isDirty && !confirm("Leave without saving your changes?")) return; isDirty = false; go(r.id ? "#saved/" + enc(r.id) : "#saved"); } });
    const drawState = () => {
      statusText.className = "sv-save-state" + (isDirty ? " dirty" : "");
      statusText.replaceChildren(el("i", { class: "dot", "aria-hidden": "true" }), isDirty ? "Unsaved changes" : r.id ? "No changes" : "Not saved yet");
    };
    const validate = (focus) => {
      let first = null, n = 0;
      for (const [w, test] of [...rules, ...actionRules]) {
        const hidden = !w.isConnected || w.closest("[hidden]");
        const m = hidden ? "" : test();
        w.setError(m);
        if (m) { n++; if (!first) first = w; }
      }
      if (focus && first) { first.focusTarget.focus({ preventScroll: true }); first.scrollIntoView({ block: "center", behavior: smooth() }); }
      return n;
    };
    const report = (n) => saveMsg.replaceChildren(n ? el("span", { text: n === 1 ? "One field needs a look." : `${n} fields need a look.` }) : "");
    function dirty() { isDirty = JSON.stringify(buildBody()) !== initial; drawState(); if (tried) report(validate(false)); }
    const bar = el("div", { class: "sv-savebar" }, el("div", { class: "sv-savebar-in" }, statusText, saveMsg, el("span", { class: "spacer" }), cancel, saveBtn));
    drawState();

    // Beside the form on a wide screen: the sections, a click away.
    const toc = el("nav", { class: "sv-toc", "aria-label": "Sections" }, el("div", { class: "sv-toc-title", text: "On this page" }),
      ...SECTIONS.map(([key, heading, sec, h], i) => el("button", { type: "button", class: "sv-toc-link", "data-key": key, onclick: () => { h.focus({ preventScroll: true }); sec.scrollIntoView({ behavior: smooth(), block: "start" }); } },
        el("span", { class: "sv-step", "aria-hidden": "true", text: String(i + 1) }), el("span", { text: heading }))));

    const form = el("form", { class: "sv-form", autocomplete: "off", novalidate: "novalidate" }, ...sections, bar);
    form.addEventListener("input", dirty);
    form.addEventListener("change", dirty);
    form.addEventListener("focusout", (e) => { const w = e.target.closest && e.target.closest(".sv-field"); if (!w || tried) return; const rule = [...rules, ...actionRules].find(([x]) => x === w); if (rule && !w.closest("[hidden]")) w.setError(rule[1]()); });
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (saving) return;
      tried = true;
      const n = validate(true);
      report(n);
      if (n) return;
      const body = buildBody();
      saving = true; saveBtn.disabled = true; saveBtn.lastChild.textContent = "Saving…"; saveMsg.replaceChildren();
      const res = r.id ? await api("/api/saved/" + enc(r.id), { method: "PUT", body }) : await api("/api/saved", { method: "POST", body });
      saving = false; saveBtn.disabled = false; saveBtn.lastChild.textContent = r.id ? "Save changes" : "Save search";
      if (!res.ok) { saveMsg.replaceChildren(el("span", { text: res.body.error + (res.body.kind === "conflict" ? " Reload the page to see the newer version." : "") })); return; }
      isDirty = false;
      document.removeEventListener("mousedown", outside);
      go("#saved/" + enc(res.body.search.id));
    });
    // Leaving with the hash elsewhere drops the menu's listener.
    window.addEventListener("hashchange", () => document.removeEventListener("mousedown", outside), { once: true });
    title.addEventListener("input", () => { heading.textContent = title.value.trim() || (r.id ? s.title : "New saved search"); });

    const kindIc = s.alert ? (s.alert.condition === "always" ? "report" : "bell") : s.schedule ? "clock" : "bookmark";
    const heading = el("h2", { text: r.id ? s.title : "New saved search" });
    box.replaceChildren(el("div", { class: "sv-page sv-edit" },
      el("nav", { class: "sv-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#saved", text: "Saved searches" }), el("span", { "aria-hidden": "true", text: "/" }),
        r.id ? el("a", { href: "#saved/" + enc(r.id), text: s.title }) : el("span", { "aria-current": "page", text: "New" }), r.id ? el("span", { "aria-hidden": "true", text: "/" }) : null, r.id ? el("span", { "aria-current": "page", text: "Edit" }) : null),
      el("header", { class: "sv-hero compact" }, el("div", { class: "sv-hero-main" }, el("div", { class: "sv-hero-icon k-" + (r.id ? s.kind : "saved") }, icon(kindIc)),
        el("div", { class: "sv-hero-text" }, el("div", { class: "sv-eyebrow", text: r.id ? "Edit saved search" : "Saved searches" }), heading,
          el("p", { class: "muted sv-desc", text: r.id ? "Change what it searches, when it runs and what it does. Nothing changes until you save." : "Keep a search, run it on a schedule, and act when a condition holds." })))),
      s.builtin ? banner("info", "info", "A built-in alert", "Change its schedule, threshold or actions as you like. Its search, time range and health check are the platform's and read-only; Duplicate, on the page of a built-in that searches, makes a copy of your own to change. \"Restore the built-in alerts\" only brings back deleted ones.") : null,
      detectionNote(s),
      el("div", { class: "sv-edit-layout" }, toc, form)));
    title.focus();
  }

  window.LoglineSaved = { route };
})();
