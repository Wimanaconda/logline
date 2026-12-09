/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The Agents page (docs/AGENT.md): the fleet of collection agents a page
   at a time, filtered, searched and sorted by the engine; an agent's own
   page; lifecycle actions on one agent or every agent a filter matches,
   each a job; the configuration builder, its versions and their staged
   rollouts to groups; the groups, the upgrades, adding an agent and the
   enrollment keys, and the agents' settings. Built from the settings kit
   (kit.js): the header says what agents are, each tab is a row of
   status tiles and sections. Loaded after app.js and kit.js, which hand
   over their helpers as window.Logline; app.js routes #agents here
   (Settings, Agents opens it too). agentconfig.js adds the builder and
   agentenroll.js the guided "Add an agent". */
(function () {
  "use strict";
  const L = window.Logline;
  const K = L; // the kit's helpers (kit.js) are on window.Logline
  const { el, api, fmtNum, ago, failed, fmtBytes } = L;
  const can = (c) => L.can(c);
  const page = () => document.getElementById("page-agents");

  const OS_NAMES = { linux: "Linux", windows: "Windows", darwin: "macOS" };
  // How an agent takes builds (its status's upgrade_trust, docs/AGENT.md).
  const TRUST_TEXT = {
    "release-key": "signed by the release key only",
    "unsigned-allowed": "unsigned ones too, by the engine's SHA-256 (installed with --trust-unsigned-builds)",
    "sha256": "by the engine's SHA-256 (this build carries no release key)",
  };
  // An agent's status: the kit's state for it and its words.
  const STATUS = {
    ok: ["ok", "Healthy"], degraded: ["warn", "Degraded"], error: ["error", "Error"], silent: ["error", "Silent"], stopped: ["warn", "Stopped"],
    new: ["info", "Not seen yet"], revoked: ["error", "Revoked"], decommissioned: ["off", "Decommissioned"],
  };
  // The lifecycle actions, in the order the menus offer them; group is
  // where an agent's page puts the button.
  const ACTIONS = [
    { kind: "restart", label: "Restart", icon: "refresh", group: "run", confirm: "restarts under its service manager, about five seconds without reading" },
    { kind: "stop", label: "Stop reading", icon: "pause", group: "run", confirm: "stops every input and keeps checking in; it stays stopped across restarts" },
    { kind: "start", label: "Start reading", icon: "play", group: "run", confirm: "starts its inputs again" },
    { kind: "upgrade", label: "Upgrade", icon: "upload", group: "version", confirm: "takes this engine's build at its next check-ins" },
    { kind: "cancel-upgrade", label: "Cancel upgrade", icon: "x", group: "version", confirm: "is not offered the build any more" },
    { kind: "pin", label: "Pin version", icon: "lock", group: "version", args: "version", confirm: "is held at a version: no upgrade until unpinned" },
    { kind: "unpin", label: "Unpin", icon: "lock", group: "version", confirm: "may be upgraded again" },
    { kind: "rollback", label: "Roll back", icon: "restore", group: "version", confirm: "goes back to the build it ran before its last upgrade" },
    { kind: "rotate-certificate", label: "Rotate certificate", icon: "key", group: "version", confirm: "gets a new client certificate, for a new key pair where the collector can make one" },
    { kind: "move", label: "Move to group", icon: "users", group: "organize", args: "group", confirm: "takes the group and the groups that match every collector, whatever the others' rules say" },
    { kind: "tag", label: "Add tags", icon: "tag", group: "organize", args: "tags", confirm: "gains the tags" },
    { kind: "untag", label: "Remove tags", icon: "tag", group: "organize", args: "tags", confirm: "loses the tags" },
    { kind: "revoke", label: "Revoke", icon: "off", group: "danger", danger: true, confirm: "is refused from its next request and stops reading; the record stays, and Reinstate takes it back" },
    { kind: "reinstate", label: "Reinstate", icon: "check", group: "danger", confirm: "is taken again at its next check-in" },
    { kind: "decommission", label: "Decommission", icon: "error", group: "danger", danger: true, confirm: "stops for good, forgets its identity and is refused from then on; it stays installed until uninstalled on the host" },
    { kind: "forget", label: "Forget", icon: "trash", group: "danger", danger: true, confirm: "is forgotten: its record and history go and its credential is refused" },
  ];
  const actionOf = (k) => ACTIONS.find((a) => a.kind === k) || { kind: k, label: k, confirm: "" };
  // A job's agent: its state as the kit draws it.
  const JA_KIND = { done: "ok", queued: "off", sent: "run", running: "run", waiting: "run", failed: "error", skipped: "off", unsupported: "off", cancelled: "off", expired: "error" };

  const statusChip = (s) => { const [k, t] = STATUS[s] || ["off", s]; return K.chip(k, t); };
  const stateChip = (map, s) => K.chip(map[s] || "off", cap(s || ""));
  const cap = (t) => String(t).replace(/^./, (c) => c.toUpperCase());
  const enc = encodeURIComponent;
  const plural = (n, word) => `${fmtNum(n)} ${word}${n === 1 ? "" : "s"}`;
  const rate = (v) => v == null || v < 0 ? "" : v >= 100 ? `${fmtNum(Math.round(v))}/s` : `${v}/s`;
  const lines = (s) => (s || "").split(/\r?\n|,/).map((x) => x.trim()).filter(Boolean);
  const numOr0 = (v) => Number(v) || 0;
  const mono = (t) => el("span", { class: "kit-mono", text: t });
  const sub = (icon, text) => el("div", { class: "kit-sub" }, icon ? ico(icon) : null, text);
  // kv is facts as the kit's grid, a dash for one that is not known.
  const kv = (pairs) => K.kvGrid(pairs.filter(Boolean).map(([k, v]) => [k, v == null || v === "" ? "-" : v]));
  // note is a line the page says after a step: ok, or an error.
  const note = (text, state) => K.callout({ state: state || "ok", text });

  // ---- icons the kit does not have ---------------------------------------------------
  // Drawn as the kit draws its own (24 px lines, currentColor).
  const NS = "http://www.w3.org/2000/svg";
  const MORE_ICONS = {
    download: ["M12 4.5V15", "M7.5 10.5L12 15l4.5-4.5", "M4.5 15.5v2.5a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-2.5"],
    tag: ["M3.5 12.2V4.5a1 1 0 0 1 1-1h7.7l8.3 8.3a1.5 1.5 0 0 1 0 2.1l-6.2 6.2a1.5 1.5 0 0 1-2.1 0z", { c: [8, 8, 1.5] }],
    layers: ["M12 3.5l8.5 4.5-8.5 4.5L3.5 8z", "M3.5 12l8.5 4.5 8.5-4.5", "M3.5 16l8.5 4.5 8.5-4.5"],
    pulse: ["M3 12h4l2.5-6 5 12 2.5-6h4"],
    pause: ["M9 5.5v13", "M15 5.5v13"],
    search: [{ c: [10.5, 10.5, 6.5] }, "M15.5 15.5l5 5"],
    sliders: ["M4 7h9", "M18 7h2", { c: [15.5, 7, 2.2] }, "M4 17h3", "M12 17h8", { c: [9.5, 17, 2.2] }],
    users: [{ c: [9, 8, 3.5] }, "M2.5 20a6.5 6.5 0 0 1 13 0", "M16 4.6a3.5 3.5 0 0 1 0 6.8", "M18 14a6.5 6.5 0 0 1 3.5 6"],
    "arrow-up": ["M12 19V5", "M6 11l6-6 6 6"],
    "arrow-down": ["M12 5v14", "M6 13l6 6 6-6"],
    edit: ["M4 20l1-4L16 5a2.1 2.1 0 0 1 3 3L8 19z", "M14 7l3 3"],
    filter: ["M4 5h16l-6 7.5V19l-4 1.5v-8z"],
    agent: [{ r: [4, 4, 16, 12, 2] }, "M8 20h8", "M12 16v4", "M8 9l2 1.5L8 12", "M12.5 12H16"],
    linux: ["M12 3a3.5 3.5 0 0 0-3.5 3.5v3c0 1.5-2.5 3.5-2.5 7 0 1.8 1 3.5 6 3.5s6-1.7 6-3.5c0-3.5-2.5-5.5-2.5-7v-3A3.5 3.5 0 0 0 12 3z", "M10.5 7v.1", "M13.5 7v.1", "M11 9.6l1 .8 1-.8"],
    windows: [{ r: [3.5, 3.5, 7.5, 7.5, 1] }, { r: [13, 3.5, 7.5, 7.5, 1] }, { r: [3.5, 13, 7.5, 7.5, 1] }, { r: [13, 13, 7.5, 7.5, 1] }],
    darwin: ["M16.5 12.8c0-2.4 2-3.3 2-3.3-1.1-1.6-2.8-1.8-3.4-1.8-1.4-.1-2.8.9-3.5.9s-1.9-.9-3.1-.8C6.9 7.8 5 9.3 5 12.5c0 2 .8 4.1 1.7 5.4.8 1.1 1.5 2.1 2.6 2.1 1 0 1.4-.7 2.7-.7s1.6.7 2.7.7c1.1 0 1.9-1.1 2.6-2.2.5-.8.8-1.5 1-2.2-1.5-.6-1.8-2-1.8-2.8z", "M14.5 3.5c-.2 1.5-1.4 2.8-2.8 2.9.1-1.5 1.3-2.8 2.8-2.9z"],
    wait: ["M7 3.5h10", "M7 20.5h10", "M8 3.5c0 4.5 8 5.5 8 8.5s-8 4-8 8.5", "M16 3.5c0 4.5-8 5.5-8 8.5s8 4 8 8.5"],
  };
  function ico(name, cls) {
    const parts = MORE_ICONS[name];
    if (!parts) return K.icon(name, cls);
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "sv-ic" + (cls ? " " + cls : ""));
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    for (const part of parts) {
      let n;
      if (typeof part === "string") { n = document.createElementNS(NS, "path"); n.setAttribute("d", part); }
      else if (part.c) { n = document.createElementNS(NS, "circle"); ["cx", "cy", "r"].forEach((k, i) => n.setAttribute(k, part.c[i])); }
      else { n = document.createElementNS(NS, "rect"); ["x", "y", "width", "height", "rx"].forEach((k, i) => n.setAttribute(k, part.r[i])); }
      svg.append(n);
    }
    return svg;
  }
  const osIcon = (os) => ico(OS_NAMES[os] ? os : "agent");
  // The kit's section and status tile, with one of these icons where
  // the kit has none of that name.
  const swapIcon = (node, sel, name) => { if (MORE_ICONS[name]) { const n = node.querySelector(sel); if (n) n.replaceChildren(ico(name)); } return node; };
  const sec = (o) => swapIcon(K.section(o), ".kit-sec-icon", o.icon);
  const card = (o) => swapIcon(K.statusCard(o), ".kit-card-icon", o.icon);
  // A button with one of these icons: the kit's, its icon swapped.
  function btn(text, o = {}) {
    const b = K.button(text, Object.assign({}, o, { icon: MORE_ICONS[o.icon] ? null : o.icon }));
    if (MORE_ICONS[o.icon]) b.prepend(ico(o.icon));
    return b;
  }

  // ---- small visuals: the kit's (kit.js) -----------------------------------------------
  const { donut, bar, commandBox } = K;

  // vcmp compares two versions: 1.6.0 before 1.7.0, a pre-release
  // before its release.
  function vcmp(a, b) {
    const pa = String(a).split("-"), pb = String(b).split("-");
    const na = pa[0].split(".").map(Number), nb = pb[0].split(".").map(Number);
    for (let i = 0; i < 3; i++) {
      const d = (na[i] || 0) - (nb[i] || 0);
      if (d) return d < 0 ? -1 : 1;
    }
    if (pa.length !== pb.length) return pa.length > pb.length ? -1 : 1;
    return 0;
  }
  const older = (v, engineV) => !!engineV && !!v && v !== "unknown" && v !== "?" && vcmp(v, engineV) < 0;

  let timers = [];
  const later = (f, ms) => { const t = setTimeout(f, ms); timers.push(t); return t; };
  function teardown() {
    timers.forEach(clearTimeout);
    timers = [];
    if (tailTimer) { clearTimeout(tailTimer); tailTimer = null; }
  }

  // overview is GET /api/agents without the agents: the groups, keys,
  // builds, rollouts and settings, read when a view needs them.
  let overview = null;
  async function loadOverview() {
    const r = await api("/api/agents?agents=false");
    if (r.ok) overview = r.body;
    return r;
  }

  // ---- routing ------------------------------------------------------------------

  const TABS = [["", "Fleet", "agent"], ["enroll", "Add a collector", "plus"], ["groups", "Groups", "users"], ["configs", "Configurations", "file"],
    ["rollouts", "Rollouts", "layers"], ["jobs", "Jobs", "history"], ["settings", "Settings", "shield"]];
  // The first time the page names them, it says what they are: not an
  // AI agent, an installed program (round 4's rename; the API, the
  // capabilities and the files keep the word "agent").
  const LEAD = "Collectors (collection agents) are the small program you install on other machines to collect their logs and send them here. " +
    "Add one in a minute, group them, choose what each group reads, and keep them healthy and up to date from this page.";

  // parse reads #agents/<tab>/<rest>?<params>.
  function parse() {
    const h = location.hash.replace(/^#/, "");
    const [p, qs] = h.split("?");
    const parts = p.split("/").slice(1).map(decodeURIComponent);
    return { tab: parts[0] || "", rest: parts.slice(1), params: new URLSearchParams(qs || "") };
  }

  function route() {
    teardown();
    const { tab, rest, params } = parse();
    const box = page();
    const active = tab === "agent" ? "" : tab;
    const nav = el("nav", { class: "ag-tabs", "aria-label": "Collectors" }, ...TABS.map(([id, label, icon]) =>
      el("a", { href: "#agents" + (id ? "/" + id : ""), class: "ag-tab" + (active === id ? " is-active" : ""), "aria-current": active === id ? "page" : null }, ico(icon), el("span", { text: label }))));
    const body = el("div", { class: "ag-body" });
    const actions = can("agents.write") && active !== "enroll" ? [btn("Add a collector", { kind: "primary", icon: "plus", href: "#agents/enroll" })] : [];
    box.replaceChildren(el("div", { class: "kit-page ag-page" },
      K.pageHeader({ title: "Collectors", icon: "server", docs: "AGENT.md", lead: LEAD, actions }), nav, body));
    switch (tab) {
      case "agent": return agentPage(body, rest[0]);
      case "configs": return window.LoglineAgentConfig.route(body, rest, params, helpers);
      case "groups": return groupsPage(body);
      case "rollouts": return rolloutsPage(body);
      case "jobs": return rest[0] ? jobPage(body, rest[0]) : jobsPage(body);
      case "enroll": return window.LoglineAgentEnroll.route(body, helpers);
      case "settings": return settingsPage(body);
    }
    return fleetPage(body, params);
  }

  const jump = (id) => {
    const n = document.getElementById(id);
    if (!n) return;
    if (n.setOpen && !n.classList.contains("is-open")) n.setOpen(true);
    n.scrollIntoView({ behavior: "smooth", block: "start" });
  };
  // calm takes the arrival motion off a redrawn part, so a refresh every
  // few seconds does not make it jump.
  const calm = (node) => { node.querySelectorAll(".kit-rise").forEach((n) => n.classList.remove("kit-rise")); return node; };

  // ---- the fleet ------------------------------------------------------------------

  const fleet = {
    params: { q: "", status: "", os: "", version: "", group: "", tag: "", proxy: "", sort: "name", dir: "asc" },
    offset: 0, limit: 50,
    // The selection: ids picked, or every agent matching the filter
    // ("all") less the ones unticked.
    sel: { all: false, ids: new Set(), except: new Set() },
    last: null,
  };
  const FILTER_KEYS = ["q", "status", "os", "version", "group", "tag", "proxy", "sort", "dir"];
  // The proxy modes of a group (docs/AGENT.md, "Through a proxy"), with
  // the line the group editor shows for each.
  const PROXY_MODES = [
    ["inherit", "The collector's own", "Each collector keeps its own setting: agent.json's, from the installer's --proxy or logline-agent proxy set; the service's environment when it has none."],
    ["environment", "The service's environment", "HTTPS_PROXY and NO_PROXY in the collector service's environment, as collectors did before this setting."],
    ["system", "The system's proxy", "The machine's proxy as a service sees it: WinHTTP's on Windows (netsh winhttp), the system's on macOS, the service's environment or /etc/environment on Linux. A PAC file or auto-detection is not read: the collector goes direct and says so."],
    ["manual", "This proxy", "The URL below: http://, https:// or socks5:// host:port, without a user or password (the engine never sends credentials; put them on the host)."],
    ["none", "Direct", "No proxy: straight to the engine."],
  ];
  const PROXY_FILTERS = { fallback: ["warn", "Falling back"], proxied: ["info", "Through a proxy"], direct: ["off", "Direct"] };
  const COLS = [
    ["", "check"], ["name", "Name"], ["status", "Status"], ["host", "Host", "opt wide"], ["os", "System", "opt"], ["version", "Version"], ["group", "Groups", "opt"],
    ["", "Tags", "opt"], ["last_seen", "Last check-in"], ["eps", "Events/s", "num"], ["cpu", "CPU, memory", "num opt"], ["", "Certificate", "opt"],
  ];
  // The fleet's states, in the order the chart draws them.
  const ORDER = ["ok", "degraded", "stopped", "error", "silent", "new", "revoked", "decommissioned"];
  const ONLINE = ["ok", "degraded", "stopped", "error"];
  const RETIRED = ["revoked", "decommissioned"];

  function clearSelection() { fleet.sel = { all: false, ids: new Set(), except: new Set() }; }
  function selectedCount() {
    const total = fleet.last ? fleet.last.total : 0;
    return fleet.sel.all ? total - fleet.sel.except.size : fleet.sel.ids.size;
  }
  // selectionBody is the selection as the actions endpoint takes it.
  function selectionBody() {
    if (fleet.sel.all) {
      const filter = {};
      for (const k of FILTER_KEYS) if (fleet.params[k]) filter[k] = fleet.params[k];
      return { filter, except: [...fleet.sel.except] };
    }
    return { ids: [...fleet.sel.ids] };
  }
  function filterQuery() {
    const p = new URLSearchParams();
    for (const k of FILTER_KEYS) if (fleet.params[k]) p.set(k, fleet.params[k]);
    return p;
  }
  const resetFilter = () => { for (const k of FILTER_KEYS) fleet.params[k] = k === "sort" ? "name" : k === "dir" ? "asc" : ""; };

  function fleetPage(box, params) {
    // A link with a filter (#agents?status=silent) sets the whole filter;
    // one without keeps the filter of the last visit.
    let changed = false;
    if (FILTER_KEYS.some((k) => params.has(k))) {
      for (const k of FILTER_KEYS) {
        const v = params.get(k) || (k === "sort" ? "name" : k === "dir" ? "asc" : "");
        if (v !== fleet.params[k]) { fleet.params[k] = v; changed = true; }
      }
    }
    if (changed) { fleet.offset = 0; clearSelection(); }
    const attention = el("div");
    const cardsBox = el("div");
    const glance = el("div", { class: "ag-glance" });
    const toolbar = el("div", { class: "ag-toolbar" });
    const selbar = el("div", { class: "ag-selbar", hidden: "" });
    const tableBox = el("div", { class: "ag-fleet-table" });
    const pager = el("div", { class: "ag-pager" });
    const msg = el("div");
    const actionBox = el("div");
    const countChip = el("span");
    box.replaceChildren(attention, cardsBox,
      sec({ id: "ag-glance", title: "The fleet at a glance", icon: "gauge",
        intro: "Every collector by state, system, version and group. Click one to show only those collectors below; click it again to take it off.", children: [glance] }),
      sec({ id: "ag-list", title: "All collectors", icon: "server", status: countChip,
        intro: "A page at a time, searched, filtered and sorted by the engine. Tick collectors to act on them; a name opens its page.",
        children: [msg, toolbar, selbar, actionBox, tableBox, pager] }));

    let typing = null, loading = 0, drawn = false;
    async function load(keepScroll) {
      const n = ++loading;
      const p = filterQuery();
      p.set("offset", fleet.offset);
      p.set("limit", fleet.limit);
      history.replaceState(null, "", "#agents" + (filterQuery().toString() ? "?" + filterQuery().toString() : ""));
      const [r] = await Promise.all([api("/api/agent-fleet?" + p.toString()), overview && drawn ? null : loadOverview()]);
      if (n !== loading || !document.body.contains(box)) return;
      if (!r.ok) { msg.replaceChildren(note(r.body.error, "error")); return; }
      msg.replaceChildren();
      fleet.last = r.body;
      const y = keepScroll ? window.scrollY : null;
      drawSummary(); drawTable(); drawPager(); drawSelbar();
      if (drawn) { calm(cardsBox); calm(attention); }
      drawn = true;
      if (y != null) window.scrollTo(0, y);
      later(() => { if (document.body.contains(box) && !actionBox.childElementCount) load(true); }, 15000);
    }
    const reload = (resetPage) => { if (resetPage) fleet.offset = 0; clearSelection(); load(); };
    const setFilter = (key, value) => { resetFilter(); fleet.params[key] = value; search.value = fleet.params.q; saved.value = ""; reload(true); jump("ag-list"); };

    // A filter button: its words, its count, pressed while it filters.
    function chip(label, n, on, onclick, state, icon) {
      return el("button", { type: "button", class: "ag-fchip" + (on ? " is-on" : "") + (state ? " is-" + state : ""), onclick, "aria-pressed": on ? "true" : "false" },
        icon ? icon : state ? el("span", { class: "ag-fchip-dot" }) : null, el("span", { class: "ag-fchip-label", text: label }), el("b", { text: fmtNum(n) }));
    }
    function drawSummary() {
      const f = fleet.last, c = f.counts || {}, st = c.status || {};
      const on = new Set(lines(fleet.params.status));
      const toggle = (key, s) => { const set = new Set(lines(fleet.params[key])); set.has(s) ? set.delete(s) : set.add(s); fleet.params[key] = [...set].join(","); reload(true); };
      const builds = f.builds || [];
      const engineV = builds.length ? builds[0].version : "";
      const sum = (list) => list.reduce((n, s) => n + (st[s] || 0), 0);
      const total = f.fleet, retired = sum(RETIRED), active = total - retired, online = sum(ONLINE);
      const offline = (st.silent || 0), unseen = (st.new || 0);
      const look = (st.error || 0) + (st.degraded || 0) + (st.stopped || 0);
      const versions = Object.entries(c.version || {});
      const stale = versions.filter(([v]) => older(v, engineV)).reduce((n, [, x]) => n + x, 0);
      const known = versions.filter(([v]) => v !== "unknown").reduce((n, [, x]) => n + x, 0);
      const ov = overview || {};
      const groups = ov.groups || [], keys = ov.keys || [];
      const validKeys = keys.filter((k) => k.state === "valid").length;
      const writable = can("agents.write");

      // What needs attention first.
      const items = [];
      if (overview && !overview.ready) items.push({ state: "warn", title: "Collectors are not set up on this engine yet.", text: overview.setup || "The collectors' input is missing: their events have nowhere to go.", action: { label: "Set it up", href: "#agents/settings" } });
      if (offline) items.push({ state: "error", title: `${plural(offline, "collector")} stopped checking in.`, text: "No check-in for three of their intervals: the machine is off, the service stopped, or the network is in the way.", action: { label: "Show them", onClick: () => setFilter("status", "silent") } });
      if ((c.group || {}).none) items.push({ state: "warn", title: `${plural(c.group.none, "collector")} ${c.group.none === 1 ? "is" : "are"} in no group, so ${c.group.none === 1 ? "it reads" : "they read"} nothing.`, text: "A group's rules pick its collectors, and its configurations say what they read.", action: { label: "Show them", onClick: () => setFilter("group", "none") } });
      attention.replaceChildren(items.length ? el("div", { class: "kit-callouts" }, ...items.map((x) => K.callout(x))) : "");

      // The status tiles.
      const onlineCard = !total ? card({ state: "off", stateText: "None yet", icon: "pulse", title: "Online", value: "No collectors",
        detail: "Install one on a machine whose logs you want here.", action: writable ? { label: "Add a collector", href: "#agents/enroll" } : null })
        : card({ state: online === active ? "ok" : offline ? "error" : "warn", stateText: online === active ? "All in" : offline ? `${fmtNum(offline)} silent` : `${fmtNum(unseen)} waiting`,
          icon: "pulse", title: "Online", value: `${fmtNum(online)} of ${fmtNum(active)}`,
          detail: [offline ? `${fmtNum(offline)} stopped checking in. ` : "", unseen ? `${fmtNum(unseen)} enrolled and not seen yet. ` : "", retired ? `${fmtNum(retired)} retired, not counted.` : "", online === active ? "Every collector checked in recently." : ""].join("").trim(),
          extra: active ? bar([{ value: online, state: "ok", text: "Online" }, { value: offline, state: "error", text: "Silent" }, { value: unseen, state: "info", text: "Not seen" }], { label: "The fleet" }) : null,
          action: offline + unseen ? { label: "Show offline", onClick: () => setFilter("status", "silent,new") } : null });
      const lookCard = card({ state: !total ? "off" : st.error ? "error" : look ? "warn" : "ok", stateText: !total ? "Nothing yet" : look ? "Check" : "All well", icon: "alert", title: "Need a look",
        value: fmtNum(look), detail: !look ? "No collector reports a failing input, a refused configuration or stopped reading." : [st.error ? `${fmtNum(st.error)} with an error` : "", st.degraded ? `${fmtNum(st.degraded)} degraded` : "", st.stopped ? `${fmtNum(st.stopped)} stopped by an operator` : ""].filter(Boolean).join(", ") + ".",
        action: look ? { label: "Show them", onClick: () => setFilter("status", "error,degraded,stopped") } : null });
      const upCard = !engineV ? card({ state: "off", stateText: "No builds", icon: "upload", title: "Up to date", value: known ? `${fmtNum(known)} reporting` : "-",
        detail: "This engine carries no collector builds, so it cannot tell or offer the newest one." })
        : card({ state: stale ? "warn" : known ? "ok" : "off", stateText: stale ? `${fmtNum(stale)} older` : known ? "Current" : "Nothing yet", icon: "upload", title: "Up to date",
          value: `${fmtNum(known - stale)} of ${fmtNum(known)}`, detail: `This engine's collector build is ${engineV}.${stale ? ` ${plural(stale, "collector")} ${stale === 1 ? "runs" : "run"} an older one: upgrade a group, or the collectors themselves.` : ""}`,
          action: stale ? { label: "Show them", onClick: () => setFilter("q", "version:<" + engineV) } : null });
      const deployed = groups.reduce((n, g) => n + (g.configs || []).length, 0);
      const groupCard = card({ state: groups.length ? "ok" : "warn", stateText: groups.length ? "Set up" : "None", icon: "users", title: "Groups", value: fmtNum(groups.length),
        detail: groups.length ? `${plural(deployed, "configuration")} deployed across them.` : "Collectors read nothing until a group picks them and gives them a configuration.",
        action: { label: groups.length ? "Manage groups" : "Make a group", href: "#agents/groups" } });
      const keyCard = card({ state: validKeys ? "ok" : "off", stateText: validKeys ? "Ready" : "None valid", icon: "key", title: "Enrollment keys", value: `${fmtNum(validKeys)} valid`,
        detail: validKeys ? `${plural(keys.length - validKeys, "other")} expired, used up or revoked.` : "A new collector needs a key to join; adding a collector makes one.",
        action: writable ? { label: "Add a collector", href: "#agents/enroll" } : null });
      cardsBox.replaceChildren(K.statusRow([onlineCard, lookCard, upCard, groupCard, keyCard]));

      // At a glance: the ring of states with its legend, and the fleet
      // by system, version, group and proxy; each part filters.
      const parts = ORDER.filter((s) => st[s] || on.has(s)).map((s) => ({ key: s, value: st[s] || 0, state: STATUS[s][0], text: STATUS[s][1] }));
      const legend = el("div", { class: "ag-legend", role: "group", "aria-label": "Filter by status" }, ...parts.map((p) =>
        chip(p.text, p.value, on.has(p.key), () => toggle("status", p.key), p.state === "error" && p.key === "silent" ? "silent" : p.state)));
      const top = (obj, n) => Object.entries(obj || {}).sort((a, b) => b[1] - a[1]).slice(0, n);
      const vOn = new Set(lines(fleet.params.version)), gOn = new Set(lines(fleet.params.group)), oOn = new Set(lines(fleet.params.os)), pOn = new Set(lines(fleet.params.proxy));
      const group = (title, tip, kids) => kids.length ? el("div", { class: "ag-glance-group" }, el("div", { class: "ag-glance-title" }, el("span", { text: title }), tip ? K.tip(tip, "About " + title.toLowerCase()) : null),
        el("div", { class: "ag-fchips", role: "group", "aria-label": "Filter by " + title.toLowerCase() }, ...kids)) : null;
      const proxyChips = Object.keys(PROXY_FILTERS).filter((k) => (c.proxy || {})[k] || pOn.has(k)).map((k) => chip(PROXY_FILTERS[k][1], (c.proxy || {})[k] || 0, pOn.has(k), () => toggle("proxy", k), PROXY_FILTERS[k][0]));
      glance.replaceChildren(
        total ? el("div", { class: "ag-glance-ring" }, donut(parts, { total, label: total === 1 ? "collector" : "collectors" }), legend)
          : K.emptyState({ art: "empty", title: "No collectors yet", text: "Once collectors enroll, this shows how many are healthy, silent or need a look.", action: can("agents.write") ? { label: "Add a collector", href: "#agents/enroll" } : null }),
        total ? el("div", { class: "ag-glance-side" },
          group("System", null, top(c.os, 5).map(([o, n]) => chip(OS_NAMES[o] || o || "Unknown", n, oOn.has(o), () => toggle("os", o), null, osIcon(o)))),
          group("Version", engineV ? `This engine's collector build is ${engineV}; an older version is marked. Upgrade a group from Groups, or collectors from their page.` : null,
            top(c.version, 8).map(([v, n]) => chip(v + (v === engineV ? " (newest)" : ""), n, vOn.has(v), () => toggle("version", v), older(v, engineV) ? "warn" : v === engineV ? "ok" : null))),
          group("Group", "A collector can be in more than one group; none is a collector no group picks.", top(c.group, 10).map(([g, n]) => chip(g, n, gOn.has(g), () => toggle("group", g), g === "none" ? "warn" : null))),
          group("Proxy", "How collectors reach this engine: through a proxy, direct, or falling back from their group's proxy setting.", proxyChips)) : "");
      countChip.replaceChildren(K.chip(f.total === f.fleet ? "info" : "run", f.total !== f.fleet ? `${fmtNum(f.total)} of ${fmtNum(f.fleet)} match` : plural(f.fleet, "collector")));
    }

    // The toolbar: the search box, saved filters, and clear.
    const search = K.input({ type: "search", value: fleet.params.q, placeholder: "name, host, address, tag... or name:web-* version:<1.7.0 -status:ok", "aria-label": "Search the collectors" });
    search.addEventListener("input", () => { clearTimeout(typing); typing = setTimeout(() => { fleet.params.q = search.value.trim(); reload(true); }, 300); });
    const saved = K.select({ options: [["", "Saved filters"]], attrs: { "aria-label": "Saved filters" } });
    let filters = [], delBtn = null;
    async function loadFilters() {
      const r = await api("/api/agent-filters");
      if (!r.ok) return;
      filters = r.body.filters || [];
      saved.replaceChildren(el("option", { value: "", text: filters.length ? "Saved filters" : "No saved filters" }), ...filters.map((f) => el("option", { value: f.name, text: f.name })));
      syncDel();
    }
    // Delete filter needs a saved filter picked.
    const syncDel = () => { if (delBtn) delBtn.disabled = !saved.value; };
    saved.addEventListener("change", () => {
      const f = filters.find((x) => x.name === saved.value);
      if (!f) return;
      for (const k of FILTER_KEYS) fleet.params[k] = (f.params || {})[k] || (k === "sort" ? "name" : k === "dir" ? "asc" : "");
      search.value = fleet.params.q;
      reload(true);
    });
    const help = el("details", { class: "ag-help" }, el("summary", null, ico("info"), el("span", { text: "What the search box takes" })),
      el("p", null, "Words match the name, host, id, an address, a tag, a group or the version. Terms narrow it:"),
      el("div", { class: "ag-terms" }, ...["name:web-*", "host:*.corp", "os:windows", "version:<1.3.0", "group:none", "tag:prod", "status:silent", "addr:10.2.", "id:a3f", "cap:restart", "proxy:fallback", "proxy:system", "seen:<1h", "seen:>7d"].map((t) => el("code", { text: t }))),
      el("p", null, "A leading - negates one, as in ", el("code", { text: "-tag:prod" }), "."));
    const buttons = [];
    saved.addEventListener("change", syncDel);
    if (can("agents.write")) {
      buttons.push(btn("Save filter", { size: "sm", icon: "check", title: "Keep this search, filter and sort under a name, shared with everyone who sees this page", onClick: async () => {
        const name = prompt("A name for this filter (it is shared with everyone who sees the Collectors page):", saved.value || "");
        if (!name) return;
        const params = {};
        for (const k of FILTER_KEYS) if (fleet.params[k]) params[k] = fleet.params[k];
        const r = await api("/api/agent-filters/" + enc(name), { method: "PUT", body: { params } });
        if (!r.ok) { msg.replaceChildren(note(r.body.error, "error")); return; }
        await loadFilters();
        saved.value = name;
        syncDel();
      } }),
      delBtn = btn("Delete filter", { size: "sm", kind: "ghost danger", icon: "trash", disabled: true, onClick: async () => {
        if (!saved.value || !confirm(`Delete the saved filter ${saved.value}?`)) return;
        await api("/api/agent-filters/" + enc(saved.value), { method: "DELETE" });
        loadFilters();
      } }));
    }
    buttons.push(btn("Clear", { size: "sm", kind: "ghost", icon: "x", onClick: () => {
      resetFilter();
      search.value = ""; saved.value = "";
      syncDel();
      reload(true);
    } }));
    toolbar.replaceChildren(el("div", { class: "ag-toolbar-row" },
      el("label", { class: "ag-search" }, ico("search"), search),
      el("div", { class: "ag-toolbar-saved" }, saved), el("div", { class: "ag-toolbar-buttons" }, ...buttons)), help);

    function drawTable() {
      const rows = fleet.last.agents || [];
      if (!fleet.last.fleet) {
        tableBox.replaceChildren(K.emptyState({ art: "target", title: "No collectors yet",
          text: el("span", null, "Install a collector on a machine whose logs you want here: pick its system, copy one line, and it shows up here when it joins. Then a group gives it something to read."),
          action: can("agents.write") ? { label: "Add a collector", href: "#agents/enroll" } : null }));
        return;
      }
      if (!rows.length) {
        tableBox.replaceChildren(K.emptyState({ art: "empty", title: "No collector matches", text: "Nothing in the fleet passes this search and these filters.",
          action: { label: "Clear the filter", onClick: () => { resetFilter(); search.value = ""; saved.value = ""; reload(true); } } }));
        return;
      }
      const builds = fleet.last.builds || [];
      const engineV = builds.length ? builds[0].version : "";
      const writable = can("agents.write");
      const head = el("tr");
      for (const [key, label, cls] of COLS) {
        if (label === "check") {
          if (!writable) continue;
          const all = el("input", { type: "checkbox", class: "kit-checkbox", "aria-label": "Select the collectors on this page" });
          const ids = rows.map((r) => r.id);
          all.checked = ids.every((id) => isSelected(id));
          all.addEventListener("change", () => { ids.forEach((id) => setSelected(id, all.checked)); drawTable(); drawSelbar(); });
          head.append(el("th", { class: "ag-check-col" }, all));
          continue;
        }
        const sorted = key && fleet.params.sort === key;
        const th = el("th", { class: (cls || "") + (sorted ? " is-sorted" : ""), scope: "col", "aria-sort": sorted ? (fleet.params.dir === "asc" ? "ascending" : "descending") : null });
        if (key) {
          const sort = () => {
            if (fleet.params.sort === key) fleet.params.dir = fleet.params.dir === "asc" ? "desc" : "asc";
            else { fleet.params.sort = key; fleet.params.dir = ["last_seen", "eps", "cpu", "events"].includes(key) ? "desc" : "asc"; }
            fleet.offset = 0; load();
          };
          th.append(el("button", { type: "button", class: "ag-sort", title: "Sort by " + label.toLowerCase(), onclick: sort }, el("span", { text: label }),
            sorted ? ico(fleet.params.dir === "asc" ? "arrow-up" : "arrow-down", "sm") : null));
        } else th.textContent = label;
        head.append(th);
      }
      const tb = el("tbody");
      for (const a of rows) {
        const tr = el("tr", { class: isSelected(a.id) ? "is-selected" : null });
        if (writable) {
          const cb = el("input", { type: "checkbox", class: "kit-checkbox", "aria-label": "Select " + a.name });
          cb.checked = isSelected(a.id);
          cb.addEventListener("change", () => { setSelected(a.id, cb.checked); tr.classList.toggle("is-selected", cb.checked); drawSelbar(); });
          tr.append(el("td", { class: "ag-check-col" }, cb));
        }
        const v = el("span", { class: "ag-ver" }, el("span", { text: a.version || "?" }));
        if (older(a.version, engineV)) v.append(K.chip("warn", "Older"));
        if (a.pin) v.append(K.chip("off", "Pinned"));
        if (a.upgrade) v.append(K.chip("run", "To " + a.upgrade));
        const certText = { ok: ["ok", "Valid"], expiring: ["warn", "Expiring"], expired: ["error", "Expired"], revoked: ["error", "Revoked"], none: ["off", "None"], off: ["off", "Off"] }[a.cert] || ["off", a.cert];
        tr.append(
          el("td", { class: "name" }, el("span", { class: "ag-name" }, el("span", { class: "ag-os-dot", title: OS_NAMES[a.os] || a.os || "" }, osIcon(a.os)),
            el("a", { href: "#agents/agent/" + enc(a.id), text: a.name, title: a.id }), a.moved ? el("span", { class: "kit-muted ag-small", text: "moved" }) : null)),
          el("td", { class: "status-cell" }, statusChip(a.status), a.status !== "ok" && a.status !== "new" ? el("span", { class: "ag-status-text", text: a.status === "silent" && a.last_seen ? "for " + ago(a.last_seen).replace(" ago", "") : a.status_text, title: a.status_text }) : null),
          el("td", { class: "opt wide", text: a.host }),
          el("td", { class: "opt", text: `${OS_NAMES[a.os] || a.os || ""} ${a.arch || ""}`, title: a.os_version || "" }),
          el("td", null, v),
          el("td", { class: "opt" }, a.groups.length ? el("span", { class: "ag-tags" }, ...a.groups.map((g) => el("span", { class: "ag-tag is-group", text: g }))) : el("span", { class: "kit-muted", text: "none" })),
          el("td", { class: "opt" }, el("span", { class: "ag-tags" }, ...a.tags.map((t) => el("span", { class: "ag-tag", text: t })))),
          el("td", { class: "ag-seen", text: a.last_seen ? ago(a.last_seen) : "never", title: a.last_seen || "" }),
          el("td", { class: "num", text: rate(a.events_per_s) }),
          el("td", { class: "num opt", text: a.last_seen ? `${a.cpu_percent}%, ${Math.round(a.memory_mb)} MiB` : "" }),
          el("td", { class: "opt" }, K.chip(certText[0], certText[1])));
        tb.append(tr);
      }
      tableBox.replaceChildren(el("div", { class: "sv-tablewrap ag-tablewrap" }, el("table", { class: "sv-table ag-fleet" }, el("thead", null, head), tb)));
    }
    function isSelected(id) { return fleet.sel.all ? !fleet.sel.except.has(id) : fleet.sel.ids.has(id); }
    function setSelected(id, on) {
      if (fleet.sel.all) { on ? fleet.sel.except.delete(id) : fleet.sel.except.add(id); }
      else { on ? fleet.sel.ids.add(id) : fleet.sel.ids.delete(id); }
    }
    function drawPager() {
      const t = fleet.last.total, from = t ? fleet.offset + 1 : 0, to = Math.min(fleet.offset + fleet.limit, t);
      const size = K.select({ options: [50, 100, 200, 500].map((n) => [String(n), `${n} a page`]), value: String(fleet.limit), attrs: { "aria-label": "Collectors a page" } });
      size.addEventListener("change", () => { fleet.limit = Number(size.value); fleet.offset = 0; load(); });
      pager.replaceChildren(
        el("span", { class: "kit-muted", text: `${fmtNum(from)} to ${fmtNum(to)} of ${fmtNum(t)}; ${fleet.last.took_ms} ms on the engine` }),
        el("span", { class: "kit-spacer" }),
        btn("Previous", { size: "sm", disabled: fleet.offset === 0, onClick: () => { fleet.offset = Math.max(0, fleet.offset - fleet.limit); load(); } }),
        btn("Next", { size: "sm", disabled: to >= t, onClick: () => { fleet.offset += fleet.limit; load(); } }),
        size);
    }
    function drawSelbar() {
      const n = selectedCount();
      if (!can("agents.write") || !n) { selbar.hidden = true; return; }
      selbar.hidden = false;
      const total = fleet.last.total;
      const parts = [el("strong", { text: fleet.sel.all ? `All ${fmtNum(n)} collectors matching the filter are selected` : `${plural(n, "collector")} selected` })];
      if (!fleet.sel.all && total > n) {
        parts.push(btn(`Select all ${fmtNum(total)} matching the filter`, { size: "sm", kind: "ghost", onClick: () => { fleet.sel = { all: true, ids: new Set(), except: new Set() }; drawTable(); drawSelbar(); } }));
      }
      parts.push(btn("Clear the selection", { size: "sm", kind: "ghost", icon: "x", onClick: () => { clearSelection(); drawTable(); drawSelbar(); } }));
      const pick = K.select({ options: [["", "Choose an action..."], ...ACTIONS.map((a) => [a.kind, a.label])], attrs: { "aria-label": "Action" } });
      pick.addEventListener("change", () => {
        if (!pick.value) return;
        actionForm(actionBox, pick.value, selectionBody(), `${fmtNum(n)} selected collector${n === 1 ? "" : "s"}`, (job) => { location.hash = "#agents/jobs/" + enc(job.id); });
        pick.value = "";
      });
      selbar.replaceChildren(el("span", { class: "ag-selbar-icon" }, K.icon("check")), ...parts, el("span", { class: "kit-spacer" }), pick);
    }

    loadFilters();
    load();
  }

  // ---- actions ------------------------------------------------------------------------

  // actionForm asks for an action's arguments, previews what it would do to
  // the selection, and starts it as a job; done gets the job.
  async function actionForm(box, kind, sel, what, done) {
    const a = actionOf(kind);
    const args = {};
    const fields = [];
    let groupSel = null, tagsIn = null, versionIn = null;
    if (a.args === "group") {
      if (!overview) await loadOverview();
      groupSel = K.select({ options: [["", "Back to the groups' rules"], ...((overview && overview.groups) || []).map((g) => [g.name, g.name])] });
      fields.push(K.field({ label: "Group", hint: "Or back to the rules, so the groups' own rules pick it again.", control: groupSel }));
    }
    if (a.args === "tags") { tagsIn = K.input({ placeholder: "prod, eu-west", required: "required" }); fields.push(K.field({ label: "Tags", hint: "Separated by commas.", control: tagsIn })); }
    if (a.args === "version") { versionIn = K.input({ placeholder: "its version now" }); fields.push(K.field({ label: "Version", hint: "Empty holds it at the version it runs now.", control: versionIn })); }
    const out = el("div");
    const go = btn("Preview", { kind: a.danger ? "primary danger" : "primary", type: "submit", icon: "search" });
    const form = el("form", { class: "ag-panel ag-action kit-rise" + (a.danger ? " is-danger" : ""), autocomplete: "off" },
      el("h4", { class: "ag-panel-title" }, ico(a.icon || "play"), el("span", { text: `${a.label}: ${what}` })),
      el("p", { class: "kit-hint", text: `Each collector ${a.confirm}. Nothing is done before you confirm; the preview says what each collector would come to.` }),
      fields.length ? el("div", { class: "kit-grid" }, ...fields) : null,
      out,
      el("div", { class: "kit-actions" }, go, btn("Close", { kind: "ghost", onClick: () => box.replaceChildren() })));
    let previewed = false;
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (groupSel) args.group = groupSel.value;
      if (tagsIn) args.tags = tagsIn.value.trim();
      if (versionIn && versionIn.value.trim()) args.version = versionIn.value.trim();
      go.disabled = true;
      const body = { action: kind, args, ...sel, preview: !previewed };
      const r = await api("/api/agent-actions", { method: "POST", body });
      go.disabled = false;
      if (!r.ok) { out.replaceChildren(note(r.body.error, "error")); return; }
      if (!previewed) {
        const p = r.body.preview, c = p.counts || {};
        const doing = (c.queued || 0) + (c.waiting || 0) + (c.done || 0);
        const words = Object.entries(c).map(([s, n]) => `${fmtNum(n)} ${s === "queued" ? "asked at their next check-in" : s === "waiting" ? "followed until done" : s === "done" ? "done at once" : s}`).join(", ");
        out.replaceChildren(
          K.callout({ state: doing ? "info" : "warn", title: `${plural(p.agents, "collector")}:`, text: words + "." }),
          (p.notable || []).length ? el("div", { class: "ag-notable" }, el("p", { class: "kit-hint", text: "Not done for these, and why (the first of them):" }),
            el("ul", null, ...p.notable.map((n) => el("li", null, el("strong", { text: n.name + ": " }), n.message)))) : "");
        const label = go.querySelector("span");
        if (!doing) { label.textContent = "Nothing to do"; go.disabled = true; return; }
        previewed = true;
        label.textContent = `${a.label} ${plural(doing, "collector")}`;
        if (go.firstChild && go.firstChild.nodeName.toLowerCase() === "svg") go.firstChild.replaceWith(ico(a.icon || "play"));
        return;
      }
      box.replaceChildren();
      done(r.body.job);
    });
    box.replaceChildren(form);
    form.scrollIntoView({ block: "nearest" });
  }

  // ---- an agent's page ----------------------------------------------------------------

  async function agentPage(box, id) {
    const r = await api("/api/agents/" + enc(id));
    if (!r.ok) return failed(box, r.body.error || "no such collector");
    const d = r.body, a = d.agent, f = d.facts || {}, st = d.status || {};
    const writable = can("agents.write");
    const msg = el("div");
    const actBox = el("div");
    const reload = () => agentPage(box, id);
    const build = d.build;
    const cfg = d.config || {};
    // The action buttons: what this agent can be asked, the others shown
    // and disabled with why, in groups.
    const actGroups = { run: [], version: [], organize: [], danger: [] };
    let actNote = null;
    if (writable) {
      const sup = d.supports || {};
      const show = ACTIONS.filter((x) => {
        if (x.kind === "start") return a.status === "stopped" || d.collection === "stopped";
        if (x.kind === "stop") return d.collection !== "stopped";
        if (x.kind === "cancel-upgrade") return !!a.upgrade;
        if (x.kind === "upgrade") return !a.upgrade;
        if (x.kind === "unpin") return !!a.pin;
        if (x.kind === "pin") return !a.pin;
        if (x.kind === "reinstate") return d.revoked;
        if (x.kind === "revoke") return !d.revoked;
        return true;
      });
      for (const x of show) {
        const s = sup[x.kind] || {};
        const off = s.state === "unsupported" || s.state === "skipped";
        const b = btn(x.label, { size: "sm", icon: x.icon, kind: x.danger ? "danger" : "", title: off ? s.message : `It ${x.confirm}.`, disabled: off });
        if (off) b.classList.add("is-unsupported");
        b.addEventListener("click", () => actionForm(actBox, x.kind, { ids: [id] }, a.name, (job) => {
          msg.replaceChildren(K.callout({ state: "ok", title: `${actionOf(job.kind).label}:`, text: [`${(job.agents[0] || {}).message || job.state}. `, el("a", { href: "#agents/jobs/" + enc(job.id), text: "The job" }), "."] }));
          if (job.kind === "forget") { location.hash = "#agents"; return; }
          later(reload, 1500);
        }));
        actGroups[x.group].push(b);
      }
      const ren = btn("Rename", { size: "sm", icon: "edit" });
      ren.addEventListener("click", async () => {
        const name = prompt(`A new name for ${a.name} (the host name its events carry):`, a.name);
        if (!name || name === a.name) return;
        const x = await api("/api/agents/" + enc(id), { method: "PATCH", body: { name } });
        if (!x.ok) { msg.replaceChildren(note(x.body.error, "error")); return; }
        reload();
      });
      actGroups.organize.unshift(ren);
      const unsupported = Object.values(d.supports || {}).find((s) => s.state === "unsupported");
      if (unsupported && !f.capabilities) actNote = el("p", { class: "kit-hint", text: `Greyed actions: ${unsupported.message}. Upgrade it to use them.` });
    }
    const acts = writable ? el("div", { class: "ag-acts" },
      ...[["run", "Run", "play"], ["version", "Version", "upload"], ["organize", "Organize", "tag"], ["danger", "Remove", "alert"]].filter(([g]) => actGroups[g].length).map(([g, label, icon]) =>
        el("div", { class: "ag-acts-group" + (g === "danger" ? " is-danger" : ""), role: "group", "aria-label": label }, el("span", { class: "ag-acts-label" }, ico(icon), el("span", { text: label })), el("div", { class: "ag-acts-row" }, ...actGroups[g]))),
      actNote) : null;

    // The tiles: health, throughput, resources, version, certificate.
    const [sk] = STATUS[a.status] || ["off"];
    const engineV = build ? build.version : "";
    const verState = a.upgrade ? "run" : !build ? "off" : build.newer ? "warn" : "ok";
    const certState = { ok: "ok", expiring: "warn", expired: "error", revoked: "error", none: "off", off: "off" }[a.cert] || "off";
    const tiles = K.statusRow([
      card({ state: sk, stateText: (STATUS[a.status] || [0, a.status])[1], icon: "pulse", title: "Health", value: a.last_seen ? cap(ago(a.last_seen)) : "Never seen",
        detail: `${a.status_text && a.status_text !== "ok" ? cap(a.status_text) + ". " : ""}Checks in every ${a.checkin_s} s.` }),
      card({ state: a.events_per_s > 0 ? "ok" : "off", stateText: a.events_per_s > 0 ? "Sending" : "Quiet", icon: "upload", title: "Throughput",
        value: a.events_per_s >= 0 ? `${rate(a.events_per_s) || "0/s"} events` : "Not known yet",
        detail: st.events_sent != null ? `${fmtNum(st.events_sent)} events, ${fmtBytes(st.bytes_sent || 0)} since it started.` : "Known after its next check-in." }),
      card({ state: st.throttled ? "warn" : st.cpu_percent != null ? "ok" : "off", stateText: st.throttled ? "Held back" : st.cpu_percent != null ? "Within budget" : "Not known", icon: "gauge", title: "Resources",
        value: st.cpu_percent != null ? `${st.cpu_percent}% CPU` : "-", detail: st.cpu_percent != null ? `${Math.round(st.memory_mb || 0)} MiB of memory${st.throttled ? "; held to its budget now" : ""}.` : "" }),
      card({ state: verState, stateText: a.upgrade ? "Upgrading" : !build ? "No build" : build.newer ? "Older" : "Current", icon: "layers", title: "Version", value: f.version || "?",
        detail: a.upgrade ? `Asked to take ${a.upgrade}${d.upgrade_state ? ": " + d.upgrade_state : ""}.` : build ? (build.newer ? `This engine has ${engineV} for it.` : "It runs this engine's build.") : "This engine has no build for its platform.",
        action: writable && build && build.newer && !a.upgrade && !a.pin ? { label: "Upgrade", onClick: () => actionForm(actBox, "upgrade", { ids: [id] }, a.name, () => later(reload, 1500)) } : null }),
      card({ state: certState, stateText: { ok: "Valid", expiring: "Expiring", expired: "Expired", revoked: "Revoked", none: "None", off: "Off" }[a.cert] || a.cert, icon: "key", title: "Certificate",
        value: d.cert ? `Until ${new Date(d.cert.expires).toLocaleDateString()}` : a.cert === "off" ? "Not used" : "None yet", detail: d.require_cert ? "A group requires one for this collector." : "" }),
    ]);

    const up = st.uptime_s != null ? `${Math.round(st.uptime_s / 360) / 10} h` : "";
    const health = kv([
      ["Status", el("span", { class: "ag-inline" }, statusChip(a.status), " " + (a.status_text || ""))],
      ["Last check-in", a.last_seen ? `${ago(a.last_seen)} (${new Date(a.last_seen).toLocaleString()}), every ${a.checkin_s} s` : "never"],
      ["Up", up],
      ["Sent", st.events_sent != null ? `${fmtNum(st.events_sent)} events, ${fmtBytes(st.bytes_sent || 0)} since it started` : ""],
      ["Throughput", a.events_per_s >= 0 ? `${rate(a.events_per_s)} events` : "known after its next check-in"],
      ["CPU, memory", st.cpu_percent != null ? `${st.cpu_percent}% of a core, ${Math.round(st.memory_mb || 0)} MiB${st.throttled ? "; held to its budget" : ""}` : ""],
      ["Send errors", st.send_errors != null ? `${fmtNum(st.send_errors)}${st.last_send_error ? "; last: " + st.last_send_error : ""}` : ""],
      ["Given up", st.dropped != null ? `${fmtNum(st.dropped)} events; ${fmtNum(st.restarts || 0)} input restarts` : ""],
      ["Reading", d.collection === "stopped" ? "stopped by an operator" : "on"],
      ["Proxy", proxyText(f.proxy)],
    ]);
    const versions = kv([
      ["Collector", f.version || "?"],
      ["This engine's build", build ? build.version + (build.newer ? " (newer)" : "") + (build.signed ? ", signed by the release key" : ", unsigned") : "none for its platform"],
      ["Pinned", a.pin || "no"],
      ["Upgrade", a.upgrade ? "asked, to " + a.upgrade + (d.upgrade_state ? "; " + d.upgrade_state : "") : d.upgrade_state || "none asked"],
      ["Takes builds", TRUST_TEXT[st.upgrade_trust] || "by the engine's SHA-256 (a collector before 1.6)"],
      ["Takes actions", (f.capabilities || []).length ? (f.capabilities || []).join(", ") : "no: collectors before 1.3 take a configuration and upgrades only"],
    ]);
    const host = kv([
      ["Host", f.hostname], ["System", `${OS_NAMES[f.os] || f.os || ""} ${f.os_version || ""} ${f.arch || ""}`], ["Kernel", f.kernel],
      ["CPUs, memory", f.cpus ? `${f.cpus}, ${fmtNum(f.memory_mb || 0)} MiB` : ""], ["Addresses", (f.addresses || []).join(", ")],
      ["Tags", (a.tags || []).join(", ") || "none"], ["Enrolled", `${new Date(a.enrolled).toLocaleString()} with the key ${d.key || "?"}`], ["Id", mono(a.id)],
    ]);
    const probs = d.problems || [];
    const problems = probs.length ? el("div", { class: "kit-callouts" }, ...probs.map((p) => K.callout({ state: "warn", text: p })))
      : K.callout({ state: "ok", title: "Nothing wrong", text: "at its last check-in." });
    const inputs = (d.inputs || []).length ? el("div", { class: "sv-tablewrap ag-tablewrap" }, el("table", { class: "sv-table ag-inputs" },
      el("thead", null, el("tr", null, ...["Input", "From", "Type", "State", "Events", "Events/s", "Bytes/s", "Behind", "Problem"].map((h, i) => el("th", { class: i >= 4 && i <= 7 ? "num" : null, text: h })))),
      el("tbody", null, ...d.inputs.map((i) => el("tr", null,
        el("td", null, el("code", { text: i.id })), el("td", { text: i.from }), el("td", { text: i.type || "" }),
        el("td", null, K.chip(i.state === "reading" ? "ok" : i.state === "failed" ? "error" : "off", cap(i.state || ""))),
        el("td", { class: "num", text: fmtNum(i.events) }), el("td", { class: "num", text: rate(i.events_per_s) }),
        el("td", { class: "num", text: i.bytes_per_s >= 0 ? fmtBytes(i.bytes_per_s) + "/s" : "" }), el("td", { class: "num", text: i.lag_bytes ? fmtBytes(i.lag_bytes) : "" }),
        el("td", { class: "ag-wrap", text: i.error || i.note || "" }))))))
      : K.emptyState({ art: "empty", title: "No inputs reported", text: "No group or configuration gives it any, or it has not checked in." });
    const taken = !cfg.reported ? "not reported yet" : cfg.current ? "taken" : cfg.rolled_back ? "it went back from it" : "not taken yet";
    const config = el("div", null,
      kv([
        ["Groups", (cfg.groups || []).length ? el("span", null, ...cfg.groups.flatMap((g, i) => [i ? ", " : "", el("a", { href: "#agents/groups", text: g.name }), ` (${g.why})`])) : "none: it reads nothing"],
        ["Configurations", (cfg.configs || []).length ? el("span", null, ...cfg.configs.flatMap((c, i) => [i ? ", " : "", el("a", { href: "#agents/configs/" + enc(c.name), text: `${c.name} v${c.version}` }),
          ` from ${c.group}${c.rollout ? ", in a rollout" : ""}${c.missing ? " (the version is gone)" : ""}`])) : "none"],
        ["Hash", el("span", null, el("code", { text: (cfg.hash || "").slice(0, 12) }), ` ${taken}`)],
      ]),
      el("details", { class: "ag-help" }, el("summary", null, ico("file"), el("span", { text: "The configuration as the collector gets it" })), el("pre", { class: "ag-json", text: JSON.stringify(cfg.rendered, null, 2) })));
    const configState = !(cfg.groups || []).length ? { state: "warn", text: "No group" } : !cfg.reported ? { state: "off", text: "Not reported" } : cfg.current ? { state: "ok", text: "Taken" } : cfg.rolled_back ? { state: "error", text: "Went back" } : { state: "run", text: "Not taken yet" };

    box.replaceChildren(
      el("nav", { class: "ag-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#agents", text: "Fleet" }), ico("next", "sm"), el("span", { text: a.name })),
      el("div", { class: "ag-hero kit-rise" },
        el("span", { class: "ag-hero-icon is-" + sk }, osIcon(f.os)),
        el("div", { class: "ag-hero-text" },
          el("div", { class: "ag-hero-title" }, el("h3", { text: a.name }), statusChip(a.status), a.moved ? el("span", { class: "kit-muted", text: "moved to " + a.moved }) : null),
          el("p", { class: "ag-hero-sub" }, [f.hostname, `${OS_NAMES[f.os] || f.os || ""} ${f.os_version || ""} ${f.arch || ""}`.trim(), f.version ? "collector " + f.version : "", (f.addresses || [])[0]].filter(Boolean).join("  ·  ")))),
      msg, acts, actBox, tiles,
      sec({ id: "ag-problems", title: "What needs a look", icon: "alert", status: probs.length ? { state: "warn", text: plural(probs.length, "problem") } : { state: "ok", text: "Nothing wrong" },
        intro: el("span", null, "What it reported wrong at its last check-in. Its check-ins are events too: ", el("code", { text: `index=_internal sourcetype=logline:agent agent_id=${a.id}` })), children: [problems] }),
      sec({ id: "ag-inputs", title: "Inputs and throughput", icon: "pulse", status: { state: (d.inputs || []).some((i) => i.state === "failed") ? "warn" : (d.inputs || []).length ? "ok" : "off", text: plural((d.inputs || []).length, "input") },
        intro: "What it reads, and how fast, from its configurations and groups.", children: [inputs] }),
      sec({ id: "ag-config", title: "Configuration", icon: "file", status: configState, intro: "The groups that pick it, the configurations they give it, and whether it took them.", children: [config] }),
      sec({ id: "ag-details", title: "Health, versions and host", icon: "server", collapsible: true, open: true,
        intro: "Everything it reported about itself and its machine.", children: [sub("pulse", "Health"), health, sub("layers", "Versions"), versions, sub("server", "Host"), host] }),
      sec({ id: "ag-cert", title: "Certificate", icon: "key", status: { state: certState, text: { ok: "Valid", expiring: "Expiring", expired: "Expired", revoked: "Revoked", none: "None", off: "Off" }[a.cert] || a.cert },
        intro: "The client certificate it proves who it is with, from this engine's collector CA.", children: [certView(a, d, writable, msg, reload)] }),
      tailView(a),
      sec({ id: "ag-history", title: "History", icon: "history", intro: "Actions asked of it and what the engine saw at its check-ins, newest first.", children: [historyView(id)] }));
  }

  // proxyText is how an agent reaches the engine, from its facts: the
  // setting in use, through a proxy or direct, and a fallback with why.
  function proxyText(p) {
    if (!p || !p.using || !p.using.mode) return "not reported: collectors before 1.6 follow their service's environment";
    const use = (u) => `${u.mode}${u.source ? " (" + u.source + ")" : ""}, ${u.via ? "through " + u.via : "direct"}`;
    const parts = [el("span", { text: `${use(p.using)}, from ${p.using.from === "group" ? "its group" : "its own agent.json"}` })];
    if (p.wanted && p.wanted.mode) {
      parts.push(" ", K.chip("warn", "Falling back"),
        el("span", { text: ` from its ${p.wanted.from === "group" ? "group's" : "own"} ${use(p.wanted)}, which could not reach the engine: ${p.error || "no reason given"}. It tries that one again${p.retry_at ? " at " + new Date(p.retry_at).toLocaleTimeString() : " every 30 minutes"}.` }));
    }
    if (p.note) parts.push(el("div", { class: "kit-hint", text: p.note }));
    return el("span", null, ...parts);
  }

  // certView is the agent's client certificate, with revoke and allow.
  function certView(a, d, writable, msg, reload) {
    let text;
    if (a.cert === "off") text = "Client certificates are off (Settings): it is known by its secret alone.";
    else if (d.cert_revoked) text = "Its client certificate was revoked: it is refused wherever it presents it, and no new one is issued until one is allowed.";
    else if (d.cert) text = `Certificate ${d.cert.serial.slice(0, 16)}..., issued ${new Date(d.cert.issued).toLocaleString()}, expires ${new Date(d.cert.expires).toLocaleString()}; renewed at a check-in 30 days before, or now with Rotate certificate.`;
    else text = "No client certificate yet: a collector of 1.3 or later gets one at its next check-in; an older collector sends no key for one.";
    if (d.require_cert) text += " A group requires one for this collector.";
    const p = el("p", { class: "ag-para", text });
    if (!writable || a.cert === "off") return p;
    const acts = [];
    const post = async (action, done) => {
      const r = await api(`/api/agents/${enc(a.id)}/certificate/${action}`, { method: "POST" });
      if (!r.ok) { msg.replaceChildren(note(r.body.error, "error")); return; }
      msg.replaceChildren(note(done));
      reload();
    };
    if (d.cert) acts.push(btn("Revoke certificate", { size: "sm", kind: "danger", icon: "off", onClick: () => {
      if (confirm(`Revoke ${a.name}'s client certificate? It is refused from its next request where a group requires one, and gets no new one until you allow it.`)) post("revoke", `Revoked ${a.name}'s client certificate.`);
    } }));
    if (d.cert_revoked) acts.push(btn("Allow a new certificate", { size: "sm", icon: "key", onClick: () => post("allow", `${a.name} gets a new client certificate at its next check-in.`) }));
    return el("div", null, p, acts.length ? el("div", { class: "kit-actions" }, ...acts) : null);
  }

  // historyView is an agent's history, a page at a time, as a timeline.
  function historyView(id) {
    const box = el("div");
    let offset = 0;
    async function draw() {
      const r = await api(`/api/agents/${enc(id)}/history?offset=${offset}&limit=25`);
      if (!r.ok) return box.replaceChildren(note(r.body.error, "error"));
      const list = r.body.entries || [];
      if (!list.length) return box.replaceChildren(K.emptyState({ art: "history", title: "Nothing yet", text: "Actions asked of it and what the engine saw at its check-ins show here." }));
      const items = list.map((h) => ({ time: h.at, state: h.state ? JA_KIND[h.state] || "off" : "info", stateText: h.state ? cap(h.state) : "Seen",
        title: h.job ? el("a", { href: "#agents/jobs/" + enc(h.job), text: actionOf(h.what).label === h.what ? h.what : actionOf(h.what).label }) : cap(h.what),
        detail: [h.message || "", h.by ? `${h.message ? " · " : ""}by ${h.by}` : ""].join("") }));
      const more = el("div", { class: "kit-actions" },
        el("span", { class: "kit-muted", text: `${offset + 1} to ${offset + list.length} of ${r.body.total}` }),
        offset > 0 ? btn("Newer", { size: "sm", onClick: () => { offset = Math.max(0, offset - 25); draw(); } }) : null,
        offset + list.length < r.body.total ? btn("Older", { size: "sm", onClick: () => { offset += 25; draw(); } }) : null);
      box.replaceChildren(K.timeline({ items, limit: 25 }), more);
    }
    draw();
    return box;
  }

  // ---- live tail ------------------------------------------------------------------

  let tailTimer = null;
  // tailView shows what the agent sends while it is open: its events as
  // this engine took them, and its own log, which it sends with each
  // check-in (every few seconds while watched).
  function tailView(a) {
    if (tailTimer) { clearTimeout(tailTimer); tailTimer = null; }
    const evBox = el("pre", { class: "ag-tail-lines" });
    const logBox = el("pre", { class: "ag-tail-lines" });
    const status = K.chip("off", "Off");
    const statusBox = el("span", null, status);
    const msgP = el("p", { class: "kit-hint", text: "The last events this collector sent, as this engine took them, and its own log. Nothing is kept while nobody watches." });
    const b = btn("Start the live tail", { kind: "primary", icon: "play" });
    const label = b.querySelector("span");
    let after = 0, on = false, hidden = 0;
    const keep = (box, lines) => {
      if (!lines.length) return;
      const text = box.textContent + lines.join("\n") + "\n";
      const all = text.split("\n");
      box.textContent = all.slice(Math.max(0, all.length - 201)).join("\n");
      box.scrollTop = box.scrollHeight;
    };
    const time = (t) => new Date(t).toLocaleTimeString();
    const setOn = (v) => { on = v; label.textContent = on ? "Stop the live tail" : "Start the live tail"; statusBox.replaceChildren(on ? K.chip("run", "Watching") : K.chip("off", "Off")); };
    async function poll() {
      tailTimer = null;
      if (!on || !document.body.contains(b)) { on = false; return; }
      const r = await api(`/api/agents/${enc(a.id)}/tail?after=${after}`);
      if (!on) return;
      if (!r.ok) { setOn(false); msgP.textContent = r.body.error; return; }
      after = r.body.next || after;
      keep(evBox, (r.body.events || []).map((l) => `${time(l.time)} ${l.index || "-"} ${l.sourcetype || "-"} ${l.text}`));
      keep(logBox, (r.body.log || []).map((l) => l.text));
      hidden += r.body.hidden || 0;
      msgP.textContent = `Watching since ${time(r.body.since)}${r.body.node ? " on " + r.body.node : ""}; the collector checks in every ${r.body.checkin_s} seconds while this is open. On a cluster, the engine this collector sends to keeps its tail.` +
        (hidden ? ` ${hidden} ${hidden === 1 ? "line" : "lines"} from indexes you cannot read ${hidden === 1 ? "is" : "are"} left out.` : "");
      tailTimer = setTimeout(poll, 2000);
    }
    b.addEventListener("click", () => {
      setOn(!on);
      if (on) poll();
      else if (tailTimer) { clearTimeout(tailTimer); tailTimer = null; }
    });
    return sec({ id: "ag-tail", title: "Live tail", icon: "terminal", status: statusBox, intro: "Watch what it sends as it sends it: its events and its own log.",
      children: [msgP, el("div", { class: "kit-actions" }, b),
        el("div", { class: "ag-tail-grid" }, el("div", null, el("div", { class: "kit-label", text: "Events" }), evBox), el("div", null, el("div", { class: "kit-label", text: "Its log" }), logBox))] });
  }

  // ---- jobs -----------------------------------------------------------------------

  const JOB_KIND = { running: "run", done: "ok", cancelled: "off" };
  const countsText = (c) => Object.entries(c || {}).map(([s, n]) => `${fmtNum(n)} ${s}`).join(", ");
  // countsBar is a job's or a rollout's agents by state, as one bar.
  const countsBar = (counts, kinds, label) => bar(Object.entries(counts || {}).map(([s, n]) => ({ value: n, state: kinds[s] || "off", text: cap(s) })), { label });

  async function jobsPage(box) {
    const r = await api("/api/agent-actions");
    if (!r.ok) return failed(box, r.body.error);
    const jobs = r.body.jobs || [];
    const running = jobs.filter((j) => j.state === "running").length;
    const items = jobs.map((j) => ({ time: j.created, state: JOB_KIND[j.state] || "off", stateText: cap(j.state),
      title: el("a", { href: "#agents/jobs/" + enc(j.id), text: actionOf(j.kind).label + (j.args && j.args.group != null && j.kind === "move" ? " to " + (j.args.group || "the rules") : j.args && j.args.tags ? " " + j.args.tags : "") }),
      detail: el("span", null, `${j.selection || plural(j.total, "collector")}${j.by ? ", by " + j.by : ""}. `, el("span", { class: "ag-counts", text: countsText(j.counts) })) }));
    box.replaceChildren(
      sec({ id: "ag-jobs", title: "Jobs", icon: "history", status: running ? { state: "run", text: `${running} running` } : { state: jobs.length ? "ok" : "off", text: jobs.length ? plural(jobs.length, "job") : "None yet" },
        intro: "Every action on collectors is a job, kept with each collector's outcome (the last 100 jobs). Actions the engine does itself are done at once; the collectors' own wait for their next check-in.",
        children: [K.timeline({ items, limit: 12, empty: K.emptyState({ art: "history", title: "No jobs yet", text: "An action on collectors, from the fleet or a collector's page, is a job: it records what was asked of which collectors and what each came to.", action: { label: "Go to the fleet", href: "#agents" } }) })] }));
    if (running) later(() => { if (document.body.contains(box)) jobsPage(box); }, 5000);
  }

  async function jobPage(box, id, state, offset) {
    offset = offset || 0;
    const r = await api(`/api/agent-actions/${enc(id)}?offset=${offset}&limit=100${state ? "&state=" + enc(state) : ""}`);
    if (!r.ok) return failed(box, r.body.error);
    const j = r.body.job;
    const chips = el("div", { class: "ag-fchips", role: "group", "aria-label": "Show the collectors" },
      el("button", { type: "button", class: "ag-fchip" + (!state ? " is-on" : ""), "aria-pressed": String(!state), onclick: () => jobPage(box, id, "", 0) }, el("span", { class: "ag-fchip-label", text: "All" }), el("b", { text: fmtNum(j.total) })),
      ...Object.entries(j.counts || {}).map(([s, n]) => el("button", { type: "button", class: "ag-fchip is-" + (JA_KIND[s] || "off") + (state === s ? " is-on" : ""), "aria-pressed": String(state === s), onclick: () => jobPage(box, id, s, 0) },
        el("span", { class: "ag-fchip-dot" }), el("span", { class: "ag-fchip-label", text: cap(s) }), el("b", { text: fmtNum(n) }))));
    const table = (j.agents || []).length ? el("div", { class: "sv-tablewrap ag-tablewrap" }, el("table", { class: "sv-table" },
      el("thead", null, el("tr", null, ...["Collector", "State", "Detail", "When"].map((h) => el("th", { text: h })))),
      el("tbody", null, ...(j.agents || []).map((a) => el("tr", null, el("td", null, el("a", { href: "#agents/agent/" + enc(a.id), text: a.name })),
        el("td", null, K.chip(JA_KIND[a.state] || "off", cap(a.state))), el("td", { class: "ag-wrap", text: a.message || "" }), el("td", { text: a.at ? ago(a.at) : "" }))))))
      : el("p", { class: "kit-muted", text: "No collector in this state." });
    const acts = [];
    if (can("agents.write") && j.state === "running") {
      acts.push(btn("Cancel", { kind: "danger", icon: "x", onClick: async () => {
        if (!confirm("Cancel what this job has not done? Collectors still queued or waiting are not asked any more; an action a collector already has may still be done.")) return;
        const x = await api(`/api/agent-actions/${enc(id)}/cancel`, { method: "POST" });
        if (!x.ok) { alert(x.body.error); return; }
        jobPage(box, id, state, offset);
      } }));
    }
    const pager = el("div", { class: "kit-actions" },
      el("span", { class: "kit-muted", text: `${fmtNum(j.agents_total ? offset + 1 : 0)} to ${fmtNum(offset + (j.agents || []).length)} of ${fmtNum(j.agents_total)}` }),
      offset > 0 ? btn("Previous", { size: "sm", onClick: () => jobPage(box, id, state, Math.max(0, offset - 100)) }) : null,
      offset + (j.agents || []).length < j.agents_total ? btn("Next", { size: "sm", onClick: () => jobPage(box, id, state, offset + 100) }) : null);
    const a = actionOf(j.kind);
    box.replaceChildren(
      el("nav", { class: "ag-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#agents/jobs", text: "Jobs" }), ico("next", "sm"), el("span", { text: a.label })),
      sec({ id: "ag-job", title: a.label + (j.args && Object.keys(j.args).length ? " " + Object.entries(j.args).map(([k, v]) => `${k} ${v || "(none)"}`).join(", ") : ""), icon: a.icon || "play",
        status: { state: JOB_KIND[j.state] || "off", text: cap(j.state) + (j.ended ? ", ended " + ago(j.ended) : "") },
        intro: `Asked ${new Date(j.created).toLocaleString()} by ${j.by || "?"}, of ${j.selection || plural(j.total, "collector")}.`,
        children: [countsBar(j.counts, JA_KIND, "The collectors"), acts.length ? el("div", { class: "kit-actions" }, ...acts) : "",
          sub("users", "Its collectors"), chips, table, pager] }));
    if (j.state === "running") later(() => { if (document.body.contains(box)) jobPage(box, id, state, offset); }, 3000);
  }

  // ---- rollouts -------------------------------------------------------------------

  const CR_KIND = { running: "run", paused: "warn", done: "ok", halted: "error", "rolled back": "off" };
  const CS_KIND = { healthy: "ok", applied: "run", offered: "run", pending: "off", skipped: "off", failed: "error", "rolling back": "error", "rolled back": "off" };
  const fromTo = (ro) => ro.from ? `v${ro.from} to v${ro.to}` : `v${ro.to}, its first`;
  const CR_WORD = { running: "Running", paused: "Waiting for you", done: "Done", halted: "Halted", "rolled back": "Rolled back" };

  async function rolloutsPage(box) {
    const r = await loadOverview();
    if (!r.ok) return failed(box, r.body.error);
    const crs = overview.config_rollouts || [], ups = overview.rollouts || [];
    const writable = can("agents.write");
    const live = crs.filter((x) => x.state === "running" || x.state === "paused").length + ups.filter((x) => x.state === "running").length;
    const paused = crs.filter((x) => x.state === "paused").length;
    const halted = crs.filter((x) => x.state === "halted").length + ups.filter((x) => x.state === "failed").length;
    const reload = () => rolloutsPage(box);
    const items = crs.map((ro) => ({ time: ro.started, state: CR_KIND[ro.state] || "off", stateText: CR_WORD[ro.state] || cap(ro.state),
      title: `${ro.config} ${fromTo(ro)} on ${ro.group}`, detail: `A configuration rollout, by ${ro.by || "?"}${ro.why ? ". " + ro.why : "."}` }))
      .concat(ups.map((ro) => ({ time: ro.started, state: ROLL_KIND[ro.state] || "off", stateText: cap(ro.state),
        title: `${ro.group} to collector ${ro.version}`, detail: `A collector upgrade, by ${ro.by || "?"}${ro.ended ? ", ended " + ago(ro.ended) : ""}${ro.why ? ". " + ro.why : "."}` })));
    box.replaceChildren(
      K.statusRow([
        card({ state: live ? "run" : "off", stateText: live ? "Under way" : "Quiet", icon: "play", title: "Running now", value: fmtNum(live),
          detail: live ? `${paused ? plural(paused, "rollout") + " waiting for you to continue. " : ""}This page refreshes while they run.` : "Nothing is going out to the collectors now." }),
        card({ state: halted ? "error" : crs.length ? "ok" : "off", stateText: halted ? `${halted} halted` : crs.length ? "Fine" : "None yet", icon: "file", title: "Configuration rollouts", value: fmtNum(crs.length),
          detail: "A configuration's new version, to a group's collectors in stages.", action: { label: "Configurations", href: "#agents/configs" } }),
        card({ state: ups.length ? "ok" : "off", stateText: ups.length ? "Fine" : "None yet", icon: "upload", title: "Collector upgrades", value: fmtNum(ups.length),
          detail: "A group's collectors to this engine's build, a batch at a time.", action: { label: "Groups", href: "#agents/groups" } }),
      ]),
      sec({ id: "ag-ro-configs", title: "Configuration rollouts", icon: "file", status: { state: crs.length ? "info" : "off", text: plural(crs.length, "rollout") },
        intro: el("span", null, "A configuration goes to a group's collectors in stages: a canary set first, then the rest, each collector held to a health window. Failures past the allowance halt it, and every collector goes back to the version the group ran. ",
          K.tip("Deploy a version from its configuration's page. A rollout that waits for you after the canaries goes on with Continue.", "About configuration rollouts")),
        children: [crs.length ? el("div", { class: "ag-ro-list" }, ...crs.slice(0, 15).map((ro) => configRolloutCard(ro, writable, reload)))
          : K.emptyState({ art: "target", title: "No configuration rollouts yet", text: "Deploy a configuration's version to a group from its page: it goes out here, a canary set first.", action: { label: "Configurations", href: "#agents/configs" } })] }),
      sec({ id: "ag-ro-upgrades", title: "Collector upgrades", icon: "upload", status: { state: ups.length ? "info" : "off", text: plural(ups.length, "upgrade") },
        intro: "A group's collectors take this engine's build a batch at a time; one that fails its health check goes back to its build, and the upgrade stops there.",
        children: [ups.length ? el("div", { class: "ag-ro-list" }, ...ups.slice(0, 10).map((ro) => upgradeCard(ro, writable, reload)))
          : K.emptyState({ art: "schedule", title: "No upgrades yet", text: "Upgrade collectors on a group (Groups) starts one.", action: { label: "Groups", href: "#agents/groups" } })] }),
      sec({ id: "ag-ro-timeline", title: "Timeline", icon: "history", intro: "Every rollout and upgrade, newest first.",
        children: [K.timeline({ items, limit: 8, empty: "Nothing has rolled out yet." })] }));
    if (crs.some((x) => x.state === "running" || x.state === "paused") || ups.some((x) => x.state === "running")) later(() => { if (document.body.contains(box)) rolloutsPage(box); }, 10000);
  }

  // stepper is a rollout's stages in a row: those passed, the one under
  // way, the ones to come.
  function stepper(names, at, state) {
    return el("ol", { class: "ag-stepper", "aria-label": "Stages" }, ...names.map((n, i) => {
      const s = i + 1 < at || state === "done" ? "done" : i + 1 === at ? (state === "halted" || state === "failed" ? "bad" : state === "paused" ? "wait" : "now") : "todo";
      const word = { done: "passed", now: "under way", wait: "waiting for you", bad: "halted here", todo: "to come" }[s];
      return el("li", { class: "ag-step is-" + s }, el("span", { class: "ag-step-dot", "aria-hidden": "true" }, s === "done" ? K.icon("check", "sm") : String(i + 1)), el("span", { class: "ag-step-name", text: n }), el("span", { class: "kit-sr", text: ", " + word }));
    }));
  }

  function configRolloutCard(ro, writable, reload) {
    const ags = ro.agents || [];
    const count = (s) => ags.filter((a) => a.state === s).length;
    const todo = ags.filter((a) => a.state !== "skipped").length;
    const stages = Math.max(0, ...ags.map((a) => a.stage || 0));
    const by = {};
    for (const a of ags) by[a.state] = (by[a.state] || 0) + 1;
    const acts = [];
    if (writable && (ro.state === "running" || ro.state === "paused")) {
      if (ro.state === "paused") acts.push(btn("Continue to the rest", { kind: "primary", size: "sm", icon: "play", onClick: async () => {
        const r = await api(`/api/agent-config-rollouts/${enc(ro.id)}/continue`, { method: "POST" });
        if (!r.ok) alert(r.body.error); else reload();
      } }));
      acts.push(btn("Roll back", { kind: "danger", size: "sm", icon: "restore", onClick: async () => {
        if (!confirm(`Roll back ${ro.config} v${ro.to} on ${ro.group}? Every collector that took it goes back to v${ro.from || "-"}${ro.from ? "" : " (nothing of this configuration)"} at its next check-in.`)) return;
        const r = await api(`/api/agent-config-rollouts/${enc(ro.id)}/rollback`, { method: "POST" });
        if (!r.ok) alert(r.body.error); else reload();
      } }));
    }
    const det = el("details", { class: "ag-help" }, el("summary", null, ico("users"), el("span", { text: `The collectors (${ags.length})` })), ags.length ? el("div", { class: "sv-tablewrap ag-tablewrap" }, el("table", { class: "sv-table" },
      el("thead", null, el("tr", null, ...["Collector", "Stage", "State", "Why"].map((h) => el("th", { text: h })))),
      el("tbody", null, ...ags.map((a) => el("tr", null, el("td", null, el("a", { href: "#agents/agent/" + enc(a.id), text: a.name })),
        el("td", { text: a.stage ? (a.stage === 1 ? "canary" : String(a.stage)) : "" }), el("td", null, K.chip(CS_KIND[a.state] || "off", cap(a.state))), el("td", { class: "ag-wrap", text: a.why || "" })))))) : el("p", { class: "kit-muted", text: "No collectors." }));
    if (ro.state === "running" || ro.state === "paused" || ro.state === "halted") det.open = true;
    const names = Array.from({ length: Math.max(1, stages) }, (_, i) => i === 0 ? "Canary" : stages > 2 ? `Batch ${i}` : "The rest");
    return el("article", { class: "ag-ro is-" + (CR_KIND[ro.state] || "off") },
      el("div", { class: "ag-ro-head" }, el("span", { class: "ag-ro-icon" }, ico("file")),
        el("div", { class: "ag-ro-title" }, el("strong", null, el("a", { href: "#agents/configs/" + enc(ro.config), text: ro.config }), " " + fromTo(ro)),
          el("span", { class: "kit-muted", text: ` on ${ro.group}, started ${ago(ro.started)} by ${ro.by || "?"}` })),
        el("span", { class: "kit-spacer" }), K.chip(CR_KIND[ro.state] || "off", CR_WORD[ro.state] || cap(ro.state))),
      ags.length ? stepper(names, ro.stage || 0, ro.state) : null,
      ags.length ? countsBar(by, CS_KIND, "Its collectors") : null,
      ags.length ? kv([["Healthy", `${count("healthy")} of ${todo}`], ["Stage", `${ro.stage || 0} of ${stages}`], ["Failures", `${ro.failures} of ${ro.options.max_failures} allowed`], ro.why ? ["Why", ro.why] : null])
        : el("p", { class: "kit-hint ag-para", text: cap(ro.why || "no collector took part") + "." }),
      acts.length ? el("div", { class: "kit-actions" }, ...acts) : null, ags.length ? det : null);
  }

  const ROLL_KIND = { running: "run", done: "ok", stopped: "warn", failed: "error" };
  const STEP_KIND = { healthy: "ok", skipped: "off", pending: "off", cancelled: "off", offered: "run", upgraded: "run", "rolling back": "error", "rolled back": "error", failed: "error" };
  function upgradeCard(ro, writable, reload) {
    const count = (s) => ro.agents.filter((a) => a.state === s).length;
    const todo = ro.agents.filter((a) => a.state !== "skipped").length;
    const by = {};
    for (const a of ro.agents) by[a.state] = (by[a.state] || 0) + 1;
    const acts = [];
    if (writable && ro.state === "running") {
      acts.push(btn("Stop", { kind: "danger", size: "sm", icon: "pause", onClick: async () => {
        if (!confirm(`Stop the upgrade of ${ro.group}? Collectors already upgraded stay; the ones offered the build and not upgraded yet are not offered it any more.`)) return;
        const r = await api(`/api/agent-rollouts/${enc(ro.id)}/stop`, { method: "POST" });
        if (!r.ok) alert(r.body.error); else reload();
      } }));
    }
    const det = el("details", { class: "ag-help" }, el("summary", null, ico("users"), el("span", { text: `The collectors (${ro.agents.length})` })), el("div", { class: "sv-tablewrap ag-tablewrap" }, el("table", { class: "sv-table" },
      el("thead", null, el("tr", null, ...["Collector", "State", "From", "Batch", "Why"].map((h) => el("th", { text: h })))),
      el("tbody", null, ...ro.agents.map((a) => el("tr", null, el("td", null, el("a", { href: "#agents/agent/" + enc(a.id), text: a.name })),
        el("td", null, K.chip(STEP_KIND[a.state] || "off", cap(a.state))), el("td", { text: a.from || "" }), el("td", { text: a.batch ? String(a.batch) : "" }), el("td", { class: "ag-wrap", text: a.why || "" })))))));
    if (ro.state === "running" || ro.state === "failed") det.open = true;
    const batches = Math.max(1, Math.ceil(todo / Math.max(1, ro.options.batch)));
    const names = Array.from({ length: Math.min(batches, 8) }, (_, i) => `Batch ${i + 1}`);
    return el("article", { class: "ag-ro is-" + (ROLL_KIND[ro.state] || "off") },
      el("div", { class: "ag-ro-head" }, el("span", { class: "ag-ro-icon" }, ico("upload")),
        el("div", { class: "ag-ro-title" }, el("strong", { text: `${ro.group} to ${ro.version}` }),
          el("span", { class: "kit-muted", text: `, ${ro.options.batch} at a time; started ${ago(ro.started)} by ${ro.by || "?"}${ro.ended ? ", ended " + ago(ro.ended) : ""}` })),
        el("span", { class: "kit-spacer" }), K.chip(ROLL_KIND[ro.state] || "off", cap(ro.state))),
      stepper(names, ro.batch || 0, ro.state === "failed" ? "halted" : ro.state),
      countsBar(by, STEP_KIND, "Its collectors"),
      kv([["Healthy", `${count("healthy")} of ${todo}`], ["Batch", `${ro.batch || 0}, ${ro.options.batch} at a time`], ro.why ? ["Why", ro.why] : null]),
      acts.length ? el("div", { class: "kit-actions" }, ...acts) : null, det);
  }

  // ---- groups ---------------------------------------------------------------------

  const TYPES = [["file", "Files"], ["journald", "systemd journal (Linux)"], ["wineventlog", "Windows event logs"]];
  const TIP = {
    match: "Every rule that is set must match: names AND systems AND tags. A group with no rule matches every collector.",
    order: "A collector's settings (budgets, upgrades, proxy) come from its first group: the one it was moved to, else the first in this order that matches it.",
    checkin: "How often the collectors ask for their configuration and report. Shorter shows changes sooner, at a little more traffic.",
    cpu: "The share of one CPU core a collector may use; it slows its reading to stay under.",
    mem: "The memory a collector may use before it slows down.",
    eps: "At most this many events a second from each collector.",
    bps: "At most this many bytes a second from each collector.",
    indexes: "The indexes the collectors may write to; an input naming another is refused. Empty allows any.",
    def: "The index for inputs that do not name one.",
    upgrade: "Automatic: each collector takes this engine's build on its own, soon after the engine is upgraded. Manual: only when you say, from the group or the collector.",
    cert: "A collector without its client certificate is refused. Unlike the settings above, this holds when any group of the collector sets it.",
    proxy: "How the collectors reach this engine. Whatever the proxy, they keep its certificate pinned: a proxy that inspects TLS is refused, not trusted.",
    batch: "How many collectors take the new build at once.",
    wait: "The pause after a batch has passed, before the next starts.",
    health: "How long an upgraded collector must keep checking in, with no new input failing and its configuration taken, to pass.",
  };

  async function groupsPage(box) {
    const [r, fr] = await Promise.all([loadOverview(), api("/api/agent-fleet?limit=1")]);
    if (!r.ok) return failed(box, r.body.error);
    const writable = can("agents.write");
    const msg = el("div", { class: "ag-msg" });
    const editor = el("div", { class: "ag-editor" });
    const say = (text, state) => { msg.replaceChildren(note(text, state === "error" ? "error" : "ok")); msg.scrollIntoView({ block: "nearest" }); };
    const reload = (n) => groupsPage(box).then(() => { if (n) { const m = box.querySelector(".ag-msg"); if (m) m.replaceChildren(note(n)); } });
    const groups = overview.groups || [];
    const perGroup = fr.ok ? ((fr.body.counts || {}).group || {}) : {};
    const none = perGroup.none || 0;
    const cards = groups.map((g, i) => {
      const m = g.match || {}, s = g.settings || {};
      const rules = [];
      for (const n of m.names || []) rules.push(el("span", { class: "ag-tag" }, ico("agent", "sm"), "name " + n));
      for (const o of m.os || []) rules.push(el("span", { class: "ag-tag" }, osIcon(o), OS_NAMES[o] || o));
      for (const t of m.tags || []) rules.push(el("span", { class: "ag-tag" }, ico("tag", "sm"), t));
      const set = [];
      if ((s.indexes || []).length) set.push("indexes " + s.indexes.join(", "));
      if (s.upgrade === "auto") set.push("upgrades on its own");
      if (s.cpu_percent) set.push(`${s.cpu_percent}% CPU`);
      if (s.checkin_s) set.push(`check-in ${s.checkin_s} s`);
      if (s.require_cert) set.push("requires a client certificate");
      if (s.proxy && s.proxy.mode && s.proxy.mode !== "inherit") set.push("proxy " + (s.proxy.mode === "manual" ? s.proxy.url : s.proxy.mode));
      const n = perGroup[g.name] || 0;
      const acts = [btn("Open", { size: "sm", icon: "edit", onClick: () => editGroup(editor, g, writable, say, reload) }),
        btn("Its collectors", { size: "sm", kind: "ghost", icon: "agent", href: "#agents?group=" + enc(g.name) })];
      if (writable) {
        acts.push(btn("Move up", { size: "sm", kind: "ghost", icon: "arrow-up", disabled: i === 0, title: TIP.order, onClick: async () => {
          const names = groups.map((x) => x.name);
          [names[i - 1], names[i]] = [names[i], names[i - 1]];
          const res = await api("/api/agent-groups/order", { method: "POST", body: { names } });
          if (!res.ok) { say(res.body.error, "error"); return; }
          reload("Order saved; the first matching group's settings apply.");
        } }));
        if ((overview.builds || []).length) acts.push(btn("Upgrade collectors", { size: "sm", kind: "ghost", icon: "upload", onClick: () => upgradeGroup(editor, g, say) }));
      }
      const own = (g.inputs || []).length;
      return el("article", { class: "ag-group kit-rise" },
        el("div", { class: "ag-group-head" }, el("span", { class: "ag-group-order", title: "Its place in the order", text: String(i + 1) }),
          el("div", { class: "ag-group-name" }, el("h4", { text: g.name }), g.description ? el("p", { class: "kit-muted", text: g.description }) : null),
          el("span", { class: "kit-spacer" }), K.chip(n ? "info" : "off", plural(n, "collector"))),
        el("dl", { class: "ag-group-facts" },
          el("div", null, el("dt", { text: "Picks" }), el("dd", null, rules.length ? el("span", { class: "ag-tags" }, ...rules) : el("span", { class: "ag-tag is-all", text: "Every collector" }))),
          el("div", null, el("dt", { text: "Reads" }), el("dd", null, (g.configs || []).length || own ? el("span", { class: "ag-tags" },
            ...(g.configs || []).map((c) => el("a", { class: "ag-tag is-config", href: "#agents/configs/" + enc(c.name) }, ico("file", "sm"), c.version ? `${c.name} v${c.version}` : `${c.name} (rolling out)`)),
            own ? el("span", { class: "ag-tag" }, plural(own, "input") + " of its own") : null) : el("span", { class: "kit-muted", text: "Nothing yet" }))),
          el("div", null, el("dt", { text: "Settings" }), el("dd", { text: set.join("; ") || "The defaults" }))),
        el("div", { class: "ag-group-acts" }, ...acts));
    });
    const deployed = groups.filter((g) => (g.configs || []).length).length;
    box.replaceChildren(
      msg,
      none ? K.callout({ state: "warn", title: `${plural(none, "collector")} ${none === 1 ? "is" : "are"} in no group.`, text: "They enrolled, but no group's rules pick them, so they read nothing.", action: { label: "Show them", href: "#agents?group=none" } }) : "",
      sec({ id: "ag-groups", title: "Groups", icon: "users", status: { state: groups.length ? "ok" : "warn", text: groups.length ? `${plural(groups.length, "group")}, ${deployed} with a configuration` : "None yet" },
        intro: el("span", null, "A group is which collectors read what, and how: its rules pick the collectors, the configurations it runs say what they read, and its settings set their budgets. ", K.tip(TIP.order, "About the order")),
        actions: writable ? [btn("New group", { kind: "primary", size: "sm", icon: "plus", onClick: () => editGroup(editor, null, writable, say, reload) })] : null,
        children: [groups.length ? el("div", { class: "ag-groups" }, ...cards)
          : K.emptyState({ art: "target", title: "No groups yet", text: "Collectors enroll and read nothing until a group picks them. Make one: say which collectors, then deploy a configuration to it.",
            action: writable ? { label: "New group", onClick: () => editGroup(editor, null, writable, say, reload) } : null })] }),
      editor);
  }

  function editGroup(editor, g, writable, say, reload) {
    const isNew = !g;
    g = g ? JSON.parse(JSON.stringify(g)) : { name: "", description: "", match: {}, inputs: [], settings: {} };
    const m = g.match || {}, s = g.settings || {};
    const F = K.field;
    const name = K.input({ value: g.name, placeholder: "linux-servers", disabled: isNew ? null : "disabled", pattern: "[a-z0-9][a-z0-9_-]{0,62}" });
    const desc = K.input({ value: g.description || "", placeholder: "what these collectors are" });
    const names = K.input({ value: (m.names || []).join(", "), placeholder: "web-*, db-0?" });
    const tags = K.input({ value: (m.tags || []).join(", "), placeholder: "prod" });
    const osBoxes = Object.entries(OS_NAMES).map(([k, v]) => [k, K.checkRow({ label: v, checked: (m.os || []).includes(k), name: "os-" + k })]);
    const inputsBox = el("div", { class: "ag-inputs-list" });
    const inputRows = [];
    const addInput = (spec) => {
      spec = spec || { id: "", type: "file" };
      const row = inputRow(spec, () => { inputRows.splice(inputRows.indexOf(row), 1); row.node.remove(); });
      inputRows.push(row);
      inputsBox.append(row.node);
    };
    (g.inputs || []).forEach(addInput);
    const num = (v, o) => { const n = K.numberUnit(Object.assign({ value: v || null }, o)); n.control.placeholder = o.placeholder; return n; };
    const set = {
      checkin: num(s.checkin_s, { min: 10, max: 3600, unit: "seconds", placeholder: "60" }),
      cpu: num(s.cpu_percent, { min: 1, max: 400, step: 0.5, unit: "% of a core", placeholder: "5" }),
      mem: num(s.memory_mb, { min: 16, max: 4096, unit: "MiB", placeholder: "64" }),
      eps: num(s.events_per_s, { min: 1, unit: "events/s", placeholder: "2000" }),
      bps: num(s.bytes_per_s, { min: 1, unit: "bytes/s", placeholder: String(2 << 20) }),
      indexes: K.input({ value: (s.indexes || []).join(", "), placeholder: "any index" }),
      def: K.input({ value: s.default_index || "", placeholder: "the input's default" }),
      upgrade: K.segmented({ name: "ag-upgrade", label: "Upgrades", value: s.upgrade || "manual", options: [
        { value: "manual", label: "When an operator says", icon: "check", hint: "From the group or a collector's page." },
        { value: "auto", label: "On their own", icon: "refresh", hint: "To this engine's version, soon after it changes." }] }),
      cert: K.toggle({ label: "Require a client certificate", desc: "A collector without its certificate is refused.", checked: !!s.require_cert }),
      proxy: K.select({ options: PROXY_MODES.map(([v, t]) => [v, t]), value: (s.proxy && s.proxy.mode) || "inherit" }),
      proxyURL: K.input({ value: (s.proxy && s.proxy.url) || "", placeholder: "http://proxy.example:8080" }),
    };
    const certIn = set.cert.querySelector("input");
    const proxyBefore = JSON.stringify(s.proxy && s.proxy.mode !== "inherit" ? s.proxy : null);
    const proxyHelp = el("span");
    const proxyField = F({ label: "Proxy to the engine", tip: TIP.proxy, hint: proxyHelp, control: set.proxy });
    const proxyURLField = F({ label: "Proxy URL", control: set.proxyURL });
    const showProxy = () => {
      const pm = PROXY_MODES.find(([v]) => v === set.proxy.value);
      proxyHelp.textContent = pm ? pm[2] : "";
      proxyURLField.hidden = set.proxy.value !== "manual";
    };
    set.proxy.addEventListener("change", showProxy);
    showProxy();
    const configsList = (g.configs || []).length ? el("ul", { class: "ag-rows" }, ...g.configs.map((c) => el("li", { class: "ag-row" },
      ico("file"), el("a", { href: "#agents/configs/" + enc(c.name), text: c.name }), el("span", { class: "kit-muted", text: c.version ? ` version ${c.version}` : " (its first rollout runs)" }),
      el("span", { class: "kit-spacer" }),
      writable && !isNew ? btn("Take off", { size: "sm", kind: "ghost danger", icon: "x", onClick: async () => {
        if (!confirm(`Take ${c.name} off ${g.name}? Its collectors stop reading its inputs at their next check-in.`)) return;
        const r = await api(`/api/agent-groups/${enc(g.name)}/configs/${enc(c.name)}`, { method: "DELETE" });
        if (!r.ok) { say(r.body.error, "error"); return; }
        reload(`${c.name} is off ${g.name}.`);
      } }) : null)))
      : el("p", { class: "kit-hint", text: "None yet. A configuration's page deploys a version to a group, in stages." });
    const save = btn(isNew ? "Create group" : "Save group", { kind: "primary", type: "submit", icon: "check" });
    const form = el("form", { class: "kit-form", autocomplete: "off" },
      el("div", { class: "kit-grid two" }, F({ label: "Name", hint: isNew ? "Lower case, digits, - and _." : "A group's name does not change.", control: name }), F({ label: "Description", control: desc })),
      sub("filter", "Which collectors"),
      el("p", { class: "kit-hint ag-para" }, "Every rule that is set must match; none matches every collector. ", K.tip(TIP.match, "About the rules")),
      el("div", { class: "kit-grid" }, F({ label: "Collector names", hint: "Globs, separated by commas.", control: names }), F({ label: "Tags", hint: "The collector must have all of them.", control: tags })),
      el("div", { class: "kit-field" }, el("div", { class: "kit-field-label" }, el("span", { class: "kit-label", text: "Systems" })), el("div", { class: "ag-os-checks" }, ...osBoxes.map(([, c]) => c))),
      sub("file", "What they read"),
      el("div", { class: "kit-label", text: "Configurations it runs" }), configsList,
      el("div", { class: "kit-label ag-gap", text: "Inputs of its own" }),
      el("p", { class: "kit-hint ag-para", text: "Inputs kept in the group itself, as before configurations: they change at once, with no versions or stages. A configuration is the better home for new ones." }),
      inputsBox,
      el("div", { class: "kit-actions" }, btn("Add an input", { size: "sm", icon: "plus", onClick: () => addInput() })),
      sub("gauge", "Budgets"),
      el("p", { class: "kit-hint ag-para", text: "What the collectors hold to; empty takes the default. The first group of a collector (the one it was moved to, else the first that matches) sets them." }),
      el("div", { class: "kit-grid" }, F({ label: "Check-in", tip: TIP.checkin, control: set.checkin }), F({ label: "CPU", tip: TIP.cpu, control: set.cpu }), F({ label: "Memory", tip: TIP.mem, control: set.mem }),
        F({ label: "Events a second", tip: TIP.eps, control: set.eps }), F({ label: "Bytes a second", tip: TIP.bps, control: set.bps })),
      el("div", { class: "kit-grid" }, F({ label: "Indexes they may write", tip: TIP.indexes, hint: "Separated by commas.", control: set.indexes }), F({ label: "Default index", tip: TIP.def, control: set.def })),
      sub("shield", "Upgrades and certificates"),
      F({ label: "Upgrades", tip: TIP.upgrade, control: set.upgrade }),
      el("div", { class: "ag-toggle-row" }, set.cert, K.tip(TIP.cert, "About requiring a certificate")),
      sub("cloud", "Proxy"),
      el("div", { class: "kit-grid two" }, proxyField, proxyURLField),
      el("p", { class: "kit-hint ag-para", text: "Whatever the proxy, the collectors keep this engine's certificate pinned: a proxy that inspects TLS is refused, not trusted. A collector that cannot reach the engine through a new setting goes back to the last one that did and says so here." }),
      el("div", { class: "kit-actions" }, save,
        el("span", { class: "kit-spacer" }),
        isNew ? null : btn("Delete group", { kind: "ghost danger", icon: "trash", onClick: async () => {
          if (!confirm(`Delete the group ${g.name}? Its collectors stop reading its inputs and configurations at their next check-in; collectors moved to it go back to the rules.`)) return;
          const r = await api("/api/agent-groups/" + enc(g.name), { method: "DELETE" });
          if (!r.ok) { say(r.body.error, "error"); return; }
          reload(`Deleted ${g.name}.`);
        } }),
        btn("Close", { kind: "ghost", onClick: () => editor.replaceChildren() })));
    if (!writable) form.querySelectorAll("input, select, textarea, button").forEach((x) => { if (x.textContent !== "Close") x.disabled = true; });
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const proxy = set.proxy.value === "inherit" ? null : set.proxy.value === "manual" ? { mode: "manual", url: set.proxyURL.value.trim() } : { mode: set.proxy.value };
      const body = {
        description: desc.value.trim(),
        match: { names: lines(names.value), tags: lines(tags.value), os: osBoxes.filter(([, c]) => c.control.checked).map(([k]) => k) },
        inputs: inputRows.map((r) => r.value()),
        settings: { checkin_s: numOr0(set.checkin.control.value), cpu_percent: numOr0(set.cpu.control.value), memory_mb: numOr0(set.mem.control.value), events_per_s: numOr0(set.eps.control.value),
          bytes_per_s: numOr0(set.bps.control.value), indexes: lines(set.indexes.value), default_index: set.def.value.trim(), upgrade: set.upgrade.value, require_cert: certIn.checked, proxy },
      };
      if (JSON.stringify(proxy) !== proxyBefore && !isNew && !confirm(`Change how ${name.value.trim()}'s collectors reach the engine? Each one that cannot connect through the new setting goes back to the last setting that worked, on its own, within about five minutes.`)) return;
      const r = await api("/api/agent-groups/" + enc(name.value.trim()), { method: "PUT", body });
      if (!r.ok) { say(r.body.error, "error"); return; }
      const reach = r.body.proxy_agents != null ? ` The proxy setting reaches ${plural(r.body.proxy_agents, "collector")} (those that take their settings from this group); each falls back on its own if it cannot connect through it.` : "";
      reload(`Saved ${name.value.trim()}; its collectors take it at their next check-in.${reach}`);
    });
    const panel = sec({ id: "ag-group-edit", title: isNew ? "New group" : `Group ${g.name}`, icon: isNew ? "plus" : "edit",
      intro: isNew ? "Say which collectors it picks; then deploy a configuration to it from the configuration's page." : "Its rules, what it reads and its settings. Its collectors take a change at their next check-in.",
      children: [form] });
    panel.classList.add("ag-editing");
    editor.replaceChildren(panel);
    panel.scrollIntoView({ block: "start", behavior: "smooth" });
  }

  // inputRow is one of a group's own inputs: the fields of its type.
  function inputRow(spec, remove) {
    const node = el("div", { class: "ag-input" });
    const F = K.field;
    const type = K.select({ options: TYPES, value: spec.type || "file" });
    const f = {
      id: K.input({ value: spec.id || "", placeholder: "syslog", pattern: "[a-z0-9][a-z0-9_.-]{0,62}" }),
      sourcetype: K.input({ value: spec.sourcetype || "", placeholder: "the type's default" }),
      index: K.input({ value: spec.index || "", placeholder: "the group's default" }),
      paths: el("textarea", { rows: "2", placeholder: "/var/log/*.log\nC:\\logs\\**\\*.log" }),
      exclude: K.input({ value: (spec.exclude || []).join(", "), placeholder: "*.gz, *.1" }),
      multiline: K.input({ value: spec.multiline || "", placeholder: "^\\d{4}-\\d{2}-\\d{2}" }),
      start: K.select({ options: [["end", "New lines only"], ["beginning", "From the beginning"]], value: spec.start_at || "end" }),
      units: K.input({ value: (spec.units || []).join(", "), placeholder: "sshd.service, nginx.service" }),
      priority: K.input({ value: spec.priority || "", placeholder: "warning" }),
      channels: K.input({ value: (spec.channels || []).join(", "), placeholder: "Security, System, Application" }),
      query: K.input({ value: spec.query || "", placeholder: "*[System[(Level<=3)]]" }),
      render: K.checkRow({ label: "Render each event's message text", desc: "More CPU on a busy log.", checked: !!spec.render_message }),
    };
    f.paths.value = (spec.paths || []).join("\n");
    const typed = el("div");
    const draw = () => {
      const t = type.value;
      if (t === "file") typed.replaceChildren(F({ label: "Paths", hint: "Globs, one a line; ** for any depth.", control: f.paths, wide: true }),
        el("div", { class: "kit-grid" }, F({ label: "Leave out", hint: "Patterns, separated by commas.", control: f.exclude }), F({ label: "Multiline start", hint: "A line that starts an event.", control: f.multiline }), F({ label: "Start", control: f.start })));
      else if (t === "journald") typed.replaceChildren(el("div", { class: "kit-grid" }, F({ label: "Units", hint: "All when empty.", control: f.units }), F({ label: "Priority up to", hint: "All when empty.", control: f.priority }), F({ label: "Start", control: f.start })));
      else typed.replaceChildren(el("div", { class: "kit-grid" }, F({ label: "Channels", control: f.channels }), F({ label: "XPath filter", hint: "All when empty.", control: f.query }), F({ label: "Start", control: f.start })), f.render);
    };
    type.addEventListener("change", draw);
    draw();
    node.append(el("div", { class: "kit-grid" }, F({ label: "Id", control: f.id }), F({ label: "Type", control: type }), F({ label: "Sourcetype", control: f.sourcetype }), F({ label: "Index", control: f.index })),
      typed, el("div", { class: "kit-actions" }, btn("Remove this input", { size: "sm", kind: "ghost danger", icon: "trash", onClick: remove })));
    const value = () => {
      const t = type.value, out = Object.assign({}, spec, { id: f.id.value.trim(), type: t });
      for (const k of ["sourcetype", "index", "start_at", "paths", "exclude", "multiline", "units", "priority", "channels", "query", "render_message"]) delete out[k];
      if (f.sourcetype.value.trim()) out.sourcetype = f.sourcetype.value.trim();
      if (f.index.value.trim()) out.index = f.index.value.trim();
      if (f.start.value === "beginning") out.start_at = "beginning";
      if (t === "file") {
        out.paths = f.paths.value.split(/\r?\n/).map((x) => x.trim()).filter(Boolean);
        const ex = lines(f.exclude.value); if (ex.length) out.exclude = ex;
        if (f.multiline.value.trim()) out.multiline = f.multiline.value.trim();
      } else if (t === "journald") {
        const u = lines(f.units.value); if (u.length) out.units = u;
        if (f.priority.value.trim()) out.priority = f.priority.value.trim();
      } else {
        out.channels = lines(f.channels.value);
        if (f.query.value.trim()) out.query = f.query.value.trim();
        if (f.render.control.checked) out.render_message = true;
      }
      return out;
    };
    return { node, value };
  }

  // upgradeGroup starts a group-wide upgrade to this engine's build: a
  // batch at a time in name order, each agent held to a health check, the
  // rollout stopped and the failing agent rolled back when one fails.
  function upgradeGroup(editor, g, say) {
    const version = (overview.builds[0] || {}).version;
    const batch = K.numberUnit({ value: 1, min: 1, max: 100, unit: "collectors" });
    const wait = K.numberUnit({ value: 60, min: 0, max: 86400, unit: "seconds" });
    const healthS = K.numberUnit({ value: 120, min: 30, max: 3600, unit: "seconds" });
    const events = K.checkRow({ label: "The health check needs events sent", desc: "Leave off for collectors whose inputs can be quiet." });
    const go = btn(`Upgrade to ${version}`, { kind: "primary", type: "submit", icon: "upload" });
    const form = el("form", { class: "kit-form", autocomplete: "off" },
      K.callout({ state: "info", text: `They take ${version} in name order, a batch at a time; the next batch waits until every collector of the last passed its health check and the wait is over. Collectors already on ${version}, pinned, silent, or on a platform this engine has no build for are skipped.` }),
      el("p", { class: "kit-hint ag-para", text: "The health check: after a collector reports the new version it must keep checking in for the health window with no input failing that was not failing before and its configuration taken (and, when asked, events sent). One that fails is asked to go back to its previous build, and the upgrade stops there." }),
      el("div", { class: "kit-grid" }, K.field({ label: "Collectors at a time", tip: TIP.batch, control: batch }), K.field({ label: "Wait between batches", tip: TIP.wait, control: wait }), K.field({ label: "Health window", tip: TIP.health, control: healthS })),
      events,
      el("div", { class: "kit-actions" }, go, btn("Close", { kind: "ghost", onClick: () => editor.replaceChildren() })));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      go.disabled = true;
      const r = await api(`/api/agent-groups/${enc(g.name)}/upgrade`, { method: "POST", body: { batch: numOr0(batch.control.value), wait_s: numOr0(wait.control.value), health_s: numOr0(healthS.control.value), require_events: events.control.checked } });
      go.disabled = false;
      if (!r.ok) { say(r.body.error, "error"); return; }
      location.hash = "#agents/rollouts";
    });
    const panel = sec({ id: "ag-group-upgrade", title: `Upgrade the collectors of ${g.name}`, icon: "upload", intro: `To this engine's collector build, ${version}, a batch at a time.`, children: [form] });
    panel.classList.add("ag-editing");
    editor.replaceChildren(panel);
    panel.scrollIntoView({ block: "start", behavior: "smooth" });
  }

  // ---- settings: setup and encryption ----------------------------------------------

  async function settingsPage(box, done) {
    const r = await loadOverview();
    if (!r.ok) return failed(box, r.body.error);
    const writable = can("agents.write");
    const msg = el("div");
    const say = (text, state) => msg.replaceChildren(note(text, state === "error" ? "error" : state === "busy" ? "info" : "ok"));
    const reload = (n) => settingsPage(box, n);
    const c = overview.certificates || {};
    const certsOn = (c.mode || "on") !== "off";
    box.replaceChildren(
      typeof done === "string" ? note(done) : "", msg,
      K.statusRow([
        card({ state: overview.ready ? "ok" : "warn", stateText: overview.ready ? "Ready" : "Not set up", icon: "database", title: "Collectors' input", value: overview.ready ? "Taking events" : "Not ready",
          detail: overview.ready ? "Their events go to the loopback HEC input logline-agents." : overview.setup || "The collectors' input is missing.", action: overview.ready || !writable ? null : { label: "Set it up", onClick: () => jump("ag-setup") } }),
        card({ state: certsOn ? "ok" : "warn", stateText: certsOn ? "On" : "Off", icon: "key", title: "Client certificates", value: certsOn ? "Issued and checked" : "Off",
          detail: certsOn ? "Each collector also proves who it is with a certificate." : "Collectors are known by their secret alone." }),
        card({ state: certsOn && c.ca_expires ? "ok" : "off", stateText: certsOn && c.ca_expires ? "Valid" : "Not used", icon: "seal", title: "Collector CA",
          value: certsOn && c.ca_expires ? `Until ${new Date(c.ca_expires).toLocaleDateString()}` : "-", detail: certsOn && c.ca_expires ? "This engine's own, shared by every engine of a cluster." : "" }),
      ]),
      sec({ id: "ag-setup", title: "Set up", icon: "database", status: overview.ready ? { state: "ok", text: "Ready" } : { state: "warn", text: "Not set up" },
        intro: "Where the collectors' events go once they reach this engine.", children: [setupView(writable, say, reload)] }),
      sec({ id: "ag-encryption", title: "Encryption", icon: "lock", status: { state: certsOn ? "ok" : "warn", text: certsOn ? "Certificates on" : "Certificates off" },
        intro: "Collectors send to this engine over HTTPS (TLS 1.2 or later) and check its certificate against the CA they were installed with.", children: [encryptionView(writable, say, reload)] }));
  }

  function setupView(writable, say, reload) {
    if (overview.ready) return K.callout({ state: "ok", title: "Collectors are set up:", text: "the engine forwards their events to its loopback HEC input, logline-agents, and Vector answers on it." });
    const parts = [K.callout({ state: "warn", title: "Collectors are not ready:", text: overview.setup || "the collectors' input is missing." })];
    if (writable) {
      const go = btn("Set up", { kind: "primary", icon: "play" });
      go.addEventListener("click", async () => {
        go.disabled = true;
        say("Setting up: making the collectors' input and applying Vector...", "busy");
        const r = await api("/api/agents/setup", { method: "POST" });
        if (!r.ok) { go.disabled = false; say(r.body.error, "error"); return; }
        const v = r.body.reload === "reloaded" ? "Vector reloaded with it"
          : r.body.reload === "refused" || r.body.reload === "down" ? "but Vector refused the configuration; the Inputs page says why"
          : r.body.health === "ok" ? "Vector is healthy" : "Vector could not be asked whether it reloaded";
        reload(`Collectors are set up${r.body.created ? "" : " (the input was there)"}; ${v}.`);
      });
      parts.push(el("p", { class: "kit-hint ag-para", text: "Setting up adds a loopback HEC input, logline-agents, that the engine forwards the collectors' events to, and applies Vector. It needs inputs.write too." }), el("div", { class: "kit-actions" }, go));
    }
    return el("div", null, ...parts);
  }

  function encryptionView(writable, say, reload) {
    const c = overview.certificates || {};
    const on = (c.mode || "on") !== "off";
    const text = on
      ? "Each collector also proves who it is with a client certificate from this engine's collector CA: issued at enrollment, valid 90 days and renewed at a check-in 30 days before it expires, or at once with Rotate certificate. A group can require one; a collector without it is then refused."
      : "Client certificates are off, for an engine behind a proxy that ends TLS: collectors carry their secret alone, no certificate is issued or checked, and a group's requirement is not enforced.";
    const parts = [el("p", { class: "ag-para", text }),
      on && c.ca_expires ? el("p", { class: "kit-hint ag-para", text: `The collector CA is this engine's own (kept in the state store, so every engine of a cluster uses it) and expires ${new Date(c.ca_expires).toLocaleDateString()}.` }) : null];
    if (!writable) return el("div", null, ...parts);
    const mode = K.segmented({ name: "ag-certs", label: "Client certificates", value: on ? "on" : "off", options: [
      { value: "on", label: "On", icon: "key", hint: "Issue and check client certificates." },
      { value: "off", label: "Off", icon: "off", hint: "TLS ends at a proxy in front of the engine." }] });
    const form = el("form", { class: "kit-form", autocomplete: "off" }, K.field({ label: "Client certificates", tip: "Off only when a proxy in front of the engine ends TLS, so the engine never sees the collectors' certificates.", control: mode }),
      el("div", { class: "kit-actions" }, btn("Save", { kind: "primary", type: "submit", icon: "check" })));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (mode.value === "off" && !confirm("Turn client certificates off? Collectors are then known by their secret alone, and groups that require a certificate stop enforcing it.")) return;
      const r = await api("/api/agent-settings", { method: "PUT", body: { client_certs: mode.value } });
      if (!r.ok) { say(r.body.error, "error"); return; }
      reload(mode.value === "on" ? "Client certificates are on; collectors without one get it at their next check-in." : "Client certificates are off.");
    });
    parts.push(form);
    return el("div", null, ...parts);
  }

  // What agentconfig.js and agentenroll.js build on.
  const helpers = { statusChip, kv, plural, lines, numOr0, enc, cap, loadOverview, overview: () => overview, later, CR_KIND, CS_KIND, configRolloutCard, OS_NAMES, STATUS,
    ico, btn, sec, card, osIcon, commandBox, note, sub, donut, bar, older, jump };

  window.LoglineAgents = { route, teardown };
})();
