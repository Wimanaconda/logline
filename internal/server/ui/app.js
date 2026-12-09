/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Logline UI. Plain JS, no build step. Everything shown comes from /api. */
(function () {
  "use strict";

  // The DOM's own insert methods write a null or undefined child as the
  // text "null" (#355); every page here builds children that may be left
  // out, as el() allows. These leave them out too, for every script.
  for (const proto of [Element.prototype, DocumentFragment.prototype, Document.prototype, CharacterData.prototype]) {
    for (const name of ["append", "prepend", "replaceChildren", "before", "after", "replaceWith"]) {
      const orig = Object.prototype.hasOwnProperty.call(proto, name) ? proto[name] : null;
      if (typeof orig !== "function") continue;
      Object.defineProperty(proto, name, {
        configurable: true, writable: true,
        value: function (...kids) { return orig.apply(this, kids.filter((k) => k != null)); },
      });
    }
  }

  const $ = (id) => document.getElementById(id);
  const el = (tag, attrs, ...children) => {
    const n = document.createElement(tag);
    if (attrs) for (const [k, v] of Object.entries(attrs)) {
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k === "style") n.style.cssText = v; // CSSOM, allowed by the CSP where a style attribute is not
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else if (v != null) n.setAttribute(k, v); // a null attribute is left out, not written as "null"
    }
    for (const c of children) if (c != null) n.append(c);
    return n;
  };
  const svgEl = (tag, attrs) => {
    const n = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    return n;
  };
  // Theme: dark unless this browser chose light. Applied before anything
  // renders; the stylesheet's defaults are dark so there is no flash.
  // Listeners (the dashboards' charts) redraw on a switch.
  const theme = {
    listeners: [],
    get: () => { try { return localStorage.getItem("theme") === "light" ? "light" : "dark"; } catch (e) { return "dark"; } },
    apply(t) {
      if (t === "light") document.documentElement.dataset.theme = "light";
      else delete document.documentElement.dataset.theme;
      $("theme").textContent = t === "light" ? "Dark" : "Light";
      for (const f of theme.listeners) f(t);
    },
    toggle() {
      const t = theme.get() === "light" ? "dark" : "light";
      try { localStorage.setItem("theme", t); } catch (e) { /* private mode: lasts for this page */ }
      theme.apply(t);
    },
  };
  theme.apply(theme.get());
  $("theme").addEventListener("click", theme.toggle);

  const fmtNum = (n) => Number(n).toLocaleString();
  const pad = (n) => String(n).padStart(2, "0");
  const fmtTime = (iso) => {
    const d = new Date(iso);
    if (isNaN(d)) return iso;
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${String(d.getMilliseconds()).padStart(3, "0")}`;
  };
  // Compact counts for the rail: 1.2k, 34k, 5.6M.
  const fmtCount = (n) => n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 0 : 1) + "M" : n >= 1e4 ? Math.round(n / 1e3) + "k" : n >= 1e3 ? (n / 1e3).toFixed(1) + "k" : String(n);
  const ago = (iso) => {
    const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
    if (s < 5) return "just now";
    if (s < 60) return `${Math.round(s)} s ago`;
    if (s < 3600) return `${Math.round(s / 60)} min ago`;
    if (s < 86400) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} d ago`;
  };
  const fmtDate = (iso) => (!iso || iso.startsWith("0001-")) ? "" : fmtTime(iso).slice(0, 16);
  const isTimeString = (v) => typeof v === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d/.test(v);
  const fmtCell = (v) => {
    if (v == null) return "";
    if (typeof v === "number") return Number.isInteger(v) ? fmtNum(v) : v.toLocaleString(undefined, { maximumFractionDigits: 4 });
    if (isTimeString(v)) return fmtTime(v);
    if (typeof v === "object") return JSON.stringify(v);
    return String(v);
  };
  const quoteValue = (v) => {
    const s = String(v);
    return /^[A-Za-z0-9_.:\/-]+$/.test(s) ? s : '"' + s.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
  };

  // ---- API client ----------------------------------------------------------
  // Every request carries the client header the server requires on
  // state-changing calls from a cookie session. A 401 shows the login
  // screen; a pending password change sends the user to the account page.
  let me = null;
  // can says whether the signed-in account holds a capability. The UI
  // only reflects what the server enforces: a hidden button is a
  // courtesy, the API answers 403 either way.
  const can = (cap) => !!(me && me.access && (me.access.capabilities || []).includes(cap));
  async function api(path, opts = {}) {
    const init = { method: opts.method || (opts.body ? "POST" : "GET"), headers: { "X-Logline-Client": "web" } };
    if (opts.body !== undefined) { init.headers["Content-Type"] = "application/json"; init.body = JSON.stringify(opts.body); }
    const r = await fetch(path, init);
    let body = {};
    try { body = await r.json(); } catch (e) { body = { error: r.statusText }; }
    if (r.status === 401 && !opts.noAuthRedirect) { showLogin(); }
    if (r.status === 403 && body.kind === "must_change_password") { location.hash = "#settings/account"; }
    if (r.status === 500 && body.kind === "panic") { showPanic(init.method, path, body); }
    return { ok: r.ok, status: r.status, body };
  }

  // ---- the panic banner -------------------------------------------------------
  // A handler that panicked answered 500 with kind=panic and the
  // request id; the engine's log has the stack under that id. The
  // banner says so and copies a bug report: what to search for in
  // index=_internal, the versions, the browser, the time. Never the
  // query's result or anything from the page.
  let panicReport = "";
  function showPanic(method, path, body) {
    const b = $("panic-banner");
    if (!b) return;
    const when = new Date().toISOString();
    b.querySelector(".panic-text").textContent =
      `The engine hit a bug answering ${method} ${path} (request ${body.request_id || "?"}). It kept running; the stack is in its log. Copy the bug report and attach it to an issue, or send it to the maintainers with a diagnostic bundle.`;
    // Administrators send the report as a case (docs/SELF-LOGGING.md,
    // "Sending a bundle"); the form appears under the banner on a click.
    const sendBtn = $("panic-send"), sendBox = $("panic-send-box");
    if (sendBtn && sendBox) {
      sendBtn.hidden = !can("services.control");
      sendBox.hidden = true;
      sendBox.replaceChildren();
      sendBtn.onclick = () => {
        if (sendBox.hidden) sendBox.replaceChildren(bugReportForm(`Panic answering ${method} ${path}`, () => panicReport));
        sendBox.hidden = !sendBox.hidden;
      };
    }
    api("/api/health", { noAuthRedirect: true }).then(({ body: h }) => {
      panicReport = [
        "Logline bug report",
        `time: ${when}`,
        `request: ${method} ${path}`,
        `request_id: ${body.request_id || "?"}`,
        `engine: ${h && h.version || "?"}; clickhouse: ${h && h.clickhouse && h.clickhouse.version || "?"}`,
        `browser: ${navigator.userAgent}`,
        `page: ${location.pathname}`, // not the hash: it carries the search
        "",
        "The stack is in the engine's log:",
        `  index=_internal sourcetype="logline:engine" request_id=${body.request_id || "?"}`,
        "  journalctl -u logline --since -1h | grep " + (body.request_id || "panic"),
        "",
        "Run `logline support-bundle` on the host and attach the file; it holds no secrets.",
      ].join("\n");
    });
    b.hidden = false;
  }
  $("panic-copy") && ($("panic-copy").onclick = async () => {
    const btn = $("panic-copy");
    try {
      await navigator.clipboard.writeText(panicReport);
      btn.textContent = "Copied";
    } catch (e) {
      // No clipboard (an unfocused page, a browser that asks): show the
      // report in the banner, selected, so one keystroke copies it.
      const pre = $("panic-report");
      pre.textContent = panicReport; pre.hidden = false;
      const range = document.createRange(); range.selectNodeContents(pre);
      const sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
      btn.textContent = "Select and copy";
    }
    setTimeout(() => { btn.textContent = "Copy bug report"; }, 2500);
  });
  $("panic-dismiss") && ($("panic-dismiss").onclick = () => { $("panic-banner").hidden = true; $("panic-report").hidden = true; if ($("panic-send-box")) $("panic-send-box").hidden = true; });

  // ---- login ---------------------------------------------------------------
  // The sign-in screen: the local form, and the single sign-on providers
  // the server has turned on. An OIDC provider is a button that leaves
  // for the issuer and comes back signed in; an LDAP provider is picked
  // on the form, and the password goes to the directory.
  let providersLoaded = false;
  async function loadLoginProviders() {
    if (providersLoaded) return;
    const { ok, body } = await api("/api/auth/providers", { noAuthRedirect: true });
    if (!ok) return;
    providersLoaded = true;
    const list = body.providers || [], buttons = list.filter((p) => p.type === "oidc" || p.type === "saml"), ldap = list.filter((p) => p.type === "ldap");
    $("login-sso").replaceChildren(...buttons.map((p) => el("a", { class: "sso-button", href: "/api/auth/" + p.type + "/" + encodeURIComponent(p.id) + "/start", text: "Continue with " + p.name })));
    $("login-sso").hidden = !buttons.length;
    const sel = $("login-provider");
    sel.replaceChildren(el("option", { value: "", text: "Local account" }), ...ldap.map((p) => el("option", { value: p.id, text: p.name })));
    $("login-provider-row").hidden = !ldap.length;
  }
  function showLogin(error) {
    me = null;
    $("login").hidden = false;
    $("nav-account").hidden = true; $("logout").hidden = true; $("settings-menu").hidden = true; $("report-problem").hidden = true; closeMenu();
    for (const id of ["page-search", "page-dashboards", "page-inputs", "page-health", "page-cluster", "page-settings"]) $(id).hidden = true;
    if (window.LoglineDashboards) window.LoglineDashboards.teardown();
    if (error) { $("login-error").textContent = error; $("login-error").hidden = false; }
    loadLoginProviders();
    $("login-user").focus();
  }
  $("login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const btn = $("login-button"); btn.disabled = true;
    $("login-error").hidden = true;
    const { ok, body } = await api("/api/auth/login", { body: { username: $("login-user").value.trim(), password: $("login-pass").value, provider: $("login-provider").value }, noAuthRedirect: true });
    btn.disabled = false;
    if (!ok) { $("login-error").textContent = body.error || "sign-in failed"; $("login-error").hidden = false; return; }
    $("login-pass").value = "";
    $("login").hidden = true;
    me = body.user;
    me.access = body.access;
    if (body.must_change_password) location.hash = "#settings/account";
    afterAuth();
    route();
  });
  $("report-problem").addEventListener("click", () => reportProblem());
  $("logout").addEventListener("click", async () => {
    const { body } = await api("/api/auth/logout", { method: "POST", body: {} , noAuthRedirect: true });
    lastResult = null;
    // A SAML sign-in with single logout goes on to sign out at the provider.
    if (body && body.redirect) { location.href = body.redirect; return; }
    showLogin();
  });
  function afterAuth() {
    $("nav-account").textContent = me.display_name || me.name;
    $("nav-account").hidden = false;
    $("logout").hidden = false;
    // Reporting a problem sends the host's logs, so it is for the
    // accounts that may send support cases; the others do not see it.
    $("report-problem").hidden = !can("services.control");
    buildSettingsMenu();
    $("nav-health").hidden = !can("health.read");
    $("nav-saved").hidden = !can("search");
    $("nav-jobs").hidden = !can("search");
    $("nav-detections").hidden = !can("search");
    $("nav-intel").hidden = !can("search");
    if (window.LoglineInbox) window.LoglineInbox.bell();
    $("nav-inputs").hidden = !can("inputs.read");
    $("tokens-section").hidden = !can("tokens.write");
    checkHealth();
    // Every half minute, whichever way the session began (a reload, or
    // the sign-in form).
    if (!topHealthTimer) topHealthTimer = setInterval(checkHealth, 30000);
  }
  let topHealthTimer = 0;

  // ---- state in the URL hash ------------------------------------------------
  const state = { q: "", earliest: "-24h", latest: "now", job: "" };
  function readHash() {
    const h = location.hash.replace(/^#/, "");
    if (h === "health" || h === "cluster") return { page: h };
    if (h === "inputs" || h.startsWith("inputs/")) {
      const [, type, rest, sub] = h.split("/");
      return { page: "inputs", type: type || "", action: rest === "new" ? "new" : sub === "tokens" ? "tokens" : "", id: rest && rest !== "new" ? decodeURIComponent(rest) : "" };
    }
    // The admin pages moved under Settings; their old links still land.
    if (["account", "users", "roles"].includes(h)) return { page: "settings", sub: h };
    if (h === "settings" || h.startsWith("settings/")) return { page: "settings", sub: h.split("/")[1] || "" };
    if (h === "dashboards" || h.startsWith("dashboards/") || h.startsWith("dashboards?")) return { page: "dashboards" };
    if (h === "saved" || h.startsWith("saved/")) return { page: "saved" };
    if (h === "jobs" || h.startsWith("jobs/")) return { page: "jobs" };
    if (h === "detections" || h.startsWith("detections/")) return { page: "detections" };
    if (h === "intel" || h.startsWith("intel/")) return { page: "intel" };
    if (h === "unusual" || h.startsWith("unusual/")) return { page: "unusual" };
    if (h === "vulns" || h.startsWith("vulns/")) return { page: "vulns" };
    if (h === "fields" || h.startsWith("fields/") || h.startsWith("fields?")) return { page: "fields" };
    if (h === "summaries" || h.startsWith("summaries/") || h.startsWith("summaries?")) return { page: "summaries" };
    if (h === "inbox" || h.startsWith("inbox/") || h.startsWith("inbox?") || h === "cases" || h.startsWith("cases/")) return { page: "inbox" };
    if (h === "agents" || h.startsWith("agents/") || h.startsWith("agents?")) return { page: "agents" };
    const p = new URLSearchParams(h);
    if (p.has("q")) state.q = p.get("q");
    if (p.has("earliest")) state.earliest = p.get("earliest");
    if (p.has("latest")) state.latest = p.get("latest");
    state.job = p.get("job") || "";
    return { page: "search" };
  }
  function writeHash() {
    const p = new URLSearchParams();
    p.set("q", state.q);
    p.set("earliest", state.earliest);
    p.set("latest", state.latest);
    if (state.job) p.set("job", state.job);
    history.replaceState(null, "", "#" + p.toString());
  }

  // ---- search form ------------------------------------------------------------
  const queryBox = $("query"), preset = $("preset"), customRange = $("custom-range");
  const earliestBox = $("earliest"), latestBox = $("latest");

  function syncRangeToForm() {
    const match = [...preset.options].find((o) => o.value === state.earliest && state.latest === "now");
    if (state.earliest === "0" && state.latest === "now") preset.value = "all";
    else if (match) preset.value = match.value;
    else preset.value = "custom";
    customRange.hidden = preset.value !== "custom";
    earliestBox.value = state.earliest;
    latestBox.value = state.latest;
  }
  preset.addEventListener("change", () => {
    if (preset.value === "custom") { customRange.hidden = false; earliestBox.focus(); return; }
    customRange.hidden = true;
    state.earliest = preset.value === "all" ? "0" : preset.value;
    state.latest = "now";
    earliestBox.value = state.earliest; latestBox.value = state.latest;
  });
  // The query box grows with the query up to 220 px and shrinks back. A
  // height the user dragged it to by its grip is kept as the floor the
  // box never shrinks under, remembered in the browser; dragging it
  // back to one line forgets it.
  let queryFloor = Number(localStorage.getItem("logline.queryHeight")) || 0, querySet = 0;
  function autosize() {
    queryBox.style.height = "auto";
    querySet = Math.max(Math.min(queryBox.scrollHeight + 2, 220), queryFloor);
    queryBox.style.height = querySet + "px";
  }
  queryBox.addEventListener("input", autosize);
  queryBox.addEventListener("pointerup", () => {
    const h = queryBox.offsetHeight;
    if (Math.abs(h - querySet) <= 2) return; // not a drag
    queryFloor = h <= 48 ? 0 : h;
    if (queryFloor) localStorage.setItem("logline.queryHeight", String(queryFloor)); else localStorage.removeItem("logline.queryHeight");
    autosize();
  });
  autosize();
  // The editor over the box (editor.js): the colours, the live parse
  // and completion of the fields the rail knows (the result's, the
  // catalog's when opened) and, fetched by the editor once per scope
  // while its list is open, those of the index= and sourcetype= terms
  // being typed; attached before the Enter handler so an accepted
  // completion does not also run the search.
  const editor = window.LoglineEditor.attach(queryBox, { fields: () => [...new Set([...cur.fields.map((f) => f.name), ...(cur.catalog.data ? cur.catalog.data.fields.map((f) => f.name) : [])])] });
  queryBox.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); $("search-form").requestSubmit(); }
  });
  $("search-form").addEventListener("submit", (e) => {
    e.preventDefault();
    state.q = queryBox.value.trim();
    if (preset.value === "custom") {
      state.earliest = earliestBox.value.trim() || "-24h";
      state.latest = latestBox.value.trim() || "now";
    }
    if (!state.q) return;
    state.job = "";
    writeHash();
    runSearch();
  });

  // ---- the welcome (docs/SEARCH.md, "The first look") -------------------------
  // A page with no search yet opens on the bar, big and centred under a
  // greeting, with starter searches built from what this host holds (its
  // busiest indexes and sourcetypes, from the All data figures) and the
  // account's recent searches. The first search, a starter or Browse
  // all data leaves it for good on this page: the bar moves to the top
  // (a view transition where the browser has them and motion is not
  // turned down) and the panel and the results come in. A page opened
  // with a search or a job in its address goes straight to the results.
  const searchPage = $("page-search");
  const reducedMotion = () => !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  let hero = false, heroLeft = false;
  const QUERY_PLACEHOLDER = queryBox.placeholder, HERO_PLACEHOLDER = "Search your logs, e.g. index=* error";
  // fitQuery sizes the box again and has the editor's colour layer take
  // the box's new size and padding.
  function fitQuery() { autosize(); if (editor && editor.syncMetrics) editor.syncMetrics(); }
  function setHero(on) {
    if (on && heroLeft) on = false;
    if (hero !== on) {
      hero = on;
      searchPage.classList.toggle("is-hero", on);
      queryBox.placeholder = on ? HERO_PLACEHOLDER : QUERY_PLACEHOLDER;
      fitQuery();
    }
    if (on) renderHero();
  }
  // leaveHero goes to the results layout, on the panel's tab given.
  function leaveHero(tab) {
    heroLeft = true;
    if (!hero) return;
    hero = false;
    if (tab) showTab(tab);
    const apply = () => { searchPage.classList.remove("is-hero"); queryBox.placeholder = QUERY_PLACEHOLDER; fitQuery(); };
    if (typeof document.startViewTransition === "function" && !reducedMotion() && !searchPage.hidden) {
      try { document.startViewTransition(apply); return; } catch (e) { /* drawn without it below */ }
    }
    apply();
  }
  // A starter fills the box (and, for an earlier search, its range) and
  // runs it, as Enter would.
  function runStarter(q, range) {
    queryBox.value = q;
    fitQuery();
    if (range) { state.earliest = range.earliest; state.latest = range.latest; syncRangeToForm(); }
    $("search-form").requestSubmit();
  }
  const windowLabel = (hours) => (HOURS.find(([h]) => h === hours) || [0, `the last ${hours} hours`])[1];
  function renderHero() {
    if (!hero || !window.Logline || !window.Logline.icon) return;
    const K = window.Logline;
    const d = sources.data;
    // The facts line: how much there is to search.
    const stat = (icon, value, words) => el("span", { class: "hero-stat" }, K.icon(icon), el("b", { text: value }), el("span", { text: words }));
    const newest = d ? d.indexes.reduce((m, ix) => (ix.last && (!m || Date.parse(ix.last) > Date.parse(m)) ? ix.last : m), "") : "";
    $("hero-stats").replaceChildren(...(d && d.events ? [
      stat("database", fmtNum(d.indexes.length), d.indexes.length === 1 ? "index" : "indexes"),
      stat("pulse", fmtNum(d.events), `events in ${windowLabel(d.hours)}`),
      newest ? el("span", { class: "hero-stat" }, K.icon("clock"), el("span", { text: "newest" }), el("b", { text: ago(newest) })) : null,
    ] : []));
    const chip = (icon, q, hint, title, onclick) => el("li", null, el("button", { type: "button", class: "hero-chip", title, onclick },
      K.icon(icon), el("span", { class: "hero-chip-q", text: q }), hint ? el("span", { class: "hero-chip-hint", text: hint }) : null));
    const group = (icon, title, items) => el("section", { class: "hero-group", "aria-label": title },
      el("h2", { class: "hero-group-title" }, K.icon(icon), el("span", { text: title })), el("ul", { class: "hero-chips" }, ...items));
    const groups = [];
    $("search-hero").querySelector(".hero-lead").textContent = d && !d.events && !hist.list.length
      ? "Search every log this host keeps, as soon as some arrive."
      : "Search every log this host keeps. Type a search, or start from one of the suggestions below.";
    // The account's own last searches, each with its range.
    const recent = [];
    for (const e of hist.list) {
      if (recent.length >= 3) break;
      if (!recent.some((r) => r.query === e.query)) recent.push(e);
    }
    if (recent.length) {
      groups.push(group("history", "Pick up where you left off", recent.map((e) => chip("history", e.query, `${rangeLabel(e.earliest, e.latest)}, ${ago(e.ran_at)}`,
        `Run this again over ${rangeWords(e.earliest, e.latest)}`, () => runStarter(e.query, { earliest: e.earliest, latest: e.latest })))));
    }
    // From the data: the busiest indexes, then the busiest sourcetypes,
    // then a count of everything; the platform's own indexes only when
    // there is nothing else.
    if (d && d.events) {
      const label = windowLabel(d.hours);
      const own = d.indexes.filter((ix) => ix.count > 0 && !ix.name.startsWith("_"));
      const pool = (own.length ? own : d.indexes.filter((ix) => ix.count > 0)).slice().sort((a, b) => b.count - a.count);
      const items = pool.slice(0, 2).map((ix) => chip("database", `index=${quoteValue(ix.name)}`, `${fmtCount(ix.count)} events`,
        `Search the index ${ix.name}: ${fmtNum(ix.count)} events in ${label}`, () => runStarter(`index=${quoteValue(ix.name)}`)));
      const sts = pool.flatMap((ix) => ix.sourcetypes.filter((s) => s.count > 0).map((s) => ({ ix: ix.name, st: s.name, count: s.count }))).sort((a, b) => b.count - a.count);
      for (const s of sts.slice(0, 2)) {
        const q = `index=${quoteValue(s.ix)} sourcetype=${quoteValue(s.st)}`;
        items.push(chip("tag", q, `${fmtCount(s.count)} events`, `Search the ${s.st} events of ${s.ix}: ${fmtNum(s.count)} in ${label}`, () => runStarter(q)));
      }
      const all = own.length ? "index=* | stats count by index, sourcetype" : `index=${quoteValue(pool[0].name)} | stats count by sourcetype`;
      items.push(chip("table", all, "a count of each", "Count the events of each kind of data", () => runStarter(all)));
      groups.push(group("sparkle", "Start from your data", items));
    } else if (!d && !sources.error) {
      const wait = () => el("li", { "aria-hidden": "true" }, el("span", { class: "hero-chip is-loading" }));
      groups.push(group("sparkle", "Looking at your data", [wait(), wait(), wait()]));
    }
    // Nothing in the window: where data comes from.
    if (d && !d.events) {
      const acts = [];
      if (can("inputs.read")) acts.push(K.button("Add data", { kind: "primary", icon: "plus", href: "#inputs" }));
      if (can("agents.read")) acts.push(K.button("Set up a collector", { icon: "server", href: "#agents" }));
      groups.push(el("div", { class: "hero-group" }, K.emptyState({ art: "target", title: `No data in ${windowLabel(d.hours)}`,
        text: `Nothing arrived in ${windowLabel(d.hours)}. Data comes in through inputs on this host (syslog from network devices, files, the HTTP event collector) or from collectors: the small program you install on another machine to collect its logs and send them here.${acts.length ? "" : " Ask an administrator to add one."}`,
        action: acts.length ? el("div", { class: "hero-empty-actions" }, ...acts) : null })));
    }
    // The way into the panel, and the guide.
    const links = [K.button("Browse all data", { kind: "ghost", size: "sm", icon: "database", onClick: () => leaveHero("sources") })];
    if (hist.list.length) links.push(K.button("All your searches", { kind: "ghost", size: "sm", icon: "history", onClick: () => leaveHero("history") }));
    links.push(K.button("How to search", { kind: "ghost", size: "sm", icon: "book", href: docURL("SEARCH"), external: true }));
    groups.push(el("div", { class: "hero-more hero-group" }, ...links));
    $("search-starters").replaceChildren(...groups);
  }

  // ---- running a search --------------------------------------------------
  let shownRows = 0, lastResult = null, lastRunKey = "";
  let chart = null; // the ECharts instance over the result, when a chart is shown
  // The events view shows pageSize events at a time, with Show more: 50,
  // 100, 250, 500 or any number from 1 to PAGE_MAX, kept per browser.
  const PAGE_SIZES = [50, 100, 250, 500], PAGE_MAX = 500, PAGE_DEFAULT = 100;
  const pageSizeOf = (v) => { const n = Number(v); return Number.isInteger(n) && n >= 1 && n <= PAGE_MAX ? n : 0; };
  let pageSize = PAGE_DEFAULT;
  try { pageSize = pageSizeOf(localStorage.getItem("logline.eventsPage")) || PAGE_DEFAULT; } catch (e) { /* no storage: the default */ }
  function setPageSize(n) {
    pageSize = n;
    try { localStorage.setItem("logline.eventsPage", String(n)); } catch (e) { /* private mode: this visit only */ }
  }

  // A search runs as a job (docs/JOBS.md): submitted, followed while it
  // queues and runs (with a Cancel), then its rows read in pages, the
  // first page rendered at once and the rest loaded behind it.
  const FINISHED = new Set(["done", "failed", "cancelled"]);
  // The first page holds at least one page of events at the largest
  // page size, so the events view never waits on the rows behind it.
  const FIRST_PAGE = Math.max(1000, PAGE_MAX), PAGE_ROWS = 2000;
  let currentJob = "", shownJob = "";
  // noSummary reads the events even where a summary matches the search:
  // the badge's bypass (docs/SUMMARIES.md), kept until it is turned back.
  let noSummary = false;
  const cancelled = new Set(); // jobs this page cancelled: DELETE forgets a job, so the next poll would not find it

  async function runSearch() {
    leaveHero("fields");
    lastRunKey = runKey();
    $("error").hidden = true;
    $("shared-banner").hidden = true;
    closePopover();
    renderSidebar(undefined);
    searching(true);
    await abandonJob();
    let job;
    try {
      const { ok, body } = await api("/api/v1/jobs", { body: { query: state.q, earliest: state.earliest, latest: state.latest, limit: 1000, timeline: true, fields: true, history: true, wait_s: 2, ttl_s: 600, no_summary: noSummary } });
      if (!ok) { showError(body); searching(false); return; }
      job = body.job;
    } catch (err) {
      showError({ error: String(err) });
      searching(false);
      return;
    }
    currentJob = job.id;
    await followJob(job);
  }
  function searching(on) {
    const run = $("run");
    run.disabled = on;
    run.querySelector(".run-text").textContent = on ? "Searching" : "Search";
  }

  // openJob shows a job's results without running its search again: a
  // link from the Jobs page, or a pasted link with job= in it.
  async function openJob(id) {
    leaveHero("fields");
    searching(true);
    const res = await api(`/api/v1/jobs/${encodeURIComponent(id)}`);
    if (!res.ok) { state.job = ""; writeHash(); showError(res.body); searching(false); return; }
    const job = res.body.job;
    state.q = job.query; state.earliest = job.earliest; state.latest = job.latest;
    queryBox.value = state.q; autosize(); syncRangeToForm();
    lastRunKey = runKey();
    renderSidebar(undefined);
    await abandonJob();
    currentJob = job.id;
    $("error").hidden = true;
    await followJob(job);
  }

  // abandonJob cancels the job the page was following, if it still runs:
  // a new search replaces it, so its query should not go on.
  async function abandonJob() {
    const id = currentJob;
    currentJob = "";
    if (id && id !== shownJob) await api(`/api/v1/jobs/${encodeURIComponent(id)}`, { method: "DELETE" }).catch(() => {});
  }

  async function followJob(job) {
    searching(true);
    try {
      while (!FINISHED.has(job.state)) {
        showProgress(job);
        const r = await api(`/api/v1/jobs/${encodeURIComponent(job.id)}?wait=2`);
        if (currentJob !== job.id) return; // another search took over
        if (cancelled.has(job.id)) { cancelled.delete(job.id); currentJob = ""; showError({ error: "search cancelled" }); return; }
        if (!r.ok) { showError(r.body); return; }
        job = r.body.job;
      }
      if (currentJob !== job.id) return;
      if (job.state === "failed") { showError(job.error ? { ...(job.error.detail || {}), error: job.error.error, kind: job.error.kind } : { error: "search failed" }); return; }
      if (job.state === "cancelled") { showError({ error: "search cancelled" }); return; }
      const first = await api(`/api/v1/jobs/${encodeURIComponent(job.id)}/results?offset=0&count=${FIRST_PAGE}`);
      if (currentJob !== job.id) return;
      if (!first.ok) { showError(first.body); return; }
      const res = first.body;
      res.job = job.id; res.jobView = job; res.count = res.total; res.loading = res.rows.length < res.total;
      shownJob = job.id; state.job = job.id; writeHash();
      render(res);
      showShared(job);
      loadHistory();
      loadRest(res);
    } catch (err) {
      showError({ error: String(err) });
    } finally {
      if (currentJob === job.id || !currentJob) searching(false);
    }
  }

  // loadRest fetches the pages after the first and appends their rows;
  // the views on screen learn of them through res.onRows.
  async function loadRest(res) {
    while (res.rows.length < res.total && res.job === currentJob) {
      const r = await api(`/api/v1/jobs/${encodeURIComponent(res.job)}/results?offset=${res.rows.length}&count=${PAGE_ROWS}&brief=1`);
      if (res.job !== currentJob) return;
      if (!r.ok || !r.body.rows || !r.body.rows.length) break;
      res.rows.push(...r.body.rows);
      if (res.onRows) res.onRows();
    }
    res.loading = false;
    if (res.onRows) res.onRows();
  }

  function showProgress(job) {
    const status = $("status");
    const parts = [];
    if (job.state === "queued") {
      parts.push(el("span", null, el("b", { text: "Queued" }), job.queue_ahead ? `, ${fmtNum(job.queue_ahead)} ahead of it` : ", waiting for a slot"));
    } else {
      const p = job.progress;
      const secs = job.started ? Math.max(0, Math.round((Date.now() - Date.parse(job.started)) / 1000)) : 0;
      parts.push(el("span", null, el("b", { text: "Running" }), ` for ${secs} s` + (p ? `: ${fmtNum(p.read_rows)} rows read${p.total_rows ? ` of about ${fmtNum(p.total_rows)}` : ""}, ${fmtBytes(p.read_bytes)}` : "")));
    }
    parts.push(el("button", { class: "linkish", text: "Cancel", title: "Stop this search; its ClickHouse query is killed", onclick: () => cancelJob(job.id) }));
    status.replaceChildren(...parts);
    status.hidden = false;
    $("timeline").hidden = true; $("views").hidden = true; $("sql").hidden = true;
    $("main").replaceChildren();
  }

  async function cancelJob(id) {
    cancelled.add(id);
    await api(`/api/v1/jobs/${encodeURIComponent(id)}`, { method: "DELETE" });
  }
  function downloadJobCSV(res) {
    const a = el("a", { href: `/api/v1/jobs/${encodeURIComponent(res.job)}/results?format=csv`, download: "logline-results.csv" });
    document.body.append(a); a.click(); a.remove();
  }

  // ---- sharing a result (docs/JOBS.md, "Sharing a result") ------------------------
  // A done job's owner, or an admin, shares it: the link opens this page
  // with the job's query, range and rows, without running the search,
  // for anyone signed in who may search, whatever indexes they may read;
  // the job is kept a week from the share. Whoever opens a shared job
  // sees the banner; its Run again searches with the reader's own access.
  const jobShareLink = (j) => location.origin + location.pathname + "#" + new URLSearchParams({ q: j.query, earliest: j.earliest, latest: j.latest, job: j.id }).toString();
  async function copyLink(link, btn) {
    const was = btn.textContent;
    try {
      await navigator.clipboard.writeText(link);
      btn.textContent = "Link copied";
      setTimeout(() => { btn.textContent = was; }, 1600);
    } catch (err) {
      // No clipboard (a page without focus, a browser that asks): the
      // link is shown to be copied by hand.
      window.prompt("Copy the link:", link);
    }
  }
  // shareJob and unshareJob answer the job's view as it is after, or
  // null when refused (the reason is shown) or not confirmed.
  async function shareJob(j, btn) {
    if (!confirm("Share these results? Anyone signed in who may search can read these rows from the link, including people who cannot search the indexes they came from, until you unshare them or the share ends in a week.")) return null;
    const r = await api(`/api/v1/jobs/${encodeURIComponent(j.id)}/share`, { method: "POST" });
    if (!r.ok) { alert(r.body.error || "the job could not be shared"); return null; }
    await copyLink(r.body.link || jobShareLink(j), btn);
    if (r.body.warning) alert("Shared. " + r.body.warning.charAt(0).toUpperCase() + r.body.warning.slice(1) + ".");
    return r.body.job;
  }
  async function unshareJob(j) {
    if (!confirm("Stop sharing this result? The link stops opening it for others, and the job goes back to its own lifetime: a result older than that is gone.")) return null;
    const r = await api(`/api/v1/jobs/${encodeURIComponent(j.id)}/share`, { method: "DELETE" });
    if (!r.ok) { alert(r.body.error || "the job could not be unshared"); return null; }
    return r.body.job;
  }
  const mayShare = (j) => j && j.state === "done" && !j.result_expired && (j.user === me.name || can("searches.admin"));

  // shareControls is Share, or Copy link and Unshare, in the status line.
  function shareControls(res) {
    if (!mayShare(res.jobView)) return null;
    const box = el("span", { class: "share-controls" });
    const draw = () => {
      const j = res.jobView;
      if (j.result_expired) { box.replaceChildren(el("span", { class: "muted", text: "not shared; the job's result has expired" })); return; }
      if (j.shared) {
        const copy = el("button", { class: "linkish", text: "Copy link", title: `Shared until ${fmtDate(j.shared_until)}: anyone signed in who may search reads these rows from the link, whatever indexes they may search`, onclick: () => copyLink(jobShareLink(j), copy) });
        box.replaceChildren(el("span", { class: "badge shared", text: "shared", title: `Kept until ${fmtDate(j.shared_until)}` }), copy,
          el("button", { class: "linkish", text: "Unshare", onclick: async () => { const v = await unshareJob(j); if (v) { res.jobView = { ...j, ...v, shared: false }; draw(); showShared(res.jobView); } } }));
      } else {
        const share = el("button", { class: "linkish", text: "Share", title: "Copy a link that opens these rows without running the search again, for anyone signed in who may search, including people who cannot search the indexes they came from; keeps them for a week",
          onclick: async () => { share.disabled = true; const v = await shareJob(j, share); share.disabled = false; if (v) { res.jobView = { ...j, ...v }; setTimeout(draw, 1600); showShared(res.jobView); } } });
        box.replaceChildren(share);
      }
    };
    draw();
    return box;
  }

  // showShared says, above the result, that it is a shared one: who
  // shared it, when its search ran, until when it is kept, and Run
  // again to search afresh, as the reader, with the reader's access.
  function showShared(j) {
    const b = $("shared-banner");
    if (!j || !j.shared) { b.hidden = true; return; }
    const ran = j.finished || j.started || j.created;
    b.replaceChildren(
      el("span", null, el("b", { text: "Shared result" }), ` of ${j.user}'s search, shared by ${j.shared_by} on ${fmtDate(j.shared_at)}. It ran ${fmtDate(ran)} (${ago(ran)}) and is kept until ${fmtDate(j.shared_until)}; these are its rows as they were then. Run again searches with your own access, so it may show fewer results, or none.`),
      el("button", { class: "small", text: "Run again", title: "Search afresh over the same range, with your own index access", onclick: () => { state.job = ""; writeHash(); runSearch(); } }));
    b.hidden = false;
  }

  const runKey = () => [state.q, state.earliest, state.latest].join("\u0000");

  function showError(body) {
    const e = $("error");
    e.textContent = body.error || "search failed";
    if (body.kind === "busy") {
      // 429: a concurrency cap is full; the message says which.
      e.textContent += body.retry_after_s ? `. Try again in ${body.retry_after_s} seconds.` : ".";
    } else if (body.kind === "limit") {
      // Stopped by one of the limits every search runs under.
      e.textContent += ` (limit: ${body.limit})`;
    } else if (body.sql) {
      e.textContent += "\n\n" + body.sql;
    }
    e.hidden = false;
    lastResult = null;
    shownJob = ""; // the view no longer shows a job's result
    $("shared-banner").hidden = true;
    $("status").hidden = true; $("timeline").hidden = true; $("sql").hidden = true; $("views").hidden = true;
    renderSidebar(null);
    disposeChart();
    $("main").replaceChildren();
  }

  function render(res) {
    lastResult = res;
    const status = $("status");
    status.replaceChildren(...[
      el("span", null, el("b", { text: fmtNum(res.count) }), res.events ? (res.limited ? " events (capped; narrow the search or add a command)" : (res.count === 1 ? " event" : " events"))
        : (res.limited ? ` results (cut at the ${res.limited_by === "bytes" ? "result size" : "row"} limit; narrow the search)` : (res.count === 1 ? " result" : " results"))),
      el("span", null, (res.elapsed_ms < 1000 ? Math.round(res.elapsed_ms) + " ms" : (res.elapsed_ms / 1000).toFixed(2) + " s")),
      el("span", null, fmtTime(res.earliest) + " to " + fmtTime(res.latest)),
      ...(res.messages || []).map((m) => el("span", { class: "muted", text: m })),
      window.LoglineSummaries ? window.LoglineSummaries.badge(res, { bypassed: noSummary, toggle: (on) => { noSummary = on; runSearch(); } }) : null,
      res.job ? el("a", { href: "#jobs", class: "muted", text: "job " + res.job, title: "This search ran as a job; the Jobs page lists it" }) : null,
      shareControls(res),
      can("dashboards.write") && window.LoglineDashboards
        ? el("button", { class: "linkish", text: "Add to dashboard", onclick: () => window.LoglineDashboards.addFromSearch(state.q, { earliest: state.earliest, latest: state.latest }, res) })
        : null,
      (can("searches.save") || can("searches.admin")) && window.LoglineSaved
        ? el("button", { class: "linkish", text: "Save search", title: "Keep this query and range; schedule it or make it an alert", onclick: () => { location.hash = "saved/new?" + new URLSearchParams({ q: state.q, earliest: state.earliest, latest: state.latest }).toString(); } })
        : null,
      // A stats or timechart search can be kept as a summary, so the same
      // search over a long range reads per-bucket rows (docs/SUMMARIES.md).
      (can("summaries.write") || can("summaries.admin")) && !res.events && !res.summary && !noSummary && /\|\s*(stats|timechart)\b/i.test(state.q)
        ? el("button", { class: "linkish", text: "Summarize", title: "Keep this search's results per time bucket, so it runs fast over long ranges", onclick: () => { location.hash = "summaries/new?" + new URLSearchParams({ q: state.q, earliest: state.earliest, latest: state.latest, from: "search" }).toString(); } })
        : null,
    ].filter((x) => x != null));
    status.hidden = false;
    renderInspect(res);

    renderTimeline(res.timeline || []);
    renderSidebar(res);
    chooseViews(res);
    renderMain(res);
    // The result comes in with a short rise, the way the panel does.
    if (!reducedMotion()) for (const n of [$("timeline"), $("views"), $("main")]) {
      if (!n.hidden && n.animate) n.animate([{ opacity: 0, transform: "translateY(6px)" }, { opacity: 1, transform: "none" }], { duration: 260, easing: "cubic-bezier(0.2, 0, 0, 1)" });
    }
  }

  // ---- inspect -------------------------------------------------------------------
  // Where the time of a search went, stage by stage: the parse, the
  // plan, the ClickHouse query, each command run in the engine, the
  // field summary and the timeline; then the SQL that ran and the
  // commands the engine ran after it. The same figures are on the
  // search's audit line (details.stages).
  const STAGE_NAMES = { parse: "Parse", plan: "Plan", clickhouse: "ClickHouse query", residual: "In the engine", fields: "Field summary", timeline: "Timeline" };
  function renderInspect(res) {
    const sql = $("sql");
    const stages = sql.querySelector(".stages");
    stages.replaceChildren();
    if (res.stages && res.stages.length) {
      const total = res.stages.reduce((n, s) => n + (s.ms || 0), 0);
      const t = el("table");
      t.append(el("thead", null, el("tr", null, el("th", { text: "Stage" }), el("th", { text: "" }), el("th", { class: "num", text: "Time" }), el("th", { class: "num", text: "Rows" }))));
      const tb = el("tbody");
      res.stages.forEach((s) => {
        tb.append(el("tr", null,
          el("td", { text: STAGE_NAMES[s.name] || s.name }),
          el("td", { class: "detail", text: s.detail || "" }),
          el("td", { class: "num", text: fmtMS(s.ms) }),
          el("td", { class: "num", text: s.rows == null ? "" : fmtNum(s.rows) })));
      });
      tb.append(el("tr", null, el("td", null, el("b", { text: "Total" })), el("td"), el("td", { class: "num" }, el("b", { text: fmtMS(total) })), el("td")));
      t.append(tb);
      stages.append(t);
    }
    sql.querySelector("pre").textContent = res.sql + (res.residual && res.residual.length ? "\n\n-- then in the engine:\n" + res.residual.map((s) => "  " + s).join("\n") : "");
    sql.hidden = false; sql.open = false;
  }
  const fmtMS = (ms) => ms == null ? "" : ms < 1 ? ms.toFixed(2) + " ms" : ms < 1000 ? Math.round(ms) + " ms" : (ms / 1000).toFixed(2) + " s";

  // ---- result views -----------------------------------------------------------
  // Events with their raw text get the event list, with the grid one
  // click away. A result of chosen fields (table, fields) or of a
  // transforming command (stats, timechart, top) gets the grid, and a
  // chart above it when it charts well: a line over time, columns by
  // category. The chart type chosen stays for the next result that
  // can draw it.
  const view = { kind: "events", chart: "", wrap: false };
  const CHARTS = { line: "Line", area: "Area", column: "Column", bar: "Bar", pie: "Pie" };
  function shapeOf(res) {
    const cols = res.columns, rows = res.rows;
    const numeric = new Set(cols.filter((c) => rows.length && rows.every((r) => r[c] == null || typeof r[c] === "number")));
    const timed = cols[0] === "_time" && rows.every((r) => isTimeString(r._time));
    const x = timed ? "_time" : cols.find((c) => !numeric.has(c)) || null;
    const series = cols.filter((c) => numeric.has(c) && c !== x);
    return { cols, rows, x, series, timed, numeric };
  }
  function chartKinds(res) {
    if (res.events || !res.rows.length) return [];
    const s = shapeOf(res);
    if (!s.series.length || !s.x) return [];
    return s.timed ? ["line", "area", "column"] : ["column", "bar", "pie"];
  }
  function chooseViews(res) {
    const hasRaw = res.columns.includes("_raw");
    view.kind = res.events && hasRaw ? "events" : "table";
    const kinds = chartKinds(res);
    if (!kinds.includes(view.chart)) {
      const s = kinds.length ? shapeOf(res) : null;
      view.chart = !s ? "" : s.timed ? "line" : res.rows.length <= 60 ? "column" : "";
    }
    buildViews(res, kinds);
  }
  function buildViews(res, kinds) {
    const bar = $("views");
    bar.replaceChildren();
    if (!res.rows.length) { bar.hidden = true; return; }
    const btn = (label, active, onclick, cls) => el("button", { class: (cls || "") + (active ? " active" : ""), text: label, onclick });
    if (res.events && res.columns.includes("_raw")) {
      bar.append(btn("Events", view.kind === "events", () => { view.kind = "events"; view.chart = ""; buildViews(res, kinds); renderMain(res); }),
        btn("Table", view.kind === "table", () => { view.kind = "table"; buildViews(res, kinds); renderMain(res); }));
    } else {
      bar.append(btn("Table", !view.chart, () => { view.chart = ""; buildViews(res, kinds); renderMain(res); }));
      if (kinds.length) bar.append(el("span", { class: "sep" }));
      kinds.forEach((k) => bar.append(btn(CHARTS[k], view.chart === k, () => { view.chart = k; buildViews(res, kinds); renderMain(res); })));
    }
    bar.append(el("span", { class: "spacer" }));
    if (view.kind === "events") bar.append(pageSizeControl(res));
    bar.append(el("span", { class: "note", text: `${res.columns.length} column${res.columns.length === 1 ? "" : "s"}` }));
    if (view.kind === "table") bar.append(btn("Wrap", false, () => { view.wrap = !view.wrap; buildViews(res, kinds); renderMain(res); }, "tool" + (view.wrap ? " on" : "")));
    bar.append(btn("CSV", false, () => res.job ? downloadJobCSV(res) : downloadCSV(res), "tool"));
    bar.hidden = false;
  }
  // pageSizeControl is the events view's "Per page": the sizes, the
  // one in use when it is another, and Custom, which asks for a number
  // from 1 to PAGE_MAX in a box beside it. A change draws the events
  // again from the first.
  function pageSizeControl(res) {
    const sel = el("select", { title: "Events shown at a time" });
    const sizes = PAGE_SIZES.includes(pageSize) ? PAGE_SIZES : [...PAGE_SIZES, pageSize].sort((a, b) => a - b);
    sizes.forEach((n) => sel.append(el("option", { value: String(n), text: String(n) })));
    sel.append(el("option", { value: "custom", text: "Custom" }));
    sel.value = String(pageSize);
    const box = el("input", { type: "number", min: "1", max: String(PAGE_MAX), step: "1", value: String(pageSize), title: `1 to ${PAGE_MAX}`, "aria-label": "Events per page" });
    box.hidden = true;
    const use = (n) => { setPageSize(n); renderMain(res); buildViews(res, chartKinds(res)); };
    sel.addEventListener("change", () => {
      if (sel.value !== "custom") { use(Number(sel.value)); return; }
      box.hidden = false; box.focus(); box.select();
    });
    const apply = () => {
      const n = pageSizeOf(box.value);
      if (!n) { box.setCustomValidity(`A whole number from 1 to ${PAGE_MAX}`); box.reportValidity(); return; }
      box.setCustomValidity("");
      use(n);
    };
    box.addEventListener("change", apply);
    box.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); apply(); }
      else if (e.key === "Escape") { box.hidden = true; sel.value = String(pageSize); }
    });
    return el("label", { class: "page-size" }, "Per page ", sel, box);
  }
  function renderMain(res) {
    const main = $("main");
    disposeChart();
    main.replaceChildren();
    if (res.count === 0) {
      const K = window.Logline, j = res.jobView;
      main.append(K && K.emptyState ? K.emptyState({ art: "empty", title: "No results in this time range",
        text: `Nothing in ${j ? rangeWords(j.earliest, j.latest) : "this range"} matched. Check the spelling of the values, try a longer time range, or look in All data for what each index holds.` })
        : el("div", { class: "empty", text: "No results in this time range." }));
      return;
    }
    if (view.kind === "events") {
      shownRows = 0;
      const list = el("div", { class: "events" });
      main.append(list);
      renderMoreEvents(res, list);
      res.onRows = () => moreEvents(res, list);
      return;
    }
    if (view.chart) main.append(resultChart(res, view.chart));
    renderGrid(res, main, { bars: !res.events, skip: res.events ? ["_raw"] : [] });
  }
  function downloadCSV(res) {
    const cols = res.columns;
    const esc = (v) => { const s = v == null ? "" : typeof v === "object" ? JSON.stringify(v) : String(v); return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
    const text = [cols.map(esc).join(","), ...res.rows.map((r) => cols.map((c) => esc(r[c])).join(","))].join("\n") + "\n";
    const a = el("a", { href: URL.createObjectURL(new Blob([text], { type: "text/csv" })), download: "logline-results.csv" });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  // ---- timeline --------------------------------------------------------------
  function renderTimeline(buckets) {
    const box = $("timeline");
    if (!buckets.length) { box.hidden = true; return; }
    box.replaceChildren();
    box.hidden = false;
    const W = Math.max(300, box.clientWidth - 20), H = 110, padL = 44, padB = 18, padT = 8;
    const max = Math.max(1, ...buckets.map((b) => b.count));
    const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}` });
    const n = buckets.length, bw = (W - padL) / n;
    const yOf = (c) => padT + (H - padT - padB) * (1 - c / max);
    svg.append(svgEl("line", { class: "axis", x1: padL, y1: H - padB, x2: W, y2: H - padB }));
    const yl = svgEl("text", { x: padL - 6, y: padT + 10, "text-anchor": "end" }); yl.textContent = fmtNum(max); svg.append(yl);
    const span = n > 1 ? new Date(buckets[1].time) - new Date(buckets[0].time) : 0;
    buckets.forEach((b, i) => {
      const r = svgEl("rect", { class: "bar", x: padL + i * bw + 0.5, y: yOf(b.count), width: Math.max(1, bw - 1), height: H - padB - yOf(b.count) });
      const t = svgEl("title"); t.textContent = `${fmtTime(b.time)}: ${fmtNum(b.count)}`; r.append(t);
      r.addEventListener("click", () => {
        const start = new Date(b.time), end = new Date(start.getTime() + span);
        state.earliest = isoLocal(start); state.latest = isoLocal(end);
        syncRangeToForm(); writeHash(); runSearch();
      });
      svg.append(r);
    });
    const ticks = Math.min(6, n);
    for (let i = 0; i < ticks; i++) {
      const idx = Math.floor((i * (n - 1)) / Math.max(1, ticks - 1));
      const last = i === ticks - 1;
      const tx = svgEl("text", { x: padL + idx * bw + (last ? bw - 2 : 2), y: H - 4, "text-anchor": last ? "end" : "start" });
      tx.textContent = shortTime(buckets[idx].time, span); svg.append(tx);
    }
    box.append(svg, el("div", { class: "caption" }, el("span", { text: `${n} buckets of ${spanLabel(span)}; click a bar to zoom in` })));
  }
  const isoLocal = (d) => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  function shortTime(iso, span) {
    const d = new Date(iso);
    if (span >= 86400000) return `${d.getMonth() + 1}/${d.getDate()}`;
    return `${d.getMonth() + 1}/${d.getDate()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }
  function spanLabel(ms) {
    if (!ms) return "?";
    if (ms % 86400000 === 0) return ms / 86400000 + "d";
    if (ms % 3600000 === 0) return ms / 3600000 + "h";
    if (ms % 60000 === 0) return ms / 60000 + "m";
    return ms / 1000 + "s";
  }

  // ---- the rail: This search, All data, History ------------------------------
  // Three tabs share the panel left of the search. This search shows
  // the fields of an events result and comes to the front when one
  // arrives; All data and History load when first shown. The tabs are a
  // tab list: the arrow keys, Home and End move between them. Hiding the
  // panel is remembered in localStorage.
  const railTabs = [...document.querySelectorAll(".rail-tabs [data-tab]")];
  function showTab(name) {
    railTabs.forEach((b) => {
      const on = b.dataset.tab === name;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", String(on));
      b.tabIndex = on ? 0 : -1;
    });
    for (const t of ["sources", "fields", "history"]) $("rail-" + t).hidden = t !== name;
    if (name === "sources" && !sources.data && !sources.loading) loadSources();
    if (name === "history" && !hist.loaded) loadHistory();
  }
  railTabs.forEach((b, i) => {
    b.addEventListener("click", () => showTab(b.dataset.tab));
    b.addEventListener("keydown", (e) => {
      const to = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: railTabs.length - 1 }[e.key];
      if (to == null) return;
      e.preventDefault();
      const t = railTabs[(to + railTabs.length) % railTabs.length];
      showTab(t.dataset.tab);
      t.focus();
    });
  });
  // The tabs' icons, once the kit is there (it loads after this file).
  let railDecorated = false;
  function decorateRail() {
    const K = window.Logline;
    if (railDecorated || !K || !K.icon) return;
    railDecorated = true;
    const icons = { fields: "search", sources: "database", history: "history" };
    railTabs.forEach((b) => b.prepend(K.icon(icons[b.dataset.tab])));
  }
  // The pieces the panes are drawn from: a header with its tip and
  // tools, an icon button, a filter box, and an empty pane that says why
  // and what to do.
  function railTop(title, tipText, tools) {
    const K = window.Logline;
    return el("div", { class: "rail-top" }, el("h3", null, el("span", { text: title }), K.tip(tipText, "About " + title.toLowerCase())),
      tools && tools.length ? el("div", { class: "rail-tools" }, ...tools) : null);
  }
  const railTool = (icon, label, onclick, cls) => el("button", { type: "button", class: "rail-tool" + (cls ? " " + cls : ""), title: label, "aria-label": label, onclick }, window.Logline.icon(icon));
  function railFilter(placeholder, value, onInput) {
    const box = el("input", { class: "rail-filter", type: "search", placeholder, "aria-label": placeholder, spellcheck: "false", autocomplete: "off" });
    box.value = value || "";
    box.addEventListener("input", () => onInput(box.value.trim().toLowerCase()));
    return el("label", { class: "rail-filter-wrap" }, window.Logline.icon("filter"), box);
  }
  function railEmpty(icon, title, text, action, busy) {
    return el("div", { class: "rail-empty" + (busy ? " is-busy" : ""), role: busy ? "status" : null },
      el("span", { class: "rail-empty-icon" }, window.Logline.icon(icon)), el("strong", { text: title }), text ? el("p", { text }) : null, action || null);
  }
  function setRail(shown) {
    $("rail").hidden = !shown; $("rail-show").hidden = shown;
    try { localStorage.setItem("rail", shown ? "1" : "0"); } catch (e) { /* private mode */ }
    if (chart) setTimeout(() => chart.resize(), 50);
  }
  $("rail-hide").addEventListener("click", () => setRail(false));
  $("rail-show").addEventListener("click", () => setRail(true));
  try { if (localStorage.getItem("rail") === "0") setRail(false); } catch (e) { /* fine */ }

  // This search: the fields of the search that ran, from its own
  // result (the job's field summary over the events it returned), never
  // from the text in the box now. A search that matched nothing says so
  // and lists nothing. Below, collapsed, the fields seen in the search's
  // index over its range (from /api/fields, a sample of the index's
  // newest events, whatever the rest of the search says): a catalog for
  // building a search, labelled as not this search's and loaded only
  // when opened.
  const SELECTED = ["host", "source", "sourcetype", "index"];
  const cur = { fields: [], events: false, res: null, ran: null, filter: "", moreOpen: false, catalog: { open: false, key: "", data: null, loading: false, error: "" } };
  // renderSidebar shows the fields of the search that ran: res is its
  // result, null when it failed or was cancelled, undefined while it runs.
  function renderSidebar(res) {
    cur.res = res;
    cur.events = !!(res && res.events);
    cur.fields = cur.events && res.count > 0 ? res.fields || [] : [];
    const j = res && res.jobView;
    cur.ran = j ? { q: j.query, earliest: j.earliest, latest: j.latest } : state.q ? { q: state.q, earliest: state.earliest, latest: state.latest } : null;
    const badge = $("fields-n");
    if (cur.fields.length) { badge.textContent = cur.fields.length; badge.hidden = false; showTab("fields"); }
    else badge.hidden = true;
    // An events search that found nothing says so there, with a longer range to try.
    if (res && res.events && !res.count) showTab("fields");
    renderCurrent();
    loadCatalog(); // when it is open, for the new search's index
  }
  // The index and sourcetype terms of the search part of the query.
  function searchTerms(q) {
    const idx = findFirstPipe(q);
    const head = idx < 0 ? q : q.slice(0, idx);
    const terms = { index: [], sourcetype: [] };
    const re = /(?:^|\s)(index|sourcetype)=("(?:[^"\\]|\\.)*"|\S+)/g;
    let m;
    while ((m = re.exec(head))) {
      let v = m[2];
      if (v.startsWith('"')) v = v.slice(1, -1).replace(/\\(.)/g, "$1");
      terms[m[1]].push(v);
    }
    return terms;
  }
  // The catalog's question (the ran search's index and sourcetype terms
  // and range) and its label.
  function catalogScope(ran) {
    const terms = searchTerms(ran.q);
    const p = new URLSearchParams();
    terms.index.forEach((v) => p.append("index", v));
    terms.sourcetype.forEach((v) => p.append("sourcetype", v));
    p.set("earliest", ran.earliest); p.set("latest", ran.latest);
    const named = [...terms.index.map((v) => "index=" + v), ...terms.sourcetype.map((v) => "sourcetype=" + v)].join(" ");
    return { key: p.toString(), label: named || "every index" };
  }
  function loadCatalog() {
    const c = cur.catalog;
    if (!cur.ran || !c.open) return;
    const { key } = catalogScope(cur.ran);
    if (key === c.key && (c.data || c.loading || c.error)) return;
    c.key = key; c.loading = true; c.error = ""; c.data = null;
    renderCurrent();
    api("/api/fields?" + key).then(({ ok, body }) => {
      if (c.key !== key) return;
      c.loading = false;
      if (ok) c.data = body; else c.error = body.error || "failed to load";
      renderCurrent();
    });
  }
  // fieldRow is a field as a button: its name, its count, and a thin
  // bar of the share of the events counted that carry it (share is
  // 0 to 1; the count and the title say it in words too).
  function fieldRow(f, share, title, onclick, cls) {
    const bar = el("i");
    bar.style.setProperty("width", (Math.max(0, Math.min(1, share)) * 100).toFixed(1) + "%");
    return el("button", { type: "button", class: "field" + (cls ? " " + cls : ""), title, onclick: (e) => onclick(e.currentTarget) },
      el("span", { class: "fname", text: f.name }), el("span", { class: "n", text: fmtNum(f.count) }), el("span", { class: "cov", "aria-hidden": "true" }, bar));
  }
  const pctOf = (n, of) => of ? `${((100 * n) / of).toFixed(n === of ? 0 : 1)}%` : "0%";
  // The ranges a search that found nothing can widen to, one step at a time.
  const WIDER = { "-15m": "-60m", "-60m": "-4h", "-4h": "-24h", "-24h": "-7d", "-7d": "-30d", "-30d": "0" };
  // How many of the result's other fields show before the rest fold.
  const TOP_FIELDS = 10;
  function renderCurrent() {
    const side = $("rail-fields");
    const K = window.Logline;
    if (!K || !K.tip) return;
    side.replaceChildren();
    side.append(railTop("This search", "The fields of the events your last search returned, and how many of those events carry each. Editing the box changes nothing here until the search runs again. Click a field for its top values, to add one to the search, show it as a column or count by it."));
    const ran = cur.ran, res = cur.res;
    if (!ran) { side.append(railEmpty("search", "No search yet", "Run a search and the fields of the events it returns show here, with how many of them carry each.")); return; }
    const q = ran.q.length > 160 ? ran.q.slice(0, 160) + "…" : ran.q;
    side.append(el("div", { class: "context", title: "The search these fields are of: the one that ran, not the text in the box" },
      el("span", { class: "context-q", text: q }),
      el("div", { class: "context-meta" }, el("span", null, K.icon("clock"), rangeLabel(ran.earliest, ran.latest)),
        res && res.count != null ? el("span", { text: `${fmtNum(res.count)} ${res.events ? (res.count === 1 ? "event" : "events") : (res.count === 1 ? "row" : "rows")}${res.limited ? " (capped)" : ""}` }) : null)));
    if (res === undefined) {
      side.append(railEmpty("refresh", "Searching", "Its fields show here when it is done.", null, true));
    } else if (!res) {
      side.append(railEmpty("off", "No fields", "The search did not finish, so there is nothing to count."));
    } else if (!res.count) {
      // Nothing matched: no counts that suggest data that is not there,
      // and one way to look further back when the range is a preset.
      const next = ran.latest === "now" ? WIDER[ran.earliest] : null;
      const wider = next ? K.button(`Search ${rangeWords(next, "now")}`, { size: "sm", icon: "clock", onClick: () => {
        state.q = ran.q; queryBox.value = ran.q; fitQuery(); state.earliest = next; state.latest = "now"; syncRangeToForm(); state.job = ""; writeHash(); runSearch();
      } }) : null;
      side.append(railEmpty("filter", res.events ? "No events matched" : "No rows", `Nothing in ${rangeWords(ran.earliest, ran.latest)} matched this search, so it has no fields to show.${next ? " A longer range may find some." : ""}`, wider));
    } else if (cur.events && cur.fields.length) {
      side.append(resultFields(res));
    } else if (!res.events) {
      side.append(railEmpty("table", "A table result", "Its columns are in the grid. Fields are listed here for searches that return events."));
    }
    side.append(renderCatalog(ran));
  }
  // resultFields lists the result's fields: the core four first, then
  // the ones most of its events carry, the rest folded; a filter box
  // narrows all of them. The filter and the fold are kept for the next
  // search while the page is open.
  function resultFields(res) {
    const K = window.Logline;
    const total = res.count;
    const byName = Object.fromEntries(cur.fields.map((f) => [f.name, f]));
    const core = SELECTED.filter((n) => byName[n]).map((n) => byName[n]);
    const rest = cur.fields.filter((f) => !SELECTED.includes(f.name)).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name));
    const row = (f) => fieldRow(f, f.count / (total || 1), `${f.name}: in ${fmtNum(f.count)} of the ${fmtNum(total)} events returned (${pctOf(f.count, total)}). Click for its top values.`, (a) => openFieldPopover(f, a));
    const list = el("div", { class: "field-list" });
    const draw = () => {
      const f = cur.filter;
      const hit = (x) => !f || x.name.toLowerCase().includes(f);
      const c = core.filter(hit);
      list.replaceChildren();
      if (c.length) list.append(el("h4", null, el("span", { text: "Core fields" }), K.tip("Every event has these: the machine it came from (host), the file or port it came in on (source), the kind of data it is (sourcetype) and where it is kept (index).", "About the core fields")), ...c.map(row));
      if (f) {
        const m = rest.filter(hit);
        if (m.length) list.append(el("h4", null, el("span", { text: "Matching fields" }), el("span", { class: "sub", text: `(${m.length})` })), ...m.map(row));
        if (!c.length && !m.length) list.append(el("div", { class: "rail-note muted", text: `No field of this result has "${f}" in its name.` }));
        return;
      }
      const top = rest.slice(0, TOP_FIELDS), more = rest.slice(TOP_FIELDS);
      if (top.length) list.append(el("h4", null, el("span", { text: "Most common" }), K.tip("The fields the most of these events carry, most first. The bar under each is its share of the events.", "About the most common fields")), ...top.map(row));
      if (more.length) {
        const box = el("details", { class: "more-fields" }, el("summary", null, el("span", { text: `${more.length} more field${more.length === 1 ? "" : "s"}` }), el("span", { class: "sub", text: "(fewer events have them)" })), ...more.map(row));
        box.open = cur.moreOpen;
        box.addEventListener("toggle", () => { cur.moreOpen = box.open; });
        list.append(box);
      }
    };
    draw();
    return el("div", null,
      el("p", { class: "rail-sum" }, el("b", { text: fmtNum(cur.fields.length) }), ` field${cur.fields.length === 1 ? "" : "s"} in the `, el("b", { text: fmtNum(total) }), ` event${total === 1 ? "" : "s"} returned`),
      res.limited ? el("div", { class: "rail-note muted", text: `The search matched more events than it returned; the counts are of the ${fmtNum(total)} it returned.` }) : null,
      cur.fields.length > 8 ? railFilter("Filter fields", cur.filter, (v) => { cur.filter = v; draw(); }) : null,
      list);
  }
  // The catalog: collapsed until opened, and kept open or shut across
  // searches while the page is open.
  function renderCatalog(ran) {
    const c = cur.catalog, scope = catalogScope(ran);
    const box = el("details", { class: "catalog" });
    box.append(el("summary", { title: "Fields that events of the index carry over the range, whether or not this search matched them" },
      el("span", { text: `Fields seen in ${scope.label}` }), el("span", { class: "sub", text: "(not this search)" })));
    box.open = c.open;
    box.addEventListener("toggle", () => {
      if (c.open === box.open) return; // drawn open, not opened
      c.open = box.open;
      if (c.open && c.error) c.key = ""; // opened again after a failure: ask again
      loadCatalog();
    });
    if (!c.open) return box;
    const d = c.key === scope.key ? c.data : null;
    if (c.key === scope.key && c.error) { box.append(el("div", { class: "rail-note bad", text: c.error })); return box; }
    if (!d) { box.append(el("div", { class: "rail-note muted", text: "Loading" })); return box; }
    if (!d.sample) { box.append(el("div", { class: "rail-note muted", text: `No events in ${scope.label} in this range.` })); return box; }
    box.append(el("div", { class: "rail-note muted", text: `A sample: the newest ${fmtNum(d.sample)} events of ${scope.label} in the range, whatever the rest of the search says. A field here need not be in any event the search matched.` }));
    for (const f of d.fields) {
      box.append(fieldRow(f, f.count / d.sample, `in ${fmtNum(f.count)} of the ${fmtNum(d.sample)} sampled events of ${scope.label}; not this search's`,
        (a) => openIndexFieldPopover(f, d, scope, a), "all"));
    }
    return box;
  }
  // The actions on a field: a column in a table, a count by it.
  const fieldActions = (name) => el("div", { class: "actions" },
    el("button", { text: "Add to table", title: `Show ${name} as a column`, onclick: () => appendCommand("table", name) }),
    el("button", { text: "Count by", title: `stats count by ${name}`, onclick: () => appendCommand("stats", name) }));
  // A field of the catalog: its top values in the index's sample, said
  // to be the index's and not the search's, and what to do with it.
  function openIndexFieldPopover(f, d, scope, anchor) {
    const pop = $("popover");
    const note = el("div", { class: "sub muted", text: "Loading values" });
    pop.replaceChildren(el("h4", { text: f.name }),
      el("div", { class: "sub scope", text: `Seen in ${scope.label}, not in this search: in ${fmtNum(f.count)} of the newest ${fmtNum(d.sample)} events of the range.` }),
      note, fieldActions(f.name));
    placePopover(pop, anchor);
    const p = new URLSearchParams(scope.key); p.set("field", f.name);
    api("/api/fields?" + p.toString()).then(({ ok, body }) => {
      if (pop.hidden || pop.querySelector("h4").textContent !== f.name) return;
      if (!ok) { note.textContent = body.error || "values failed to load"; return; }
      note.textContent = `Top values among the newest ${fmtNum(body.sample)} events of ${scope.label} that carry it:`;
      const t = el("table");
      const top = body.values[0] ? body.values[0].count : 1;
      body.values.forEach((v) => t.append(el("tr", null,
        el("td", { class: "v", text: v.value, title: "add to search", onclick: () => addTerm(f.name, v.value) }),
        el("td", { class: "barcell" }, el("i", { style: `width:${Math.max(2, (100 * v.count) / top)}%` })),
        el("td", { class: "n", text: `${fmtNum(v.count)} (${((100 * v.count) / (body.sample || 1)).toFixed(1)}%)` }))));
      pop.insertBefore(t, pop.querySelector(".actions"));
    });
  }
  // Appends a field to the query's last table command, or a table or
  // a stats count by command, and runs the search.
  function appendCommand(cmd, field) {
    let q = queryBox.value.trim();
    const m = cmd === "table" ? /\|\s*table\s+([^|]*)$/i.exec(q) : /\|\s*stats\s+count\s+by\s+([^|]*)$/i.exec(q);
    if (m) {
      const have = m[1].split(",").map((x) => x.trim()).filter(Boolean);
      if (!have.includes(field)) q = q.slice(0, m.index + m[0].length - m[1].length) + [...have, field].join(", ");
    } else if (q) {
      q += cmd === "table" ? ` | table ${field}` : ` | stats count by ${field}`;
    } else return;
    queryBox.value = q; autosize(); closePopover();
    $("search-form").requestSubmit();
  }

  // Sources: what the indexes hold over a window, from /api/datasources.
  const sources = { hours: 24, data: null, loading: false, error: "", filter: "", open: new Set() };
  const HOURS = [[1, "the last hour"], [24, "the last 24 hours"], [168, "the last 7 days"]];
  async function loadSources(refresh) {
    sources.loading = true; sources.error = "";
    renderSources();
    const { ok, body } = await api(`/api/datasources?hours=${sources.hours}${refresh ? "&refresh=1" : ""}`);
    sources.loading = false;
    if (ok) sources.data = body; else sources.error = body.error || "failed to load";
    renderSources();
  }
  function spark(trend) {
    const n = trend.length, W = 60, H = 16, max = Math.max(1, ...trend), bw = W / n;
    const svg = svgEl("svg", { class: "spark", viewBox: `0 0 ${W} ${H}` });
    trend.forEach((v, i) => {
      if (!v) return;
      const h = Math.max(1, (H * v) / max);
      svg.append(svgEl("rect", { x: (i * bw).toFixed(1), y: (H - h).toFixed(1), width: Math.max(0.8, bw - 0.7).toFixed(1), height: h.toFixed(1) }));
    });
    return svg;
  }
  function renderSources() {
    const pane = $("rail-sources");
    const K = window.Logline;
    if (!K || !K.tip) return;
    if (!pane.querySelector(".rail-top")) {
      const sel = el("select", { "aria-label": "How far back to count" });
      HOURS.forEach(([h, l]) => sel.append(el("option", { value: h, text: l[0].toUpperCase() + l.slice(1) })));
      sel.value = String(sources.hours);
      sel.addEventListener("change", () => { sources.hours = Number(sel.value); sources.data = null; loadSources(); });
      pane.append(
        railTop("All data", "Every index on this host and what it holds over the window: its events, a trend, and when the newest arrived. Open an index for its sourcetypes, hosts and sources. A click on a name searches it, or narrows the search on screen to it.",
          [railTool("refresh", "Count again", () => loadSources(true))]),
        el("p", { class: "rail-intro", text: "Click a name to search it." }),
        el("div", { class: "rail-controls" }, sel),
        railFilter("Filter indexes, sourcetypes, hosts", sources.filter, (v) => { sources.filter = v; renderSourceList(); }),
        el("div", { class: "src-list" }));
    }
    renderSourceList();
    renderHero();
  }
  function renderSourceList() {
    const K = window.Logline;
    const list = $("rail-sources").querySelector(".src-list");
    list.replaceChildren();
    if (sources.error) { list.append(railEmpty("alert", "Could not count the data", sources.error, K.button("Try again", { size: "sm", icon: "refresh", onClick: () => loadSources(true) }))); return; }
    const d = sources.data;
    if (!d) { list.append(sources.loading ? railEmpty("refresh", "Counting", "Looking at what each index holds.", null, true) : el("div")); return; }
    const f = sources.filter;
    const hit = (s) => !f || s.toLowerCase().includes(f);
    const label = windowLabel(d.hours);
    if (!d.indexes.length) {
      list.append(railEmpty("database", `No data in ${label}`, "Nothing arrived in this window. Pick a longer one above, or add an input to start collecting.",
        can("inputs.read") ? K.button("Add data", { size: "sm", icon: "plus", href: "#inputs" }) : null));
      return;
    }
    const summary = el("p", { class: "rail-sum" });
    list.append(summary);
    let shown = 0;
    for (const ix of d.indexes) {
      const nameHit = hit(ix.name);
      const childHit = !nameHit && [ix.sourcetypes, ix.hosts, ix.sources].some((g) => g.some((s) => hit(s.name)));
      if (!nameHit && !childHit) continue;
      shown++;
      const open = sources.open.has(ix.name) || childHit;
      const node = el("div", { class: "src-index" + (open ? " open" : "") });
      node.append(el("div", { class: "src-head" },
        el("button", { type: "button", class: "chev", "aria-expanded": String(open), "aria-label": `${open ? "Hide" : "Show"} what ${ix.name} holds`, title: open ? "Collapse" : "Expand",
          onclick: () => { if (sources.open.has(ix.name)) sources.open.delete(ix.name); else sources.open.add(ix.name); renderSourceList(); } }, K.icon("chevron")),
        el("button", { type: "button", class: "name", text: ix.name, title: `Search index=${ix.name}`, onclick: () => setTerms({ index: ix.name }) }),
        spark(ix.trend),
        el("span", { class: "n", text: fmtCount(ix.count), title: `${fmtNum(ix.count)} events in ${label}` })));
      const plural = (n, w) => `${n}${n >= 20 && w !== "sourcetype" ? "+" : ""} ${w}${n === 1 ? "" : "s"}`;
      node.append(el("div", { class: "src-sub muted", text: `${plural(ix.sourcetypes.length, "sourcetype")}, ${plural(ix.hosts.length, "host")} · ${ix.last ? "newest " + ago(ix.last) : "no events"}` }));
      if (open) {
        const only = (g) => nameHit ? g : g.filter((s) => hit(s.name));
        node.append(el("div", { class: "src-body" },
          sourceGroup("Sourcetypes", only(ix.sourcetypes), (s) => setTerms({ index: ix.name, sourcetype: s.name }), (s) => s.last ? `${fmtNum(s.count)} events, newest ${ago(s.last)}` : fmtNum(s.count)),
          sourceGroup("Hosts", only(ix.hosts), (s) => setTerms({ index: ix.name, host: s.name })),
          sourceGroup("Sources", only(ix.sources), (s) => setTerms({ index: ix.name, source: s.name }))));
      }
      list.append(node);
    }
    summary.replaceChildren(f ? `${shown} of ` : "", el("b", { text: fmtNum(d.indexes.length) }), ` index${d.indexes.length === 1 ? "" : "es"}, `, el("b", { text: fmtNum(d.events) }), ` events in ${label}`);
    if (!shown) list.append(el("div", { class: "rail-note muted", text: `No index, sourcetype, host or source has "${f}" in its name.` }));
  }
  function sourceGroup(title, items, onclick, tip) {
    if (!items.length) return null;
    const box = el("div", { class: "src-group" }, el("h5", { text: `${title} (${items.length}${items.length >= 20 && title !== "Sourcetypes" ? "+" : ""})` }));
    const max = Math.max(1, ...items.map((s) => s.count));
    items.forEach((s) => box.append(el("button", { type: "button", class: "src-row", title: (tip ? tip(s) : `${fmtNum(s.count)} events`) + ". Click to search it.", onclick: () => onclick(s) },
      el("i", { style: `width:calc((100% - 44px) * ${(s.count / max).toFixed(3)})` }),
      el("span", { class: "name", text: s.name || "(empty)" }),
      el("span", { class: "n", text: fmtCount(s.count) }))));
    return box;
  }
  // Puts field=value terms into the search part of the query, each
  // replacing a term for the same field, and runs it: a click in the
  // Sources tab starts a search or narrows the one on screen.
  function setTerms(terms) {
    const q = queryBox.value;
    const idx = findFirstPipe(q);
    let head = (idx < 0 ? q : q.slice(0, idx)).trim();
    const tail = idx < 0 ? "" : " " + q.slice(idx).trim();
    for (const [field, value] of Object.entries(terms)) {
      const re = new RegExp(`(^|\\s)${field}=("(?:[^"\\\\]|\\\\.)*"|\\S+)`);
      const term = `${field}=${quoteValue(value)}`;
      head = re.test(head) ? head.replace(re, `$1${term}`) : (head ? head + " " + term : term);
    }
    queryBox.value = head + tail;
    autosize();
    $("search-form").requestSubmit();
  }

  // History: this account's searches, newest first; a click runs one again.
  const hist = { list: [], loaded: false, filter: "" };
  const RANGES = { "-15m": "Last 15 minutes", "-60m": "Last 60 minutes", "-4h": "Last 4 hours", "-24h": "Last 24 hours", "-7d": "Last 7 days", "-30d": "Last 30 days" };
  const rangeLabel = (e, l) => l === "now" && e === "0" ? "All time" : (l === "now" && RANGES[e]) || `${e} to ${l}`;
  // rangeWords is the range inside a sentence: "the last 24 hours", "all time".
  const rangeWords = (e, l) => l === "now" && e === "0" ? "all time" : l === "now" && RANGES[e] ? "the " + RANGES[e].toLowerCase() : `${e} to ${l}`;
  async function loadHistory() {
    const { ok, body } = await api("/api/history");
    if (ok) { hist.list = body.history || []; hist.loaded = true; }
    renderHistory();
  }
  function renderHistory() {
    const pane = $("rail-history");
    if (!window.Logline || !window.Logline.tip) return;
    if (!pane.querySelector(".rail-top")) {
      pane.append(
        railTop("History", "The searches you ran on this page, newest first, with their range and what they found. Only you see your history. A click runs one again over the same range.",
          [railTool("trash", "Forget them all", async () => {
            if (!hist.list.length || !confirm("Forget your whole search history?")) return;
            await api("/api/history", { method: "DELETE" });
            loadHistory();
          }, "danger")]),
        railFilter("Filter searches", hist.filter, (v) => { hist.filter = v; renderHistoryList(); }),
        el("div", { class: "hist-list" }));
    }
    renderHistoryList();
    renderHero();
  }
  function renderHistoryList() {
    const list = $("rail-history").querySelector(".hist-list");
    list.replaceChildren();
    const f = hist.filter;
    const items = hist.list.filter((e) => !f || e.query.toLowerCase().includes(f));
    if (!hist.list.length) { list.append(railEmpty("history", "No searches yet", "Searches you run here are listed, newest first, to run again with a click.")); return; }
    if (!items.length) { list.append(el("div", { class: "rail-note muted", text: `None of your searches has "${f}" in it.` })); return; }
    for (const e of items) {
      const node = el("div", { class: "hist" },
        el("button", { type: "button", class: "run", title: `Run again over ${rangeWords(e.earliest, e.latest)}`, onclick: () => {
          state.q = e.query; state.earliest = e.earliest; state.latest = e.latest;
          queryBox.value = state.q; autosize(); syncRangeToForm(); writeHash(); runSearch();
        } },
          el("div", { class: "q", text: e.query }),
          el("div", { class: "meta" }, el("span", { text: rangeLabel(e.earliest, e.latest) }), el("span", { text: ago(e.ran_at), title: fmtTime(e.ran_at) }),
            el("span", { text: `${fmtNum(e.count)} ${e.events ? "events" : "rows"}${e.limited ? " (capped)" : ""}` }),
            e.runs > 1 ? el("span", { class: "runs", text: `×${e.runs}`, title: `Run ${e.runs} times` }) : null)),
        railTool("x", "Forget this search", async () => {
          await api(`/api/history/${encodeURIComponent(e.id)}`, { method: "DELETE" });
          loadHistory();
        }, "x danger"));
      list.append(node);
    }
  }

  // A field of the result: its counts are of the events the search
  // returned (the job's field summary), and the popover says so.
  function openFieldPopover(f, anchor) {
    const pop = $("popover");
    const res = cur.res || lastResult;
    pop.replaceChildren(
      el("h4", { text: f.name }),
      el("div", { class: "sub scope", text: `In this search's result: in ${fmtNum(f.count)} of the ${fmtNum(res.count)} events it returned${res.limited ? " (it matched more)" : ""}, ${fmtNum(f.distinct)} distinct value${f.distinct === 1 ? "" : "s"}.` }),
    );
    const t = el("table");
    const top = f.values[0] ? f.values[0].count : 1;
    f.values.forEach((v) => {
      t.append(el("tr", null,
        el("td", { class: "v", text: v.value, title: "add to search", onclick: () => addTerm(f.name, v.value) }),
        el("td", { class: "barcell" }, el("i", { style: `width:${Math.max(2, (100 * v.count) / top)}%` })),
        el("td", { class: "n", text: `${fmtNum(v.count)} (${((100 * v.count) / f.count).toFixed(1)}%)` }),
      ));
    });
    pop.append(t, fieldActions(f.name));
    placePopover(pop, anchor);
  }
  function placePopover(pop, anchor) {
    pop.hidden = false;
    const r = anchor.getBoundingClientRect();
    pop.style.left = Math.min(r.right + 8 + window.scrollX, window.innerWidth - 440) + "px";
    // Next to the anchor, lifted when it would run off the bottom.
    pop.style.top = Math.max(window.scrollY + 8, Math.min(r.top - 4, window.innerHeight - pop.offsetHeight - 12) + window.scrollY) + "px";
  }
  function closePopover() { $("popover").hidden = true; }
  document.addEventListener("click", (e) => {
    if (!$("popover").hidden && !$("popover").contains(e.target) && !e.target.closest(".field")) closePopover();
  });

  // Adds field=value to the search part of the query (before the first pipe).
  function addTerm(field, value) {
    const term = `${field}=${quoteValue(value)}`;
    const q = queryBox.value;
    const idx = findFirstPipe(q);
    queryBox.value = idx < 0 ? `${q.trim()} ${term}` : `${q.slice(0, idx).trim()} ${term} ${q.slice(idx)}`;
    autosize();
    closePopover();
    $("search-form").requestSubmit();
  }
  function findFirstPipe(q) {
    let inStr = false;
    for (let i = 0; i < q.length; i++) {
      const c = q[i];
      if (c === "\\" && inStr) { i++; continue; }
      if (c === '"') inStr = !inStr;
      else if (c === "|" && !inStr) return i;
    }
    return -1;
  }

  // ---- events ----------------------------------------------------------------
  function renderMoreEvents(res, list) {
    const end = Math.min(res.rows.length, shownRows + pageSize);
    for (let i = shownRows; i < end; i++) list.append(eventRow(res.rows[i], res.columns));
    shownRows = end;
    moreEvents(res, list);
  }
  function moreEvents(res, list) {
    const old = $("main").querySelector(".more");
    if (old) old.remove();
    if (shownRows < res.rows.length) {
      $("main").append(el("div", { class: "more" },
        el("button", { text: `Show ${fmtNum(Math.min(pageSize, res.rows.length - shownRows))} more (${fmtNum(shownRows)} of ${fmtNum(res.rows.length)} shown)`, onclick: () => renderMoreEvents(res, list) }),
        res.loading ? el("span", { class: "muted", text: ` loading the rest of ${fmtNum(res.total)}...` }) : null));
    } else if (res.loading) {
      $("main").append(el("div", { class: "more muted", text: `${fmtNum(shownRows)} shown; loading the rest of ${fmtNum(res.total)}...` }));
    }
  }

  // extractSeed is the event a search handed the field extractor.
  let extractSeed = null;
  function eventRow(row, columns) {
    const meta = el("div", { class: "meta" });
    for (const k of ["host", "source", "sourcetype", "index"]) {
      if (row[k] == null) continue;
      meta.append(el("span", { title: "add to search", onclick: () => addTerm(k, row[k]) }, k + " = ", el("b", { text: String(row[k]) })));
    }
    // The field extractor, opened on this event (extract.js).
    if (row.sourcetype != null && typeof row._raw === "string" && row._raw.length <= 32768) {
      meta.append(el("button", { type: "button", class: "linkish extract-link", title: "Pull fields out of events like this one, by pointing at their values",
        onclick: () => { extractSeed = { raw: row._raw, sourcetype: String(row.sourcetype), index: row.index != null ? String(row.index) : "", host: row.host, time: row._time }; location.hash = "#fields/new"; } }, "Extract fields"));
    }
    const body = el("div", { class: "body" }, el("pre", { class: "raw", text: row._raw != null ? String(row._raw) : "" }), meta);
    const node = el("div", { class: "event" }, el("div", { class: "time", text: fmtTime(row._time) }), body);
    let table = null;
    node.querySelector(".time").addEventListener("click", () => {
      node.classList.toggle("open");
      if (table) { table.hidden = !table.hidden; return; }
      table = el("table", { class: "fields" });
      const keys = columns.filter((c) => c !== "_raw" && row[c] != null && row[c] !== "").sort((a, b) => (a.startsWith("_") === b.startsWith("_") ? a.localeCompare(b) : a.startsWith("_") ? -1 : 1));
      for (const k of keys) {
        table.append(el("tr", null, el("td", { text: k }), el("td", { text: fmtCell(row[k]), title: "add to search", onclick: () => addTerm(k, row[k]) })));
      }
      body.append(table);
    });
    return node;
  }

  // ---- the grid ----------------------------------------------------------------
  // Every result that is not an event list: row numbers, sortable
  // columns, numbers right-aligned with a bar for their share of the
  // column's largest (statistics only), times in the local zone, nulls
  // dimmed, long values cut with the full text on hover (Wrap shows
  // them whole). A category cell adds field=value to the search.
  function renderGrid(res, main, opt) {
    const cols = res.columns.filter((c) => !(opt.skip || []).includes(c));
    const rows = res.rows;
    const numeric = cols.map((c) => rows.every((r) => r[c] == null || typeof r[c] === "number") && rows.some((r) => r[c] != null));
    const maxes = cols.map((c, i) => numeric[i] && opt.bars ? Math.max(0, ...rows.map((r) => Math.abs(Number(r[c]) || 0))) : 0);
    const clickable = cols.map((c, i) => !c.startsWith("_") && (res.events || !numeric[i]));
    const wrap = el("div", { class: "table-wrap" + (view.wrap ? " wrap" : "") });
    const table = el("table", { class: "grid results" });
    const tr = el("tr", null, el("th", { class: "rn" }));
    let sortCol = null, sortAsc = true, shown = 0;
    const GRID_STEP = 2000;
    const tbody = el("tbody");
    const footer = el("div", { class: "grid-caption" });
    const sorted = () => {
      const list = rows.slice();
      if (sortCol != null) list.sort((a, b) => cmp(a[sortCol], b[sortCol]) * (sortAsc ? 1 : -1));
      return list;
    };
    const caption = () => {
      const total = res.total || rows.length;
      let text = `${fmtNum(rows.length)} row${rows.length === 1 ? "" : "s"}`;
      if (shown < rows.length) text = `${fmtNum(shown)} of ${text} shown`;
      if (res.loading) text += `; loading the rest of ${fmtNum(total)}`;
      footer.replaceChildren(...[el("span", { text: text }),
        shown < rows.length ? el("button", { class: "linkish", text: `Show ${fmtNum(Math.min(GRID_STEP, rows.length - shown))} more`, onclick: () => fill(false) }) : null].filter(Boolean));
    };
    // fill renders the next step of rows; from the start again when
    // the order changed.
    const fill = (reset = true) => {
      if (reset) { tbody.replaceChildren(); shown = 0; }
      const list = sorted();
      const end = Math.min(list.length, shown + GRID_STEP);
      list.slice(shown, end).forEach((r, k) => {
        const n = shown + k;
        const tdr = el("tr", null, el("td", { class: "rn", text: n + 1 }));
        cols.forEach((c, i) => {
          const v = r[c];
          let td;
          if (v == null || v === "") td = el("td", { class: "null", text: "\u2013" });
          else if (numeric[i]) {
            td = el("td", { class: "num" });
            if (maxes[i] > 0) td.append(el("i", { class: "bar", style: `width:${(100 * Math.abs(v) / maxes[i]).toFixed(1)}%` }));
            td.append(el("span", { text: fmtCell(v) }));
          } else {
            const text = fmtCell(v);
            td = el("td", { class: isTimeString(v) ? "time" : "", text });
            if (text.length > 40) td.title = text;
          }
          if (clickable[i] && v != null && v !== "" && typeof v !== "object") {
            td.classList.add("click");
            td.title = (td.title ? td.title + "\n" : "") + `Add ${c}=${quoteValue(v)} to the search`;
            td.addEventListener("click", () => addTerm(c, v));
          }
          tdr.append(td);
        });
        tbody.append(tdr);
      });
      shown = end;
      caption();
    };
    // Rows that arrive after the first page: a sorted grid starts over so
    // they take their places; an unsorted one only tells the footer.
    res.onRows = () => { if (sortCol != null) fill(true); else caption(); };
    cols.forEach((c, i) => {
      const th = el("th", { class: numeric[i] ? "num" : "", text: c, title: "Sort", onclick: () => {
        if (sortCol === c) sortAsc = !sortAsc; else { sortCol = c; sortAsc = !numeric[i]; }
        [...tr.children].forEach((h) => h.classList.remove("sorted", "asc"));
        th.classList.add("sorted"); if (sortAsc) th.classList.add("asc");
        fill();
      } });
      tr.append(th);
    });
    table.append(el("thead", null, tr), tbody); wrap.append(table); main.append(wrap);
    fill();
    main.append(footer);
  }

  // ---- the chart ----------------------------------------------------------------
  // ECharts over the result's shape: the x column is _time or the first
  // text column, the series are the numeric columns. Drawn in the theme's
  // colours and redrawn on a theme switch; a click on a category adds it
  // to the search, on a time bucket zooms the range to it.
  function disposeChart() { if (chart) { chart.dispose(); chart = null; } }
  const cssVar = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  // Chart tooltips are drawn on the canvas (renderMode "richText"): an
  // HTML tooltip's colour markers are inline styles, which the page's CSP
  // refuses, so the dots went missing and the console logged an error per
  // hover. A formatter's <br> becomes a new line and its <b> is dropped.
  function canvasTooltip(option) {
    const tip = option && option.tooltip;
    if (!tip || tip.renderMode) return option;
    tip.renderMode = "richText";
    if (tip.borderWidth == null) tip.borderWidth = 1;
    if (tip.padding == null) tip.padding = 8;
    tip.textStyle = { fontSize: 12, lineHeight: 18, ...(tip.textStyle || {}) };
    if (typeof tip.formatter === "function") {
      const f = tip.formatter;
      tip.formatter = (...args) => String(f(...args)).replace(/<br\s*\/?>/gi, "\n").replace(/<\/?b>/gi, "");
    }
    return option;
  }
  function resultChart(res, type) {
    const box = el("div", { class: "chart-box" });
    const holder = el("div", { class: "chart echart" }, box);
    setTimeout(() => drawChart(box, res, type), 0);
    return holder;
  }
  function drawChart(box, res, type) {
    if (!box.isConnected || typeof echarts === "undefined") return;
    disposeChart();
    const s = shapeOf(res);
    const palette = []; for (let i = 1; i <= 10; i++) palette.push(cssVar("--chart-" + i));
    const text = cssVar("--text"), muted = cssVar("--muted"), border = cssVar("--border"), panel = cssVar("--panel");
    chart = echarts.init(box, null, { renderer: "canvas" });
    const legend = s.series.length > 1 || type === "pie";
    const option = {
      color: palette, backgroundColor: "transparent", animationDuration: 400,
      textStyle: { color: text, fontFamily: "system-ui, -apple-system, Segoe UI, Roboto, sans-serif" },
      tooltip: { backgroundColor: panel, borderColor: border, textStyle: { color: text }, confine: true },
      legend: { show: legend, textStyle: { color: muted }, type: "scroll", bottom: 0, icon: "circle", itemWidth: 9, itemHeight: 9, pageTextStyle: { color: muted }, pageIconColor: muted, pageIconInactiveColor: border },
    };
    const axis = { axisLine: { lineStyle: { color: border } }, axisTick: { show: false }, axisLabel: { color: muted }, splitLine: { lineStyle: { color: border, type: "dashed" } } };
    const cat = (r) => r[s.x] == null ? "null" : String(r[s.x]);
    if (type === "pie") {
      const val = s.series[0];
      let data = s.rows.map((r) => ({ name: cat(r), value: Number(r[val]) || 0 })).sort((a, b) => b.value - a.value);
      if (data.length > 12) { const rest = data.slice(12).reduce((a, d) => a + d.value, 0); data = data.slice(0, 12); data.push({ name: "other", value: rest }); }
      option.tooltip.trigger = "item";
      option.tooltip.formatter = (x) => `${x.marker} ${x.name}: <b>${fmtNum(x.value)}</b> (${x.percent}%)`;
      option.legend = { ...option.legend, orient: "vertical", right: 0, top: "middle", bottom: null };
      option.series = [{ type: "pie", data, radius: ["44%", "72%"], center: ["40%", "50%"], padAngle: 1.5, avoidLabelOverlap: true,
        itemStyle: { borderRadius: 6, borderColor: panel, borderWidth: 2 },
        label: { show: true, color: muted, formatter: "{b}\n{d}%", fontSize: 11 }, labelLine: { lineStyle: { color: border } },
        emphasis: { scale: true, scaleSize: 6 } }];
      chart.setOption(canvasTooltip(option));
      chart.on("click", (x) => { if (x.name !== "other" && x.name !== "null") addTerm(s.x, x.name); });
      return;
    }
    const horizontal = type === "bar";
    const catAxis = { type: "category", data: s.timed ? undefined : s.rows.map(cat), ...axis, splitLine: { show: false }, axisLabel: { color: muted, hideOverlap: true, overflow: "truncate", width: horizontal ? 140 : 90 } };
    const timeAxis = { type: "time", ...axis, splitLine: { show: false } };
    const valAxis = { type: "value", ...axis, axisLine: { show: false }, min: 0, axisLabel: { color: muted, formatter: (v) => fmtNum(v) } };
    option.grid = { left: 8, right: 16, top: 16, bottom: legend ? 30 : 8, containLabel: true };
    option.tooltip.trigger = "axis";
    option.tooltip.axisPointer = { type: type === "line" || type === "area" ? "line" : "shadow", lineStyle: { color: muted } };
    option.tooltip.valueFormatter = (v) => fmtCell(v);
    if (s.timed) option.tooltip.formatter = (items) => fmtTime(items[0].axisValue) + items.map((i) => `<br>${i.marker} ${i.seriesName}: <b>${fmtCell(i.value[1])}</b>`).join("");
    option.xAxis = horizontal ? valAxis : (s.timed ? timeAxis : catAxis);
    option.yAxis = horizontal ? { ...catAxis, inverse: true } : valAxis;
    const span = s.timed && s.rows.length > 1 ? new Date(s.rows[1]._time) - new Date(s.rows[0]._time) : 0;
    option.series = s.series.map((name, i) => {
      const color = palette[i % palette.length];
      const data = s.rows.map((r) => s.timed ? [new Date(r._time), r[name] == null ? null : Number(r[name])] : (r[name] == null ? null : Number(r[name])));
      if (type === "column" || type === "bar") {
        return { name, type: "bar", data, barMaxWidth: 40, emphasis: { focus: "series" },
          itemStyle: { borderRadius: horizontal ? [0, 4, 4, 0] : [4, 4, 0, 0], color: new echarts.graphic.LinearGradient(0, 0, horizontal ? 1 : 0, horizontal ? 0 : 1, [{ offset: 0, color }, { offset: 1, color: withAlpha(color, 0.55) }]) } };
      }
      return { name, type: "line", data, smooth: 0.3, showSymbol: s.rows.length <= 60, symbol: "circle", symbolSize: 5, connectNulls: false,
        lineStyle: { width: 2.2, color }, itemStyle: { color }, emphasis: { focus: "series" },
        areaStyle: type === "area" ? { color: new echarts.graphic.LinearGradient(0, 0, 0, 1, [{ offset: 0, color: withAlpha(color, 0.45) }, { offset: 1, color: withAlpha(color, 0.02) }]) } : undefined };
    });
    chart.setOption(canvasTooltip(option));
    chart.on("click", (x) => {
      if (x.componentType !== "series") return;
      if (s.timed) {
        const start = new Date(x.value[0]), end = new Date(start.getTime() + (span || 60000));
        state.earliest = isoLocal(start); state.latest = isoLocal(end);
        syncRangeToForm(); writeHash(); runSearch();
      } else if (x.name !== "null") addTerm(s.x, x.name);
    });
  }
  function withAlpha(hex, a) {
    const m = /^#([0-9a-f]{6})$/i.exec(hex);
    if (!m) return hex;
    const n = parseInt(m[1], 16);
    return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
  }
  theme.listeners.push(() => { if (chart && lastResult && view.chart) { const box = chart.getDom(); drawChart(box, lastResult, view.chart); } });
  window.addEventListener("resize", () => { if (chart) chart.resize(); });

  function cmp(a, b) {
    if (a == null && b == null) return 0;
    if (a == null) return -1;
    if (b == null) return 1;
    if (typeof a === "number" && typeof b === "number") return a - b;
    return String(a).localeCompare(String(b), undefined, { numeric: true });
  }

  const PALETTE = ["#2563eb", "#16a34a", "#d97706", "#dc2626", "#7c3aed", "#0891b2", "#db2777", "#65a30d", "#ea580c", "#4f46e5"];
  function lineChart(res, series, width) {
    const W = Math.max(300, (width || $("main").clientWidth) - 22), H = 220, padL = 50, padR = 10, padT = 10, padB = 22;
    const rows = res.rows;
    const xs = rows.map((r) => new Date(r._time).getTime());
    const x0 = Math.min(...xs), x1 = Math.max(...xs);
    let max = 0;
    for (const r of rows) for (const s of series) max = Math.max(max, r[s] || 0);
    max = max || 1;
    const X = (t) => padL + ((W - padL - padR) * (t - x0)) / Math.max(1, x1 - x0);
    const Y = (v) => padT + (H - padT - padB) * (1 - v / max);
    const svg = svgEl("svg", { viewBox: `0 0 ${W} ${H}` });
    for (let g = 0; g <= 4; g++) {
      const y = padT + ((H - padT - padB) * g) / 4;
      svg.append(svgEl("line", { class: "axis", x1: padL, y1: y, x2: W - padR, y2: y }));
      const t = svgEl("text", { x: padL - 6, y: y + 4, "text-anchor": "end" }); t.textContent = fmtNum(Math.round(max * (1 - g / 4))); svg.append(t);
    }
    series.forEach((s, i) => {
      const d = rows.map((r, j) => `${j ? "L" : "M"}${X(xs[j]).toFixed(1)},${Y(r[s] || 0).toFixed(1)}`).join(" ");
      svg.append(svgEl("path", { d, stroke: PALETTE[i % PALETTE.length] }));
    });
    const ticks = Math.min(6, rows.length);
    for (let i = 0; i < ticks; i++) {
      const idx = Math.floor((i * (rows.length - 1)) / Math.max(1, ticks - 1));
      const t = svgEl("text", { x: X(xs[idx]), y: H - 6, "text-anchor": i === ticks - 1 ? "end" : "start" });
      t.textContent = shortTime(rows[idx]._time, rows.length > 1 ? xs[1] - xs[0] : 0); svg.append(t);
    }
    const legend = el("div", { class: "legend" });
    series.forEach((s, i) => legend.append(el("span", null, el("i", { style: `background:${PALETTE[i % PALETTE.length]}` }), s)));
    return el("div", { class: "chart" }, svg, legend);
  }

  // ---- generic grid ----------------------------------------------------------
  function grid(cols, rows, cellFn) {
    const wrap = el("div", { class: "table-wrap" }), t = el("table", { class: "grid" }), tr = el("tr");
    cols.forEach((c) => tr.append(el("th", { text: c })));
    t.append(el("thead", null, tr));
    const tb = el("tbody");
    rows.forEach((r) => {
      const x = el("tr");
      cols.forEach((c) => {
        const custom = cellFn && cellFn(c, r);
        x.append(custom ? el("td", null, custom) : el("td", { text: r[c] == null ? "" : String(r[c]) }));
      });
      tb.append(x);
    });
    t.append(tb); wrap.append(t); return wrap;
  }

  // The Inputs page is in page-inputs.js (window.LoglineInputs).

  // Settings > Sourcetypes and Settings > Workbench are in page-sourcetypes.js
  // (window.LoglineSourcetypes).

  // ---- formatters the Health and Cluster pages share ----------------------
  const fmtBytes = (b) => {
    if (!b) return "0 B";
    const u = ["B", "KiB", "MiB", "GiB", "TiB"]; let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return `${b < 10 ? b.toFixed(1) : Math.round(b)} ${u[i]}`;
  };
  const fmtDuration = (s) => {
    if (s < 60) return `${s}s`;
    if (s < 3600) return `${Math.floor(s / 60)}m`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
    return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
  };
  const badge = (status) => el("span", { class: "badge " + status, text: status });
  // The Health page (the services, checks, running searches, ingest and
  // trends) is in page-health.js (window.LoglineHealth); the Cluster page is
  // below.

  // ---- cluster page -----------------------------------------------------------
  // What this node knows about its cluster (docs/CLUSTER.md, "Watching
  // it"): the nodes and their Keepers, each shard from one of its
  // replicas, the replicas as the search picker sees them, the replicated
  // tables, the insert queue, the leader and the backups.
  let clusterTimer = null;
  const replicaFit = (r) => r.ok && !r.read_only && r.delay_s <= 30;
  async function renderClusterPage() {
    const { ok, body } = await api("/api/cluster");
    if (!ok) { $("cluster-summary").textContent = body.error || "failed"; return; }
    const c = body, notice = $("cluster-notice");
    if (!c.in_cluster) {
      $("cluster-summary").textContent = "This host is not in a cluster.";
      notice.textContent = "logline cluster init --addr IP makes it the first node; cluster bundle and cluster join add the others (docs/CLUSTER.md).";
      notice.hidden = false;
      for (const id of ["cluster-nodes", "cluster-shards", "cluster-keepers", "cluster-replicas", "cluster-tables", "cluster-facts", "cluster-order", "cluster-tls"]) if ($(id)) $(id).replaceChildren();
      return;
    }
    notice.hidden = true;
    const keepers = c.keepers || [], tables = c.tables || [], replicas = c.replicas || [], shards = c.shards || [], q = c.insert_queue;
    const inQuorum = keepers.filter((k) => k.state === "leader" || k.state === "follower" || k.state === "standalone").length;
    const mixed = new Set(c.nodes.map((n) => n.engine).filter(Boolean)).size > 1;
    const status = tables.some((t) => t.read_only || t.error) || shards.some((s) => s.error) || (q && q.broken_files) ? "fail"
      : (!c.quorum || inQuorum < keepers.length || replicas.some((r) => r.checked && !replicaFit(r)) || (q && q.files) || mixed || c.upgrade) ? "warn" : "ok";
    $("cluster-summary").replaceChildren(badge(status), ` ${c.name}: ${c.nodes.length} nodes, ${shards.length} shard${shards.length === 1 ? "" : "s"}, ${inQuorum} of ${keepers.length} Keepers in the quorum, this node ${c.this}, checked ${fmtTime(c.checked_at).slice(11, 19)}`);
    const keeperByNode = Object.fromEntries(keepers.map((k) => [k.node, k]));
    const keeperText = (k) => !k ? "none" : k.error ? `${k.id}: not answering` : `${k.id}: ${k.state || "not in the quorum"}${k.state === "leader" ? `, ${k.synced_followers} of ${k.followers} followers in sync` : ""}`;
    // What each node runs, from its record (D234-5): an engine before
    // 1.3.0 leaves none.
    const versionText = (n) => !n.engine ? "no record" : `${n.engine}${n.clickhouse ? ", ClickHouse " + n.clickhouse : ""}${n.vector ? ", Vector " + n.vector : ""}${n.stale ? ", last seen " + fmtTime(n.seen).slice(0, 16) : ""}`;
    // Each node at a glance (its Keeper, its replica, its engine's
    // record, drained or moving) and, for operations.run, its actions
    // (ops.js): every one shows its preview first.
    const actions = can("operations.run") && window.LoglineOps;
    const cols = ["node", "address", "roles", "shard", "keeper", "health", "versions"].concat(actions ? ["actions"] : []);
    const noKeeper = (n) => n.roles.includes("data") ? "none" : "none (no events)";
    const openChange = (action, n) => {
      const box = $("cluster-change");
      window.LoglineOps.changeFlow(box, action, Object.assign({ this: n.name === c.this, here: c.this }, n), () => renderClusterPage());
      box.scrollIntoView({ block: "nearest" });
    };
    $("cluster-nodes").replaceChildren(grid(cols, c.nodes.map((n) => Object.assign({}, n, {
      node: n.name + (n.this ? " (this node)" : "") + (n.leader ? ", leader" : ""),
      address: n.addr + (n.moving ? ` (moving to ${n.moving})` : ""), roles: n.roles.join(", "), shard: n.shard ? String(n.shard) : "",
      keeper: keeperByNode[n.name] ? keeperText(keeperByNode[n.name]) : noKeeper(n), versions: versionText(n) })), (col, r) => {
      if (col === "health") return el("span", { class: "node-health" }, badge(r.health || "unknown"), (r.problems || []).length ? el("span", { class: "muted", text: " " + r.problems.join("; ") }) : null);
      if (col === "actions") return window.LoglineOps.nodeButtons(c, r, openChange);
      return null;
    }));
    if (actions) window.LoglineOps.resumeChange($("cluster-change"), () => renderClusterPage());
    const shardState = (s) => s.error ? s.error : s.node ? `${s.active_replicas} of ${s.total_replicas} replicas active, ${s.delay_s} s behind` : "read on a data node";
    // A shard on its way out (#327): out of the routing while its events
    // move, then out of cluster.xml until its nodes go.
    const retiring = Object.fromEntries((c.retiring || []).map((r) => [r.shard, r]));
    const openShard = (action, target) => {
      const box = $("cluster-change");
      window.LoglineOps.changeFlow(box, action, Object.assign({ here: c.this }, target), () => renderClusterPage());
      box.scrollIntoView({ block: "nearest" });
    };
    $("cluster-shards").replaceChildren(shards.length
      ? grid(["shard", "nodes", "read on", "events", "size", "parts", "state"].concat(actions ? [""] : []), shards.map((s) => ({ shard: String(s.shard), _s: s, nodes: (s.nodes || []).join(", "), "read on": s.node || "", events: s.node ? fmtNum(s.rows) : "", size: s.node ? fmtBytes(s.bytes) : "", parts: s.node ? fmtNum(s.parts) : "", state: shardState(s) })), (col, r) => {
        const ret = retiring[r._s.shard];
        if (col === "state" && ret) return el("span", { class: "node-health" }, el("span", { class: "badge warn", text: ret.emptied ? "emptied" : "being removed" }), el("span", { class: "muted", text: ` since ${fmtDate(ret.started)}, by ${ret.by}; ${shardState(r._s)}` }));
        if (col === "" && actions) return window.LoglineOps.shardButton(c, r._s, openShard);
        return null;
      })
      : el("p", { class: "muted", text: "No data node yet." }));
    // The join bundles waiting to be used, each with its Cancel (#328).
    const joinsBox = $("cluster-joins");
    if (joinsBox && window.LoglineOps) {
      joinsBox.hidden = !(c.joins || []).length;
      joinsBox.replaceChildren(el("h3", { text: "Join bundles waiting" }),
        el("p", { class: "muted small-note", text: "Each reserves a place in the membership for a day: the data nodes admit its address and upgrades refuse while it waits. Cancel takes it back, everywhere, and deletes its file on the node that made it." }),
        window.LoglineOps.bundleTable(c, openShard));
    }
    $("cluster-tables").replaceChildren(tables.length
      ? grid(["table", "replicas", "behind", "queue", "state"], tables.map((t) => ({ table: `${t.database}.${t.table}`, replicas: t.replicated ? `${t.active_replicas} of ${t.total_replicas} active` : "not replicated", behind: `${t.delay_s} s`, queue: String(t.queue), state: t.error ? t.error : (t.read_only ? "read-only" : "ok") })))
      : el("p", { class: "muted", text: "This node holds no replica." }));
    const replicaText = (r) => replicaFit(r) ? "takes searches" : r.error ? r.error : r.read_only ? "read-only" : r.ok ? `${r.delay_s} s behind` : "not probed yet";
    $("cluster-replicas").replaceChildren(replicas.length
      ? grid(["replica", "shard", "searches", "behind", "queue", "checked"], replicas.map((r) => ({ replica: r.node + (r.local ? " (this node)" : ""), shard: r.shard ? String(r.shard) : "", searches: replicaText(r), behind: `${r.delay_s} s`, queue: String(r.queue), checked: r.checked && !r.checked.startsWith("0001") ? fmtTime(r.checked).slice(11, 19) : "" })))
      : el("p", { class: "muted", text: "This engine searches its own replica alone." }));
    const kv = [["Leader", !c.leader ? "unknown" : c.leader.error ? `unknown: ${c.leader.error}` : c.leader.valid ? `${c.leader.node}${c.leader.this ? " (this node)" : ""}` : "no engine holds the lease"]];
    if (c.backup) {
      kv.push(["Nightly backup", c.backup.nightly ? `this node takes it${c.backup.shard ? " for shard " + c.backup.shard : ""}` : `${c.backup.node ? "node " + c.backup.node : "the leader"} takes it${c.backup.shard ? " for shard " + c.backup.shard : ""}`]);
      for (const sb of c.backup.shards || []) kv.push([`Shard ${sb.shard}'s last backup`, `${sb.name || "unnamed"} on ${sb.node}, ${fmtDate(sb.time)}${sb.ok ? (sb.copy_error ? ", its copy failed: " + sb.copy_error : "") : ", failed: " + (sb.error || "")}`]);
      kv.push(["Last backup here", c.backup.name ? `${c.backup.name}, ${fmtDate(c.backup.time)}${c.backup.ok ? "" : ", failed: " + (c.backup.error || "")}` : "none yet"]);
    }
    if (q) kv.push(["Insert queue here", !q.files && !q.broken_files ? "empty" : `${fmtNum(q.files)} waiting for a shard (${fmtBytes(q.bytes)})${q.broken_files ? `, ${fmtNum(q.broken_files)} refused for good` : ""}${q.last_error ? ", last error: " + q.last_error : ""}`]);
    if (c.upgrade) kv.push(["Upgrade under way", `to ${c.upgrade.target}, started on ${c.upgrade.started_by} ${fmtDate(c.upgrade.started)}; done: ${(c.upgrade.nodes || []).map((n) => n.node).join(", ") || "none"}`]);
    else if (mixed) kv.push(["Versions", `${c.versions}: an upgrade is under way, or was left unfinished`]);
    kv.push(["Cluster", `${c.name} (${c.id}), made ${fmtDate(c.created)}`]);
    $("cluster-facts").replaceChildren(el("dl", { class: "kv" }, ...kv.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })])));
    // The upgrade order, and for operations.run or upgrades.run the steps: the
    // upgrade check, a join bundle, a rebalance (ops.js).
    // The encryption of the cluster's own traffic (clustertls.js).
    if (window.LoglineClusterTLS) window.LoglineClusterTLS.render($("cluster-tls"), c);
    if (window.LoglineOps) {
      window.LoglineOps.clusterOrder($("cluster-order"), c);
      if (can("operations.run") || can("upgrades.run")) window.LoglineOps.clusterSteps($("cluster-steps"), c);
      // A node's upgrade that is running, followed again (upgrade.js).
      if (can("upgrades.run") && window.LoglineUpgrade) window.LoglineUpgrade.clusterResume(c);
    }
    clearTimeout(clusterTimer);
    clusterTimer = setTimeout(() => { if (!$("page-cluster").hidden) renderClusterPage(); }, 30000);
  }
  $("cluster-refresh").addEventListener("click", renderClusterPage);

  async function showServiceLogs(name) {
    const box = $("service-logs");
    box.replaceChildren(el("div", { class: "bar" }, el("b", { text: name + " logs" }), el("span", { class: "muted", text: "loading" })));
    box.hidden = false;
    const res = await fetch(`/api/services/${name}/logs?lines=200`, { headers: { "X-Logline-Client": "web" } });
    const text = await res.text();
    const pre = el("pre", { text: res.ok ? text : (JSON.parse(text).error || text) });
    box.replaceChildren(el("div", { class: "bar" }, el("b", { text: name + ": last 200 journal lines" }), el("span", { class: "spacer" }),
      el("button", { class: "small", text: "Close", onclick: () => { box.hidden = true; } })), pre);
    pre.scrollTop = pre.scrollHeight;
  }

  // ---- account page --------------------------------------------------------
  function showSecret(box, label, secret, note) {
    box.replaceChildren(el("div", null, label + " "), el("code", { text: secret }), el("span", { class: "muted", text: note }));
    box.hidden = false;
  }
  async function renderAccountPage() {
    $("must-change").hidden = !(me && me.must_change_password);
    const sso = !!(me && me.provider);
    $("password-form").hidden = sso; $("password-heading").hidden = sso;
    $("sso-account-note").hidden = !sso;
    if (sso) $("sso-account-note").textContent = `You sign in through ${me.provider}. Your password lives with your identity provider, and your roles (${(me.roles || [me.role]).join(", ")}) come from your directory groups at each sign-in.`;
    $("password-msg").hidden = true;
    if (window.LoglineTokens) window.LoglineTokens.reset();
    $("token-secret").hidden = true;
    if (can("tokens.write")) renderTokens();
    renderLinks();
  }
  // linkOutcome is what a provider's callback sent back after a link
  // (?linked=<id> or ?link_error=...), shown once on the Account page.
  let linkOutcome = null;
  async function renderLinks() {
    const box = $("links-section");
    box.hidden = !me || !!me.provider;
    if (box.hidden) return;
    const msg = $("links-msg");
    msg.hidden = true;
    if (linkOutcome) {
      msg.textContent = linkOutcome.error ? "The provider could not be linked: " + linkOutcome.error : `Linked ${linkOutcome.linked}. You can now sign in to this account through it.`;
      msg.className = "msg " + (linkOutcome.error ? "bad" : "ok"); msg.hidden = false;
      linkOutcome = null;
    }
    const { ok, body } = await api("/api/auth/providers");
    const providers = (ok && body.providers) || [];
    const links = me.links || [];
    if (!providers.length && !links.length) { $("links-table").replaceChildren(el("p", { class: "muted", text: "No identity provider is turned on." })); return; }
    const say = (text, good) => { msg.textContent = text; msg.className = "msg " + (good ? "ok" : "bad"); msg.hidden = false; };
    const refresh = async () => { const r = await api("/api/auth/me"); if (r.ok) { me.links = r.body.user.links; } renderLinks(); };
    const rows = providers.map((p) => {
      const l = links.find((x) => x.provider === p.id);
      return { _p: p, _l: l, provider: p.name || p.id, type: p.type, linked: l ? `as ${l.username || l.subject}, ${fmtDate(l.linked_at)}` : "not linked" };
    });
    for (const l of links) if (!providers.some((p) => p.id === l.provider)) rows.push({ _l: l, provider: l.provider, type: "", linked: `as ${l.username || l.subject} (the provider is off)` });
    $("links-table").replaceChildren(grid(["provider", "type", "linked", ""], rows, (c, r) => {
      if (c !== "") return null;
      if (r._l) return el("button", { class: "small danger", text: "Unlink", onclick: async () => {
        if (!confirm(`Stop signing in to this account through ${r.provider}?`)) return;
        const res = await api(`/api/auth/link/${encodeURIComponent(r._l.provider)}`, { method: "DELETE" });
        if (!res.ok) { say(res.body.error, false); return; }
        refresh();
      } });
      if (r._p.type === "ldap") {
        const user = el("input", { placeholder: "directory username", autocomplete: "off", style: "width: 12em" });
        const pass = el("input", { type: "password", placeholder: "directory password", autocomplete: "off", style: "width: 12em" });
        const form = el("form", { class: "form inline" }, user, pass, el("button", { class: "small primary", type: "submit", text: "Link" }));
        form.addEventListener("submit", async (e) => {
          e.preventDefault();
          const res = await api(`/api/auth/link/${encodeURIComponent(r._p.id)}`, { body: { username: user.value.trim(), password: pass.value } });
          pass.value = "";
          if (!res.ok) { say(res.body.error, false); return; }
          say(`Linked ${r.provider}. You can now sign in to this account through it.`, true);
          me.links = res.body.user.links; renderLinks();
        });
        return form;
      }
      return el("button", { class: "small", text: "Link", onclick: async () => {
        const res = await api(`/api/auth/link/${encodeURIComponent(r._p.id)}`, { method: "POST", body: {} });
        if (!res.ok) { say(res.body.error, false); return; }
        location.href = res.body.redirect;
      } });
    }));
  }
  $("password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const msg = $("password-msg");
    if ($("pw-new").value !== $("pw-repeat").value) { msg.textContent = "The new passwords do not match."; msg.className = "msg bad"; msg.hidden = false; return; }
    const { ok, body } = await api("/api/auth/password", { body: { current: $("pw-current").value, new: $("pw-new").value } });
    msg.textContent = ok ? "Password changed." : body.error; msg.className = "msg " + (ok ? "ok" : "bad"); msg.hidden = false;
    if (ok) {
      $("password-form").reset();
      me.must_change_password = false;
      $("must-change").hidden = true;
      $("tokens-section").hidden = !can("tokens.write");
      if (can("tokens.write")) renderTokens();
    }
  });
  // The tokens table and builder are tokens.js (window.LoglineTokens).
  function renderTokens() { if (window.LoglineTokens) window.LoglineTokens.render(); }

  // ---- users page (users.write) ---------------------------------------------
  // The role picker lists the roles the server has, custom ones included.
  // An account's own index list, when it has one, replaces its role's;
  // changing it needs roles.write.
  const indexText = (list) => list.length ? list.join(", ") : "none";
  const parseIndexes = (text) => text.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean);
  async function renderUsersPage() {
    const [{ ok, body }, rs] = await Promise.all([api("/api/users"), api("/api/roles")]);
    if (!ok) { $("users-table").replaceChildren(el("p", { class: "error", text: body.error })); return; }
    const roles = rs.ok ? rs.body.roles : [];
    const byName = Object.fromEntries(roles.map((r) => [r.name, r]));
    const picker = $("user-role"), keep = picker.value || "user";
    picker.replaceChildren(...roles.map((r) => el("option", { value: r.name, text: r.name })));
    picker.value = byName[keep] ? keep : (byName.user ? "user" : (roles[0] && roles[0].name));
    const rows = body.users.map((u) => ({ ...u, "display name": u.display_name || "", "last login": fmtDate(u.last_login) || "never",
      "sign-in": u.provider ? "SSO: " + u.provider : "local" + ((u.links || []).length ? ", linked: " + u.links.map((l) => l.provider).join(", ") : ""),
      status: u.disabled ? "disabled" : (u.must_change_password ? "must change password" : "active") }));
    const editor = el("div", { class: "card", hidden: "" });
    const editLimits = (u) => {
      const f = limitFields(u.search_limits, null, false, "the roles'");
      const msg = el("div", { class: "msg", hidden: "" });
      const fail = (res) => { msg.textContent = res.body.error; msg.className = "msg bad"; msg.hidden = false; };
      const form = el("form", { class: "form wide", autocomplete: "off" },
        el("p", { class: "muted small-note", text: `The account's own search limits: each one set wins over its roles', lower or higher; blank keeps the roles' value. The hourly quotas count the searches started and the rows ClickHouse read in the last hour.` }),
        f.row, msg,
        el("div", { class: "actions" }, el("button", { class: "primary", type: "submit", text: "Save" }),
          el("button", { type: "button", text: "Use the roles' limits", onclick: async () => {
            const res = await api(`/api/users/${encodeURIComponent(u.name)}`, { method: "PATCH", body: { search_limits: {} } });
            if (!res.ok) return fail(res);
            renderUsersPage();
          } }),
          el("button", { type: "button", text: "Close", onclick: () => { editor.hidden = true; } })));
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const res = await api(`/api/users/${encodeURIComponent(u.name)}`, { method: "PATCH", body: { search_limits: f.value() } });
        if (!res.ok) return fail(res);
        renderUsersPage();
      });
      editor.replaceChildren(el("h3", { text: "Search limits for " + u.name }), form);
      editor.hidden = false;
      editor.scrollIntoView({ block: "nearest" });
    };
    const table = grid(["name", "display name", "sign-in", "role", "indexes", "limits", "status", "last login", ""], rows,
      (c, u) => {
        if (c === "limits") {
          const own = limitText(u.search_limits);
          const box = el("span", null, own ? el("span", { text: own }) : el("span", { class: "muted", text: "the roles'" }));
          if (can("roles.write") && u.name !== me.name) box.append(" ", el("button", { class: "small", text: "Edit", onclick: () => editLimits(u) }));
          return box;
        }
        if (c === "role" && u.provider) {
          return el("span", { title: "Set from the directory groups " + (u.groups || []).join(", ") + " through the SSO group mapping at each sign-in", text: (u.roles || [u.role]).join(", ") });
        }
        if (c === "role") {
          const sel = el("select", { class: "small" });
          roles.forEach((r) => sel.append(el("option", { value: r.name, text: r.name })));
          if (!byName[u.role]) sel.append(el("option", { value: u.role, text: u.role + " (missing)" }));
          sel.value = u.role;
          sel.disabled = u.name === me.name;
          sel.addEventListener("change", async () => {
            const res = await api(`/api/users/${encodeURIComponent(u.name)}`, { method: "PATCH", body: { role: sel.value } });
            if (!res.ok) alert(res.body.error);
            renderUsersPage();
          });
          return sel;
        }
        if (c === "indexes") {
          const own = Array.isArray(u.indexes);
          const role = byName[u.role];
          const box = el("span", null, own ? el("span", { text: indexText(u.indexes) })
            : el("span", { class: "muted", text: role ? `${indexText(role.indexes)} (role)` : "none" }));
          if (can("roles.write") && u.name !== me.name) {
            box.append(" ", el("button", { class: "small", text: "Edit", onclick: async () => {
              const text = prompt(`Indexes ${u.name} may search, separated by commas; * is every ordinary index, _* the platform's own, and * a wildcard in a name. Leave empty for none; type "role" to use the role's list.`,
                own ? u.indexes.join(", ") : "role");
              if (text === null) return;
              const indexes = text.trim().toLowerCase() === "role" ? null : parseIndexes(text);
              const res = await api(`/api/users/${encodeURIComponent(u.name)}`, { method: "PATCH", body: { indexes } });
              if (!res.ok) alert(res.body.error);
              renderUsersPage();
            } }));
          }
          return box;
        }
        if (c === "") {
          const box = el("span");
          if (u.name !== me.name) {
            box.append(el("button", { class: "small", text: u.disabled ? "Enable" : "Disable", onclick: async () => {
              const res = await api(`/api/users/${encodeURIComponent(u.name)}`, { method: "PATCH", body: { disabled: !u.disabled } });
              if (!res.ok) alert(res.body.error);
              renderUsersPage();
            } }));
          }
          if (!u.provider) box.append(el("button", { class: "small", text: "Reset password", onclick: async () => {
            if (!confirm(`Reset the password of ${u.name}? Their sessions end and they must pick a new one at next sign-in.`)) return;
            const res = await api(`/api/users/${encodeURIComponent(u.name)}/password`, { body: {} });
            if (!res.ok) { alert(res.body.error); return; }
            showSecret($("user-secret"), `Temporary password for ${u.name}:`, res.body.password, "Give it to them over a safe channel; it is not stored and cannot be shown again.");
            renderUsersPage();
          } }));
          for (const l of u.links || []) {
            box.append(el("button", { class: "small", text: "Unlink " + l.provider, title: `${u.name} also signs in through ${l.provider} as ${l.username || l.subject}`, onclick: async () => {
              if (!confirm(`Stop ${u.name} signing in through ${l.provider}? They can link it again from their Account page.`)) return;
              const res = await api(`/api/users/${encodeURIComponent(u.name)}/links/${encodeURIComponent(l.provider)}`, { method: "DELETE" });
              if (!res.ok) alert(res.body.error);
              renderUsersPage();
            } }));
          }
          if (u.name !== me.name) {
            box.append(el("button", { class: "small danger", text: "Delete", onclick: async () => {
              if (!confirm(`Delete ${u.name} and their tokens?`)) return;
              const res = await api(`/api/users/${encodeURIComponent(u.name)}`, { method: "DELETE" });
              if (!res.ok) alert(res.body.error);
              renderUsersPage();
            } }));
          }
          return box;
        }
        return null;
      });
    $("users-table").replaceChildren(table, editor);
  }
  $("user-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const body = { name: $("user-name").value.trim(), display_name: $("user-display").value.trim(), role: $("user-role").value };
    if ($("user-password").value) body.password = $("user-password").value;
    const res = await api("/api/users", { body });
    if (!res.ok) { alert(res.body.error); return; }
    $("user-form").reset();
    if (res.body.password) showSecret($("user-secret"), `Temporary password for ${res.body.user.name}:`, res.body.password, "They must change it at first sign-in. It is not stored and cannot be shown again.");
    else $("user-secret").hidden = true;
    renderUsersPage();
  });

  // ---- roles page (roles.write) ---------------------------------------------
  // Every role with what it holds, an editor for one at a time, and the
  // SSO group mapping. The admin role is fixed; the other built-ins take
  // a new index list and description but keep their capabilities.
  let roleCache = null;
  // limitText says a role's or an account's own search limits in a few words.
  const limitText = (l) => !l ? "" : [l.concurrent ? `${fmtNum(l.concurrent)} at once` : "", l.jobs ? `${fmtNum(l.jobs)} jobs` : "", l.max_events ? `${fmtNum(l.max_events)} events` : "",
    l.subsearch_rows ? `subsearches ${fmtNum(l.subsearch_rows)} rows` : "", l.subsearch_seconds ? `subsearches ${fmtNum(l.subsearch_seconds)} s` : "",
    l.searches_per_hour ? `${fmtNum(l.searches_per_hour)} searches an hour` : "", l.rows_per_hour ? `${fmtNum(l.rows_per_hour)} rows an hour` : ""].filter(Boolean).join(", ");
  // limitFields edits a set of search limits (a role's, or an account's
  // own): blank is the default, the engine's or the roles'. value() reads
  // them back for the API.
  function limitFields(lim, defs, disabled, blank) {
    lim = lim || {}; defs = defs || {};
    const numIn = (v, ph) => el("input", { type: "number", min: "0", step: "1", value: v ? String(v) : "", placeholder: ph, style: "width: 11em" });
    const def = (v) => v != null ? `${blank} ${fmtNum(v)}` : blank;
    const quota = blank === "default" ? "no quota" : blank;
    const f = {
      concurrent: numIn(lim.concurrent, defs.per_user != null ? `${blank} ${defs.per_user}, admins ${defs.per_admin}` : blank),
      jobs: numIn(lim.jobs, def(defs.jobs_per_user)),
      max_events: numIn(lim.max_events, def(defs.max_events)),
      subsearch_rows: numIn(lim.subsearch_rows, def(defs.subsearch_rows)),
      subsearch_seconds: numIn(lim.subsearch_seconds, def(defs.subsearch_seconds)),
      searches_per_hour: numIn(lim.searches_per_hour, quota),
      rows_per_hour: numIn(lim.rows_per_hour, quota),
    };
    Object.values(f).forEach((i) => { i.disabled = disabled; });
    const row = el("div", { class: "form inline limits" },
      el("label", null, "Searches at once", f.concurrent), el("label", null, "Search jobs held", f.jobs), el("label", null, "Raw events per search", f.max_events),
      el("label", null, "Rows per subsearch", f.subsearch_rows), el("label", null, "Seconds per subsearch", f.subsearch_seconds),
      el("label", null, "Searches an hour", f.searches_per_hour), el("label", null, "Rows read an hour", f.rows_per_hour));
    const value = () => Object.fromEntries(Object.entries(f).map(([k, i]) => [k, Number(i.value) || 0]));
    return { row, value };
  }
  async function renderRolesPage() {
    const [{ ok, body }, caps] = await Promise.all([api("/api/roles"), api("/api/searches", { noAuthRedirect: true })]);
    if (!ok) { $("roles-table").replaceChildren(el("p", { class: "error", text: body.error })); return; }
    roleCache = body;
    roleCache.caps = caps.ok ? caps.body : {};
    $("role-editor").hidden = true;
    const rows = body.roles.map((r) => ({ ...r, kind: r.builtin ? "built-in" : "custom", indexes: indexText(r.indexes), limits: limitText(r.search_limits),
      capabilities: r.capabilities.length + " of " + body.capabilities.length, changed: fmtDate(r.updated_at) + (r.updated_by ? " by " + r.updated_by : "") }));
    $("roles-table").replaceChildren(grid(["name", "kind", "description", "accounts", "indexes", "capabilities", "limits", "changed", ""], rows, (c, r) => {
      if (c !== "") return null;
      return el("button", { class: "small", text: r.name === "admin" ? "View" : "Edit", onclick: () => editRole(body.roles.find((x) => x.name === r.name)) });
    }));
    renderSSO();
  }
  function editRole(role) {
    const box = $("role-editor"), caps = roleCache.capabilities;
    const isNew = !role;
    role = role || { name: "", description: "", capabilities: ["search", "dashboards.read"], indexes: ["*"], builtin: false, accounts: 0 };
    const fixed = role.name === "admin";
    const name = el("input", { value: role.name, required: "", pattern: "[a-z][a-z0-9_\\-]{0,31}", placeholder: "analyst" });
    if (!isNew) name.disabled = true;
    const desc = el("input", { value: role.description || "", placeholder: "what this role is for" });
    const idx = el("input", { value: role.indexes.join(", "), placeholder: "web, app-*, *" });
    desc.disabled = idx.disabled = fixed;
    // The role's own search limits; blank is the engine's default.
    const limits = limitFields(role.search_limits, roleCache.caps, fixed, "default");
    const limitsRow = limits.row;
    const limitsNote = el("p", { class: "muted small-note", text: "The role's own search limits; blank takes the engine's default (Settings, Search limits), and no quota for the hourly ones. An account with several roles gets the most generous value of each, so a role without a quota leaves it none. An account may carry its own (Settings, Users)." });
    const checks = caps.map((c) => {
      const cb = el("input", { type: "checkbox" });
      cb.checked = role.capabilities.includes(c.name);
      cb.disabled = role.builtin;
      return { name: c.name, cb, row: el("label", { class: "cap" + (c.reserved ? " reserved" : "") }, cb, el("code", { text: c.name }), el("span", { class: "muted", text: c.description + (c.reserved ? " (not built yet)" : "") })) };
    });
    const msg = el("div", { class: "msg", hidden: "" });
    const save = el("button", { class: "primary", type: "submit", text: isNew ? "Create role" : "Save" });
    save.hidden = fixed;
    const form = el("form", { class: "form", autocomplete: "off" },
      el("label", null, "Name", name), el("label", null, "Description", desc),
      el("label", null, "Indexes (comma separated; * every ordinary index, _* the platform's own)", idx),
      limitsRow, limitsNote,
      el("div", { class: "caps" }, ...checks.map((c) => c.row)),
      msg,
      el("div", { class: "actions" }, save,
        !isNew && !role.builtin ? el("button", { class: "danger", type: "button", text: "Delete role", onclick: async () => {
          if (!confirm(`Delete the role ${role.name}?`)) return;
          const res = await api(`/api/roles/${encodeURIComponent(role.name)}`, { method: "DELETE" });
          if (!res.ok) { msg.textContent = res.body.error; msg.className = "msg bad"; msg.hidden = false; return; }
          renderRolesPage();
        } }) : null,
        el("button", { type: "button", text: "Close", onclick: () => { box.hidden = true; } })));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const payload = { description: desc.value.trim(), indexes: parseIndexes(idx.value),
        search_limits: limits.value() };
      // The page knows the capabilities split from services.control: its list is taken as written.
      if (!role.builtin) { payload.capabilities = checks.filter((c) => c.cb.checked).map((c) => c.name); payload.exact_capabilities = true; }
      const res = isNew ? await api("/api/roles", { body: { name: name.value.trim(), ...payload } })
        : await api(`/api/roles/${encodeURIComponent(role.name)}`, { method: "PATCH", body: payload });
      if (!res.ok) { msg.textContent = res.body.error; msg.className = "msg bad"; msg.hidden = false; return; }
      renderRolesPage();
    });
    const note = fixed ? "The admin role holds every capability and every index and cannot be changed."
      : role.builtin ? "A built-in role: its capabilities move with the engine; its indexes and description can be changed." : "";
    // replaceChildren renders a null as the text "null", unlike el().
    box.replaceChildren(el("h3", { text: isNew ? "New role" : "Role " + role.name }), ...(note ? [el("p", { class: "muted", text: note })] : []), form);
    box.hidden = false;
    box.scrollIntoView({ block: "nearest" });
  }
  $("role-new").addEventListener("click", () => editRole(null));

  async function renderSSO() {
    const { ok, body } = await api("/api/sso/mapping");
    const box = $("sso-mapping");
    if (!ok) { box.replaceChildren(el("p", { class: "error", text: body.error })); return; }
    const m = body.sso, roleNames = roleCache.roles.map((r) => r.name);
    const rows = Object.entries(m.groups || {}).sort().map(([g, rs]) => ({ g, rs: rs.join(", ") }));
    const list = el("div", { class: "sso-rows" });
    const addRow = (g, rs) => {
      const group = el("input", { value: g || "", placeholder: "directory group" });
      const roles = el("input", { value: rs || "", placeholder: "roles, comma separated" });
      const row = el("div", { class: "sso-row" }, group, roles, el("button", { class: "small", type: "button", text: "Remove", onclick: () => row.remove() }));
      row._get = () => [group.value.trim(), parseIndexes(roles.value)];
      list.append(row);
    };
    rows.forEach((r) => addRow(r.g, r.rs));
    if (!rows.length) addRow("", "");
    const def = el("select", null, el("option", { value: "", text: "none" }), ...roleNames.map((r) => el("option", { value: r, text: r })));
    def.value = m.default_role || "";
    const deny = el("input", { type: "checkbox" });
    deny.checked = !!m.deny_unmapped;
    const msg = el("div", { class: "msg", hidden: "" });
    const form = el("form", { class: "form", autocomplete: "off" }, list,
      el("div", { class: "actions" }, el("button", { class: "small", type: "button", text: "Add a group", onclick: () => addRow("", "") })),
      el("label", null, "Default role for an account no group maps", def),
      el("label", { class: "inline-check" }, deny, " Refuse the sign-in of an account no group maps"),
      msg, el("button", { class: "primary", type: "submit", text: "Save mapping" }));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const groups = {};
      for (const row of list.children) {
        const [g, rs] = row._get();
        if (g && rs.length) groups[g] = rs;
      }
      const res = await api("/api/sso/mapping", { method: "PUT", body: { groups, default_role: def.value, deny_unmapped: deny.checked } });
      msg.textContent = res.ok ? "Saved." : res.body.error; msg.className = "msg " + (res.ok ? "ok" : "bad"); msg.hidden = false;
    });
    box.replaceChildren(form);
  }

  // ---- health, routing, boot ---------------------------------------------
  // ---- settings ------------------------------------------------------------
  // Everything that is configuration rather than data, under one menu in
  // the top bar and a list down the side of the page. The API decides what
  // an account may do; the menu only shows the entries whose capability
  // the account holds, so a readonly account sees Account and About.

  const SETTINGS = [
    { id: "account", label: "Account", render: () => renderAccountPage() },
    { id: "users", label: "Users", cap: "users.write", render: () => renderUsersPage() },
    { id: "roles", label: "Roles and SSO", cap: "roles.write", render: () => renderRolesPage() },
    { id: "auth", label: "Authentication", cap: "settings.write", render: () => renderAuthPage() },
    // Who may connect to the listeners (firewall.js, docs/FIREWALL.md).
    { id: "firewall", label: "Firewall", cap: "settings.write", render: () => window.LoglineFirewall.page($("firewall-body")) },
    { id: "sourcetypes", label: "Sourcetypes", cap: "inputs.read", render: () => window.LoglineSourcetypes.render($("sourcetypes-body")) },
    { id: "workbench", label: "Workbench", cap: "sourcetypes.workbench", render: () => window.LoglineSourcetypes.workbench($("workbench-body")) },
    { id: "indexes", label: "Indexes", cap: "settings.write", render: () => window.LoglineIndexes.render() },
    { id: "storage", label: "Storage and backups", cap: "settings.write", render: () => window.LoglineStorage.page($("storage-body")) },
    // What is done when a disk or the memory fills (guard.js,
    // docs/RESOURCE-PROTECTION.md).
    { id: "guard", label: "Resource protection", cap: "settings.write", render: () => window.LoglineGuard.page($("guard-body")) },
    { id: "backups", label: "Backups", cap: "operations.run", render: () => window.LoglineBackups.page($("backups-body")) },
    { id: "retention", label: "Retention", cap: "settings.write", render: () => window.LoglineOps.retention($("retention-body")) },
    { id: "limits", label: "Search limits", cap: "settings.write", render: () => window.LoglineLimits.page($("limits-body")) },
    { id: "tune", label: "Tune", cap: "operations.run", render: () => window.LoglineOps.tune($("tune-body")) },
    { id: "mail", label: "Email", cap: "settings.write", render: () => window.LoglineMail.page($("mail-body")) },
    { id: "destinations", label: "Chat and paging", cap: "settings.write", render: () => window.LoglineNotify.settings($("destinations-body")) },
    { id: "egress", label: "Outbound and proxy", cap: "settings.write", render: () => window.LoglineEgress.settings($("egress-body")) },
    { id: "lookups", label: "Lookups", cap: "search", render: () => window.LoglineLookups.render() },
    { id: "macros", label: "Macros", cap: "search", render: () => window.LoglineMacros.page($("macros-body")) },
    // The field extractor is a page of its own (extract.js), for the
    // width of its preview.
    { id: "fields", label: "Field extractions", cap: "search", href: "#fields" },
    // Summaries are a page of their own too (summaries.js).
    { id: "summaries", label: "Summaries", cap: "search", href: "#summaries" },
    // The Agents page is a page of its own (agents.js), for a fleet's
    // width; the entry opens it, and an old #settings/agents link lands there.
    { id: "agents", label: "Collectors", cap: "agents.read", href: "#agents" },
    { id: "service", label: "Service", cap: "services.control", render: () => window.LoglineService.page($("service-body")) },
    { id: "upgrade", label: "Upgrade", cap: "upgrades.run", render: () => window.LoglineUpgrade.settingsPage($("upgrade-body")) },
    // The platform's own vulnerabilities are a page of their own
    // (vulns.js), for the findings' width and side panel.
    { id: "vulns", label: "Vulnerabilities", cap: "settings.write", href: "#vulns" },
    { id: "config", label: "Configuration", cap: "config.history", render: () => window.LoglineConfig.page($("config-body")) },
    { id: "about", label: "About", render: () => window.LoglineAbout.page($("about-body")) },
  ];
  const settingsVisible = () => SETTINGS.filter((s) => !s.cap || can(s.cap));
  function buildSettingsMenu() {
    const entries = settingsVisible();
    $("settings-list").replaceChildren(...entries.map((s) => el("a", { href: s.href || "#settings/" + s.id, role: "menuitem", text: s.label, onclick: closeMenu })));
    $("settings-nav").replaceChildren(...entries.map((s) => el("a", { href: s.href || "#settings/" + s.id, id: "setnav-" + s.id, text: s.label })));
    $("settings-menu").hidden = false;
  }
  function closeMenu() { $("settings-list").hidden = true; $("nav-settings").setAttribute("aria-expanded", "false"); }
  $("nav-settings").addEventListener("click", (e) => {
    e.stopPropagation();
    const open = $("settings-list").hidden;
    $("settings-list").hidden = !open;
    $("nav-settings").setAttribute("aria-expanded", String(open));
    if (open) { const first = $("settings-list").querySelector("a"); if (first) first.focus(); }
  });
  document.addEventListener("click", (e) => { if (!$("settings-menu").contains(e.target)) closeMenu(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeMenu(); });

  function routeSettings(sub) {
    const entries = settingsVisible();
    // The License page is gone (Logline needs no license since 1.9.0):
    // an old link or bookmark to it lands on About.
    if (sub === "license") { sub = "about"; history.replaceState(null, "", "#settings/about"); }
    let cur = entries.find((s) => s.id === sub);
    if (!cur) { cur = entries[0]; history.replaceState(null, "", "#settings/" + cur.id); }
    if (cur.href) { location.replace(cur.href); return; }
    for (const s of SETTINGS) {
      const sec = $("set-" + s.id);
      if (sec) sec.hidden = s !== cur;
      const a = $("setnav-" + s.id);
      if (a) a.classList.toggle("active", s === cur);
    }
    cur.render();
  }

  // What the engine runs with, read once and kept for half a minute.
  let settingsCache = null;
  async function loadSettings() {
    if (settingsCache) return settingsCache;
    const res = await api("/api/settings");
    settingsCache = res.ok ? res.body : { error: res.body.error || "settings unavailable" };
    setTimeout(() => { settingsCache = null; }, 30000);
    return settingsCache;
  }
  const kvList = (pairs) => el("dl", { class: "kv" }, ...pairs.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", null, v)]));
  const settingsNote = (where) => el("p", { class: "muted", text: `Set in ${where}; the engine reads it when it starts. Changing it from this page is not built yet.` });
  const fmtSecs = (s) => fmtDuration(Number(s) || 0);
  // The docs are published on logline.cloud (the repository is private): docs/SEARCH-LIMITS.md is /docs/search-limits.
  const docURL = (page) => `https://logline.cloud/docs/${String(page).replace(/\.md$/i, "").toLowerCase()}`;
  const docLink = (page, text) => el("a", { href: docURL(page), target: "_blank", rel: "noopener noreferrer", text: text || `docs/${page}` });
  const failed = (box, text) => box.replaceChildren(el("p", { class: "error", text }));

  async function renderAuthPage() {
    const box = $("auth-body"), st = await loadSettings();
    if (st.error) return failed(box, st.error);
    const a = st.auth || {};
    box.replaceChildren(
      el("h3", { text: "Local accounts" }),
      kvList([
        ["Passwords", `at least ${a.min_password_length} characters, hashed with argon2id; a password an administrator set must be changed at the first sign-in`],
        ["Lockout", `${a.max_failures} failed sign-ins lock the username and the client address, for ${fmtSecs(a.lockout_s)} at first and longer on every further failure; a restart clears lockouts`],
        ["Sessions", `end after ${fmtSecs(a.session_ttl_s)}, or after ${fmtSecs(a.session_idle_s)} idle`],
        ["API tokens", "every account makes its own on the Account page: search or full, narrowed to some indexes, capabilities or one saved search, with or without shared results, with an optional expiry"],
      ]),
      settingsNote("the engine's defaults"),
      el("h3", { text: "Single sign-on" }),
      el("p", { class: "muted", text: "OpenID Connect (Okta, Microsoft Entra ID, any issuer), SAML 2.0 and LDAP or Active Directory. An account is made at its first sign-in and gets the roles its directory groups map to on the Roles page; it has no password here. Test a provider before turning it on. A local admin always signs in, whatever the provider does." }),
      el("div", { id: "providers-box" }),
      el("p", null, "The ", el("a", { href: "#settings/roles", text: "SSO group mapping" }), " on the Roles page says which roles an account gets from its directory groups."),
      el("p", { class: "muted" }, "Details: ", docLink("AUTH.md"), "."));
    renderProviders();
  }

  // ---- SSO providers (settings.write) -----------------------------------------
  // The providers with an editor for one at a time and a tester: OIDC
  // checks discovery and tries a real sign-in in a new tab; LDAP binds the
  // service account, or signs a user in and shows the groups and roles.
  let providerCache = null;
  async function renderProviders() {
    const box = $("providers-box");
    if (!box) return;
    const { ok, body } = await api("/api/sso/providers");
    if (!ok) return failed(box, body.error);
    providerCache = body;
    const rows = body.providers.map((p) => ({ ...p, where: p.type === "oidc" ? p.issuer : p.type === "saml" ? p.idp_entity_id : p.url, status: p.enabled ? "on" : "off",
      changed: fmtDate(p.updated_at) + (p.updated_by ? " by " + p.updated_by : "") }));
    const table = rows.length ? grid(["id", "name", "type", "where", "status", "changed", ""], rows, (c, r) => c === "" ? el("span", null,
      el("button", { class: "small", text: "Edit", onclick: () => editProvider(body.providers.find((p) => p.id === r.id)) }),
      el("button", { class: "small", text: "Test", onclick: () => testProvider(body.providers.find((p) => p.id === r.id)) })) : null)
      : el("p", { class: "muted", text: "No provider yet." });
    const pub = el("input", { value: body.public_url || "", placeholder: body.redirect_base });
    const pubMsg = el("span", { class: "msg", hidden: "" });
    const pubForm = el("form", { class: "form inline", autocomplete: "off" },
      el("label", null, "Public URL (how browsers reach this engine; the OIDC redirect URL and the SAML endpoints are built from it)", pub),
      el("button", { class: "primary", type: "submit", text: "Save" }), pubMsg);
    pubForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const res = await api("/api/sso/public-url", { method: "PUT", body: { public_url: pub.value.trim() } });
      pubMsg.textContent = res.ok ? "Saved." : res.body.error; pubMsg.className = "msg " + (res.ok ? "ok" : "bad"); pubMsg.hidden = false;
      if (res.ok) renderProviders();
    });
    // Behind a reverse proxy: the addresses whose forwarding headers the
    // engine believes, so lockouts and the audit log see the client and
    // the redirect URL the browser's scheme and host.
    const prox = el("input", { value: (body.trusted_proxies || []).join(", "), placeholder: "10.0.0.5, 192.168.0.0/16", style: "min-width: 24em" });
    const proxMsg = el("span", { class: "msg", hidden: "" });
    const proxForm = el("form", { class: "form inline", autocomplete: "off" },
      el("label", null, "Trusted proxies (addresses or networks whose X-Forwarded-For, X-Forwarded-Proto and X-Forwarded-Host are believed)", prox),
      el("button", { class: "primary", type: "submit", text: "Save" }), proxMsg);
    proxForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const res = await api("/api/sso/trusted-proxies", { method: "PUT", body: { trusted_proxies: prox.value.split(/[\s,]+/).filter(Boolean) } });
      proxMsg.textContent = res.ok ? "Saved." : res.body.error; proxMsg.className = "msg " + (res.ok ? "ok" : "bad"); proxMsg.hidden = false;
      if (res.ok) renderProviders();
    });
    const seen = el("p", { class: "muted small-note" }, `This request reached the engine from ${body.client_ip || "an unknown address"}` +
      (body.forwarded_from ? ` through the trusted proxy at ${body.forwarded_from}.` : (body.trusted_proxies || []).length ? ", not through a trusted proxy." : "; behind a proxy, every client shares the proxy's address until it is trusted here."));
    box.replaceChildren(table,
      el("p", null, el("button", { class: "small", type: "button", text: "Add an OIDC provider", onclick: () => editProvider({ type: "oidc", preset: "okta" }) }), " ",
        el("button", { class: "small", type: "button", text: "Add a SAML provider", onclick: () => editProvider({ type: "saml", preset: "okta-saml" }) }), " ",
        el("button", { class: "small", type: "button", text: "Add an LDAP provider", onclick: () => editProvider({ type: "ldap", preset: "ad" }) })),
      el("section", { id: "provider-editor", class: "panel", hidden: "" }),
      el("section", { id: "provider-test", class: "panel", hidden: "" }),
      pubForm, proxForm, seen);
  }
  const presetFor = (name) => (providerCache.presets || []).find((p) => p.name === name);
  function editProvider(p) {
    const box = $("provider-editor"), isNew = !p.id, type = p.type;
    p = { scopes: [], ...p };
    const f = {};
    const input = (key, label, opts = {}) => {
      const n = el(opts.textarea ? "textarea" : "input", { value: opts.textarea ? null : (p[key] == null ? "" : String(p[key])), placeholder: opts.placeholder || "", type: opts.type || null, autocomplete: "off" });
      if (opts.textarea) n.value = p[key] || "";
      f[key] = n;
      return el("label", null, label, n);
    };
    const check = (key, label) => {
      const n = el("input", { type: "checkbox" });
      n.checked = !!p[key]; f[key] = n;
      return el("label", { class: "inline-check" }, n, " " + label);
    };
    const id = el("input", { value: p.id || "", required: "", pattern: "[a-z][a-z0-9\\-]{0,31}", placeholder: type === "oidc" ? "okta" : type === "saml" ? "saml" : "ad" });
    if (!isNew) id.disabled = true;
    const presets = (providerCache.presets || []).filter((x) => x.type === type);
    const preset = el("select", null, ...presets.map((x) => el("option", { value: x.name, text: x.label })));
    preset.value = p.preset || presets[0].name;
    const note = el("p", { class: "muted" });
    const redirect = el("code"), acs = el("code"), spMeta = el("code"), spEntity = el("code");
    const updateRedirect = () => {
      const pid = encodeURIComponent(id.value.trim() || "<id>"), base = providerCache.redirect_base;
      redirect.textContent = base + "/api/auth/oidc/" + pid + "/callback";
      acs.textContent = base + "/api/auth/saml/" + pid + "/acs";
      spMeta.textContent = base + "/api/auth/saml/" + pid + "/metadata";
      spEntity.textContent = (f.sp_entity_id && f.sp_entity_id.value.trim()) || spMeta.textContent;
    };
    const applyPreset = (fillAll) => {
      const d = presetFor(preset.value);
      note.textContent = d ? d.note : "";
      if (!d) return;
      for (const [k, v] of Object.entries(d.defaults)) {
        if (!f[k] || f[k].type === "checkbox") continue;
        const cur = f[k].value.trim();
        if (fillAll || !cur) f[k].value = Array.isArray(v) ? v.join(", ") : v;
      }
    };
    preset.addEventListener("change", () => applyPreset(true));
    id.addEventListener("input", updateRedirect);
    const secretNote = (set) => set ? "leave empty to keep the stored one" : "";
    let fields;
    if (type === "oidc") {
      fields = [
        input("issuer", "Issuer URL", { placeholder: "https://example.okta.com/oauth2/default" }),
        el("div", { class: "two" }, input("client_id", "Client id"), input("client_secret", "Client secret", { type: "password", placeholder: secretNote(p.client_secret_set) })),
        input("scopes", "Scopes (comma separated)"),
        el("div", { class: "two" }, input("username_claim", "Username claim"), input("groups_claim", "Groups claim")),
        el("div", { class: "two" }, input("name_claim", "Display name claim"), input("email_claim", "E-mail claim")),
        check("graph_groups", "Read the groups from Microsoft Graph when the token says they did not fit (Entra; needs User.Read; always on for the Entra preset)"),
        el("p", { class: "muted" }, "Redirect URL to register at the provider: ", redirect),
      ];
      f.scopes.value = (p.scopes || []).join(", ");
    } else if (type === "saml") {
      fields = [
        input("idp_metadata_url", "Identity provider metadata URL (fetched when saved; https)", { placeholder: "https://idp.example.com/metadata" }),
        input("idp_metadata", "Or the metadata XML, pasted (fills the three fields below)", { textarea: true }),
        el("div", { class: "two" }, input("idp_entity_id", "Identity provider entity id", { placeholder: "https://idp.example.com/metadata" }), input("idp_sso_url", "Single sign-on URL (HTTP-Redirect binding)", { placeholder: "https://idp.example.com/sso" })),
        input("idp_cert_pem", "Signing certificate(s), PEM or base64", { textarea: true }),
        el("div", { class: "two" }, input("sp_entity_id", "This engine's entity id (empty: the metadata URL below)"), input("name_id_format", "NameID format asked for (empty: the provider's choice)", { placeholder: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress" })),
        el("div", { class: "two" }, input("username_attr", "Username attribute (empty: the NameID)"), input("group_attr", "Groups attribute")),
        el("div", { class: "two" }, input("display_attr", "Display name attribute"), input("email_attr", "E-mail attribute")),
        check("allow_sha1", "Allow SHA-1 signatures (for a provider that cannot sign with SHA-256)"),
        check("sign_requests", "Sign the requests with this engine's key (the key is made when this is saved; register the metadata again)"),
        check("want_encrypted", "Want the assertions encrypted for this engine's key, and refuse them in the clear (an encrypted one opens either way once there is a key)"),
        check("single_logout", "Single logout: signing out here signs out at the provider, and the provider's logout requests end the sessions here (needs the provider's single logout service in its metadata)"),
        el("label", null, "How the response comes back", (() => { const sel = el("select", null, el("option", { value: "", text: "posted by the browser (HTTP-POST)" }), el("option", { value: "artifact", text: "fetched from the provider by artifact (needs its artifact resolution service)" })); sel.value = p.binding || ""; f.binding = sel; return sel; })()),
        check("allow_idp_initiated", "Accept sign-ins started at the provider (a tile on its portal). Each assertion is taken once and the relay state only as a path here, but another site can still sign a browser in as someone else: leave this off unless the portal needs it"),
        p.sp_cert ? el("p", { class: "muted" }, "This engine's certificate for the provider is in the metadata below. ",
          el("button", { type: "button", class: "small", text: "Renew the key", onclick: async () => {
            if (!confirm("Make a new key? The provider must read this engine's metadata again before signed requests verify; the old key still opens encrypted assertions until the next renewal.")) return;
            const res = await api(`/api/sso/providers/${encodeURIComponent(p.id)}/sp-key`, { method: "POST", body: {} });
            alert(res.ok ? "A new key was made; its certificate's SHA-256 is " + res.body.sp_certificate.fingerprint + "." : res.body.error);
          } })) : null,
        el("p", { class: "muted" }, "Register at the provider: the ACS URL (reply URL) ", acs, ", the entity id (audience) ", spEntity, "; or point it at this engine's metadata ", spMeta),
      ];
      f.sp_entity_id.addEventListener("input", updateRedirect);
    } else {
      fields = [
        input("url", "Directory URL", { placeholder: "ldaps://dc.example.com" }),
        el("div", { class: "two" }, check("start_tls", "StartTLS (for ldap:// URLs)"), check("insecure_skip_verify", "Skip certificate verification (lab only)")),
        input("ca_pem", "CA certificate (PEM) that signed the directory's certificate, when not a public one", { textarea: true }),
        el("div", { class: "two" }, input("bind_dn", "Service account DN (empty: bind as the user with the template below)", { placeholder: "cn=logline,ou=service,dc=example,dc=com" }), input("bind_password", "Service account password", { type: "password", placeholder: secretNote(p.bind_password_set) })),
        input("base_dn", "Base DN the users are searched under", { placeholder: "dc=example,dc=com" }),
        el("div", { class: "two" }, input("user_filter", "User filter ({username} is the name typed)"), input("user_dn_template", "User DN template, without a service account", { placeholder: "uid={username},ou=people,dc=example,dc=com" })),
        el("div", { class: "two" }, input("username_attr", "Username attribute"), input("display_attr", "Display name attribute")),
        el("div", { class: "two" }, input("email_attr", "E-mail attribute"), input("group_attr", "Group attribute on the user (memberOf)")),
        el("div", { class: "two" }, input("group_base_dn", "Group base DN (empty: the base DN)"), input("group_name_attr", "Group name attribute")),
        input("group_filter", "Group filter ({dn} and {username} are the user's)"),
      ];
    }
    const msg = el("div", { class: "msg", hidden: "" });
    const form = el("form", { class: "form provider-form", autocomplete: "off" },
      el("div", { class: "two" }, el("label", null, "Id (in URLs and on the accounts it signs in; fixed once made)", id), el("label", null, "Preset", preset)),
      note,
      el("div", { class: "two" }, input("name", "Name (what the sign-in button says)", { placeholder: type === "ldap" ? "Corporate directory" : "Okta" }), input("timeout_s", "Timeout in seconds (empty: 10)", { type: "number" })),
      check("enabled", "Enabled: shown on the sign-in screen"),
      ...fields, msg,
      el("div", { class: "actions" }, el("button", { class: "primary", type: "submit", text: isNew ? "Create provider" : "Save" }),
        !isNew ? el("button", { class: "danger", type: "button", text: "Delete provider", onclick: async () => {
          if (!confirm(`Delete the provider ${p.id}? Accounts it made stay and can no longer sign in.`)) return;
          const res = await api(`/api/sso/providers/${encodeURIComponent(p.id)}`, { method: "DELETE" });
          if (!res.ok) { msg.textContent = res.body.error; msg.className = "msg bad"; msg.hidden = false; return; }
          renderProviders();
        } }) : null,
        el("button", { type: "button", text: "Close", onclick: () => { box.hidden = true; } })));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = { type, preset: preset.value };
      for (const [k, n] of Object.entries(f)) {
        if (n.type === "checkbox") body[k] = n.checked;
        else if (k === "scopes") body[k] = parseIndexes(n.value);
        else if (k === "timeout_s") body[k] = Number(n.value) || 0;
        else body[k] = n.value.trim();
      }
      const res = await api(`/api/sso/providers/${encodeURIComponent(id.value.trim())}`, { method: "PUT", body });
      if (!res.ok) { msg.textContent = res.body.error; msg.className = "msg bad"; msg.hidden = false; return; }
      await renderProviders();
      testProvider(res.body.provider);
    });
    applyPreset(false);
    updateRedirect();
    box.replaceChildren(el("h3", { text: isNew ? `New ${type.toUpperCase()} provider` : "Provider " + p.id }), form);
    box.hidden = false;
    box.scrollIntoView({ block: "nearest" });
  }
  function testProvider(p) {
    const box = $("provider-test");
    const out = el("div");
    const show = (r) => {
      const parts = [];
      if (r.steps) parts.push(el("ul", { class: "steps" }, ...r.steps.map((s) => el("li", { class: s.ok ? "ok" : "bad" }, el("code", { text: s.step }), el("span", { text: s.detail || "" })))));
      if (r.error) parts.push(el("p", { class: "msg bad", text: r.error }));
      if (r.discovery) parts.push(kvList([["Issuer", r.discovery.issuer], ["Authorization", r.discovery.authorization_endpoint], ["Token", r.discovery.token_endpoint], ["UserInfo", r.discovery.userinfo_endpoint || "none"], ["Scopes supported", (r.discovery.scopes_supported || []).join(", ") || "not listed"], ["Claims supported", (r.discovery.claims_supported || []).join(", ") || "not listed"]]));
      if (r.saml) parts.push(kvList([["Identity provider", r.saml.idp_entity_id], ["Single sign-on URL", r.saml.idp_sso_url],
        ["Certificates", (r.saml.certificates || []).map((c) => `${c.subject} (${c.key_bits} bits, until ${fmtDate(c.not_after)}, SHA-256 ${c.fingerprint.slice(0, 16)}…)`).join("; ") || "none"],
        ["Metadata URL", r.saml.metadata_url ? r.saml.metadata_url + (r.saml.metadata_fresh ? " (matches what is stored)" : " (differs: save again to take it)") : "none; the settings were typed"],
        ["This engine's entity id", r.saml.endpoints.entity_id], ["ACS URL", r.saml.endpoints.acs_url], ["Metadata", r.saml.endpoints.metadata_url], ["NameID format asked for", r.saml.name_id_format || "the provider's choice"]]));
      if (r.signed) parts.push(el("p", { class: "muted", text: `Signed: the ${r.signed === "both" ? "response and the assertion" : r.signed}; NameID ${r.name_id || "none"}${r.name_id_format ? " (" + r.name_id_format.split(":").pop() + ")" : ""}.` }));
      if (r.identity) parts.push(kvList([["Username", r.identity.username], ["Display name", r.identity.display_name || ""], ["E-mail", r.identity.email || ""], ["Subject", r.identity.subject], ["Groups", (r.identity.groups || []).join(", ") || "none"],
        ["Roles the mapping gives", r.roles_error ? "none: " + r.roles_error : (r.roles || []).join(", ")], ["Account here", r.account || "none yet; made at the first sign-in"]]));
      for (const w of r.warnings || []) parts.push(el("p", { class: "msg bad", text: "Note: " + w }));
      if (r.ok && !r.error) parts.push(el("p", { class: "msg ok", text: r.identity ? "The sign-in works." : r.saml ? "The settings are usable; try a sign-in to be sure." : "The provider answers." }));
      out.replaceChildren(...parts);
    };
    const run = async (body) => {
      out.replaceChildren(el("p", { class: "muted", text: "Testing..." }));
      const res = await api(`/api/sso/providers/${encodeURIComponent(p.id)}/test`, { body: body || {} });
      if (!res.ok) { out.replaceChildren(el("p", { class: "msg bad", text: res.body.error })); return; }
      show(res.body);
    };
    let controls;
    if (p.type === "oidc" || p.type === "saml") {
      controls = el("div", { class: "actions" },
        el("button", { class: "small", type: "button", text: p.type === "oidc" ? "Check discovery" : "Check the settings", onclick: () => run() }),
        el("button", { class: "small", type: "button", text: "Try a sign-in in a new tab", onclick: () => window.open(`/api/sso/providers/${encodeURIComponent(p.id)}/try`, "_blank", "noopener") }),
        el("span", { class: "muted", text: "The try signs you in at the provider and shows what came back (the identity, the claims, the roles it maps to) without making an account or changing your session." }));
    } else {
      const user = el("input", { placeholder: "a directory username", autocomplete: "off" }), pass = el("input", { type: "password", placeholder: "its password", autocomplete: "off" });
      controls = el("div", { class: "form inline" }, el("label", null, "Username", user), el("label", null, "Password", pass),
        el("button", { class: "small", type: "button", text: "Test sign-in", onclick: () => run({ username: user.value.trim(), password: pass.value }) }),
        el("button", { class: "small", type: "button", text: "Test connection only", onclick: () => run() }));
    }
    box.replaceChildren(el("h3", { text: "Test " + p.id }), controls, out, el("p", null, el("button", { class: "small", type: "button", text: "Close", onclick: () => { box.hidden = true; } })));
    box.hidden = false;
    box.scrollIntoView({ block: "nearest" });
    if (p.type === "oidc" || p.type === "saml") run();
  }

  // Settings > Indexes is in page-indexes.js (window.LoglineIndexes).

  // Settings > Lookups is in page-lookups.js (window.LoglineLookups).

  // The settings pages that moved to page-<id>.js build on these.
  Object.assign(window.LoglineApp = window.LoglineApp || {}, {
    loadSettings, resetSettings: () => { settingsCache = null; }, showServiceLogs, fmtSecs, checkHealth, postCase,
    // page-health.js
    fmtDuration, badge, lineChart, cssVar, withAlpha, bugReportForm,
  });

  // ---- support cases (docs/SELF-LOGGING.md, "Sending a bundle") ------------
  // Three ways to reach the maintainers, each a case on logline.cloud
  // that this host follows by its claim code: a diagnostic bundle with a
  // description, a bug report (the panic banner, a failing check), a
  // message. Nothing leaves the host until Send is clicked. The About
  // page's forms and the cases this host sent are in page-about.js; the
  // send itself and the bug report form are here, for the panic banner
  // and the Health page.
  const SUPPORT_PARTS = [
    ["config", "Configuration", "engine.env, install.json, ClickHouse's files, the units and the generated Vector configuration, every secret redacted"],
    ["stores", "The engine's stores", "inputs, sourcetypes, roles, users, SSO, dashboards, retention, searches, mail, lookups and collectors, every secret redacted"],
    ["logs", "Logs", "the services' journals and index=_internal for the window"],
    ["doctor", "Doctor and the host", "doctor's report, the host facts, the versions, the backup status and ClickHouse's parts, errors and merges"],
  ];
  const CLAIM_URL = "https://logline.cloud/account/support/claim";

  // postCase sends the case through XMLHttpRequest, so the request's own
  // upload shows progress; what follows (the engine uploading the
  // bundle) is shown as indeterminate until the answer comes.
  function postCase(payload, onProgress) {
    return new Promise((resolve) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/api/support/send");
      xhr.setRequestHeader("Content-Type", "application/json");
      xhr.setRequestHeader("X-Logline-Client", "web");
      xhr.upload.onprogress = (e) => { if (onProgress && e.lengthComputable) onProgress(e.loaded / e.total, false); };
      xhr.upload.onload = () => { if (onProgress) onProgress(1, true); };
      xhr.onloadend = () => {
        let body = {};
        try { body = JSON.parse(xhr.responseText || "{}"); } catch (e) { body = { error: xhr.statusText || "failed" }; }
        if (xhr.status === 401) showLogin();
        resolve({ ok: xhr.status >= 200 && xhr.status < 300, status: xhr.status, body });
      };
      xhr.send(JSON.stringify(payload));
    });
  }

  // caseOutcome renders a send's answer: the case as a link, where the
  // replies arrive, and the claim code with what to do with it.
  function caseOutcome(r) {
    const b = r.body || {};
    if (!r.ok && !(r.status === 409 && b.id)) return el("p", { class: "msg bad", text: b.error || "failed" });
    const out = el("p", { class: r.ok ? "msg ok" : "msg bad" }, "Opened case ", el("a", { href: b.url, target: "_blank", rel: "noopener noreferrer", text: b.id }), ". ");
    if (!r.ok) out.append(el("span", { text: "The bundle did not reach it, so the case is open without one: " + (b.error || "the upload failed") + ". Prepare and send again to attach it, or answer on the case's page. " }));
    out.append("We'll answer here: you'll see replies in your inbox. ", el("a", { href: conversationHref(b.id), text: "Open the conversation" }), ". ");
    if (b.claim) out.append(el("span", null, "This host follows the case by its claim code, ", el("code", { text: b.claim }), "; ", el("a", { href: CLAIM_URL, target: "_blank", rel: "noopener noreferrer", text: "claim it on logline.cloud" }), " to see it on your account's support page too."));
    return out;
  }
  const conversationHref = (id) => "#settings/about/case/" + encodeURIComponent(id);

  // progressBar is the upload's bar: a value while the request goes out,
  // indeterminate while the engine uploads the bundle.
  function progressBar() {
    const bar = el("progress", { class: "upload", max: "1", value: "0" });
    const label = el("span", { class: "muted small-note" });
    const wrap = el("div", { class: "upload-row", hidden: "" }, bar, label);
    return {
      wrap,
      start(bytes) { wrap.hidden = false; bar.value = 0; label.textContent = bytes ? `Sending ${fmtBytes(bytes)} to logline.cloud` : "Sending to logline.cloud"; },
      update(frac, done) { if (done) bar.removeAttribute("value"); else bar.value = frac; },
      stop() { wrap.hidden = true; },
    };
  }

  // sendCase runs a send end to end: Prepare when a bundle is wanted,
  // then Send with the token, the bar showing the upload.
  async function sendCase({ kind, subject, text, attach, since, parts }, bar) {
    let token = null, bytes = 0;
    if (attach) {
      const p = await api("/api/support/prepare", { body: { since: since || "24h", parts: parts || SUPPORT_PARTS.map((x) => x[0]) } });
      if (!p.ok) return p;
      token = p.body.token; bytes = p.body.manifest.bytes;
    }
    if (bar) bar.start(bytes);
    const r = await postCase({ token, kind, subject, text }, bar ? bar.update.bind(bar) : null);
    if (bar) bar.stop();
    return r;
  }

  // bugReportForm is the small form under the panic banner and under a
  // failing check: the report's text (read when Send is clicked), a
  // checkbox to attach a bundle with the default parts and the last 24
  // hours, Send, and the outcome.
  function bugReportForm(subject, textFn) {
    const attach = el("input", { type: "checkbox" }); attach.checked = true;
    const go = el("button", { class: "primary", type: "submit", text: "Send to the maintainers" });
    const bar = progressBar(), out = el("div");
    const form = el("form", { class: "form bugreport" },
      el("p", { class: "muted small-note", text: `Opens a bug case "${subject}" on logline.cloud with the report's text. The report holds no data from the page.` }),
      el("label", { class: "inline" }, attach, " Attach a diagnostic bundle (configuration, stores, logs and doctor for the last 24 hours, every secret redacted)"),
      el("div", { class: "actions" }, go, el("button", { type: "button", class: "small", text: "Show the report", onclick: () => {
        const pre = form.querySelector("pre.report-text");
        if (pre) { pre.hidden = !pre.hidden; return; }
        form.append(el("pre", { class: "report-text", text: textFn() || "(the report is still being assembled)" }));
      } })),
      bar.wrap, out);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const text = textFn();
      if (!text) { out.replaceChildren(el("p", { class: "msg bad", text: "The report is still being assembled; try again in a moment." })); return; }
      go.disabled = true;
      const r = await sendCase({ kind: "bug", subject, text, attach: attach.checked }, bar);
      go.disabled = false;
      out.replaceChildren(caseOutcome(r));
      if (r.ok) { attach.disabled = true; go.hidden = true; }
    });
    return form;
  }

  // reportProblem is the top bar's "Report a problem": what happened,
  // the logs and diagnostics attached unless unticked (the last 24
  // hours, every part, each secret redacted), the upload's progress,
  // and the case it opened. The answer comes back to the inbox
  // (docs/SELF-LOGGING.md, "The conversation"). The About page has the
  // same with a choice of parts and every file to read first.
  function reportProblem() {
    const d = document.createElement("dialog");
    d.className = "ib-dialog rp-dialog";
    const close = () => { if (d.open) d.close(); };
    const subject = el("input", { type: "text", class: "rp-input", maxlength: "200", placeholder: "Search is slow since the upgrade", required: "" });
    const text = el("textarea", { class: "rp-input", rows: "6", maxlength: "20000", placeholder: "What you did, what happened, what you expected, and since when." });
    const attach = el("input", { type: "checkbox" }); attach.checked = true;
    const what = el("p", { class: "rp-note" });
    const sayWhat = () => {
      what.textContent = attach.checked
        ? "Sent with it: the last 24 hours of the services' logs and index=_internal, the configuration, the engine's stores and doctor's report. Passwords, keys and tokens are redacted before anything leaves the host; no events from your indexes are included."
        : "Only the subject and the description are sent. Without the logs the team may have to ask for them.";
    };
    attach.addEventListener("change", sayWhat); sayWhat();
    const bar = progressBar(), msg = el("div", { class: "rp-msg" }), out = el("div", { class: "rp-out" });
    const send = el("button", { type: "submit", class: "sv-btn primary", text: "Send" });
    const cancel = el("button", { type: "button", class: "sv-btn", text: "Cancel", onclick: close });
    const form = el("form", { class: "rp-form" },
      el("label", { class: "rp-label" }, el("span", { text: "Subject" }), subject),
      el("label", { class: "rp-label" }, el("span", { text: "What happened" }), text),
      el("label", { class: "rp-check" }, attach, el("span", { text: "Attach logs and diagnostics (recommended)" })),
      what,
      el("p", { class: "rp-note" }, "It opens a support case on logline.cloud for this host. Nothing leaves the host until you click Send. To choose what goes in and read every file first, use ", el("a", { href: "#settings/about", onclick: close, text: "Settings, About" }), "."),
      bar.wrap, msg, out);
    d.append(el("header", { class: "ib-dialog-head" }, el("h3", { text: "Report a problem" }), el("button", { type: "button", class: "sv-icon-btn ib-x", "aria-label": "Close", text: "\u00d7", onclick: close })),
      el("div", { class: "ib-dialog-body" }, form),
      el("footer", { class: "ib-dialog-foot" }, cancel, send));
    send.setAttribute("form", "rp-form"); form.id = "rp-form";
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      msg.replaceChildren();
      if (!subject.value.trim()) { msg.replaceChildren(el("p", { class: "msg bad", text: "Give it a subject." })); subject.focus(); return; }
      if (!text.value.trim()) { msg.replaceChildren(el("p", { class: "msg bad", text: "Say what happened." })); text.focus(); return; }
      send.disabled = true; attach.disabled = true;
      if (attach.checked) msg.replaceChildren(el("p", { class: "muted small-note", text: "Collecting the logs and diagnostics, then sending them; this can take a minute." }));
      const r = await sendCase({ kind: attach.checked ? "bundle" : "message", subject: subject.value.trim(), text: text.value, attach: attach.checked }, bar);
      bar.stop(); msg.replaceChildren();
      const b = r.body || {};
      if (!r.ok && !(r.status === 409 && b.id)) {
        send.disabled = false; attach.disabled = false;
        msg.replaceChildren(el("p", { class: "msg bad", text: "Not sent: " + (b.error || "failed") }));
        return;
      }
      form.querySelectorAll("input, textarea").forEach((x) => { x.disabled = true; });
      out.replaceChildren(el("div", { class: "rp-done", role: "status" },
        el("p", { class: "rp-done-title" }, "Case ", el("strong", { text: b.id }), " is open."),
        el("p", { text: "We'll answer here: you'll see replies in your inbox." }),
        !r.ok ? el("p", { class: "msg bad", text: "The logs did not reach it: " + (b.error || "the upload failed") + ". The case is open without them; send them again from Settings, About." }) : "",
        b.claim ? el("p", null, "This host follows the case by its claim code, ", el("code", { text: b.claim }), "; ", el("a", { href: CLAIM_URL, target: "_blank", rel: "noopener noreferrer", text: "claim it on logline.cloud" }), " to see it on your account's support page too.") : ""));
      send.replaceWith(el("a", { class: "sv-btn primary", href: conversationHref(b.id), onclick: close, text: "Open the conversation" }));
      cancel.textContent = "Close";
    });
    d.addEventListener("close", () => d.remove());
    d.addEventListener("keydown", (e) => e.stopPropagation());
    document.body.append(d);
    d.showModal();
    subject.focus();
  }

  async function checkHealth() {
    if (!me) return;
    const h = $("health");
    let res;
    try { res = await api("/api/health", { noAuthRedirect: true }); } catch (e) { res = { ok: false, status: 0, body: {} }; }
    const { ok, status, body } = res;
    if (status === 401) return;
    // A firewall trial's banner, on every page (firewall.js).
    if (window.LoglineFirewall) window.LoglineFirewall.health(res);
    // While the engine restarts for an upgrade the dot waits rather than
    // alarms; the upgrade banner says why (upgradenotice.js).
    if (!ok && window.LoglineNotice && window.LoglineNotice.restarting()) {
      h.className = "health wait";
      h.querySelector(".label").textContent = "restarting";
      h.title = "restarting for an upgrade";
      return;
    }
    if (status === 0) {
      h.className = "health bad";
      h.querySelector(".label").textContent = "engine not answering";
      h.title = "the engine did not answer";
      return;
    }
    h.className = "health " + (ok ? "ok" : "bad");
    h.querySelector(".label").textContent = ok ? `ClickHouse ${body.clickhouse.version}` : "ClickHouse unreachable";
    h.title = body.clickhouse && body.clickhouse.error ? body.clickhouse.error : `logline ${body.version || ""}`;
    // The Cluster page is for cluster nodes; a single host never sees it.
    $("nav-cluster").hidden = !(body.cluster && can("health.read"));
  }

  function route() {
    if (!me) return;
    let { page, sub, type, action, id } = readHash();
    if (me.must_change_password) { page = "settings"; sub = "account"; }
    const needs = { health: "health.read", cluster: "health.read", inputs: "inputs.read", search: "search", dashboards: "dashboards.read", saved: "search", jobs: "search", detections: "search", intel: "search", unusual: "search", fields: "search", summaries: "search", agents: "agents.read", inbox: "inbox.read", vulns: "settings.write" };
    if (needs[page] && !can(needs[page])) { page = can("search") ? "search" : "settings"; sub = "account"; }
    for (const p of ["search", "inbox", "dashboards", "saved", "jobs", "detections", "intel", "unusual", "fields", "summaries", "vulns", "agents", "inputs", "health", "cluster", "settings"]) {
      $("page-" + p).hidden = page !== p;
      const nav = $("nav-" + p);
      if (nav) nav.classList.toggle("active", page === p);
    }
    if (page !== "dashboards" && window.LoglineDashboards) window.LoglineDashboards.teardown();
    if (page !== "jobs" && window.LoglineJobs) window.LoglineJobs.teardown();
    if (page !== "agents" && window.LoglineAgents) window.LoglineAgents.teardown();
    if (page !== "detections" && window.LoglineDetections) window.LoglineDetections.teardown();
    if (page !== "intel" && window.LoglineIntel) window.LoglineIntel.teardown();
    if (page !== "unusual" && window.LoglineUnusual) window.LoglineUnusual.teardown();
    // Unusual activity alerts are alerts: the Saved searches tab stays lit.
    if (page === "unusual") $("nav-saved").classList.add("active");
    if (page !== "vulns" && window.LoglineVulns) window.LoglineVulns.teardown();
    if (page !== "fields" && window.LoglineFields) window.LoglineFields.teardown();
    if (page !== "summaries" && window.LoglineSummaries) window.LoglineSummaries.teardown();
    if (page !== "inbox" && window.LoglineInbox) window.LoglineInbox.teardown();
    $("nav-settings").classList.toggle("active", page === "agents" || page === "fields" || page === "vulns" || page === "summaries");
    if (page === "dashboards") window.LoglineDashboards.route(location.hash);
    else if (page === "saved") window.LoglineSaved.route(location.hash);
    else if (page === "jobs") window.LoglineJobs.route(location.hash);
    else if (page === "detections") window.LoglineDetections.route(location.hash);
    else if (page === "intel") window.LoglineIntel.route(location.hash);
    else if (page === "unusual") window.LoglineUnusual.route(location.hash);
    else if (page === "vulns") window.LoglineVulns.route(location.hash);
    else if (page === "fields") window.LoglineFields.route(location.hash);
    else if (page === "summaries") window.LoglineSummaries.route(location.hash);
    else if (page === "inbox") window.LoglineInbox.route(location.hash);
    else if (page === "agents") window.LoglineAgents.route();
    else if (page === "inputs") window.LoglineInputs.render({ type, action, id });
    else if (page === "health") { window.LoglineHealth.showTrends(); window.LoglineHealth.render(); }
    else if (page === "cluster") renderClusterPage();
    else if (page === "settings") routeSettings(sub);
    else {
      decorateRail();
      if (!sources.data && !sources.loading) loadSources();
      if (!hist.loaded) loadHistory();
      queryBox.value = state.q; autosize(); syncRangeToForm();
      // The welcome, while nothing has been searched on this page.
      setHero(!state.q && !state.job && !lastResult && !currentJob && !shownJob);
      if (!state.q) renderCurrent();
      // A link to a job's results opens them without running the search
      // again; a search arriving through the hash (a dashboard
      // drilldown, a pasted link) runs when it differs from the one on
      // screen.
      if (state.job && state.job !== shownJob) openJob(state.job);
      else if (state.q && runKey() !== lastRunKey) runSearch();
      else if (!state.q) queryBox.focus();
    }
  }
  window.addEventListener("hashchange", route);

  async function boot() {
    readHash();
    // A single sign-on that failed comes back to / with the reason.
    const params = new URLSearchParams(location.search);
    const ssoError = params.get("sso_error");
    if (params.get("linked") || params.get("link_error")) linkOutcome = { linked: params.get("linked"), error: params.get("link_error") };
    if (location.search) history.replaceState(null, "", location.pathname + location.hash);
    const { ok, body } = await api("/api/auth/me", { noAuthRedirect: true });
    if (!ok) { showLogin(ssoError || ""); return; }
    me = body.user;
    me.access = body.access;
    me.must_change_password = body.must_change_password;
    afterAuth();
    route();
  }
  // What dashboards.js builds on: the DOM and API helpers, the formatters
  // and who is signed in.
  window.Logline = { $, el, api, fmtNum, fmtTime, fmtCell, isTimeString, cmp, quoteValue, findFirstPipe, theme, me: () => me, can, ago, fmtDate, grid, docLink, docURL, failed, fmtBytes, fmtMS, canvasTooltip,
    jobShareLink, copyLink, shareJob, unshareJob,
    takeExtractSeed: () => { const s = extractSeed; extractSeed = null; return s; } };
  boot();
})();
