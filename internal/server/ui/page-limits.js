/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings, Search limits (docs/SEARCH-LIMITS.md, "Changing the
   limits"). What bounds one search, how many run at once, and the
   overrides of engine.local.env: a blank field keeps the value sized
   from the host's RAM. Saving hands the overrides to the root helper,
   which runs logline tune; the engine restarts and the page waits for it
   to answer again (D135-2). Built from the settings kit (kit.js). Reads
   GET /api/settings and /api/searches (what runs now). */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtBytes, can } = L;
  const K = L;

  const fmtDuration = (s) => {
    s = Math.round(Number(s) || 0);
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.floor(s / 60)} min${s % 60 ? ` ${s % 60} s` : ""}`;
    if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
    return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
  };
  const ns = (v) => fmtDuration((Number(v) || 0) / 1e9);
  const plural = (n, w) => `${fmtNum(n)} ${w}${Number(n) === 1 ? "" : /(s|ch)$/.test(w) ? "es" : "s"}`;

  // The overridable limits, by variable: the words, the unit, and what
  // each does. kind formats a value for the hint.
  const VARS = {
    LOGLINE_SEARCH_TIMEOUT: { label: "Time limit", unit: "seconds", kind: "s", tip: "How long ClickHouse may work on one search before it stops it. The engine gives up a little after." },
    LOGLINE_SEARCH_MAX_MEMORY: { label: "Memory of one search", unit: "bytes", kind: "b", tip: "The memory one search may use. A search over it stops with a message, rather than slowing the host." },
    LOGLINE_SEARCH_MAX_MEMORY_ALL: { label: "Memory of all searches", unit: "bytes", kind: "b", tip: "The memory every running search may use together." },
    LOGLINE_SEARCH_MAX_ROWS_TO_READ: { label: "Rows one search may scan", unit: "rows", kind: "n", tip: "How many rows one search may read. A narrower time range or index scans fewer." },
    LOGLINE_SEARCH_MAX_BYTES_TO_READ: { label: "Data one search may scan", unit: "bytes", kind: "b", tip: "How much data one search may read, counted before compression." },
    LOGLINE_SEARCH_MAX_THREADS: { label: "Threads per search", unit: "threads", kind: "n", tip: "How many processor threads one search may use. Fewer leaves more for ingest and the other searches." },
    LOGLINE_SEARCH_CONCURRENCY: { label: "Searches at once", unit: "searches", kind: "n", tip: "How many searches may run at once on this host, from every account together." },
    LOGLINE_SEARCH_PER_USER: { label: "At once per user", unit: "searches", kind: "n", tip: "How many searches one user may run at once, unless their role sets its own. One more is refused until one ends." },
    LOGLINE_SEARCH_PER_ADMIN: { label: "At once per admin", unit: "searches", kind: "n", tip: "How many searches one administrator may run at once, unless their role sets its own." },
    LOGLINE_MAX_EVENTS: { label: "Raw events returned", unit: "events", kind: "n", tip: "The most raw events one search returns. The engine cuts the result there and says so." },
    LOGLINE_SEARCH_TABLE_ROWS: { label: "Rows in a table", unit: "rows", kind: "n", tip: "The most rows a results table returns. The engine cuts it there and says so." },
    LOGLINE_SEARCH_TABLE_BYTES: { label: "Size of a table", unit: "bytes", kind: "b", tip: "The most data a results table returns." },
    LOGLINE_SUBSEARCH_ROWS: { label: "Rows from a subsearch", unit: "rows", kind: "n", tip: "The most rows a subsearch hands to the search around it. A role may set its own." },
    LOGLINE_SUBSEARCH_TIMEOUT: { label: "Time of a subsearch", unit: "seconds", kind: "s", tip: "How long one subsearch may run. A role may set its own." },
    LOGLINE_SUBSEARCH_DEPTH: { label: "Subsearch depth", unit: "levels", kind: "n", tip: "How deep subsearches may nest inside each other." },
    LOGLINE_SEARCH_MAX_QUERY_BYTES: { label: "Length of a search", unit: "bytes", kind: "b", tip: "The longest search text the engine accepts." },
  };
  const GROUPS = [
    { title: "Time", icon: "clock", vars: ["LOGLINE_SEARCH_TIMEOUT", "LOGLINE_SUBSEARCH_TIMEOUT"] },
    { title: "Memory and scanning", icon: "database", vars: ["LOGLINE_SEARCH_MAX_MEMORY", "LOGLINE_SEARCH_MAX_MEMORY_ALL", "LOGLINE_SEARCH_MAX_ROWS_TO_READ", "LOGLINE_SEARCH_MAX_BYTES_TO_READ", "LOGLINE_SEARCH_MAX_THREADS"] },
    { title: "At once", icon: "server", vars: ["LOGLINE_SEARCH_CONCURRENCY", "LOGLINE_SEARCH_PER_USER", "LOGLINE_SEARCH_PER_ADMIN"] },
    { title: "Results", icon: "file", vars: ["LOGLINE_MAX_EVENTS", "LOGLINE_SEARCH_TABLE_ROWS", "LOGLINE_SEARCH_TABLE_BYTES", "LOGLINE_SUBSEARCH_ROWS", "LOGLINE_SUBSEARCH_DEPTH", "LOGLINE_SEARCH_MAX_QUERY_BYTES"] },
  ];
  const human = (kind, v) => {
    const n = Number(v);
    if (!v || !isFinite(n)) return "";
    return kind === "b" ? fmtBytes(n) : kind === "s" ? fmtDuration(n) : fmtNum(n);
  };

  async function page(box, note) {
    const [res, running] = await Promise.all([api("/api/settings"), can("search") ? api("/api/searches") : Promise.resolve({ ok: false })]);
    if (!res.ok) return L.failed(box, res.body.error);
    const st = res.body, l = st.limits || {}, q = l.search || {};
    const sr = running.ok ? running.body : null;
    const v = { box, st, l, q, sr, reload: (n) => page(box, n) };
    box.replaceChildren(el("div", { class: "kit-page lim-page" },
      K.pageHeader({
        title: "Search limits", icon: "gauge", docs: "SEARCH-LIMITS.md",
        lead: "How long one search may run, how much memory and data it may use, and how many run at once. They are sized from this host's memory; set your own below if a search needs more room or the host needs more protection.",
        actions: [K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => v.reload() })],
      }),
      typeof note === "string" && note ? el("div", { class: "kit-callouts" }, K.callout({ state: "ok", title: note })) : null,
      cards(v),
      oneSection(v),
      onceSection(v),
      l.variables ? changeSection(v) : el("div", { class: "kit-callouts" }, K.callout({ state: "info", title: "Read only here.", text: "This engine does not list its limits' variables. They are set in engine.env (LOGLINE_MAX_EVENTS, LOGLINE_SEARCH_*) and the ClickHouse search profile." }))));
  }

  const jump = (id) => {
    const n = document.getElementById(id);
    if (!n) return;
    n.scrollIntoView({ behavior: "smooth", block: "start" });
    const f = n.querySelector("input");
    if (f) setTimeout(() => f.focus({ preventScroll: true }), 350);
  };

  // ---- the status row ------------------------------------------------------------------
  function cards(v) {
    const { l, q, sr } = v;
    const over = Object.keys(l.overrides || {});
    const running = sr ? sr.running || 0 : null;
    const now = K.statusCard({ state: running == null ? "off" : running >= q.concurrency ? "warn" : "ok", stateText: running == null ? "Unknown" : running >= q.concurrency ? "At the cap" : "Room",
      icon: "run", title: "Running now", value: running == null ? "Not known" : `${fmtNum(running)} of ${fmtNum(q.concurrency)}`,
      detail: "Searches running on this host against the cap.", extra: running == null || !q.concurrency ? null : K.meter({ used: running, total: q.concurrency, warn: 0.75, crit: 1, text: `${plural(running, "search")} of ${fmtNum(q.concurrency)}` }) });
    const one = K.statusCard({ state: "info", stateText: "Per search", icon: "clock", title: "One search", value: ns(q.timeout),
      detail: `Up to ${fmtBytes(q.max_memory)} of memory and ${fmtBytes(q.max_bytes_to_read)} of data read.` });
    const out = K.statusCard({ state: "info", stateText: "Per search", icon: "file", title: "Results", value: `${fmtNum(l.max_events)} events`,
      detail: `A table up to ${fmtNum(q.table_rows)} rows or ${fmtBytes(q.table_bytes)}.` });
    const yours = !l.variables ? K.statusCard({ state: "off", stateText: "Read only", icon: "key", title: "Your changes", value: "Not here", detail: "Set in engine.env on the host." })
      : over.length ? K.statusCard({ state: "ok", stateText: `${over.length} set`, icon: "key", title: "Your changes", value: plural(over.length, "limit") + " changed",
        detail: over.map((n) => (VARS[n] || { label: n }).label).join(", ") + ".", action: { label: "Review them", onClick: () => jump("lim-change") } })
      : K.statusCard({ state: "off", stateText: "None", icon: "key", title: "Your changes", value: "Sized from RAM", detail: "Every limit is the value sized from this host's memory.",
        action: can("settings.write") ? { label: "Change a limit", onClick: () => jump("lim-change") } : null });
    return K.statusRow([now, one, out, yours]);
  }

  // A fact with its tip: [label, value, tip].
  const facts = (rows) => K.kvGrid(rows.filter(Boolean).map(([k, val, t]) => [k, t ? el("span", { class: "lim-fact" }, el("span", null, val), K.tip(t, "About " + k.toLowerCase())) : val]));

  // ---- one search -----------------------------------------------------------------------
  function oneSection(v) {
    const { l, q } = v;
    return K.section({ id: "lim-one", title: "One search", icon: "clock",
      intro: "What any single search may take. A search that reaches a limit stops with a message saying which.",
      children: [facts([
        ["Time", `${ns(q.timeout)} in ClickHouse; the engine stops it after ${fmtDuration(l.timeout_s)}`, VARS.LOGLINE_SEARCH_TIMEOUT.tip],
        ["Memory", fmtBytes(q.max_memory), VARS.LOGLINE_SEARCH_MAX_MEMORY.tip],
        ["May scan", `${fmtNum(q.max_rows_to_read)} rows, ${fmtBytes(q.max_bytes_to_read)}`, VARS.LOGLINE_SEARCH_MAX_ROWS_TO_READ.tip],
        ["Threads", String(q.max_threads), VARS.LOGLINE_SEARCH_MAX_THREADS.tip],
        ["Returns", `${fmtNum(l.max_events)} raw events; a table up to ${fmtNum(q.table_rows)} rows or ${fmtBytes(q.table_bytes)}`, VARS.LOGLINE_MAX_EVENTS.tip],
        ["Subsearches", `${fmtNum(q.subsearch_rows)} rows and ${ns(q.subsearch_timeout)} each, ${q.subsearch_depth} deep`, "A role may set its own rows and time (Settings, Roles and SSO); append's maxout and maxtime go below them."],
      ])] });
  }

  // ---- at once ---------------------------------------------------------------------------
  function onceSection(v) {
    const { l, q, sr } = v;
    const running = sr ? sr.running || 0 : null;
    return K.section({ id: "lim-once", title: "At once", icon: "server",
      status: running == null ? null : { state: running >= q.concurrency ? "warn" : "ok", text: `${fmtNum(running)} running` },
      intro: "How many searches run together, so one busy account cannot take the whole host.",
      children: [
        running == null || !q.concurrency ? null : K.meter({ label: "Searches running on this host", used: running, total: q.concurrency, warn: 0.75, crit: 1, text: `${plural(running, "search")} running; ${fmtNum(q.concurrency)} at most` }),
        facts([
          ["On the host", `${plural(q.concurrency, "search")}, ${fmtBytes(q.max_memory_all)} of memory together`, VARS.LOGLINE_SEARCH_CONCURRENCY.tip],
          ["Per account", `${q.per_user} for a user, ${q.per_admin} for an admin`, "Unless the account's role sets its own (Settings, Roles and SSO). A search over the cap is refused with 429 until one ends."],
          ["Search jobs", `${fmtNum(l.jobs_per_user)} per account`, "Queued, running and finished jobs with their results kept, per account."],
        ])] });
  }

  // ---- change the limits ------------------------------------------------------------------
  function changeSection(v) {
    const { l, st } = v;
    const over = l.overrides || {}, derived = {}, inputs = {}, fields = {};
    for (const x of l.variables || []) derived[x.name] = x.value;
    const field = (name) => {
      const d = VARS[name] || { label: name, unit: "", kind: "n", tip: "" };
      // A text input with its unit (the kit's): a value may carry its own suffix.
      const wrap = K.numberUnit({ type: "text", placeholder: over[name] ? "" : derived[name], value: over[name] || "", name, unit: d.unit });
      wrap.classList.add("lim-num");
      const i = wrap.control;
      i.setAttribute("inputmode", "numeric");
      i.setAttribute("aria-label", d.label);
      inputs[name] = i;
      const sized = el("span");
      const reset = K.button("Use the sized value", { kind: "ghost", size: "sm", onClick: () => { i.value = ""; sync(); i.focus(); } });
      const f = K.field({ label: d.label, tip: `${d.tip} (${name})`, control: wrap, hint: sized });
      const chip = K.chip("info", "Yours");
      f.querySelector(".kit-field-label").append(chip);
      const sync = () => {
        const val = i.value.trim();
        chip.hidden = !val;
        reset.hidden = !val;
        f.classList.toggle("is-changed", val !== (over[name] || ""));
        // The value in effect is the override when one is set: the
        // engine does not say what RAM alone would give.
        const now = human(d.kind, derived[name]) || "none";
        sized.replaceChildren(val
          ? el("span", null, `${d.kind !== "n" && human(d.kind, val) ? human(d.kind, val) + ". " : ""}In effect now: ${now}. `, reset)
          : over[name] ? el("span", null, "Back to the value sized from RAM once saved.")
          : el("span", null, `Sized from RAM: ${now}.`));
        f.setError(val && !/^[1-9][0-9]*$/.test(val) ? "A whole number above 0, or empty for the sized value." : "");
      };
      i.addEventListener("input", sync);
      sync();
      fields[name] = f;
      return f;
    };
    const groups = GROUPS.map((g) => {
      const vars = g.vars.filter((n) => n in derived);
      return vars.length ? el("div", { class: "lim-group" }, el("div", { class: "kit-sub" }, K.icon(g.icon), g.title), el("div", { class: "kit-grid" }, ...vars.map(field))) : null;
    });
    // Any variable the engine lists that the page has no words for.
    const rest = Object.keys(derived).filter((n) => !GROUPS.some((g) => g.vars.includes(n)));
    if (rest.length) groups.push(el("div", { class: "lim-group" }, el("div", { class: "kit-sub" }, K.icon("gauge"), "Other"), el("div", { class: "kit-grid" }, ...rest.map(field))));
    const msg = el("div");
    const save = K.button("Save and restart", { kind: "primary", type: "submit", icon: "refresh" });
    const form = el("form", { class: "kit-form lim-form", autocomplete: "off" },
      ...groups.filter(Boolean),
      K.callout({ state: "warn", title: "Saving restarts the search services.", text: "It writes engine.local.env and runs logline tune, which restarts ClickHouse, Vector and the engine. Searches running then fail; this page reconnects when the engine is back." }),
      el("div", { class: "kit-actions" }, save, el("span", { class: "kit-hint", text: "A blank field keeps the value sized from RAM." })),
      msg);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const body = { overrides: {} };
      let bad = false;
      for (const [n, inp] of Object.entries(inputs)) {
        const val = inp.value.trim();
        if (val && !/^[1-9][0-9]*$/.test(val)) bad = true;
        if (val !== (over[n] || "")) body.overrides[n] = val;
      }
      if (bad) { msg.replaceChildren(K.callout({ state: "error", title: "Some values are not whole numbers above 0.", text: "The fields marked say which." })); return; }
      if (!Object.keys(body.overrides).length) { msg.replaceChildren(K.callout({ state: "info", title: "Nothing changed." })); return; }
      if (!confirm("Save the limits and restart ClickHouse, Vector and the engine?")) return;
      save.disabled = true;
      msg.replaceChildren(K.callout({ state: "run", title: "Saving..." }));
      const put = await api("/api/settings/limits", { method: "PUT", body });
      if (!put.ok) { save.disabled = false; msg.replaceChildren(K.callout({ state: "error", title: "Not saved.", text: put.body.error })); return; }
      msg.replaceChildren(K.callout({ state: "run", title: `${put.body.message}.`, text: "Waiting for the engine to come back..." }));
      const started = st.engine && st.engine.started;
      const deadline = Date.now() + 180000;
      const poll = async () => {
        if (!location.hash.startsWith("#settings/limits")) return;
        const h = await api("/api/settings", { noAuthRedirect: true }).catch(() => null);
        if (h && h.ok && h.body.engine && h.body.engine.started !== started) return v.reload("Saved; the engine restarted with the new limits.");
        if (Date.now() > deadline) { save.disabled = false; msg.replaceChildren(K.callout({ state: "error", title: "The engine has not come back in three minutes.", text: "logline doctor on the host says why." })); return; }
        setTimeout(poll, 3000);
      };
      setTimeout(poll, 5000);
    });
    const n = Object.keys(over).length;
    return K.section({ id: "lim-change", title: "Change the limits", icon: "gauge",
      status: n ? { state: "ok", text: `${n} changed` } : { state: "off", text: "Sized from RAM" },
      intro: el("span", null, "A value here replaces the one sized from this host's memory; leave a field blank to keep the sized one. ",
        K.tip("The sized values come from logline install and logline tune (--profile chooses another size). Your values are kept in /etc/logline/engine.local.env and survive upgrades.", "About sized values")),
      children: [form] });
  }

  window.LoglineLimits = { page };
})();
