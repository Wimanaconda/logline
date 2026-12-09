/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings > Indexes (docs/RETENTION.md, "The Indexes page"), on the
   settings kit (kit.js, page-indexes.css): the table's totals in tiles,
   where the space goes, a guided "Create index", then one full-width
   card per index (its events, size, first and last event, the last day
   hour by hour, its retention and how near its oldest events are to it,
   what feeds it, who may search it and its rules), the platform's own
   indexes apart, and the defaults every index starts from.

   It reads GET /api/indexes (the figures per index, counted once a part
   of the table), GET /api/datasources?hours=24 (the last day: the hours,
   the sourcetypes, the hosts) and GET /api/retention; it writes the
   retention policy whole through PUT /api/retention, as the CLI's
   retention set does, and what an index is for through PUT
   /api/indexes/{name}. */
(function () {
  "use strict";
  const L = window.Logline;
  const K = L; // the kit's helpers (kit.js) are on window.Logline
  const { $, el, api, ago, fmtNum, fmtDate, fmtBytes, failed } = L;

  const MAX_DAYS = 18250;
  const NAME_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
  const HOUR = 3600000, DAY = 86400000;
  const daysText = (d) => d > 0 ? `${fmtNum(d)} day${d === 1 ? "" : "s"}` : "forever";
  const plural = (n, one, many) => `${fmtNum(n)} ${n === 1 ? one : many || one + "s"}`;
  const cap = (t) => String(t).replace(/^./, (c) => c.toUpperCase());
  const searchHref = (name) => "#" + new URLSearchParams({ q: `index=${name}`, earliest: "-24h", latest: "now" }).toString();
  const nameOf = (x) => (typeof x === "string" ? x : x.name);
  const cardId = (name) => "ix-card-" + name.replace(/[^a-z0-9_-]/g, "-");

  // The platform's own indexes, in a sentence each.
  const BUILTIN = {
    _internal: { icon: "terminal", text: "The engine's own logs: Logline, Vector and ClickHouse writing about themselves. Look here first when something misbehaves." },
    _audit: { icon: "shield", text: "Who did what: every sign-in, search and change made through this UI, the API or the command line." },
    _metrics: { icon: "gauge", text: "The host's and the engine's measurements every ten seconds: CPU, memory, disks and ingest. The Health page draws from it. Kept 30 days until a policy says otherwise." },
    _alerts: { icon: "alert", text: "Every alert that fired, with its severity and message, as events you can search and chart." },
  };
  const builtinText = (name) => (BUILTIN[name] || { text: "One of the platform's own indexes: the engine writes it, and it follows the same retention rules as any other." }).text;

  const TIP = {
    index: "An index is a named shelf for events. Every event lands in exactly one; a search names the ones it reads (index=web), and each index keeps its events for its own number of days.",
    disk: "An estimate: ClickHouse stores every index's events compressed together, so each part's bytes are shared out by each index's share of the raw text in it.",
    raw: "The size of the events' raw text as it arrived, before compression.",
    ratio: "How much smaller the table is on disk than the same data uncompressed. Logs usually compress five to fifteen times.",
    readers: "Roles that hold the search capability and whose index list reaches this index. An account with an index list of its own is listed by name. Change them on the Roles and Users pages.",
    rules: "A rule keeps some of an index's events for their own number of days: those of one sourcetype, one host, or both. The first rule that matches an event decides, across every index.",
    export: "Before a day leaves the table, the nightly backup writes it as a Parquet file to the backup target, so it can be fetched later. Needs a backup target.",
    hot: "Days its events stay on this host's own disks before they move to the cold tier. 0: they never move.",
    name: "Lowercase letters, digits, - and _, starting with a letter or digit, up to 63 characters. Names that start with _ are the platform's own.",
    made: "Made on this page: listed before its first event arrives. An input sends events to it once its index is set to this name.",
    keep: "Events older than this are deleted at ClickHouse's next merge of their part, usually within hours. 0 keeps them until the disk fills, when Resource protection steps in.",
    dflt: "For every index without a retention of its own. 0 keeps events until the disk fills.",
  };

  // What stays between redraws of the page: the guided flow's state, the
  // filter, the cards being edited.
  const keep = { creating: false, draft: null, filter: "", editing: new Set() };
  let refreshTimer = 0;

  async function renderIndexesPage(note, recount) {
    const box = $("indexes-body");
    clearTimeout(refreshTimer);
    const [ixR, dsR, retR] = await Promise.all([api(recount ? "/api/indexes?refresh=1" : "/api/indexes"), api("/api/datasources?hours=24"), api("/api/retention")]);
    if (!ixR.ok && !dsR.ok && !retR.ok) return failed(box, (ixR.body || {}).error);
    const m = model(ixR, dsR, retR);
    m.note = note;
    m.reload = (n) => renderIndexesPage(n);
    draw(box, m);
    // Follow a first count of a large table, and a retention change being
    // applied, until they settle; never while a form is open on the page,
    // which a redraw would take from under the typing.
    const counting = m.ix.counted != null && m.ix.counted < 1;
    if (counting || (m.st && m.st.applying)) {
      const again = () => {
        if (!location.hash.startsWith("#settings/indexes") || !document.body.contains(box.firstChild)) return;
        if (keep.creating || keep.editing.size) { refreshTimer = setTimeout(again, 5000); return; }
        renderIndexesPage(null, counting);
      };
      refreshTimer = setTimeout(again, counting ? 4000 : 5000);
    }
  }

  // model gathers what the three answers say about each index.
  function model(ixR, dsR, retR) {
    const ix = ixR.ok ? ixR.body : { indexes: [], totals: {}, counted: 1, error: (ixR.body || {}).error || "the figures could not be read" };
    const ds = dsR.ok ? dsR.body : null;
    const st = retR.ok ? retR.body : null;
    const policy = (st && st.policy) || { default_days: 0, indexes: {} };
    policy.indexes = policy.indexes || {};
    const coldVolume = (st && st.cold_volume) || "";
    const withHot = !!coldVolume || !!policy.hot_days || Object.keys(policy.hot || {}).length > 0;
    const stats = {}, day = {};
    for (const x of ix.indexes || []) stats[x.name] = x;
    for (const x of (ds && ds.indexes) || []) day[x.name] = x;
    const names = [...new Set([...(ix.indexes || []).map((x) => x.name), ...Object.keys(day), ...Object.keys(policy.indexes), ...Object.keys(policy.hot || {}), ...(policy.rules || []).map((r) => r.index)])];
    const now = Date.now();
    const list = names.map((name) => {
      const s = stats[name] || { name, events: 0, raw_bytes: 0, disk_bytes: 0, readers: null };
      const d = day[name] || null;
      const own = name in policy.indexes ? policy.indexes[name] : null;
      const last = [s.last, d && d.last].filter(Boolean).sort().pop() || null;
      return {
        name, s, d, own, days: own != null ? own : policy.default_days || 0,
        hot: (policy.hot || {})[name], exported: (policy.export || []).includes(name),
        rules: (policy.rules || []).map((r, i) => Object.assign({ at: i }, r)).filter((r) => r.index === name),
        builtin: name.startsWith("_"), last, first: s.first || null,
        day24: d ? d.count : 0, live: last ? now - new Date(last) < HOUR : false,
      };
    });
    const order = (a, b) => (b.s.events || 0) - (a.s.events || 0) || (b.day24 - a.day24) || a.name.localeCompare(b.name);
    return { ix, ds, st, policy, coldVolume, withHot, list, data: list.filter((x) => !x.builtin).sort(order), own: list.filter((x) => x.builtin).sort(order), names, now };
  }

  function draw(box, m) {
    box.replaceChildren(el("div", { class: "kit-page ix-page" },
      K.pageHeader({
        title: "Indexes", icon: "database", docs: "RETENTION.md",
        lead: el("span", null, "An index is a named shelf for events: each event lands in one, a search picks its shelves with ", el("code", { text: "index=" }), ", and each keeps its events for its own number of days. See what each holds here, and make a new one for a kind of data that deserves its own retention or its own access."),
        actions: [K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => { api("/api/indexes?refresh=1").then(() => m.reload()); } })],
      }),
      attention(m),
      cards(m),
      shareView(m),
      createBlock(m),
      dataSection(m),
      ownSection(m),
      defaultsSection(m)));
    if (keep.scrollTo) {
      const n = document.getElementById(keep.scrollTo);
      keep.scrollTo = null;
      if (n) setTimeout(() => n.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" }), 50);
    }
  }

  // ---- what needs saying first ----------------------------------------------------------
  function attention(m) {
    const items = [];
    if (m.note) items.push(Object.assign({ state: "ok" }, typeof m.note === "string" ? { title: m.note } : m.note));
    if (m.ix.error) items.push({ state: "warn", title: "The sizes could not be read.", text: `${m.ix.error}. The indexes are listed from the last day's events and the retention policy.` });
    else if (m.ix.counted < 1) items.push({ state: "info", title: `Still counting: ${Math.floor(m.ix.counted * 100)}% of the table so far.`, text: "A first look at a large table counts its newest parts first; the figures per index grow as it goes, and this page follows on its own. Each part is counted once." });
    if (!m.st) items.push({ state: "warn", title: "Retention is not available here.", text: "The retention policy could not be read, so the days each index keeps cannot be changed from this page." });
    else if (m.st.state && m.st.state.error && !m.st.applying) items.push({ state: "warn", title: "The retention policy is not on the events table yet.", text: `${m.st.state.error}. The engine tries again every fifteen minutes.` });
    if (!items.length) return null;
    return el("div", { class: "kit-callouts" }, ...items.map((x) => K.callout(x)));
  }

  // ---- the status row ---------------------------------------------------------------------
  function cards(m) {
    const t = m.ix.totals || {};
    const made = m.data.filter((x) => !x.s.events && !x.day24).length;
    const indexes = K.statusCard({ state: m.data.length ? "ok" : "off", stateText: m.data.length ? "In use" : "None of yours", icon: "database", title: "Indexes",
      value: fmtNum(m.list.length),
      detail: `${fmtNum(m.data.length)} for your data${made ? ` (${made} waiting for a first event)` : ""} and ${fmtNum(m.own.length)} of the platform's own.`,
      action: { label: "Create index", kind: "link", icon: "plus", onClick: () => openCreate(m) } });
    const sum24 = m.list.reduce((n, x) => n + (x.day24 || 0), 0);
    const events = K.statusCard({ state: t.events ? "info" : "off", stateText: t.events ? "Stored" : "None yet", icon: "layers", title: "Events",
      value: t.events != null ? fmtNum(t.events) : "Unknown",
      detail: t.events != null ? `${fmtNum(sum24)} arrived in the last 24 hours. The table is in ${plural(t.parts || 0, "part")}.` : "The table's totals could not be read." });
    const ratio = t.disk_bytes ? t.data_bytes / t.disk_bytes : 0;
    const disk = K.statusCard({ state: t.disk_bytes ? "info" : "off", stateText: ratio >= 1 ? `${ratio.toFixed(ratio < 10 ? 1 : 0)}x smaller` : "Nothing yet", icon: "disk", title: "Size on disk",
      value: fmtBytes(t.disk_bytes || 0),
      detail: el("span", null, t.disk_bytes ? `Every column takes ${fmtBytes(t.data_bytes)} uncompressed; the events' raw text alone ${fmtBytes(t.raw_bytes)}. ` : "Nothing is stored yet. ", K.tip(TIP.ratio, "About compression")) });
    const newestIdx = m.list.filter((x) => x.last).sort((a, b) => new Date(b.last) - new Date(a.last))[0];
    const newest = t.newest || (newestIdx && newestIdx.last);
    const fresh = newest && Date.now() - new Date(newest) < HOUR;
    const last = K.statusCard({ state: !newest ? "off" : fresh ? "ok" : "warn", stateText: !newest ? "Nothing yet" : fresh ? "Arriving" : "Quiet", icon: "pulse", title: "Newest event",
      value: newest ? cap(ago(newest)) : "None yet",
      detail: newest ? `${fmtDate(newest)}${newestIdx ? `, in ${newestIdx.name}` : ""}.${fresh ? "" : " Nothing has arrived in the last hour."}` : "An input's first event makes its index.",
      action: newest && !fresh ? { label: "Inputs", kind: "link", href: "#inputs" } : null });
    const s = m.st;
    const ret = !s ? K.statusCard({ state: "off", stateText: "Unknown", icon: "clock", title: "Retention", value: "Not available", detail: "The policy could not be read." })
      : s.applying ? K.statusCard({ state: "run", stateText: "Applying", icon: "clock", title: "Retention", value: "Applying", detail: "A changed retention on a large table takes minutes; this page follows it." })
        : s.state && s.state.error ? K.statusCard({ state: "warn", stateText: "Not applied", icon: "clock", title: "Retention", value: "Not applied", detail: s.state.error })
          : s.in_sync ? K.statusCard({ state: "ok", stateText: "Applied", icon: "clock", title: "Retention", value: m.policy.default_days ? `${daysText(m.policy.default_days)} by default` : "Kept forever by default",
            detail: `On the events table${s.state && s.state.applied_at ? ` since ${ago(s.state.applied_at)}` : ""}.${s.mutations_running ? ` ${plural(s.mutations_running, "TTL mutation")} still removing expired events.` : ""}`, action: { label: "Retention page", kind: "link", href: "#settings/retention" } })
            : K.statusCard({ state: "warn", stateText: "Pending", icon: "clock", title: "Retention", value: "Pending", detail: "The engine puts the saved policy on the events table within fifteen minutes." });
    return K.statusRow([indexes, events, disk, last, ret]);
  }

  // ---- where the space goes: one bar of every index's share ---------------------------------
  function shareView(m) {
    const all = m.list.filter((x) => x.s.disk_bytes > 0).sort((a, b) => b.s.disk_bytes - a.s.disk_bytes);
    if (all.length < 1) return null;
    const total = all.reduce((n, x) => n + x.s.disk_bytes, 0);
    const top = all.slice(0, 7);
    const rest = all.slice(7).reduce((n, x) => n + x.s.disk_bytes, 0);
    const parts = top.map((x, i) => ({ name: x.name, bytes: x.s.disk_bytes, k: i + 1 }));
    if (rest) parts.push({ name: `${all.length - 7} more`, bytes: rest, k: 0 });
    const pct = (b) => (b / total) * 100;
    const words = parts.map((p) => `${p.name} ${fmtBytes(p.bytes)} (${Math.round(pct(p.bytes))}%)`).join(", ");
    return el("section", { class: "ix-share", "aria-label": "Where the space goes" },
      el("div", { class: "ix-share-head" }, el("strong", { text: "Where the space goes" }), el("span", { class: "kit-hint", text: `${fmtBytes(total)} on disk across ${plural(all.length, "index", "indexes")}` }), K.tip(TIP.disk, "About the sizes")),
      el("div", { class: "ix-share-bar", role: "img", "aria-label": `Space on disk by index: ${words}` }, ...parts.map((p) => {
        const s = el("span", { class: "ix-share-seg k" + p.k, title: `${p.name}: ${fmtBytes(p.bytes)}` });
        s.style.setProperty("flex-grow", String(p.bytes));
        return s;
      })),
      el("ul", { class: "ix-share-legend", "aria-hidden": "true" }, ...parts.map((p) => el("li", null, el("i", { class: "k" + p.k }), el("span", { class: "kit-mono", text: p.name }), el("span", { class: "kit-muted", text: `${fmtBytes(p.bytes)}, ${pct(p.bytes) < 1 ? "<1" : Math.round(pct(p.bytes))}%` })))));
  }

  // ---- Create index: the big action, then the guided steps ------------------------------------
  function openCreate(m) {
    keep.creating = true;
    keep.scrollTo = "ix-create";
    draw($("indexes-body"), m);
  }

  function createBlock(m) {
    if (!keep.creating) {
      return el("section", { class: "ix-hero", id: "ix-create" },
        el("div", { class: "ix-hero-art", "aria-hidden": "true" }, heroArt()),
        el("h3", { class: "ix-hero-title", text: "Give a kind of data its own index" }),
        el("p", { class: "ix-hero-text", text: "Its own retention, its own access, and searches that read only what they need. It takes a minute: a name, what it is for, how long to keep it." }),
        K.button("Create index", { kind: "primary", size: "lg", icon: "plus", onClick: () => openCreate(m) }),
        el("p", { class: "kit-hint ix-hero-note" }, "No index is needed to start: an input's first event makes the index it names. ", K.tip(TIP.index, "What an index is")));
    }
    return createFlow(m);
  }

  // The drawing above the hero's button: three shelves, one new.
  function heroArt() {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 160 72");
    svg.setAttribute("class", "ix-art");
    const add = (tag, attrs) => { const n = document.createElementNS(NS, tag); for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v); svg.append(n); return n; };
    add("ellipse", { cx: 80, cy: 38, rx: 74, ry: 32, class: "ix-art-halo" });
    [[18, "a"], [62, "b"], [106, "n"]].forEach(([x, k]) => {
      add("rect", { x, y: 14, width: 36, height: 46, rx: 6, class: "ix-art-box " + (k === "n" ? "is-new" : "") });
      [24, 34, 44].forEach((y, i) => add("path", { d: `M${x + 8} ${y}h${k === "n" && i ? 10 : 20}`, class: k === "n" ? "ix-art-line is-new" : "ix-art-line" }));
    });
    add("circle", { cx: 142, cy: 16, r: 9, class: "ix-art-plus" });
    add("path", { d: "M142 11.5v9M137.5 16h9", class: "ix-art-plus-x" });
    return svg;
  }

  function createFlow(m) {
    const d = keep.draft || (keep.draft = { name: "", description: "", keep: "default", days: 30, exported: false, hot: "", rules: [] });
    const taken = new Set(m.names);
    const st = m.st;
    const steps = el("ol", { class: "ix-steps" });
    const allSt = [...new Set(m.list.flatMap((x) => (x.d && x.d.sourcetypes) || []).map(nameOf))];
    const allHosts = [...new Set(m.list.flatMap((x) => (x.d && x.d.hosts) || []).map(nameOf))];

    // Step 1: the name, checked as it is typed.
    const nameIn = K.input({ value: d.name, placeholder: "firewall", class: "kit-input ix-name-in", "aria-describedby": "ix-name-checks", maxlength: "63" });
    const checks = el("ul", { class: "ix-checks", id: "ix-name-checks" });
    const preview = el("p", { class: "ix-preview" });
    const why = (v) => {
      if (!v) return "";
      if (v.startsWith("_")) return "Names that start with _ are the platform's own.";
      if (!NAME_RE.test(v)) return "Use lowercase letters, digits, - and _, starting with a letter or digit.";
      if (taken.has(v)) return `There is an index called ${v} already.`;
      return "";
    };
    const drawChecks = () => {
      const v = d.name;
      const row = (ok, text) => el("li", { class: ok ? "is-ok" : v ? "is-bad" : "" }, K.icon(ok ? "check" : v ? "x" : "off", "sm"), el("span", { text }), el("span", { class: "kit-sr", text: ok ? " (met)" : " (not met)" }));
      checks.replaceChildren(
        row(!!v && /^[a-z0-9_-]+$/.test(v), "Lowercase letters, digits, - and _"),
        row(!!v && /^[a-z0-9]/.test(v), "Starts with a letter or digit"),
        row(!!v && v.length <= 63, "Up to 63 characters"),
        row(!!v && !taken.has(v), v && taken.has(v) ? `${v} is taken` : "Not taken yet"));
      preview.replaceChildren(v && !why(v) ? el("span", null, "Searches will read it with ", el("code", { text: `index=${v}` }), ".") : el("span", { class: "kit-muted", text: v ? why(v) : "Pick a short name for a kind of data: where it comes from, or who it is for." }));
      nameIn.classList.toggle("is-bad", !!why(v));
      if (why(v)) nameIn.setAttribute("aria-invalid", "true"); else nameIn.removeAttribute("aria-invalid");
    };
    nameIn.addEventListener("input", () => { d.name = nameIn.value.trim(); drawChecks(); refresh(); });
    const examples = el("div", { class: "ix-examples" }, el("span", { class: "kit-hint", text: "For example:" }),
      ...["firewall", "web", "windows", "app-prod", "security"].filter((x) => !taken.has(x)).map((x) => el("button", { type: "button", class: "ix-example", text: x, onclick: () => { nameIn.value = x; d.name = x; drawChecks(); refresh(); nameIn.focus(); } })));
    drawChecks();

    // Step 2: what it is for.
    const desc = K.input({ value: d.description, placeholder: "Traffic and threat logs from the edge firewalls", maxlength: "300" });
    const left = el("span", { class: "kit-hint ix-count" });
    const drawLeft = () => { left.textContent = `${300 - desc.value.length} characters left`; };
    desc.addEventListener("input", () => { d.description = desc.value; drawLeft(); refresh(); });
    drawLeft();

    // Step 3: how long to keep it.
    const dflt = m.policy.default_days || 0;
    const seg = K.segmented({ name: "ix-keep", label: "How long to keep its events", value: d.keep, onChange: (v) => { d.keep = v; drawKeep(); refresh(); },
      options: [
        { value: "default", label: "The default", hint: dflt ? `${daysText(dflt)}, as every index without its own` : "Forever, as every index without its own", icon: "calendar" },
        { value: "30", label: "30 days", hint: "A month: busy, noisy data", icon: "clock" },
        { value: "90", label: "90 days", hint: "A quarter: the usual choice", icon: "clock" },
        { value: "365", label: "A year", hint: "Audit and security data", icon: "shield" },
        { value: "custom", label: "Its own number", hint: "Any number of days, 0 for forever", icon: "sliders" },
      ] });
    const daysW = K.numberUnit({ value: d.days, min: 0, max: MAX_DAYS, step: 1, unit: "days" });
    daysW.control.setAttribute("aria-label", "Days to keep its events, 0 for forever");
    daysW.control.addEventListener("input", () => { d.days = Number(daysW.control.value) || 0; drawKeep(); refresh(); });
    const customBox = el("div", { class: "ix-custom" }, K.field({ label: "Keep its events for", tip: TIP.keep, hint: "0 keeps them until the disk fills.", control: daysW }));
    const keepWords = el("p", { class: "ix-plain" });
    const exportRow = K.checkRow({ label: "Export each day before it leaves", desc: "The nightly backup writes expiring days as Parquet to the backup target.", tip: TIP.export, checked: d.exported, onChange: (v) => { d.exported = v; refresh(); } });
    const hotW = K.numberUnit({ value: d.hot, min: 0, max: MAX_DAYS, step: 1, unit: "days", placeholder: String(m.policy.hot_days || 0) });
    hotW.control.addEventListener("input", () => { d.hot = hotW.control.value; refresh(); });
    const keptDays = () => d.keep === "default" ? dflt : d.keep === "custom" ? d.days : Number(d.keep);
    const drawKeep = () => {
      customBox.hidden = d.keep !== "custom";
      const k = keptDays();
      keepWords.replaceChildren(K.icon(k ? "clock" : "database", "sm"), el("span", { text: k
        ? `Events older than ${daysText(k)} are deleted, usually within hours of reaching it. A search over an older time finds nothing.`
        : "Events are kept until the disk fills; then Resource protection steps in and removes the oldest days." }));
    };
    drawKeep();

    // Step 4: rules within it.
    const rulesBox = el("div", { class: "ix-rule-edit" });
    const lists = el("div", { hidden: "" }, el("datalist", { id: "ix-new-st" }, ...allSt.map((x) => el("option", { value: x }))), el("datalist", { id: "ix-new-host" }, ...allHosts.map((x) => el("option", { value: x }))));
    const drawRules = () => {
      rulesBox.replaceChildren(ruleEditor(d.rules, { st: "ix-new-st", host: "ix-new-host", onChange: refresh, redraw: drawRules }));
    };
    drawRules();

    // Step 5: in plain words, then create.
    const summary = el("ul", { class: "ix-summary" });
    const out = el("div");
    const create = K.button("Create index", { kind: "primary", size: "lg", icon: "check" });
    const cancel = K.button("Cancel", { kind: "ghost", onClick: () => { keep.creating = false; keep.draft = null; draw($("indexes-body"), m); } });

    // Each step is drawn once; refresh only moves its state, so the box
    // being typed in keeps its focus.
    const step = (n, title, body, extra) => {
      const num = el("span", { class: "ix-step-num" });
      const sr = el("span", { class: "kit-sr" });
      const li = el("li", { class: "ix-step" },
        el("div", { class: "ix-step-rail", "aria-hidden": "true" }, num),
        el("div", { class: "ix-step-body" }, el("h4", { class: "ix-step-title" }, el("span", { text: title }), extra || null, sr), body));
      li.set = (state) => {
        li.className = "ix-step is-" + state;
        num.replaceChildren(state === "done" ? K.icon("check", "sm") : String(n));
        sr.textContent = state === "done" ? " (done)" : "";
      };
      steps.append(li);
      return li;
    };
    const goodName = () => !!d.name && !why(d.name);
    const validRules = () => d.rules.filter((r) => (r.sourcetype || "").trim() || (r.host || "").trim());

    function refresh() {
      const ok = goodName();
      create.disabled = !ok;
      const k = keptDays();
      const rs = validRules();
      const bits = [];
      if (!ok) bits.push(el("li", { class: "is-todo" }, K.icon("info", "sm"), el("span", { text: "Name it first: step 1." })));
      else {
        bits.push(el("li", null, K.icon("database", "sm"), el("span", null, "Make the index ", el("strong", { class: "kit-mono", text: d.name }), d.description.trim() ? ` for “${d.description.trim()}”.` : ".")));
        bits.push(el("li", null, K.icon("clock", "sm"), el("span", { text: `Keep its events ${k ? daysText(k) : "until the disk fills"}${d.keep === "default" ? " (the default; it follows the default if that changes)" : ""}.` })));
        if (d.exported && k) bits.push(el("li", null, K.icon("upload", "sm"), el("span", { text: "Export each day to the backup target before it leaves." })));
        if (m.withHot && d.hot !== "" && d.hot != null) bits.push(el("li", null, K.icon("cloud", "sm"), el("span", { text: Number(d.hot) ? `Move its events to the cold tier after ${daysText(Number(d.hot))}.` : "Keep its events on this host's disks." })));
        for (const r of rs) bits.push(el("li", null, K.icon("filter", "sm"), el("span", { text: ruleWords(Object.assign({ index: d.name }, r)) + "." })));
        bits.push(el("li", { class: "is-next" }, K.icon("plug", "sm"), el("span", { text: "Then point an input, a HEC token or a collector at it: its first event shows here." })));
      }
      summary.replaceChildren(...bits);
      s1.set(ok ? "done" : "now");
      s2.set(ok ? (d.description.trim() ? "done" : "now") : "todo");
      s3.set(ok ? "done" : "todo");
      s4.set(rs.length ? "done" : ok ? "now" : "todo");
      s5.set(ok ? "now" : "todo");
    }

    create.addEventListener("click", async () => {
      if (!goodName()) return;
      create.disabled = true;
      out.replaceChildren(el("p", { class: "kit-muted", text: "Making it..." }));
      const name = d.name;
      const r = await api("/api/indexes/" + encodeURIComponent(name), { method: "PUT", body: { description: d.description.trim() } });
      if (!r.ok && r.status !== 404) { create.disabled = false; return out.replaceChildren(K.callout({ state: "error", title: "Not made:", text: r.body.error })); }
      // The retention, when it is not simply the default.
      const k = keptDays(), rs = validRules();
      const needsPolicy = st && (d.keep !== "default" || rs.length || (d.exported && k) || (m.withHot && d.hot !== "" && d.hot != null));
      if (needsPolicy) {
        const p = clonePolicy(m.policy);
        if (d.keep !== "default") p.indexes[name] = k;
        if (d.exported && k) p.export = [...new Set([...(p.export || []), name])];
        if (m.withHot && d.hot !== "" && d.hot != null) { p.hot = p.hot || {}; p.hot[name] = Number(d.hot) || 0; }
        p.rules = [...(p.rules || []), ...rs.map((x) => ruleOut(Object.assign({ index: name }, x)))];
        const pr = await api("/api/retention", { method: "PUT", body: p });
        if (!pr.ok) {
          create.disabled = false;
          return out.replaceChildren(K.callout({ state: "error", title: `${name} is made, but its retention was not saved:`, text: `${pr.body.error}. Edit it on its card below.` }));
        }
      }
      keep.creating = false;
      keep.draft = null;
      keep.scrollTo = cardId(name);
      m.reload({ state: "ok", title: `Made ${name}.`, text: `${needsPolicy ? "Its retention is on the events table now. " : ""}Send events to it by setting an input's or a HEC token's index to ${name}.`, action: { label: "Inputs", href: "#inputs", kind: "link" } });
    });

    const s1 = step(1, "Name it", el("div", null, el("div", { class: "ix-name-row" }, el("span", { class: "ix-name-pre", "aria-hidden": "true", text: "index=" }), nameIn), examples, checks, preview), K.tip(TIP.name, "About index names"));
    const s2 = step(2, "Say what it is for", el("div", null, K.field({ label: "What goes here", hint: "Optional. Shown on its card, so others know what belongs in it.", control: desc }), left));
    const s3 = step(3, "Choose how long to keep its events", el("div", null, seg, customBox, keepWords, st ? el("div", { class: "kit-checks ix-opts" }, exportRow) : null,
      m.withHot && st ? el("div", { class: "kit-grid" }, K.field({ label: "Hot window", tip: TIP.hot, hint: `Empty: the default (${daysText(m.policy.hot_days || 0)}).`, control: hotW })) : null,
      !st ? K.callout({ state: "warn", text: "Retention cannot be read here, so the index starts with the default." }) : null));
    const s4 = step(4, "Rules within it (optional)", el("div", null, el("p", { class: "kit-hint ix-para", text: "Keep some of its events longer or shorter: those of one sourcetype, one host, or both. Most indexes need none." }), rulesBox, lists), K.tip(TIP.rules, "About rules"));
    const s5 = step(5, "Check and create", el("div", null, summary, el("div", { class: "kit-actions" }, create, cancel), out));
    refresh();
    return el("section", { class: "kit-sec ix-create", id: "ix-create", "aria-labelledby": "ix-create-title" },
      el("div", { class: "ix-create-head" },
        el("span", { class: "ix-create-icon", "aria-hidden": "true" }, K.icon("plus")),
        el("div", null, el("h3", { class: "ix-create-title", id: "ix-create-title", text: "Create an index" }),
          el("p", { class: "kit-hint", text: "Five short steps; only the name is required. Nothing is made until the last one." }))),
      steps);
  }

  // ---- the rules: as words, and as an editor ---------------------------------------------------
  function ruleWords(r) {
    const who = r.sourcetype && r.host ? `sourcetype ${r.sourcetype} from host ${r.host}` : r.sourcetype ? `sourcetype ${r.sourcetype}` : `host ${r.host}`;
    return `Events of ${who} are kept ${r.days ? daysText(Number(r.days)) : "forever"}`;
  }
  const ruleOut = (r) => ({ index: r.index, sourcetype: (r.sourcetype || "").trim() || undefined, host: (r.host || "").trim() || undefined, days: Number(r.days) || 0 });

  // ruleEditor edits rules in place: each a row with its sourcetype, host
  // and days, moved up or down (earlier decides) and removed.
  function ruleEditor(rules, { st, host, onChange, redraw }) {
    if (!rules.length) {
      return el("div", { class: "ix-rule-empty" }, el("span", { class: "kit-muted", text: "No rules: every event keeps the index's retention." }),
        K.button("Add a rule", { icon: "plus", size: "sm", onClick: () => { rules.push({ sourcetype: "", host: "", days: 7 }); redraw(); onChange(); } }));
    }
    const rows = rules.map((r, i) => {
      const inp = (k, list, ph, label) => {
        const x = K.input({ value: r[k] || "", list, placeholder: ph, "aria-label": `Rule ${i + 1}: ${label}` });
        x.addEventListener("input", () => { r[k] = x.value; onChange(); });
        return x;
      };
      const days = K.numberUnit({ value: r.days || 0, min: 0, max: MAX_DAYS, step: 1, unit: "days" });
      days.control.setAttribute("aria-label", `Rule ${i + 1}: days, 0 keeps forever`);
      days.control.addEventListener("input", () => { r.days = Number(days.control.value) || 0; onChange(); });
      const move = (dlt) => { const j = i + dlt; if (j < 0 || j >= rules.length) return; [rules[i], rules[j]] = [rules[j], rules[i]]; redraw(); onChange(); };
      const up = K.button("", { kind: "ghost", size: "sm", icon: "arrow-up", label: `Move rule ${i + 1} up: earlier rules decide first`, title: "Move up", disabled: i === 0, onClick: () => move(-1) });
      const down = K.button("", { kind: "ghost", size: "sm", icon: "arrow-down", label: `Move rule ${i + 1} down`, title: "Move down", disabled: i === rules.length - 1, onClick: () => move(1) });
      const rm = K.button("", { kind: "ghost danger", size: "sm", icon: "trash", label: `Remove rule ${i + 1}`, title: "Remove", onClick: () => { rules.splice(i, 1); redraw(); onChange(); } });
      return el("li", { class: "ix-rule-row" },
        el("span", { class: "ix-rule-n", text: String(i + 1) }),
        el("label", { class: "ix-rule-f" }, el("span", { text: "Sourcetype" }), inp("sourcetype", st, "any sourcetype", "sourcetype")),
        el("label", { class: "ix-rule-f" }, el("span", { text: "Host" }), inp("host", host, "any host", "host")),
        el("div", { class: "ix-rule-f" }, el("span", { "aria-hidden": "true", text: "Keep for" }), days),
        el("div", { class: "ix-rule-acts" }, up, down, rm));
    });
    return el("div", null, el("ol", { class: "ix-rule-rows" }, ...rows),
      el("div", { class: "kit-actions" }, K.button("Add a rule", { icon: "plus", size: "sm", onClick: () => { rules.push({ sourcetype: "", host: "", days: 7 }); redraw(); onChange(); } }),
        el("span", { class: "kit-hint", text: "Name a sourcetype, a host or both; values match exactly. Earlier rules decide first." })));
  }

  // ---- the indexes ------------------------------------------------------------------------------
  function dataSection(m) {
    const filterIn = K.input({ type: "search", value: keep.filter, placeholder: "Find an index by name or purpose", "aria-label": "Find an index" });
    const listBox = el("div", { class: "ix-cards" });
    const drawList = () => {
      const f = keep.filter.trim().toLowerCase();
      const shown = m.data.filter((x) => !f || x.name.includes(f) || (x.s.description || "").toLowerCase().includes(f));
      if (!m.data.length) {
        listBox.replaceChildren(K.emptyState({ art: "empty", title: "No indexes of your own yet",
          text: "Your inputs' events land in main until an input names another index. Make one for a kind of data that needs its own retention or access.",
          action: { label: "Create index", icon: "plus", onClick: () => openCreate(m) } }));
        return;
      }
      listBox.replaceChildren(...(shown.length ? shown.map((x) => indexCard(m, x)) : [el("p", { class: "kit-muted", text: `No index matches “${keep.filter}”.` })]));
    };
    filterIn.addEventListener("input", () => { keep.filter = filterIn.value; drawList(); });
    drawList();
    const total = m.data.reduce((n, x) => n + (x.s.events || 0), 0);
    return K.section({ id: "ix-data", title: "Your indexes", icon: "database",
      status: { state: m.data.length ? "ok" : "off", text: m.data.length ? `${plural(m.data.length, "index", "indexes")}, ${fmtNum(total)} events` : "None yet" },
      intro: el("span", null, "Where your inputs' events are kept, the biggest first. Open one in a search, or change its retention and rules with Edit. ", K.tip(TIP.index, "What an index is")),
      children: [m.data.length > 4 ? el("div", { class: "ix-filter" }, K.icon("search"), filterIn) : null, listBox] });
  }

  function ownSection(m) {
    if (!m.own.length) return null;
    return K.section({ id: "ix-own", title: "The platform's own indexes", icon: "shield", collapsible: true, open: true,
      status: { state: "info", text: `${m.own.length} built in` },
      intro: "The engine writes these about itself: its logs, its measurements, who did what, and the alerts. Their names start with _, a search reads them only when it names them (index=_internal), and only roles given _* may. Their retention is set like any other's.",
      children: [el("div", { class: "ix-cards" }, ...m.own.map((x) => indexCard(m, x)))] });
  }

  // indexCard is one index, full width: what it is, its figures, the last
  // day hour by hour, its retention, what feeds it, who may search it
  // and its rules; Edit opens its retention and rules in the card.
  function indexCard(m, x) {
    const s = x.s, d = x.d;
    const id = cardId(x.name);
    const card = el("article", { class: "ix-card" + (x.builtin ? " is-builtin" : "") + (x.live ? " is-live" : ""), id, "aria-labelledby": id + "-t" });
    const activity = x.live ? K.chip("ok", "Receiving")
      : x.last ? K.chip("off", `Last event ${ago(x.last)}`)
        : s.made ? K.chip("info", "Waiting for its first event") : K.chip("off", "No events");
    const madeNote = s.made && s.created_at ? el("span", { class: "kit-hint ix-made" }, `Made ${ago(s.created_at)}${s.created_by ? ` by ${s.created_by}` : ""}. `, K.tip(TIP.made, "About indexes made here")) : null;
    const about = x.builtin ? builtinText(x.name) : s.description || "";
    // An index with no events yet: what to do next, not a row of zeros.
    const empty = !m.ix.error && !s.events && !x.day24 && !x.last;
    const editBox = el("div", { class: "ix-edit", hidden: keep.editing.has(x.name) ? null : "" });
    const editBtn = K.button(keep.editing.has(x.name) ? "Close" : "Edit", { icon: "edit", size: "sm", label: `Edit ${x.name}` });
    editBtn.setAttribute("aria-expanded", String(keep.editing.has(x.name)));
    editBtn.setAttribute("aria-controls", id + "-edit");
    editBox.id = id + "-edit";
    const toggleEdit = () => {
      const open = editBox.hidden;
      if (open) { keep.editing.add(x.name); editBox.replaceChildren(editor(m, x)); }
      else keep.editing.delete(x.name);
      editBox.hidden = !open;
      editBtn.setAttribute("aria-expanded", String(open));
      editBtn.querySelector("span").textContent = open ? "Close" : "Edit";
      if (open) { const f = editBox.querySelector("input, select, textarea"); if (f) f.focus(); }
    };
    editBtn.addEventListener("click", toggleEdit);
    if (keep.editing.has(x.name)) editBox.append(editor(m, x));

    // Some parts are left out (null) for some indexes: the DOM's append
    // would write those as "null".
    card.append(...[
      el("header", { class: "ix-card-head" },
        el("span", { class: "ix-card-icon", "aria-hidden": "true" }, K.icon(x.builtin ? (BUILTIN[x.name] || { icon: "shield" }).icon : "database")),
        el("div", { class: "ix-card-title" },
          el("div", { class: "ix-card-name" }, el("h4", { id: id + "-t", class: "kit-mono", text: x.name }), activity,
            x.exported ? K.chip("info", "Exported") : null),
          about ? el("p", { class: "ix-card-about", text: about }) : el("p", { class: "ix-card-about kit-muted", text: x.builtin ? "" : "No description yet: Edit adds what it is for." }),
          madeNote),
        el("div", { class: "ix-card-actions" },
          K.button("Search", { icon: "search", size: "sm", href: searchHref(x.name), title: `Search index=${x.name} over the last 24 hours` }),
          m.st ? editBtn : null)),
      empty ? null : figures(m, x),
      el("div", { class: "ix-card-mid" }, empty ? waitingView(m, x) : hoursView(m, x), retentionView(m, x)),
      feedsView(x),
      rulesView(m, x),
      editBox].filter(Boolean));
    return card;
  }

  // figures: the six numbers, each with its word.
  function figures(m, x) {
    const s = x.s, known = !m.ix.error;
    const fig = (label, value, sub, t) => el("div", { class: "ix-fig" },
      el("dt", null, label, t || null), el("dd", null, el("span", { class: "ix-fig-v", text: value }), sub ? el("span", { class: "ix-fig-sub", text: sub }) : null));
    const when = (t) => t ? cap(ago(t)) : "None yet";
    const ratio = s.disk_bytes && s.raw_bytes ? s.raw_bytes / s.disk_bytes : 0;
    return el("dl", { class: "ix-figs" },
      fig("Events", known ? fmtNum(s.events || 0) : "Unknown", known && m.ix.counted < 1 ? "counting..." : "in total"),
      fig("Last 24 hours", fmtNum(x.day24 || 0), x.day24 ? `about ${fmtNum(Math.round(x.day24 / 24))} an hour` : "nothing arrived"),
      fig("On disk", known ? fmtBytes(s.disk_bytes || 0) : "Unknown", ratio >= 1 ? `about; ${ratio.toFixed(ratio < 10 ? 1 : 0)}x smaller than raw` : "about", K.tip(TIP.disk, `About ${x.name}'s size on disk`)),
      fig("Raw text", known ? fmtBytes(s.raw_bytes || 0) : "Unknown", s.events ? `about ${fmtBytes(Math.round(s.raw_bytes / s.events))} an event` : "", K.tip(TIP.raw, `About ${x.name}'s raw size`)),
      fig("First event", when(x.first), x.first ? fmtDate(x.first) : ""),
      fig("Last event", when(x.last), x.last ? fmtDate(x.last) : ""));
  }

  // waitingView is an index that has no events yet: how they arrive.
  function waitingView(m, x) {
    if (x.builtin) {
      return el("div", { class: "ix-block ix-waiting" },
        el("div", { class: "ix-block-head" }, K.icon("info", "sm"), el("span", { text: "No events yet" })),
        el("p", { class: "ix-ret-line", text: "The engine writes this index itself; nothing needs pointing at it. Its events show here once the engine has written some." }));
    }
    return el("div", { class: "ix-block ix-waiting" },
      el("div", { class: "ix-block-head" }, K.icon("plug", "sm"), el("span", { text: "Waiting for its first event" })),
      el("ol", { class: "ix-wait-steps" },
        el("li", null, "Point an input at it: on the ", el("a", { href: "#inputs", text: "Inputs page" }), ", set an input's index to ", el("code", { text: x.name }), "."),
        el("li", null, "Or send to a HEC token whose index is ", el("code", { text: x.name }), ", or name it in a collector's configuration."),
        el("li", null, "Its first event shows here within a minute or two, with its size and the last day hour by hour.")));
  }

  // hoursView: the last 24 hours as a bar an hour, the newest on the right.
  function hoursView(m, x) {
    const trend = (x.d && x.d.trend) || [];
    const head = el("div", { class: "ix-block-head" }, K.icon("pulse", "sm"), el("span", { text: "The last 24 hours" }));
    if (!trend.some((n) => n > 0)) {
      return el("div", { class: "ix-block ix-hours" }, head, el("div", { class: "ix-hours-empty" }, el("span", { class: "kit-muted", text: m.ds ? "Nothing arrived in the last 24 hours." : "The last day could not be read." })));
    }
    const top = Math.max(...trend);
    const end = new Date((m.ds && m.ds.checked_at) || Date.now()).getTime();
    const span = ((m.ds && m.ds.hours) || 24) * HOUR / trend.length;
    const hh = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const busiest = trend.indexOf(top);
    const bars = trend.map((n, i) => {
      const from = end - (trend.length - i) * span;
      const b = el("span", { class: "ix-bar" + (n ? "" : " is-zero") + (i === busiest ? " is-top" : ""), title: `${hh(from)} to ${hh(from + span)}: ${fmtNum(n)} events` });
      b.style.setProperty("--h", (n ? Math.max(4, (n / top) * 100) : 0).toFixed(1) + "%");
      return b;
    });
    const quiet = trend.filter((n) => !n).length;
    const words = `Events an hour over the last 24 hours: ${fmtNum(trend.reduce((a, b) => a + b, 0))} in all, the busiest hour from ${hh(end - (trend.length - busiest) * span)} with ${fmtNum(top)}${quiet ? `, ${plural(quiet, "hour")} with none` : ""}.`;
    return el("div", { class: "ix-block ix-hours" }, head,
      el("div", { class: "ix-bars", role: "img", "aria-label": words }, ...bars),
      el("div", { class: "ix-bars-scale", "aria-hidden": "true" }, el("span", { text: "24 h ago" }), el("span", { text: "12 h ago" }), el("span", { text: "now" })),
      el("p", { class: "kit-hint ix-bars-note", text: `Busiest hour: ${fmtNum(top)} events, from ${hh(end - (trend.length - busiest) * span)}.${quiet ? ` ${plural(quiet, "hour")} with none.` : ""}` }));
  }

  // retentionView: how long it keeps its events, and how near its oldest
  // are to leaving, as a bar from today to its days.
  function retentionView(m, x) {
    const head = el("div", { class: "ix-block-head" }, K.icon("clock", "sm"), el("span", { text: "Retention" }));
    if (!m.st) return el("div", { class: "ix-block ix-ret" }, head, el("p", { class: "kit-muted", text: "Not available: the policy could not be read." }));
    const days = x.days;
    const from = x.own != null ? "its own" : "the default";
    const age = x.first ? Math.max(0, (Date.now() - new Date(x.first)) / DAY) : 0;
    const ageText = age >= 1 ? daysText(Math.floor(age)) : age > 0 ? "under a day" : "";
    const lines = [];
    let bar = null;
    if (days > 0) {
      const frac = Math.min(1, age / days);
      const fill = el("span", { class: "ix-life-fill" + (age >= days ? " is-past" : "") });
      fill.style.setProperty("width", (frac * 100).toFixed(1) + "%");
      const left = days - age;
      const words = !x.first ? `Keeps ${daysText(days)}; no events yet.`
        : age >= days ? `The oldest event is ${ageText} old, past its ${daysText(days)}: it leaves at ClickHouse's next merge of its part.`
          : `The oldest event is ${ageText} old: ${left >= 1 ? daysText(Math.floor(left)) : "under a day"} before the first ones leave.`;
      bar = el("div", { class: "ix-life" },
        el("div", { class: "ix-life-track", role: "img", "aria-label": words }, fill),
        el("div", { class: "ix-life-scale", "aria-hidden": "true" }, el("span", { text: "today" }), el("span", { text: `${fmtNum(days)} days: deleted` })));
      lines.push(words);
    } else {
      lines.push(x.first ? `Kept until the disk fills. The oldest event is ${ageText} old.` : "Kept until the disk fills.");
    }
    if (x.exported) lines.push("Each day is exported to the backup target before it leaves.");
    if (m.withHot) {
      const h = x.hot != null ? x.hot : m.policy.hot_days || 0;
      lines.push(m.coldVolume ? (h ? `Moves to the cold tier after ${daysText(h)}${x.hot != null ? "" : " (the default)"}.` : "Stays on this host's disks.") : `Hot window ${h ? daysText(h) : "none"}: no cold tier yet, so nothing moves.`);
    }
    if (x.rules.length) lines.push(`${x.rules.length === 1 ? "A rule keeps" : plural(x.rules.length, "rule") + " keep"} some of its events for other days (below).`);
    return el("div", { class: "ix-block ix-ret" }, head,
      el("div", { class: "ix-ret-days" }, el("span", { class: "ix-big", text: days ? fmtNum(days) : "Forever" }), days ? el("span", { class: "kit-muted", text: days === 1 ? " day" : " days" }) : null,
        K.chip(x.own != null ? "info" : "off", cap(from))),
      bar, ...lines.map((t) => el("p", { class: "ix-ret-line", text: t })));
  }

  // feedsView: the sourcetypes and hosts of the last day, and who may
  // search it.
  function feedsView(x) {
    const d = x.d, s = x.s;
    const chips = (list, empty) => list.length ? el("ul", { class: "ix-chips" }, ...list.slice(0, 6).map((c) => el("li", { class: "ix-chip", title: `${nameOf(c)}: ${fmtNum(c.count || 0)} events in the last 24 hours` },
      el("span", { class: "kit-mono", text: nameOf(c) }), c.count != null ? el("span", { class: "ix-chip-n", text: fmtNum(c.count) }) : null)),
    list.length > 6 ? el("li", { class: "ix-chip is-more", text: `+${list.length - 6} more` }) : null) : el("p", { class: "kit-muted ix-none", text: empty });
    const readers = s.readers == null ? el("p", { class: "kit-muted ix-none", text: "Not known: the figures could not be read." })
      : el("ul", { class: "ix-chips" }, ...(s.readers.length ? s.readers.map((r) => el("li", { class: "ix-chip is-role" }, K.icon("users", "sm"), el("span", { text: r }))) : [el("li", { class: "ix-chip is-none", text: "No role" })]),
        ...(s.accounts || []).map((a) => el("li", { class: "ix-chip is-account", title: "An account with its own index list" }, el("span", { text: a }))));
    const col = (icon, title, body, t) => el("div", { class: "ix-feed" }, el("div", { class: "ix-block-head" }, K.icon(icon, "sm"), el("span", { text: title }), t || null), body);
    return el("div", { class: "ix-feeds" },
      col("tag", "Sourcetypes, last 24 h", chips((d && d.sourcetypes) || [], "None in the last 24 hours.")),
      col("server", "Hosts, last 24 h", chips((d && d.hosts) || [], "None in the last 24 hours.")),
      col("users", "Who may search it", readers, K.tip(TIP.readers, `About who may search ${x.name}`)));
  }

  // rulesView: the index's rules as sentences, full width, in the order
  // they decide.
  function rulesView(m, x) {
    if (!x.rules.length) return null;
    return el("div", { class: "ix-rules" },
      el("div", { class: "ix-block-head" }, K.icon("filter", "sm"), el("span", { text: `Rules within ${x.name}` }), K.tip(TIP.rules, "About rules")),
      el("ol", { class: "ix-rule-list" }, ...x.rules.map((r) => el("li", null,
        el("span", { class: "ix-rule-n", title: "Its place among every index's rules: earlier decides first", text: String(r.at + 1) }),
        el("span", { class: "ix-rule-text", text: ruleWords(r) + "." }),
        el("span", { class: "ix-rule-days", text: r.days ? daysText(r.days) : "forever" })))),
      el("p", { class: "kit-hint", text: `The rest of ${x.name}'s events keep ${x.days ? daysText(x.days) : "forever"}. The number is the rule's place among every index's rules: the first that matches decides.` }));
  }

  // ---- editing one index ----------------------------------------------------------------------
  function editor(m, x) {
    const s = x.s;
    const desc = x.builtin ? null : K.input({ value: s.description || "", maxlength: "300", placeholder: "What goes in this index" });
    const dflt = m.policy.default_days || 0;
    let mode = x.own != null ? "own" : "default";
    const daysW = K.numberUnit({ value: x.own != null ? x.own : dflt || 30, min: 0, max: MAX_DAYS, step: 1, unit: "days" });
    daysW.control.setAttribute("aria-label", `Days ${x.name} keeps its events, 0 for forever`);
    const ownBox = el("div", { class: "ix-custom", hidden: mode === "own" ? null : "" }, daysW);
    const seg = K.segmented({ name: "ix-mode-" + x.name, label: `How long ${x.name} keeps its events`, value: mode, onChange: (v) => { mode = v; ownBox.hidden = v !== "own"; },
      options: [{ value: "default", label: "The default", hint: dflt ? daysText(dflt) : "Forever", icon: "calendar" }, { value: "own", label: "Its own", hint: "A number of days, 0 for forever", icon: "sliders" }] });
    const hotW = m.withHot ? K.numberUnit({ value: x.hot != null ? x.hot : "", min: 0, max: MAX_DAYS, step: 1, unit: "days", placeholder: String(m.policy.hot_days || 0) }) : null;
    const exportRow = K.checkRow({ label: "Export each day before it leaves", desc: "Written as Parquet to the backup target by the nightly backup.", tip: TIP.export, checked: x.exported });
    const rules = x.rules.map((r) => ({ sourcetype: r.sourcetype || "", host: r.host || "", days: r.days || 0 }));
    const lid = cardId(x.name);
    const lists = el("div", { hidden: "" },
      el("datalist", { id: lid + "-st" }, ...((x.d && x.d.sourcetypes) || []).map((c) => el("option", { value: nameOf(c) }))),
      el("datalist", { id: lid + "-host" }, ...((x.d && x.d.hosts) || []).map((c) => el("option", { value: nameOf(c) }))));
    const rulesBox = el("div");
    const drawRules = () => rulesBox.replaceChildren(ruleEditor(rules, { st: lid + "-st", host: lid + "-host", onChange: () => {}, redraw: drawRules }));
    drawRules();
    const out = el("div");
    const save = K.button("Save", { kind: "primary", icon: "check", type: "submit" });
    const forget = s.made && !s.events && !x.day24 ? K.button("Forget this index", { kind: "ghost danger", icon: "trash", title: "It has no events: it leaves the list, with its own retention and rules", onClick: async () => {
      if (!confirm(`Forget ${x.name}? It has no events; its own retention and rules go too. An input that names it makes it again with its first event.`)) return;
      const p = clonePolicy(m.policy);
      delete p.indexes[x.name];
      if (p.hot) delete p.hot[x.name];
      p.export = (p.export || []).filter((n) => n !== x.name);
      p.rules = (p.rules || []).filter((r) => r.index !== x.name);
      const changed = JSON.stringify(p) !== JSON.stringify(clonePolicy(m.policy));
      if (changed) {
        const pr = await api("/api/retention", { method: "PUT", body: p });
        if (!pr.ok) return out.replaceChildren(K.callout({ state: "error", text: pr.body.error }));
      }
      const r = await api("/api/indexes/" + encodeURIComponent(x.name), { method: "DELETE" });
      if (!r.ok) return out.replaceChildren(K.callout({ state: "error", text: r.body.error }));
      keep.editing.delete(x.name);
      m.reload(`Forgot ${x.name}.`);
    } }) : null;
    const form = el("form", { class: "kit-form ix-edit-form", autocomplete: "off" },
      el("h5", { class: "ix-edit-title" }, K.icon("edit", "sm"), el("span", { text: `Edit ${x.name}` })),
      desc ? K.field({ label: "What it is for", hint: "Shown on its card. Optional.", control: desc }) : null,
      K.groupField({ label: "How long it keeps its events", tip: TIP.keep, control: seg }), ownBox,
      el("div", { class: "kit-checks ix-opts" }, exportRow),
      hotW ? el("div", { class: "kit-grid" }, K.field({ label: "Hot window", tip: TIP.hot, hint: `Empty: the default (${daysText(m.policy.hot_days || 0)}).`, control: hotW })) : null,
      el("div", { class: "kit-sub" }, K.icon("filter"), "Rules within it"), rulesBox, lists,
      el("div", { class: "kit-actions" }, save, K.button("Cancel", { kind: "ghost", onClick: () => { keep.editing.delete(x.name); m.reload(); } }), el("span", { class: "kit-spacer" }), forget),
      out);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      save.disabled = true;
      out.replaceChildren(el("p", { class: "kit-muted", text: "Saving and putting it on the events table..." }));
      if (desc && desc.value.trim() !== (s.description || "")) {
        const r = await api("/api/indexes/" + encodeURIComponent(x.name), { method: "PUT", body: { description: desc.value.trim() } });
        if (!r.ok) { save.disabled = false; return out.replaceChildren(K.callout({ state: "error", title: "Not saved:", text: r.body.error })); }
      }
      const p = clonePolicy(m.policy);
      if (mode === "own") p.indexes[x.name] = Number(daysW.control.value) || 0; else delete p.indexes[x.name];
      if (hotW) {
        p.hot = p.hot || {};
        if (hotW.control.value.trim() !== "") p.hot[x.name] = Number(hotW.control.value) || 0; else delete p.hot[x.name];
      }
      const ex = new Set(p.export || []);
      if (exportRow.control.checked) ex.add(x.name); else ex.delete(x.name);
      p.export = [...ex];
      if (!p.export.length) delete p.export;
      // The index's rules go back where its first one stood, in their new
      // order; the other indexes' rules keep their places.
      const mine = rules.filter((r) => (r.sourcetype || "").trim() || (r.host || "").trim()).map((r) => ruleOut(Object.assign({ index: x.name }, r)));
      const all = (m.policy.rules || []);
      const at = all.findIndex((r) => r.index === x.name);
      const others = all.filter((r) => r.index !== x.name).map((r) => Object.assign({}, r));
      const before = at < 0 ? others.length : all.slice(0, at).filter((r) => r.index !== x.name).length;
      p.rules = [...others.slice(0, before), ...mine, ...others.slice(before)];
      const pr = await api("/api/retention", { method: "PUT", body: p });
      save.disabled = false;
      if (!pr.ok) return out.replaceChildren(K.callout({ state: "error", title: "Not saved:", text: pr.body.error }));
      keep.editing.delete(x.name);
      keep.scrollTo = cardId(x.name);
      m.reload({ state: "ok", title: `Saved ${x.name}.`, text: "The change is in the audit log and the configuration history, and the engine is putting it on the events table." });
    });
    return form;
  }

  function clonePolicy(p) {
    const out = JSON.parse(JSON.stringify(p || {}));
    out.default_days = out.default_days || 0;
    out.indexes = out.indexes || {};
    return out;
  }

  // ---- the defaults ------------------------------------------------------------------------------
  function defaultsSection(m) {
    if (!m.st) return null;
    const dfltW = K.numberUnit({ value: m.policy.default_days || 0, min: 0, max: MAX_DAYS, step: 1, unit: "days" });
    const hotW = m.withHot ? K.numberUnit({ value: m.policy.hot_days || 0, min: 0, max: MAX_DAYS, step: 1, unit: "days" }) : null;
    const out = el("div");
    const save = K.button("Save the defaults", { kind: "primary", icon: "check", type: "submit" });
    const uses = m.list.filter((x) => x.own == null).map((x) => x.name);
    const form = el("form", { class: "kit-form", autocomplete: "off" },
      el("div", { class: "kit-grid" },
        K.field({ label: "Keep events for", tip: TIP.dflt, hint: "0 keeps them until the disk fills.", control: dfltW }),
        hotW ? K.field({ label: "Default hot window", tip: TIP.hot, hint: m.coldVolume ? `Then they move to ${m.coldVolume}.` : "No cold tier yet: nothing moves until sudo logline storage add-tier.", control: hotW }) : null),
      el("p", { class: "kit-hint ix-para" }, uses.length ? `Follow the default now: ${uses.slice(0, 8).join(", ")}${uses.length > 8 ? ` and ${uses.length - 8} more` : ""}. ` : "No index follows the default right now. ",
        "Rules across every index, a preview of what leaves when, and the cold tier are on the ", el("a", { href: "#settings/retention", text: "Retention page" }), "."),
      el("div", { class: "kit-actions" }, save), out);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      save.disabled = true;
      const p = clonePolicy(m.policy);
      p.default_days = Number(dfltW.control.value) || 0;
      if (hotW) p.hot_days = Number(hotW.control.value) || 0;
      const r = await api("/api/retention", { method: "PUT", body: p });
      save.disabled = false;
      if (!r.ok) return out.replaceChildren(K.callout({ state: "error", title: "Not saved:", text: r.body.error }));
      keep.scrollTo = "ix-defaults";
      m.reload({ state: "ok", title: "Saved the defaults.", text: "The engine is putting them on the events table." });
    });
    return K.section({ id: "ix-defaults", title: "The default for every index", icon: "calendar",
      status: { state: m.policy.default_days ? "ok" : "warn", text: m.policy.default_days ? daysText(m.policy.default_days) : "Forever" },
      intro: "How long an index keeps its events when it has no retention of its own: new indexes start here.",
      children: [form] });
  }

  window.LoglineIndexes = { render: renderIndexesPage };
})();
