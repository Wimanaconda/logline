/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The operator's steps from the UI (docs/SETTINGS.md, "Steps through the
   helper"): the Retention and Tune entries under Settings (on the
   settings kit, kit.js, styled by ops.css), the steps on
   the Cluster page, and the job panels the Backups page (backups.js)
   uses. A step that needs root is a logline
   command the root helper runs as a job; the page starts it, then polls
   its output, so a closed tab or a restarting engine stops nothing. The
   words in the output are the CLI's own. Loaded after app.js, which
   hands over its helpers as window.Logline. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtDate, ago, docLink, failed, fmtBytes } = L;
  const can = (c) => L.can(c);
  const kv = (pairs) => el("dl", { class: "kv" }, ...pairs.flatMap(([k, v]) => [el("dt", { text: k }), el("dd", null, v)]));
  const badge = (kind, text) => el("span", { class: "badge " + kind, text });
  const STATE = { running: ["warn", "running"], done: ["ok", "done"], failed: ["fail", "failed"] };
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // ---- jobs ------------------------------------------------------------------

  // A job's panel: what runs, who asked, its state and its output as it
  // comes. follow() keeps it current until the job ends or the panel
  // leaves the page.
  function jobPanel(job) {
    const state = el("span"), meta = el("span", { class: "muted" }), out = el("pre", { class: "job-output" });
    const note = el("p", { class: "muted small-note", hidden: "" });
    // A command that numbers its steps ("==> [2/6] ...", the cluster's
    // changes to a node) shows how far it is.
    const bar = el("progress", { class: "job-bar", max: "1", value: "0" }), barText = el("span", { class: "muted" });
    const progress = el("div", { class: "job-progress", hidden: "" }, bar, barText);
    const node = el("div", { class: "job" },
      el("div", { class: "job-head" }, el("strong", { text: job.title }), state, meta),
      el("code", { class: "job-command", text: job.command || "" }),
      progress, out, note);
    const set = (j) => {
      const [k, t] = STATE[j.state] || ["unknown", j.state];
      state.replaceChildren(badge(k, t));
      meta.textContent = ` ${j.actor}, started ${fmtDate(j.started)}${j.ended ? `, ended ${fmtDate(j.ended)}` : ""}${j.state === "failed" && j.exit ? `, exit ${j.exit}` : ""}`;
      const steps = [...out.textContent.matchAll(/^==> \[(\d+)\/(\d+)\] (.*)$/gm)];
      if (!steps.length) return;
      const [, n, of, title] = steps[steps.length - 1];
      const done = j.state === "done";
      bar.max = Number(of);
      bar.value = done ? Number(of) : Number(n) - 1;
      barText.textContent = done ? ` all ${of} steps done` : ` step ${n} of ${of}: ${title}${j.state === "failed" ? " (stopped here)" : ""}`;
      progress.hidden = false;
    };
    set(job);
    return { node, out, note, set, offset: 0 };
  }

  // follow polls a job until it ends, appending its output to the panel;
  // a failed poll (the engine restarting under a restore or a tune) is
  // waited out, for up to opts.maxAway when it is given. Resolves with the
  // last state, {state: "unreachable"} when the wait ran out, or null
  // when the panel left the page first or the job is gone.
  async function follow(job, panel, opts) {
    let j = job, misses = 0, awaySince = 0;
    for (;;) {
      if (!document.body.contains(panel.node)) return null;
      let r;
      try { r = await api(`/api/ops/${encodeURIComponent(j.id)}?offset=${panel.offset}`, { noAuthRedirect: true }); }
      catch (e) { r = { ok: false, status: 0, body: {} }; }
      if (r.ok) {
        misses = 0; awaySince = 0;
        panel.note.hidden = true;
        j = r.body;
        if (j.output) {
          panel.out.append(j.output);
          panel.out.scrollTop = panel.out.scrollHeight;
        }
        panel.offset = j.offset || panel.offset;
        panel.set(j);
        if (j.state !== "running") {
          if (!panel.out.textContent) panel.out.textContent = j.error || "(no output)";
          return j;
        }
        await sleep(1000);
        continue;
      }
      if (r.status === 404 || r.status === 403) { panel.note.textContent = r.body.error || "the job is gone"; panel.note.hidden = false; return null; }
      misses++;
      if (!awaySince) awaySince = Date.now();
      if (opts && opts.maxAway && Date.now() - awaySince > opts.maxAway) return { state: "unreachable", away: Date.now() - awaySince };
      panel.note.textContent = (opts && opts.waiting) || `Waiting for the engine and its helper to answer again (a restore or a tune restarts them); the step goes on meanwhile. ${misses > 1 ? "Tried " + misses + " times." : ""}`;
      panel.note.hidden = false;
      await sleep(3000);
    }
  }

  // start asks for a step and follows it in box; resolves with the end
  // state, or with null after showing why it did not start.
  async function run(box, op, params) {
    let r;
    try { r = await api("/api/ops", { method: "POST", body: { op, params: params || {} } }); }
    catch (e) { r = { ok: false, body: { error: String(e) } }; }
    if (!r.ok) {
      box.replaceChildren(el("p", { class: "error", text: r.body.error || "the step did not start" }));
      return null;
    }
    const panel = jobPanel(r.body);
    box.replaceChildren(panel.node);
    return follow(r.body, panel);
  }

  // Recent steps of the page's kinds: a running one can be followed
  // again after the tab was closed.
  async function recent(box, kinds) {
    const r = await api("/api/ops");
    if (!r.ok) return box.replaceChildren(el("p", { class: "error", text: r.body.error }));
    if (!r.body.available) return box.replaceChildren(el("p", { class: "muted", text: "None: without the helper no step runs here." }));
    const jobs = (r.body.jobs || []).filter((j) => kinds.includes(j.op)).slice(0, 10);
    if (!jobs.length) return box.replaceChildren(el("p", { class: "muted", text: "None yet." }));
    const view = el("div");
    const t = el("table", { class: "grid" }, el("thead", null, el("tr", null, ...["step", "who", "started", "state", ""].map((h) => el("th", { text: h })))));
    const tb = el("tbody");
    for (const j of jobs) {
      const [k, text] = STATE[j.state] || ["unknown", j.state];
      tb.append(el("tr", null, el("td", { text: j.title }), el("td", { text: j.actor }), el("td", { text: fmtDate(j.started) }),
        el("td", null, badge(k, text), j.error ? el("span", { class: "muted", text: " " + j.error }) : null),
        el("td", null, el("button", { class: "small", type: "button", text: j.state === "running" ? "Follow" : "Output", onclick: () => {
          const p = jobPanel(j);
          view.replaceChildren(p.node);
          follow(j, p);
        } }))));
    }
    t.append(tb);
    box.replaceChildren(el("div", { class: "table-wrap" }, t), view);
  }

  // Helper-less hosts (a local `logline serve`) say so once, up top.
  async function helperNote() {
    const r = await api("/api/ops");
    if (r.ok && !r.body.available) return el("p", { class: "notice", text: r.body.error });
    return null;
  }

  const check = (label, name, title) => {
    const box = el("input", { type: "checkbox", name });
    return { box, node: el("label", { class: "check-line", title: title || "" }, box, " " + label) };
  };
  const field = (label, input, hint) => el("label", null, label, input, hint ? el("span", { class: "muted small-note", text: hint }) : null);
  const text = (attrs) => el("input", Object.assign({ type: "text", spellcheck: "false", autocomplete: "off" }, attrs || {}));

  // ---- Retention -------------------------------------------------------------
  // Settings, Retention, on the settings kit (kit.js, ops.css): the
  // header, the state in tiles, each index's days as a card with its
  // life drawn as a bar, what leaves when, then the rules, the default
  // and the cold tier as one form with its Save and Preview.

  const K = L; // the kit's helpers (kit.js) are on window.Logline
  const DAY = 86400000;
  const daysText = (d) => d ? `${fmtNum(d)} day${d === 1 ? "" : "s"}` : "forever";
  const RTIP = {
    rules: "A rule keeps some of an index's events for their own number of days: those of one sourcetype, one host, or both. The first rule that matches an event decides.",
    dflt: "For every index that has no retention of its own. 0 keeps events until the disk fills, when Resource protection steps in.",
    hot: "Days events stay on this host's own disks before they move to the cold tier. 0: they never move.",
    whole: "The table deletes a day once all of it has expired, so the first events of a day can stay up to a day longer than the numbers say.",
    due: "Events past their retention leave at ClickHouse's next merge of their part, usually within hours.",
  };

  async function retention(box) {
    const [ret, ds] = await Promise.all([api("/api/retention"), api("/api/datasources?hours=24")]);
    if (!ret.ok) return failed(box, ret.body.error);
    const st = ret.body, stored = st.policy || { default_days: 0, indexes: {} };
    const idx = ds.ok ? (ds.body.indexes || []) : [];
    const coldVolume = st.cold_volume || "";
    let rules = (stored.rules || []).map((r) => Object.assign({}, r));
    const hot = Object.assign({}, stored.hot || {});
    const msg = el("div"), previewBox = el("div"), cardsBox = el("div"), indexBox = el("div");
    const lists = el("div", { hidden: "" },
      el("datalist", { id: "ret-indexes" }, ...idx.map((i) => el("option", { value: i.name }))),
      el("datalist", { id: "ret-sourcetypes" }, ...[...new Set(idx.flatMap((i) => i.sourcetypes || []).map((s) => s.name || s))].map((s) => el("option", { value: s }))),
      el("datalist", { id: "ret-hosts" }, ...[...new Set(idx.flatMap((i) => i.hosts || []).map((h) => h.name || h))].map((h) => el("option", { value: h }))));
    const dfltW = K.numberUnit({ value: stored.default_days || 0, min: 0, max: 18250, step: 1, unit: "days" });
    const dfltHotW = K.numberUnit({ value: stored.hot_days || 0, min: 0, max: 18250, step: 1, unit: "days" });
    const dflt = dfltW.control, dfltHot = dfltHotW.control;

    // The policy as edited: the stored one with the page's rules, default
    // and hot window.
    const edited = () => Object.assign({}, stored, {
      default_days: Number(dflt.value) || 0,
      hot_days: Number(dfltHot.value) || 0,
      hot,
      rules: rules.filter((r) => r.index || r.sourcetype || r.host).map((r) => ({ index: r.index.trim(), sourcetype: (r.sourcetype || "").trim() || undefined, host: (r.host || "").trim() || undefined, days: Number(r.days) || 0 })),
    });

    // ---- the state: tiles drawn again as the apply moves on and the
    // stored policy's preview comes in.
    let cur = st, storedPv = null;
    const drawCards = () => {
      const s = cur, state = s.state || {};
      const applied = s.applying ? K.statusCard({ state: "run", stateText: "Applying", icon: "refresh", title: "On the events table", value: "Applying",
        detail: "A changed retention on a large table takes minutes; this follows it." })
        : state.error ? K.statusCard({ state: "error", stateText: "Not applied", icon: "database", title: "On the events table", value: "Not applied", detail: state.error })
        : s.in_sync ? K.statusCard({ state: "ok", stateText: "Applied", icon: "database", title: "On the events table", value: "Applied", detail: state.applied_at ? `The table carries this policy since ${ago(state.applied_at)}.` : "The table carries this policy." })
        : K.statusCard({ state: "warn", stateText: "Pending", icon: "database", title: "On the events table", value: "Pending", detail: "The engine applies the saved policy within fifteen minutes." });
      const p = s.policy || stored;
      const own = Object.keys(p.indexes || {}).length;
      const def = K.statusCard({ state: p.default_days ? "ok" : "warn", stateText: p.default_days ? "Set" : "Forever", icon: "calendar", title: "Default",
        value: daysText(p.default_days), detail: `For every index without its own.${own ? ` ${own} ${own === 1 ? "index has" : "indexes have"} their own.` : ""}${(p.rules || []).length ? ` ${p.rules.length} rule${p.rules.length === 1 ? "" : "s"} within indexes.` : ""}`,
        action: p.default_days ? null : { label: "Set a default", onClick: () => jumpTo("ret-default") } });
      const due = !storedPv ? K.statusCard({ state: "off", stateText: "Counting", icon: "trash", title: "Leaving soon", value: "...", detail: "Counting the events each rule decides." })
        : K.statusCard({ state: storedPv.due ? "info" : "ok", stateText: storedPv.due ? "Due" : "Nothing due", icon: "trash", title: "Leaving soon",
          value: storedPv.due || storedPv.next_day ? `${fmtNum(storedPv.due + storedPv.next_day)} events` : "None",
          detail: storedPv.due || storedPv.next_day ? `${fmtNum(storedPv.due)} past their retention now, ${fmtNum(storedPv.next_day)} more within a day.` : "Nothing is past its retention, and nothing reaches it within a day." });
      const cold = K.statusCard({ state: coldVolume ? "ok" : "off", stateText: coldVolume ? "On" : "None", icon: "cloud", title: "Cold tier",
        value: coldVolume ? (p.hot_days ? `After ${daysText(p.hot_days)}` : "Never moves") : "Not set up",
        detail: coldVolume ? `Older events move to the volume ${coldVolume}.` : "Every event stays on this host's own disks.",
        action: { label: coldVolume ? "Hot windows" : "About tiers", onClick: () => jumpTo("ret-cold") } });
      cardsBox.replaceChildren(K.statusRow([applied, def, due, cold]));
      cardsBox.querySelectorAll(".kit-rise").forEach((n) => { if (cardsBox.dataset.drawn) n.classList.remove("kit-rise"); });
      cardsBox.dataset.drawn = "1";
      if (s.applying) setTimeout(async () => {
        if (!document.body.contains(cardsBox)) return;
        const again = await api("/api/retention");
        if (again.ok && document.body.contains(cardsBox)) { cur = again.body; drawCards(); }
      }, 5000);
    };

    // ---- each index: its days as a card with the life of its events.
    const drawIndexes = () => {
      const p = stored, own = p.indexes || {}, counts = {};
      for (const i of idx) counts[i.name] = i.count;
      const names = [...new Set(Object.keys(own).concat(idx.map((i) => i.name)))].sort();
      if (!names.length) return indexBox.replaceChildren(K.emptyState({ art: "empty", title: "No indexes yet", text: "Indexes show here once events arrive or one is made on the Indexes page." }));
      const key = (cls, text) => el("span", { class: "rt-key" }, el("i", { class: cls }), text);
      indexBox.replaceChildren(el("div", { class: "rt-legend", "aria-hidden": "true" }, key("hot", "On this host's disks"), coldVolume ? key("cold", "On the cold tier") : null, key("end", "Deleted"), key("forever", "Kept until the disk fills")),
        el("div", { class: "rt-cards" }, ...names.map((n) => {
        const d = n in own ? own[n] : p.default_days || 0;
        const from = n in own ? "Its own" : "The default";
        const hotD = coldVolume ? (n in (p.hot || {}) ? p.hot[n] : p.hot_days || 0) : 0;
        const rs = (p.rules || []).filter((r) => r.index === n);
        return el("article", { class: "rt-card" },
          el("div", { class: "rt-card-head" }, el("strong", { class: "kit-mono", text: n }), K.chip(n in own ? "info" : "off", from)),
          el("div", { class: "rt-card-days" }, el("span", { class: "rt-big", text: d ? fmtNum(d) : "Forever" }), d ? el("span", { class: "kit-muted", text: d === 1 ? " day" : " days" }) : null),
          lifeBar(d, hotD),
          el("p", { class: "rt-card-note", text: [
            d ? `Events leave ${daysText(d)} after they happened.` : "Events stay until the disk fills.",
            hotD ? `They move to the cold tier after ${daysText(hotD)}.` : "",
            rs.length ? `${rs.length === 1 ? "A rule keeps" : rs.length + " rules keep"} some of its events for other days.` : "",
            counts[n] != null ? `${fmtNum(counts[n])} events in the last day.` : "",
          ].filter(Boolean).join(" ") }));
      })), el("p", { class: "kit-hint rt-para" }, "Each index's own retention is set on the ", el("a", { href: "#settings/indexes", text: "Indexes page" }), "; the default and the rules are below."));
    };

    // lifeBar draws an index's events from new (left) to the day they
    // are deleted (right): on the host's disks, then on the cold tier.
    // Each card has its own scale, so a short retention reads as well as
    // a year.
    function lifeBar(days, hotD) {
      const seg = (cls, w) => { const s = el("span", { class: "rt-seg " + cls }); s.style.setProperty("width", Math.max(0, Math.min(100, w)) + "%"); return s; };
      const end = days || Math.max(hotD * 2, 1);
      const h = hotD ? Math.min(100, (hotD / end) * 100) : (days ? 100 : 0);
      const label = days ? `Kept ${daysText(days)}${hotD ? `, the first ${daysText(hotD)} on this host's disks, then on the cold tier` : ""}, then deleted` : `Kept until the disk fills${hotD ? `, on this host's disks for ${daysText(hotD)}` : ""}`;
      return el("div", { class: "rt-life", role: "img", "aria-label": label },
        el("div", { class: "rt-life-track" }, seg("hot", h), hotD && days ? seg("cold", 100 - h) : null, days ? el("span", { class: "rt-life-end", "aria-hidden": "true" }) : null),
        el("div", { class: "rt-life-scale", "aria-hidden": "true" }, el("span", { text: "today" }), hotD && days && h > 18 && h < 82 ? el("span", { text: `${fmtNum(hotD)} d` }) : null, el("span", { text: days ? `${fmtNum(days)} days: deleted` : "kept" })));
    }

    // ---- the rules: kit fields in a table, moved up and down.
    const rulesBox = el("div");
    const drawRules = () => {
      if (!rules.length) {
        rulesBox.replaceChildren(K.emptyState({ art: "empty", title: "No rules", text: "Every event keeps its index's retention, or the default's.",
          action: { label: "Add a rule", icon: "plus", onClick: () => { rules.push({ index: "", sourcetype: "", host: "", days: 7 }); drawRules(); } } }));
        return;
      }
      const tb = el("tbody");
      rules.forEach((r, i) => {
        const inp = (k, list, ph, label) => {
          const x = K.input({ value: r[k] == null ? "" : String(r[k]), list, placeholder: ph || "", "aria-label": `Rule ${i + 1}: ${label}` });
          x.addEventListener("input", () => { r[k] = x.value; });
          return x;
        };
        const days = K.numberUnit({ value: r.days || 0, min: 0, max: 18250, step: 1, unit: "days" });
        days.control.setAttribute("aria-label", `Rule ${i + 1}: days, 0 keeps forever`);
        days.control.addEventListener("input", () => { r.days = days.control.value; });
        const move = (d) => { const j = i + d; if (j < 0 || j >= rules.length) return; [rules[i], rules[j]] = [rules[j], rules[i]]; drawRules(); };
        const up = K.button("", { kind: "ghost", size: "sm", icon: "chevron", label: `Move rule ${i + 1} up: earlier rules decide first`, title: "Move up: earlier rules decide first", disabled: i === 0, onClick: () => move(-1) });
        up.classList.add("rt-up");
        tb.append(el("tr", null, el("td", { class: "num rt-n", text: String(i + 1) }),
          el("td", { "data-label": "Index" }, inp("index", "ret-indexes", "web", "index")), el("td", { "data-label": "Sourcetype" }, inp("sourcetype", "ret-sourcetypes", "any", "sourcetype")),
          el("td", { "data-label": "Host" }, inp("host", "ret-hosts", "any", "host")), el("td", { "data-label": "Keeps" }, days),
          el("td", { class: "rt-row-actions" }, up,
            K.button("", { kind: "ghost", size: "sm", icon: "chevron", label: `Move rule ${i + 1} down`, title: "Move down", disabled: i === rules.length - 1, onClick: () => move(1) }),
            K.button("", { kind: "ghost danger", size: "sm", icon: "trash", label: `Remove rule ${i + 1}`, title: "Remove", onClick: () => { rules.splice(i, 1); drawRules(); } }))));
      });
      rulesBox.replaceChildren(el("div", { class: "sv-tablewrap rt-tablewrap" }, el("table", { class: "sv-table rt-rules" },
        el("thead", null, el("tr", null, ...["#", "Index", "Sourcetype", "Host", "Keeps (0: forever)", ""].map((h) => el("th", { class: h === "#" ? "num" : null, text: h })))), tb)),
        el("div", { class: "kit-actions" }, K.button("Add a rule", { icon: "plus", onClick: () => { rules.push({ index: "", sourcetype: "", host: "", days: 7 }); drawRules(); } })));
    };
    drawRules();

    // ---- the hot windows of the cold tier.
    const hotBox = el("div");
    const drawHot = () => {
      const names = Object.keys(hot).sort();
      const add = K.input({ list: "ret-indexes", placeholder: "an index", "aria-label": "Index to give its own hot window" });
      const addBtn = K.button("Give it its own window", { icon: "plus", onClick: () => { const n = add.value.trim(); if (n && !(n in hot)) { hot[n] = Number(dfltHot.value) || 0; drawHot(); } } });
      const rows = names.map((n) => {
        const d = K.numberUnit({ value: hot[n], min: 0, max: 18250, step: 1, unit: "days" });
        d.control.setAttribute("aria-label", `${n}: hot window in days`);
        d.control.addEventListener("input", () => { hot[n] = Number(d.control.value) || 0; });
        return el("tr", null, el("td", null, el("strong", { class: "kit-mono", text: n })), el("td", null, d),
          el("td", { class: "rt-row-actions" }, K.button("", { kind: "ghost danger", size: "sm", icon: "trash", label: `Remove ${n}'s own window`, title: "Remove", onClick: () => { delete hot[n]; drawHot(); } })));
      });
      hotBox.replaceChildren(
        names.length ? el("div", { class: "sv-tablewrap rt-tablewrap" }, el("table", { class: "sv-table" },
          el("thead", null, el("tr", null, ...["Index", "Hot window (0: never moves)", ""].map((h) => el("th", { text: h })))), el("tbody", null, ...rows))) : "",
        el("div", { class: "kit-actions rt-add" }, add, addBtn));
    };
    drawHot();

    let asked = 0;
    const showPreview = async (policy) => {
      const mine = ++asked;
      previewBox.replaceChildren(el("p", { class: "kit-muted", text: "Counting the events each rule decides..." }));
      const r = await api("/api/retention/preview", { method: "POST", body: policy ? { policy } : {} });
      if (mine !== asked) return; // a later preview was asked for
      if (!r.ok) return previewBox.replaceChildren(K.callout({ state: "error", text: r.body.error }));
      const pv = r.body;
      if (!policy) { storedPv = pv; drawCards(); }
      previewBox.replaceChildren(previewView(pv, !!policy));
      if (policy) previewBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
    };

    const saveBtn = K.button("Save", { kind: "primary", type: "submit", icon: "check" });
    const form = el("form", { class: "rt-form", autocomplete: "off" },
      K.section({ id: "ret-rules", title: "Rules within an index", icon: "file", status: { state: rules.length ? "info" : "off", text: rules.length ? `${rules.length} rule${rules.length === 1 ? "" : "s"}` : "None" },
        intro: el("span", null, "Keep some of an index's events for longer or shorter: those of one sourcetype, one host, or both. Read in order; the first that matches decides. ", K.tip(RTIP.rules, "About rules")),
        children: [rulesBox, el("p", { class: "kit-hint rt-para", text: "Values match exactly, as the events carry them. An event no rule matches keeps its index's retention, or the default's." })] }),
      K.section({ id: "ret-default", title: "The default", icon: "calendar",
        intro: "How long events are kept in every index that has no retention of its own.",
        children: [el("div", { class: "kit-grid" }, K.field({ label: "Keep events for", tip: RTIP.dflt, hint: "0 keeps them until the disk fills.", control: dfltW }))] }),
      K.section({ id: "ret-cold", title: "The cold tier", icon: "cloud", status: coldVolume ? { state: "ok", text: `On: ${coldVolume}` } : { state: "off", text: "Not set up" },
        intro: coldVolume ? `Events past their hot window move off this host's own disks to the volume ${coldVolume}; a day moves once every index in it is past its window.`
          : "This host has no cold tier, so the hot windows are kept but change nothing until sudo logline storage add-tier adds one.",
        children: [el("div", { class: "kit-grid" }, K.field({ label: "Default hot window", tip: RTIP.hot, hint: "On this host's disks before the tier takes them.", control: dfltHotW })),
          el("div", { class: "kit-sub" }, K.icon("database"), "Indexes with their own window"), hotBox] }),
      el("div", { class: "rt-savebar" },
        el("div", { class: "kit-actions" }, saveBtn, K.button("Preview the edits", { icon: "play", title: "What the policy as edited here would delete now, before it is saved", onClick: () => showPreview(edited()) }),
          el("span", { class: "kit-hint", text: "Save applies it to the events table at once." })), msg));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      saveBtn.disabled = true;
      const r = await api("/api/retention", { method: "PUT", body: edited() });
      saveBtn.disabled = false;
      if (!r.ok) return msg.replaceChildren(K.callout({ state: "error", text: r.body.error }));
      retention(box).then(() => { const m = box.querySelector(".saved-note"); if (m) m.hidden = false; });
    });
    drawCards();
    drawIndexes();
    box.replaceChildren(el("div", { class: "kit-page rt-page" }, lists,
      K.pageHeader({ title: "Retention", icon: "clock", docs: "RETENTION.md",
        lead: "How long events are kept before they are deleted, and when they move to a cold tier. Set the default and rules within an index here; each index's own retention is on the Indexes page." }),
      el("div", { class: "kit-callouts saved-note", hidden: "" }, K.callout({ state: "ok", title: "Saved.", text: "The change is in the audit log and the configuration history, and the engine puts it on the events table now." })),
      cardsBox,
      K.section({ id: "ret-indexes", title: "Each index", icon: "database", intro: "How long each index keeps its events, from today on the left to the day they are deleted.", children: [indexBox] }),
      K.section({ id: "ret-preview", title: "What leaves when", icon: "trash",
        intro: el("span", null, "For each rule, each index with its own retention and the default: the events it decides, how old the oldest is, and what is past its days now or within a day. The same as logline retention preview. ", K.tip(RTIP.due, "About when events leave")),
        children: [previewBox] }),
      form));
    showPreview(null);
  }

  function jumpTo(id) {
    const n = document.getElementById(id);
    if (!n) return;
    if (n.setOpen && !n.classList.contains("is-open")) n.setOpen(true);
    n.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  // previewView draws a preview: per entry, the age of its events as a
  // bar from today to the oldest, the retention marked, the part past
  // it shown as leaving.
  function previewView(pv, edited) {
    const now = new Date(pv.at || Date.now());
    const age = (s) => { if (!s) return 0; const t = new Date(String(s).replace(" ", "T") + (/[zZ+]/.test(String(s).slice(10)) ? "" : "Z")); return isNaN(t) ? 0 : Math.max(0, (now - t) / DAY); };
    const entries = pv.entries || [];
    const name = (e) => e.kind === "rule" ? `Rule ${e.rule + 1}: ${e.describe}` : e.kind === "index" ? `Index ${e.describe}` : "The default";
    const rows = entries.map((e) => {
      const a = age(e.oldest), d = e.days || 0;
      // Each row on its own scale, today to a little past the older of
      // its oldest event and its retention, so a short one reads too.
      const span = Math.max(1, a, d) * 1.08;
      const pos = (x) => Math.max(0, Math.min(100, (x / span) * 100));
      const kept = el("span", { class: "rt-age-kept" });
      kept.style.setProperty("width", pos(d ? Math.min(a, d) : a) + "%");
      const past = el("span", { class: "rt-age-past" });
      if (d && a > d) { past.style.setProperty("left", pos(d) + "%"); past.style.setProperty("width", (pos(a) - pos(d)) + "%"); } else past.hidden = true;
      const line = el("span", { class: "rt-age-line", title: `Kept ${daysText(d)}` });
      if (d) line.style.setProperty("left", pos(d) + "%"); else line.hidden = true;
      const state = e.due ? "warn" : e.next_day ? "info" : "ok";
      const words = !e.events ? "No events yet." : `${fmtNum(e.events)} events, the oldest ${a >= 1 ? Math.floor(a) + " days" : "under a day"} old.` +
        (e.due ? ` ${fmtNum(e.due)} are past ${daysText(d)} and leave at the next merge.` : "") + (e.next_day ? ` ${fmtNum(e.next_day)} more reach it within a day.` : "") +
        (!e.due && !e.next_day && e.events ? (d ? " Nothing leaves within a day." : " Kept until the disk fills.") : "");
      return el("li", { class: "rt-age" },
        el("div", { class: "rt-age-head" }, el("strong", { text: name(e) }), K.chip(state, e.due ? "Leaving" : e.next_day ? "Within a day" : "Nothing due"), el("span", { class: "kit-muted rt-age-keeps", text: `Keeps ${daysText(d)}` })),
        el("div", { class: "rt-age-track", role: "img", "aria-label": words }, kept, past, line),
        el("p", { class: "rt-age-words", text: words }));
    });
    const sum = pv.due || pv.next_day ? `${fmtNum(pv.due)} events are past their retention and leave at ClickHouse's next merge of their part; ${fmtNum(pv.next_day)} more reach it within a day.` : "Nothing in the table is past its retention, and nothing reaches it within a day.";
    return el("div", { class: "rt-preview" },
      K.callout({ state: edited ? "info" : pv.due ? "warn" : "ok", title: edited ? "For the policy as edited here, not saved:" : null, text: sum }),
      entries.length ? el("div", { class: "rt-age-wrap" },
        el("div", { class: "rt-age-legend", "aria-hidden": "true" }, el("span", { class: "rt-key kept" }, el("i"), "Kept"), el("span", { class: "rt-key past" }, el("i"), "Past its days, leaving"), el("span", { class: "rt-key line" }, el("i"), "Its retention"), el("span", { text: "Each bar runs from today (left) to its oldest event." })),
        el("ol", { class: "rt-ages" }, ...rows)) : null,
      el("p", { class: "kit-hint rt-para" }, `Counted ${fmtDate(pv.at)}.`, pv.whole_days ? el("span", null, " Whole days are dropped at once. ", K.tip(RTIP.whole, "About whole days")) : null));
  }

  // ---- Tune ------------------------------------------------------------------
  // Settings, Tune, on the settings kit: what each profile means for this
  // host's RAM, drawn from the same sizing logline tune uses (install's
  // Tune), then the dry run and the tune itself.

  const MIB = 1048576, GIB = 1073741824;
  const PROFILES = {
    small: { label: "Small", range: "under 6 GiB of RAM", ch: 55, vector: 512 * MIB, events: 5000, searches: 3, perUser: 2, rows: 50000 },
    medium: { label: "Medium", range: "6 to 24 GiB", ch: 50, vector: 2 * GIB, events: 10000, searches: 8, perUser: 3, rows: 100000 },
    large: { label: "Large", range: "24 GiB and up", ch: 50, vector: 4 * GIB, events: 20000, searches: 16, perUser: 4, rows: 200000 },
  };
  const clampN = (n, lo, hi) => Math.max(lo, Math.min(hi, n));
  const pickFor = (ram) => ram < 6 * GIB ? "small" : ram < 24 * GIB ? "medium" : "large";
  // sizeFor is install.Tune's figures for a profile on ram bytes.
  function sizeFor(name, ram) {
    const p = PROFILES[name];
    const ch = clampN(Math.floor(ram * p.ch / 100), 768 * MIB, 1024 * GIB);
    return { ch, query: clampN(Math.floor(ch * 0.6), 512 * MIB, 64 * GIB), search: clampN(Math.floor(ch / 4), 512 * MIB, 16 * GIB) };
  }
  const TTIP = {
    keep: "Uses the profile forced at install or at the last tune, if any; otherwise the RAM decides.",
    auto: "Forgets a forced profile: the RAM decides now and at every later tune and upgrade.",
    forced: "Small, medium or large is remembered for later tunes and upgrades, until you choose Let the RAM decide.",
    vector: "Vector's buffer is on disk: events wait there while ClickHouse restarts or is slow.",
  };

  async function tune(box) {
    const [opsR, guardR] = await Promise.all([api("/api/ops"), api("/api/guard").catch(() => ({ ok: false }))]);
    const helper = opsR.ok ? opsR.body : null;
    // The host's RAM as resource protection measures it, when that is
    // the host's own; the dry run's figure replaces it once it ran.
    const memRes = guardR.ok ? ((guardR.body.status || {}).resources || []).find((r) => r.kind === "memory") : null;
    const view = { ram: memRes && memRes.memory && memRes.memory.source === "host" ? memRes.total : 0, cpus: 0, plan: null, choice: "" };
    const cardsBox = el("div"), scaleBox = el("div"), detailBox = el("div");
    const planBox = el("div"), out = el("div"), applyBox = el("div");

    const draw = () => {
      const ram = view.ram, pl = view.plan;
      const auto = ram ? pickFor(ram) : "";
      const chosen = view.choice === "" ? (pl ? pl.profile : auto) : view.choice === "auto" ? auto : view.choice;
      cardsBox.replaceChildren(K.statusRow([
        K.statusCard({ state: ram ? "info" : "off", stateText: ram ? (pl ? "Measured" : "From the host") : "Unknown", icon: "server", title: "This host",
          value: ram ? `${fmtBytes(ram)} RAM` : "Not known yet", detail: ram ? (view.cpus ? `${view.cpus} CPU cores.` : "The cores show once you look at what would change.") : "Show what would change reads it from the host." }),
        K.statusCard({ state: auto ? "ok" : "off", stateText: auto ? "By the RAM" : "Unknown", icon: "gauge", title: "The RAM picks",
          value: auto ? PROFILES[auto].label : "Not known yet", detail: auto ? `This host has ${PROFILES[auto].range === "24 GiB and up" ? "24 GiB or more" : PROFILES[auto].range}.` : "" }),
        K.statusCard({ state: pl ? (pl.changed ? "warn" : "ok") : "off", stateText: pl ? (pl.changed ? `${pl.changed} to change` : "In tune") : "Not looked", icon: "check-circle", title: "Now",
          value: pl ? `${cap(pl.now_profile || "unknown")}${pl.forced ? ", forced" : ""}` : "Look first",
          detail: pl ? (pl.changed ? `A tune would change ${pl.changed} value${pl.changed === 1 ? "" : "s"}.` : "A tune would change nothing.") : "What this host runs now shows once you look at what would change.",
          action: pl ? null : { label: "Show what would change", onClick: () => form.requestSubmit() } }),
      ]));
      scaleBox.replaceChildren(ramScale(ram, chosen));
      detailBox.replaceChildren(chosen && ram ? profileDetail(chosen, ram, view.choice, pl) : K.callout({ state: "info", text: "What each profile gives this host shows once its RAM is known: Show what would change reads it." }));
    };
    const cap = (t) => String(t).replace(/^./, (c) => c.toUpperCase());

    // ramScale is the three profiles as bands of RAM, with this host's
    // RAM marked: which band it falls in is the profile the RAM picks.
    function ramScale(ram, chosen) {
      // Piecewise, so each band has room for its name on a phone: small
      // takes the first quarter, medium to 60%, large the rest.
      const top = Math.max(48 * GIB, ram * 1.2);
      const at = (b) => b <= 6 * GIB ? (b / (6 * GIB)) * 25 : b <= 24 * GIB ? 25 + ((b - 6 * GIB) / (18 * GIB)) * 35 : 60 + Math.min(1, (b - 24 * GIB) / (top - 24 * GIB)) * 40;
      const band = (name, from, to) => {
        const b = el("span", { class: "tn-band is-" + name + (name === chosen ? " is-chosen" : "") }, el("span", { class: "tn-band-name", text: PROFILES[name].label }));
        b.style.setProperty("left", at(from) + "%"); b.style.setProperty("width", (at(to) - at(from)) + "%");
        return b;
      };
      const marker = ram ? el("span", { class: "tn-here" }, el("span", { class: "tn-here-label", text: `This host: ${fmtBytes(ram)}` })) : null;
      if (marker) { const x = at(ram); marker.style.setProperty("left", x + "%"); marker.classList.toggle("is-right", x > 70); }
      return el("div", { class: "tn-scale", role: "img", "aria-label": `Small is ${PROFILES.small.range}, medium ${PROFILES.medium.range}, large ${PROFILES.large.range}.${ram ? ` This host has ${fmtBytes(ram)}.` : ""}` },
        el("div", { class: "tn-scale-track" }, band("small", 0, 6 * GIB), band("medium", 6 * GIB, 24 * GIB), band("large", 24 * GIB, top), marker),
        el("div", { class: "tn-scale-ticks", "aria-hidden": "true" }, ...[6, 24].map((g) => { const t = el("span", { text: g + " GiB" }); t.style.setProperty("left", at(g * GIB) + "%"); return t; })));
    }

    // profileDetail: how a profile splits this host's RAM, as a bar,
    // and what it allows, beside the other two.
    function profileDetail(name, ram, choice, pl) {
      const z = sizeFor(name, ram), p = PROFILES[name];
      const seg = (cls, b, label) => { const s = el("span", { class: "tn-split-seg " + cls, title: label }); s.style.setProperty("width", Math.min(100, (b / ram) * 100) + "%"); return s; };
      const split = el("div", { class: "tn-split" },
        el("div", { class: "tn-split-head" }, el("strong", { text: `${p.label} on ${fmtBytes(ram)}` }), el("span", { class: "kit-muted", text: `${Math.round((z.ch / ram) * 100)}% to ClickHouse` })),
        el("div", { class: "tn-split-track", role: "meter", "aria-valuemin": "0", "aria-valuemax": String(ram), "aria-valuenow": String(z.ch), "aria-valuetext": `ClickHouse up to ${fmtBytes(z.ch)} of ${fmtBytes(ram)}; the rest for the system's cache, Vector and the engine`, "aria-label": "How the RAM is shared" },
          seg("query", z.query, `One query: up to ${fmtBytes(z.query)}`), seg("ch", z.ch - z.query, `The rest of ClickHouse's ${fmtBytes(z.ch)}`)),
        el("div", { class: "tn-split-legend" },
          el("span", { class: "tn-key query" }, el("i"), `One query up to ${fmtBytes(z.query)}`),
          el("span", { class: "tn-key ch" }, el("i"), `ClickHouse up to ${fmtBytes(z.ch)}`),
          el("span", { class: "tn-key rest" }, el("i"), `${fmtBytes(Math.max(0, ram - z.ch))} for the system's cache, Vector and the engine`)));
      const facts = K.kvGrid([
        ["Memory per search", fmtBytes(z.search)],
        ["Searches at once", `${p.searches} on the host, ${p.perUser} per account`],
        ["Events a search returns", fmtNum(p.events)],
        ["Rows in a results table", fmtNum(p.rows)],
        ["Vector's buffer", el("span", null, `${fmtBytes(p.vector)} on disk `, K.tip(TTIP.vector, "About Vector's buffer"))],
      ]);
      const others = Object.keys(PROFILES).filter((n) => n !== name).map((n) => { const o = sizeFor(n, ram); return `${PROFILES[n].label}: ClickHouse up to ${fmtBytes(o.ch)}, ${PROFILES[n].searches} searches at once`; });
      return el("div", { class: "tn-detail" }, split, facts,
        el("p", { class: "kit-hint", text: `On this host, ${others.join("; ")}. ${choice === "" && !pl ? "Keep uses the profile forced at install, if one was; the figures here are for the one the RAM picks. " : ""}Overrides on the Search limits page win over every figure here.` }));
    }

    const seg = K.segmented({ name: "tn-profile", label: "Profile", value: "", onChange: (v) => { view.choice = v; draw(); },
      options: [
        { value: "", label: "Keep the host's", icon: "check", hint: "As it is now." },
        { value: "auto", label: "Let the RAM decide", icon: "gauge", hint: "Auto, now and later." },
        { value: "small", label: "Small", icon: "server", hint: "Under 6 GiB." },
        { value: "medium", label: "Medium", icon: "server", hint: "6 to 24 GiB." },
        { value: "large", label: "Large", icon: "server", hint: "24 GiB and up." },
      ] });
    const show = K.button("Show what would change", { kind: "primary", type: "submit", icon: "play" });
    const form = el("form", { class: "kit-form" },
      K.field({ label: "Profile", tip: `${TTIP.keep} ${TTIP.forced}`, hint: "Choosing one changes nothing yet: the next step shows what it would change.", control: seg }),
      el("div", { class: "kit-actions" }, show, el("span", { class: "kit-hint", text: "The same as sudo logline tune --dry-run. Nothing changes." })), out, planBox, applyBox);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      show.disabled = true;
      planBox.replaceChildren(); applyBox.replaceChildren();
      const profile = seg.value;
      const j = await run(out, "tune-plan", { profile });
      show.disabled = false;
      if (!j || j.state !== "done" || !j.stdout) return;
      let plan;
      try { plan = JSON.parse(j.stdout); } catch (err) { return; }
      out.replaceChildren();
      view.plan = plan; view.ram = plan.ram || view.ram; view.cpus = plan.cpus;
      draw();
      const rows = plan.changes.map((c) => el("tr", { class: c.changed ? "tn-changed" : "" }, el("td", null, el("span", { text: c.what }), el("div", { class: "kit-hint kit-mono", text: c.name })),
        el("td", { text: c.now }), el("td", null, c.changed ? el("strong", { text: c.next }) : el("span", { class: "kit-muted", text: c.next })),
        el("td", null, c.changed ? K.chip("warn", "Changes") : K.chip("ok", "Same"))));
      planBox.replaceChildren(el("div", { class: "tn-plan kit-rise" },
        K.callout({ state: plan.changed ? "info" : "ok", title: `Profile ${plan.profile}${plan.forced ? ", forced" : ""}.`, text: `${fmtBytes(plan.ram)} of RAM and ${plan.cpus} CPUs; install.json records ${plan.now_profile || "unknown"}. ${plan.changed === 0 ? "Nothing changes." : `${plan.changed} value${plan.changed === 1 ? "" : "s"} change${plan.changed === 1 ? "s" : ""}, marked below.`}` }),
        el("div", { class: "sv-tablewrap tn-tablewrap" }, el("table", { class: "sv-table" },
          el("thead", null, el("tr", null, ...["Setting", "Now", "After the tune", ""].map((h) => el("th", { text: h })))), el("tbody", null, ...rows))),
        (plan.overrides || []).length ? el("p", { class: "kit-hint", text: `engine.local.env overrides ${plan.overrides.join(", ")}; the tune keeps them.` }) : ""));
      const apply = K.button("Tune now", { kind: "primary danger", icon: "refresh" });
      const applyOut = el("div");
      apply.addEventListener("click", async () => {
        apply.disabled = true;
        await run(applyOut, "tune", { profile });
        apply.disabled = false;
      });
      applyBox.replaceChildren(el("div", { class: "tn-apply kit-rise" },
        K.callout({ state: "warn", title: "This restarts ClickHouse, Vector and the engine.", text: "Searches running then fail, events wait in Vector's buffer, and this page follows the tune again when the engine is back." }),
        el("div", { class: "kit-actions" }, apply), applyOut));
    });
    const rb = el("div");
    recent(rb, ["tune-plan", "tune"]);
    draw();
    box.replaceChildren(el("div", { class: "kit-page tn-page" },
      K.pageHeader({ title: "Tune", icon: "gauge", docs: "SEARCH-LIMITS.md",
        lead: "Sizes ClickHouse's memory, Vector's buffer and the search limits to this host's RAM and cores. Run it after the host's RAM changes, or to pick a bigger or smaller profile. It restarts the services, so look at what would change first." }),
      helper && !helper.available ? el("div", { class: "kit-callouts" }, K.callout({ state: "warn", title: "Nothing can run from this page.", text: helper.error || "The root helper is not running on this host." })) : null,
      cardsBox,
      K.section({ id: "tn-profiles", title: "What each profile means here", icon: "server",
        intro: "A profile sets how much of the RAM ClickHouse may take and how many searches run at once. The RAM picks one unless one is forced.",
        children: [scaleBox, detailBox] }),
      K.section({ id: "tn-run", title: "Tune this host", icon: "play", intro: "Choose a profile, see what it would change, then tune.", children: [form] }),
      K.section({ id: "tn-recent", title: "Recent steps", icon: "terminal", intro: "The looks and tunes run from this page; a running one can be followed again.", children: [rb] })));
  }

  // ---- the Cluster page's steps -----------------------------------------------

  // clusterOrder draws the upgrade order with each node's version; it is
  // redrawn with the page.
  function clusterOrder(box, c) {
    const order = c.upgrade_order || [];
    if (!order.length) return box.replaceChildren(el("p", { class: "muted", text: "No nodes." }));
    const role = (s) => s.role === "data" ? `data, shard ${s.shard}${s.leader ? ", the leader" : ""}` : s.role;
    // Each node's Upgrade and Roll back (upgrade.js), in this order.
    const up = can("upgrades.run") && window.LoglineUpgrade ? window.LoglineUpgrade : null;
    box.replaceChildren(el("div", { class: "table-wrap" }, el("table", { class: "grid" },
      el("thead", null, el("tr", null, ...["", "node", "role", "runs", "", "why here"].concat(up ? [""] : []).map((h) => el("th", { text: h })))),
      el("tbody", null, ...order.map((s) => el("tr", null, el("td", { class: "num", text: String(s.step) }), el("td", { text: s.node + (s.node === c.this ? " (this node)" : "") }),
        el("td", { text: role(s) }), el("td", { text: s.engine || "no record" }),
        el("td", null, s.done ? badge("ok", "on the newest") : badge("quiet", "behind")), el("td", { class: "wrap-cell", text: s.why }),
        up ? el("td", null, up.orderActions(c, s)) : null))))));
  }

  // copyBlock is a command to run elsewhere, with a button that copies it.
  function copyBlock(cmd) {
    const pre = el("pre", { class: "job-output", text: cmd });
    const msg = el("span", { class: "muted" });
    const btn = el("button", { class: "small", type: "button", text: "Copy", onclick: async () => {
      try {
        await navigator.clipboard.writeText(cmd);
        msg.textContent = " copied";
      } catch (e) {
        const r = document.createRange();
        r.selectNodeContents(pre);
        const sel = getSelection();
        sel.removeAllRanges();
        sel.addRange(r);
        msg.textContent = " selected: copy it with the keyboard";
      }
    } });
    return el("div", { class: "copy-block" }, pre, el("div", { class: "actions row-actions" }, btn, msg));
  }

  // clusterSteps: the forms, drawn once; the page's refresh leaves them.
  function clusterSteps(box, c) {
    if (box.dataset.drawn === c.id) return;
    box.dataset.drawn = c.id;
    const checkOut = el("div"), statusOut = el("div");
    const upgrade = el("div", { class: "panel" },
      el("p", { class: "muted", text: "sudo logline upgrade --check on this node, with the binary it runs now: the compatibility report, with the cluster's refusals worded as the CLI words them (a node unfit or a Keeper vote missing, a shard without another fit replica, a third version, a skipped minor, the order, a reserved join, a rebalance). It changes nothing. To upgrade, use each node's Upgrade in the order above: it checks the new release on that node first." }),
      el("div", { class: "actions" },
        el("button", { class: "small", type: "button", text: "Check this node", onclick: () => run(checkOut, "upgrade-check", {}) }), " ",
        el("button", { class: "small", type: "button", text: "Cluster status", onclick: () => run(statusOut, "cluster-status", {}) })),
      checkOut, statusOut);

    // Add a node: the bundle on this node, the join on the new host.
    const addr = text({ placeholder: "10.0.0.12" });
    const kind = el("select", null, ...[["replica", "a replica (full node)"], ["witness", "a witness (Keeper only)"], ["new-shard", "a new shard's first node"], ["ingest", "an ingest node"]].map(([v, t]) => el("option", { value: v, text: t })));
    const shard = text({ placeholder: "this node's", inputmode: "numeric" });
    const bundleOut = el("div"), next = el("div");
    const make = el("button", { class: "primary", type: "submit", text: "Make the bundle" });
    const add = el("form", { class: "form wide", autocomplete: "off" },
      el("p", { class: "muted", text: "The same as sudo logline cluster bundle on this node: one join, for one address, good for a day; it holds the cluster's master key and CA key, root's to read. While it waits to be used, upgrades refuse (a reserved join). The new host runs the join; this page cannot run anything there." }),
      el("div", { class: "form-grid" }, field("The new host's private address", addr), field("It becomes", kind), field("Shard (a replica only)", shard)),
      el("div", { class: "actions" }, make), bundleOut, next);
    add.addEventListener("submit", async (e) => {
      e.preventDefault();
      make.disabled = true;
      next.replaceChildren();
      const k = kind.value === "witness" ? "replica" : kind.value;
      const j = await run(bundleOut, "cluster-bundle", { for: addr.value.trim(), kind: k, shard: k === "replica" ? shard.value.trim() : "" });
      make.disabled = false;
      if (!j || j.state !== "done") return;
      const file = "/root/join-" + addr.value.trim().replace(/[.:]/g, "-") + ".json";
      const join = kind.value === "new-shard" ? "add-shard" : "join";
      const a = addr.value.trim();
      const here = `scp /usr/local/bin/logline root@${a}:/usr/local/bin/logline\nscp ${file} root@${a}:/root/`;
      const there = `logline cluster ${join} --bundle /root/${file.slice(6)}${kind.value === "witness" ? " --witness" : ""}`;
      next.replaceChildren(
        el("p", null, "On this node, as root: the same binary and the bundle to the new host."), copyBlock(here),
        el("p", null, `Then on ${a}, as root:`), copyBlock(there),
        el("p", { class: "muted", text: `The join deletes its copy of the bundle; delete this one (rm ${file}) when it is over. The new node shows up above once it has joined.` }));
    });

    // Rebalance: the dry run, then the move with its progress.
    const host = text({ placeholder: "every host (or one host's name)" });
    const rbOut = el("div"), rbNext = el("div");
    const dry = el("button", { class: "primary", type: "submit", text: "Dry run" });
    const rb = el("form", { class: "form wide", autocomplete: "off" },
      el("p", { class: "muted", text: "sudo logline cluster rebalance: the hosts whose events sit on a shard the hash no longer picks (after a shard was added) move to the one it picks, one at a time; searches find them throughout. The dry run lists them and moves nothing." }),
      field("Host", host), el("div", { class: "actions" }, dry), rbOut, rbNext);
    rb.addEventListener("submit", async (e) => {
      e.preventDefault();
      dry.disabled = true;
      rbNext.replaceChildren();
      const j = await run(rbOut, "rebalance-check", { host: host.value.trim() });
      dry.disabled = false;
      if (!j || j.state !== "done" || /Every host's events are on the shard/.test(rbOut.textContent)) return;
      const go = el("button", { class: "primary", type: "button", text: "Rebalance" }), goOut = el("div");
      go.addEventListener("click", async () => { go.disabled = true; await run(goOut, "rebalance", { host: host.value.trim() }); go.disabled = false; });
      rbNext.replaceChildren(el("div", { class: "panel" }, el("p", null, "Move the hosts the dry run listed. It runs on this node as a job; leave the page and come back to follow it."), el("div", { class: "actions" }, go), goOut));
    });

    const recentBox = el("div");
    recent(recentBox, ["upgrade-check", "cluster-status", "cluster-bundle", "rebalance-check", "rebalance"].concat(CHANGE_OPS, CHANGE_OPS.map((o) => o + "-check")));
    box.replaceChildren(
      el("h3", { text: "Upgrade check" }), upgrade,
      el("h3", { text: "Add a node" }), el("div", { class: "panel" }, add),
      el("h3", { text: "Rebalance" }), el("div", { class: "panel" }, rb),
      el("h3", { text: "Recent steps" }), recentBox,
      el("p", { class: "muted" }, "Details: ", docLink("CLUSTER.md"), "."));
    box.hidden = false;
  }

  // ---- the Cluster page's changes to a node --------------------------------
  // Remove, Drain, Return to service and Change address on each node's
  // row (docs/CLUSTER.md, "Removing a node, draining it, changing its
  // address"). Each first runs its preview (logline cluster ACTION NODE
  // --dry-run --json) and shows the plan: what happens step by step, what
  // is refused and why, what to do first. The change itself asks for the
  // node's name and runs as a job whose steps show as a bar; a reload of
  // the page finds the job again.

  const CHANGE_OPS = ["cluster-remove", "cluster-drain", "cluster-undrain", "cluster-set-address", "cluster-remove-shard", "cluster-bundle-cancel"];
  const CHANGE_WORDS = {
    remove: { button: "Remove", go: "Remove", danger: true },
    drain: { button: "Drain", go: "Drain", danger: true },
    undrain: { button: "Return to service", go: "Return to service", danger: false },
    "set-address": { button: "Change address", go: "Change the address", danger: true },
    // A whole shard (#327) and a join bundle (#328): the same preview,
    // confirm and job, named by shard-N and by the bundle's address.
    "remove-shard": { button: "Remove shard", go: "Remove", danger: true, what: "the shard" },
    "bundle-cancel": { button: "Cancel", go: "Cancel", danger: true, what: "the bundle's address" },
  };

  // shardTarget and bundleTarget make a shard and a bundle look like a
  // node to changeFlow: what the confirm wants typed, what the preview
  // and the change are given.
  const shardTarget = (s) => ({ name: `shard-${s.shard}`, label: `shard ${s.shard}`, head: `Remove shard ${s.shard}`, params: { node: String(s.shard) }, shard: s.shard });
  const bundleTarget = (j) => ({ name: j.addr, label: `the bundle for ${j.addr}`, head: `Cancel the join bundle for ${j.addr}`, params: { addr: j.addr }, addr: j.addr });

  // shardButton is a shard row's Remove shard; there is nothing to
  // remove a shard into when it is the only one.
  function shardButton(c, s, open) {
    const shards = c.shards || [];
    const retiring = (c.retiring || []).find((r) => r.shard === s.shard);
    if (shards.length < 2 && !retiring) return el("span", { class: "muted", text: "the only shard" });
    return el("button", { class: "small danger", type: "button", text: retiring ? "Resume removal" : "Remove shard",
      title: retiring ? `Its removal started on ${retiring.by}: it goes on from where it stopped` : "Move its events to the other shards, then remove its nodes",
      onclick: () => open("remove-shard", shardTarget(s)) });
  }

  // bundleTable lists the join bundles waiting to be used, each with its
  // Cancel.
  function bundleTable(c, open) {
    const joins = c.joins || [];
    if (!joins.length) return el("p", { class: "muted", text: "No bundle waits to be used. Add a node below makes one." });
    const kindText = (j) => j.kind === "ingest" ? "an ingest node" : j.kind === "new-shard" ? `shard ${j.shard}'s first node, Keeper ${j.keeper_id}` : `a replica of shard ${j.shard}, Keeper ${j.keeper_id} (or a witness)`;
    const t = el("table", { class: "grid bundles" },
      el("thead", null, el("tr", null, ...["for", "makes", "made by", "good until", "file", ""].map((h) => el("th", { text: h })))),
      el("tbody", null, ...joins.map((j) => el("tr", { class: j.expired ? "expired" : "" },
        el("td", null, el("code", { text: j.addr })),
        el("td", { text: kindText(j) }),
        el("td", { text: `${j.node}, ${fmtDate(j.made)}` }),
        el("td", null, j.expired ? badge("quiet", "expired") : el("span", { text: fmtDate(j.expires) })),
        el("td", { class: "wrap-cell" }, j.file ? el("code", { text: j.file }) : el("span", { class: "muted", text: "not recorded (made before 1.4.0)" })),
        el("td", null, can("operations.run") ? el("button", { class: "small danger", type: "button", text: "Cancel", onclick: () => open("bundle-cancel", bundleTarget(j)) }) : null)))));
    return el("div", { class: "table-wrap" }, t);
  }

  // moveView draws a shard's removal's preview of its events: the
  // figures, where they go with the room on each node, and the hosts.
  function moveView(mv) {
    const est = (s) => s < 60 ? "under a minute" : s < 7200 ? `about ${Math.ceil(s / 60)} min` : `about ${Math.round(s / 3600)} h`;
    const tiles = el("div", { class: "move-tiles" },
      ...[["events", fmtNum(mv.rows)], ["hosts", fmtNum((mv.hosts || []).length)], ["text", fmtBytes(mv.raw_bytes)], ["on disk", fmtBytes(mv.bytes)], ["estimated", est(mv.seconds)]]
        .map(([k, v]) => el("div", { class: "move-tile" }, el("b", { text: v }), el("span", { class: "muted", text: k }))));
    const meter = (n) => {
      if (n.error || !n.total) return el("span", { class: "muted", text: n.error || "unknown" });
      const used = 1 - n.free / n.total, after = 1 - Math.max(n.after, 0) / n.total;
      const bar = el("span", { class: "disk-meter" + (n.after / n.total < 0.2 ? " tight" : ""), title: `${fmtBytes(n.free)} free of ${fmtBytes(n.total)} now, about ${fmtBytes(Math.max(n.after, 0))} after` },
        el("i", { class: "used" }), el("i", { class: "takes" }));
      bar.style.setProperty("--used", (used * 100).toFixed(1) + "%");
      bar.style.setProperty("--after", (after * 100).toFixed(1) + "%");
      return el("span", { class: "disk-cell" }, bar, el("span", { class: "muted", text: ` ${fmtBytes(Math.max(n.after, 0))} free after` }));
    };
    const targets = el("div", { class: "table-wrap" }, el("table", { class: "grid" },
      el("thead", null, el("tr", null, ...["to", "hosts", "events", "about", "room on its nodes"].map((h) => el("th", { text: h })))),
      el("tbody", null, ...(mv.targets || []).map((t) => el("tr", null,
        el("td", { text: `shard ${t.shard}` }), el("td", { class: "num", text: fmtNum(t.hosts) }), el("td", { class: "num", text: fmtNum(t.rows) }), el("td", { class: "num", text: fmtBytes(t.bytes) }),
        el("td", null, ...(t.nodes || []).map((n) => el("div", { class: "disk-row" }, el("span", { class: "disk-node", text: n.node }), meter(n)))))))));
    const hosts = mv.hosts || [];
    const shown = hosts.slice(0, 25);
    const hostTable = el("div", { class: "table-wrap" }, el("table", { class: "grid" },
      el("thead", null, el("tr", null, ...["host", "events", "text", "goes to"].map((h) => el("th", { text: h })))),
      el("tbody", null, ...shown.map((h) => el("tr", null, el("td", { text: h.host }), el("td", { class: "num", text: fmtNum(h.rows) }), el("td", { class: "num", text: fmtBytes(h.raw_bytes) }), el("td", { text: `shard ${h.to}` }))))));
    return el("div", { class: "move" },
      el("p", null, el("strong", { text: `What moves off shard ${mv.shard}` }), mv.read_on ? el("span", { class: "muted", text: ` (counted on ${mv.read_on})` }) : null),
      tiles, targets,
      hosts.length ? el("details", { class: "small-note", open: hosts.length <= 8 ? "" : null }, el("summary", { text: `The ${fmtNum(hosts.length)} host${hosts.length === 1 ? "" : "s"}${hosts.length > shown.length ? `, the ${shown.length} largest shown` : ""}` }), hostTable) : el("p", { class: "muted", text: "The shard holds no events: only its nodes go." }));
  }

  // nodeButtons are a row's actions: what a node of its kind can have.
  function nodeButtons(c, n, open) {
    const data = n.roles.includes("data"), witness = n.roles.includes("witness") && !n.roles.includes("engine");
    const out = [];
    const b = (action) => el("button", { class: "small" + (action === "remove" ? " danger" : ""), type: "button", text: CHANGE_WORDS[action].button, onclick: () => open(action, n) });
    if (data) out.push(b(n.drained ? "undrain" : "drain"));
    if (!witness) out.push(b("set-address"));
    out.push(b("remove"));
    return el("span", { class: "node-actions" }, ...out);
  }

  // planView draws a preview's plan.
  function planView(plan) {
    const parts = [el("h4", { text: plan.title || "" })];
    if ((plan.refusals || []).length) {
      parts.push(el("div", { class: "notice refusal" },
        el("strong", { text: "Refused. Nothing will change until this is dealt with:" }),
        el("ul", null, ...plan.refusals.map((r) => el("li", null, el("span", { text: r.why }), el("br"), el("span", { class: "refusal-first", text: "First: " + r.first }))))));
    }
    if (plan.move) parts.push(moveView(plan.move));
    if (plan.bundle) {
      const b = plan.bundle;
      parts.push(el("dl", { class: "kv" }, ...[["For", b.addr], ["Makes", b.kind === "ingest" ? "an ingest node" : b.kind === "new-shard" ? `shard ${b.shard}'s first node, Keeper ${b.keeper_id}` : `a replica of shard ${b.shard}, Keeper ${b.keeper_id}`],
        ["Made", `on ${b.node}, ${fmtDate(b.made)}`], ["Good until", `${fmtDate(b.expires)}${b.expired ? " (expired)" : ""}`], ["File", b.file || "not recorded"]].flatMap(([k, v]) => [el("dt", { text: k }), el("dd", { text: v })])));
    }
    if ((plan.first || []).length) parts.push(el("p", null, el("strong", { text: "What to do first" })), el("ul", null, ...plan.first.map((t) => el("li", { text: t }))));
    if ((plan.steps || []).length) parts.push(el("p", null, el("strong", { text: plan.refusals && plan.refusals.length ? "What it would do, in order" : "What happens, in order" })), el("ol", { class: "plan-steps" }, ...plan.steps.map((t) => el("li", { text: t }))));
    if ((plan.warnings || []).length) parts.push(el("p", null, el("strong", { text: "Warnings" })), el("ul", null, ...plan.warnings.map((t) => el("li", { text: t }))));
    if ((plan.afterwards || []).length) parts.push(el("p", null, el("strong", { text: "Afterwards" })), el("ul", null, ...plan.afterwards.map((t) => el("li", { text: t }))));
    return el("div", { class: "plan" }, ...parts);
  }

  const planTitle = (p) => {
    const what = `${p.kind}${p.shard ? ", shard " + p.shard : ""}${p.keeper ? ", Keeper " + p.keeper : ""}`;
    switch (p.action) {
      case "set-address": return `Change node ${p.node}'s address (${what}) from ${p.addr} to ${p.new_addr}`;
      case "drain": return `Drain node ${p.node} (${what})`;
      case "undrain": return `Return node ${p.node} (${what}) to service`;
      case "remove-shard": return `Remove shard ${p.shard} (${p.node})`;
      case "bundle-cancel": return `Cancel the join bundle for ${p.addr}`;
      default: return `Remove node ${p.node} (${what})`;
    }
  };

  // changeFlow fills box with one change: the address for set-address,
  // the preview, then the confirm and the job.
  function changeFlow(box, action, n, done) {
    const words = CHANGE_WORDS[action];
    const close = el("button", { class: "small", type: "button", text: "Close", onclick: () => box.replaceChildren() });
    const head = el("div", { class: "change-head" }, el("h3", { text: n.head || `${words.button}: ${n.label || n.name}` }), close);
    // What the confirm wants typed: the node's name, shard-N, a
    // bundle's address.
    const what = words.what || "the node's name";
    const previewOut = el("div"), confirmBox = el("div"), jobBox = el("div");
    const form = el("form", { class: "form wide", autocomplete: "off" });
    const preview = async (params) => {
      confirmBox.replaceChildren();
      previewOut.replaceChildren(el("p", { class: "muted", text: "Working out the preview: the Keepers, the replicas and the leader are asked now; nothing changes." }));
      const holder = el("div");
      previewOut.append(holder);
      const j = await run(holder, `cluster-${action}-check`, params);
      if (!j) return;
      let res;
      try { res = JSON.parse(j.stdout || ""); } catch (err) { res = null; }
      if (!res || !res.plan || !res.plan.node) {
        // A request the command would not plan (no such node, a bad
        // address): its own words are in the job's output.
        previewOut.replaceChildren(el("p", { class: "error", text: (res && res.error) || j.error || "the preview did not run" }), holder);
        return;
      }
      res.plan.title = planTitle(res.plan);
      const details = el("details", { class: "small-note" }, el("summary", { text: "The preview's job" }), holder);
      previewOut.replaceChildren(planView(res.plan), details);
      if ((res.plan.refusals || []).length) return;
      const name = el("input", { type: "text", spellcheck: "false", autocomplete: "off", placeholder: n.name, "aria-label": what });
      const go = el("button", { class: "primary" + (words.danger ? " danger" : ""), type: "button", text: `${words.go} ${n.label || n.name}`, disabled: "" });
      name.addEventListener("input", () => { go.disabled = name.value.trim() !== n.name; });
      go.addEventListener("click", async () => {
        go.disabled = true; name.disabled = true;
        const p = Object.assign({}, params, { confirm: name.value.trim() });
        const end = await run(jobBox, `cluster-${action}`, p);
        name.disabled = false;
        if (end && done) done(end);
      });
      confirmBox.replaceChildren(el("div", { class: "panel confirm" }, el("div", { class: "form wide" },
        el("p", null, `It runs as a job on ${n.here || "this node"}, the node you are signed in to: leave the page and come back to follow it. To go ahead, type ${what}, `, el("strong", { text: n.name }), "."),
        el("div", { class: "form-grid" }, field(what.charAt(0).toUpperCase() + what.slice(1), name)),
        el("div", { class: "actions" }, go))));
    };
    if (action === "set-address") {
      const addr = text({ placeholder: n.moving || "10.0.0.21", value: n.moving || "" });
      const btn = el("button", { class: "primary", type: "submit", text: "Preview" });
      form.append(el("p", { class: "muted", text: `${n.name} is at ${n.addr} now. Give it the new address first; it answers on both while it moves.` }),
        el("div", { class: "form-grid" }, field("The new address", addr)), el("div", { class: "actions" }, btn));
      form.addEventListener("submit", (e) => { e.preventDefault(); preview({ node: n.name, addr: addr.value.trim() }); });
      box.replaceChildren(el("div", { class: "panel change" }, head, form, previewOut, confirmBox, jobBox));
      addr.focus();
      return;
    }
    box.replaceChildren(el("div", { class: "panel change" }, head, previewOut, confirmBox, jobBox));
    preview(n.params || { node: n.name });
  }

  // resumeChange shows a change to a node that is running (a job started
  // from this page on this node), so a reload finds it; done runs when
  // it ends.
  async function resumeChange(box, done) {
    if (box.childElementCount) return;
    const r = await api("/api/ops");
    if (!r.ok || !r.body.available) return;
    const j = (r.body.jobs || []).find((x) => CHANGE_OPS.includes(x.op) && x.state === "running");
    if (!j || box.childElementCount) return;
    const panel = jobPanel(j);
    const close = el("button", { class: "small", type: "button", text: "Close", onclick: () => box.replaceChildren() });
    const p = j.params || {};
    const whom = j.op === "cluster-remove-shard" ? `shard ${p.node}` : j.op === "cluster-bundle-cancel" ? p.addr : p.node;
    box.replaceChildren(el("div", { class: "panel change" }, el("div", { class: "change-head" }, el("h3", { text: `${j.title}: ${whom || ""}` }), close), panel.node));
    const end = await follow(j, panel);
    if (end && done) done(end);
  }

  window.LoglineOps = { retention, tune, clusterOrder, clusterSteps, run, nodeButtons, shardButton, bundleTable, changeFlow, resumeChange, CHANGE_OPS, jobPanel, follow, recent, copyBlock, helperNote };
})();
