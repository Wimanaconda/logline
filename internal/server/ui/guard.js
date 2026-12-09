/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Resource protection (docs/RESOURCE-PROTECTION.md): the banner every
   signed-in session shows while a node halts ingestion or sheds load
   (GET /api/guard/notice), with the way out in place for an
   administrator, and Settings, Resource protection: the live meters,
   what happens at each level, the hold, roll off now with its preview,
   resume, the settings and the history (GET /api/guard and its
   actions), built from the settings kit (kit.js). Loaded after app.js
   and kit.js, whose helpers it uses. */
(function () {
  "use strict";
  const L = window.Logline;
  const { $, el, api, fmtNum, fmtDate, ago, fmtBytes } = L;

  const EVERY = 10000, HIDDEN = 30000, PAGE_EVERY = 5000;
  // What a filesystem holds, the events first (guard.UseClickHouse...).
  const USE_ORDER = ["ClickHouse's data", "Vector's buffer", "the engine's data", "the nightly backups", "ClickHouse's backups", "the logs"];
  const hhmm = (iso) => (iso ? fmtDate(iso).slice(11, 16) : "");
  const pct = (n) => (Math.round(Number(n || 0) * 10) / 10).toFixed(1) + "%";
  const badge = (kind, text) => el("span", { class: "badge " + kind, text });
  const button = (text, cls, onclick, attrs) => el("button", Object.assign({ type: "button", class: cls || "small", text, onclick }, attrs || {}));

  // ---- the banner ---------------------------------------------------------------
  const B = { timer: 0, notice: null, open: "", msg: {}, plan: {} };

  async function poll() {
    clearTimeout(B.timer);
    if (!L.me()) {
      // Not signed in yet (the page is loading, or the sign-in form is
      // up): look again in a second, so the banner is there at once.
      if (B.notice) { B.notice = null; drawBanner(); }
      B.timer = setTimeout(poll, 1000);
      return;
    }
    const r = await api("/api/guard/notice", { noAuthRedirect: true }).catch(() => ({ ok: false }));
    if (r.ok) { B.notice = r.body; drawBanner(); }
    B.timer = setTimeout(poll, document.hidden ? HIDDEN : EVERY);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });

  function drawBanner() {
    const b = $("guard-banner");
    if (!b) return;
    const n = B.notice;
    if (!n || !n.active || !(n.nodes || []).length) { b.hidden = true; b.replaceChildren(); return; }
    const many = n.nodes.length > 1 || n.nodes.some((x) => !x.this);
    b.replaceChildren(...n.nodes.map((x) => bannerLine(x, n, many)));
    b.hidden = false;
  }

  function bannerLine(x, n, many) {
    const where = many ? ` on node ${x.node}` : "";
    if (!x.halted && !x.shedding) return graceLine(x, n, where);
    const head = x.halted ? `Ingestion is halted${where}` : `Memory is critical${where}: load is being shed`;
    const since = x.since ? ` since ${hhmm(x.since)} (${ago(x.since)})` : "";
    const lines = [el("strong", { text: head + since + "." }), " ", el("span", { text: cap(x.reason || "") + "." })];
    if (x.halted) {
      lines.push(" ", el("span", { text: "New events are held back: senders keep them and send again, and ingestion resumes by itself once there is room." }));
      if (x.udp_dropped > 0) lines.push(" ", el("span", { class: "rg-warnword", text: `${fmtNum(x.udp_dropped)} UDP events were dropped meanwhile (UDP senders cannot be asked to wait).` }));
    } else {
      lines.push(" ", el("span", { text: "The heaviest running searches are stopped and the scheduled searches and backfills wait until memory is back below its resume point. Ingestion goes on." }));
    }
    const line = el("div", { class: "rg-line" }, el("span", { class: "rg-dot", "aria-hidden": "true" }), el("div", { class: "rg-text" }, ...lines));
    if (!n.admin) {
      line.lastChild.append(" ", el("span", { class: "muted", text: "An administrator has been told." }));
      return line;
    }
    const acts = el("div", { class: "rg-actions" });
    const ro = x.rolloff;
    if (ro && ro.running) {
      acts.append(el("span", { class: "rg-busy", text: `Rolling off old days on ${ro.mount || "the disk"}: ${ro.days ? ro.days.length : 0} day(s) so far, ${fmtBytes(ro.freed || 0)} freed.` }));
    } else if (x.no_rolloff) {
      acts.append(el("span", { class: "muted", text: x.no_rolloff + "." }));
    } else if (ro && ro.result && ro.result !== "reached" && x.halted) {
      acts.append(el("span", { class: "muted", text: `The last roll-off (${hhmm(ro.started)}): ${ro.result}${ro.error ? " (" + ro.error + ")" : ""}; free space on the disk, or lower the minimum days or the protected indexes on the page.` }));
    }
    const disk = (x.kinds || []).includes("disk") || (x.resources || []).some((r) => r.kind === "disk");
    if (x.halted && disk && n.disk_action === "halt") {
      acts.append(button("Roll off old logs…", "small primary", () => { B.open = B.open === x.node ? "" : x.node; drawBanner(); if (B.open) loadPlan(x); }));
    }
    acts.append(button("Resume now", "small", () => resumeNow(x), x.room ? null : { disabled: "", title: "There is no room yet: a resource is still at or past its critical threshold" }));
    acts.append(el("a", { href: "#settings/guard", text: "Resource protection" }));
    line.append(acts);
    const box = el("div", { class: "rg-banner-box" });
    if (B.msg[x.node]) box.append(el("p", { class: B.msg[x.node].bad ? "error" : "muted", text: B.msg[x.node].text }));
    if (B.open === x.node) box.append(switchPanel(x));
    return el("div", { class: "rg-block" }, line, box.childNodes.length ? box : "");
  }

  // A node whose resources were past critical when resource protection
  // first started there (after the upgrade): watched only, ingestion
  // goes on, and the administrator chooses (D448-21).
  function graceLine(x, n, where) {
    const lines = [el("strong", { text: `Resource protection is watching only${where}.` }), " ",
      el("span", { text: (x.grace || []).map(cap).join(". ") + "." })];
    const line = el("div", { class: "rg-line" }, el("span", { class: "rg-dot", "aria-hidden": "true" }), el("div", { class: "rg-text" }, ...lines));
    if (!n.admin) {
      line.lastChild.append(" ", el("span", { class: "muted", text: "An administrator has been told." }));
      return line;
    }
    const acts = el("div", { class: "rg-actions" });
    if (n.disk_action === "halt" && (x.resources || []).some((r) => r.kind === "disk")) {
      acts.append(button("Roll off old logs…", "small primary", () => { B.open = B.open === x.node ? "" : x.node; drawBanner(); if (B.open) loadPlan(x); }));
    }
    acts.append(el("a", { href: "#settings/guard", text: "Resource protection" }),
      el("span", { class: "muted", text: "Free space, or choose here what is done at critical: saving the settings ends the watch." }));
    line.append(acts);
    const box = el("div", { class: "rg-banner-box" });
    if (B.msg[x.node]) box.append(el("p", { class: B.msg[x.node].bad ? "error" : "muted", text: B.msg[x.node].text }));
    if (B.open === x.node) box.append(switchPanel(x));
    return el("div", { class: "rg-block" }, line, box.childNodes.length ? box : "");
  }

  const cap = (s) => (s ? s.charAt(0).toUpperCase() + s.slice(1) : s);

  async function loadPlan(x) {
    B.plan[x.node] = { loading: true };
    drawBanner();
    if (!x.this) { B.plan[x.node] = { error: `The preview reads the disks of the node it runs on: open this page on node ${x.node} to see what would go there.` }; drawBanner(); return; }
    const r = await api("/api/guard/preview", { method: "POST", body: {} });
    B.plan[x.node] = r.ok ? { plan: r.body.plan, summary: r.body.summary } : { error: r.body.error, plan: r.body.plan };
    drawBanner();
  }

  // The fix in place: what a roll-off would take now, and the switch.
  function switchPanel(x) {
    const p = B.plan[x.node] || {};
    const kids = [el("h4", { text: "Roll off old logs to make room" }),
      el("p", { class: "muted", text: "The oldest whole days of events are deleted, oldest first, until the disk is below its resume point; today's events never go, every index keeps its minimum days, and protected indexes are kept. Each deletion is audited. Ingestion resumes by itself once there is room." })];
    if (p.loading) kids.push(el("p", { class: "muted", text: "Reading what would go…" }));
    if (p.error) kids.push(el("p", { class: "error", text: p.error }));
    if (p.plan) kids.push(planView(p.plan, p.summary, 6));
    const go = button("Switch to roll off old logs", "small primary", () => switchToRollOff(x));
    if (p.plan && !(p.plan.steps || []).length) go.disabled = true;
    kids.push(el("div", { class: "rg-actions" }, go, button("Cancel", "small", () => { B.open = ""; drawBanner(); }),
      el("span", { class: "muted", text: "Or free space on the disk: the halt lifts by itself." })));
    return el("div", { class: "rg-switch" }, ...kids);
  }

  async function switchToRollOff(x) {
    const cur = await api("/api/guard");
    if (!cur.ok) { B.msg[x.node] = { bad: true, text: cur.body.error }; drawBanner(); return; }
    const set = Object.assign({}, cur.body.settings, { disk_action: "rolloff" });
    const r = await api("/api/guard/settings", { method: "PUT", body: set });
    B.open = "";
    B.msg[x.node] = r.ok ? { text: "The disks now roll off old logs at critical; the roll-off starts within seconds and ingestion resumes once there is room." } : { bad: true, text: r.body.error };
    drawBanner();
    setTimeout(poll, 1500);
  }

  async function resumeNow(x) {
    const r = await api("/api/guard/resume", { method: "POST", body: x.this ? {} : { node: x.node } });
    B.msg[x.node] = r.ok ? { text: r.status === 202 ? `Asked node ${x.node} to resume.` : "Resumed: new events are taken again." } : { bad: true, text: r.body.error };
    drawBanner();
    setTimeout(poll, 1500);
  }

  // A plan as a table: the days, what goes and what stays.
  function planView(plan, summary, limit) {
    const steps = plan.steps || [];
    const out = el("div", { class: "rg-plan" });
    out.append(el("p", { text: (summary || "") + "." }));
    if (!steps.length) {
      if (plan.blocked && plan.blocked.length) out.append(el("ul", { class: "rg-blocked" }, ...plan.blocked.slice(0, 8).map((b) => el("li", { text: b }))));
      return out;
    }
    const shown = limit ? steps.slice(0, limit) : steps;
    const rows = shown.map((s) => {
      const gone = (s.indexes || []).filter((i) => !i.keep).map((i) => `${i.index} ${fmtNum(i.rows)}`).join(", ");
      const kept = (s.indexes || []).filter((i) => i.keep).map((i) => `${i.index} (${i.why})`).join(", ");
      return el("tr", null, el("td", { text: s.day }), el("td", { text: s.action === "move" ? "move to the cold tier" : s.pass === 2 ? "delete, platform indexes too" : "delete" }),
        el("td", { class: "num", text: s.action === "move" ? "none" : fmtNum(s.rows) }), el("td", { text: s.action === "move" ? "every event, on the tier" : (gone || "none") }),
        el("td", { text: kept || "none" }), el("td", { class: "num", text: fmtBytes(s.bytes) }));
    });
    out.append(el("table", { class: "grid rg-plan-table" },
      el("thead", null, el("tr", null, ...["Day", "What", "Events deleted", "Indexes that go", "Kept", "Frees"].map((h) => el("th", { text: h })))),
      el("tbody", null, ...rows)));
    if (limit && steps.length > limit) out.append(el("p", { class: "muted", text: `…and ${steps.length - limit} more day(s); the Resource protection page lists them all.` }));
    return out;
  }

  // ---- the page -----------------------------------------------------------------
  // Settings, Resource protection, on the settings kit (kit.js): the
  // header, what needs attention, a row of status tiles, then a section
  // per job. The live parts (the attention, the tiles, the meters, the
  // other nodes, the roll-off's progress and the history) are drawn
  // again at every poll; the roll-off's controls and the settings form
  // are drawn once, so what is being typed is not lost.
  const K = L; // the kit's helpers are on window.Logline
  const P = { box: null, timer: 0, data: null, draft: null, plan: null, msg: null, target: "", parts: null, drawn: false };
  const LEVEL = { ok: ["ok", "OK"], warning: ["warn", "Warning"], critical: ["error", "Critical"] };
  const lv = (r) => LEVEL[r && r.level] || LEVEL.ok;
  const clamp = (n) => Math.max(0, Math.min(100, Number(n) || 0));

  // The tips: what each setting does, in a sentence or two.
  const TIP = {
    warn: "From here the Health page and logline doctor warn. Nothing is held back or deleted yet.",
    crit: "From here Logline acts, as chosen above. Keep it under 100 so there is still room to work with.",
    resume: "Once a resource is back down to this, Logline stops acting and takes events in again. At least 2 points under critical, so it does not stop and start every few seconds.",
    early: "A disk past its warning that would be full within this many minutes, at the rate it filled over the last three, counts as critical early. 0 turns the forecast off.",
    minDays: "However full the disk, a roll-off never deletes events newer than this many days, in any index. Today's events never go.",
    perIndex: "A longer minimum for some indexes, one index=days a line, for example audit=365.",
    protected: "Indexes a roll-off never deletes from. Their events of a day that goes are copied aside first.",
    off: "Measures and shows everything here, but does nothing at critical: a full disk can then stop ClickHouse. Not advised.",
    target: "The roll-off deletes the oldest days until the filesystem is used no more than this. The resume point is a good choice.",
    halt: "Senders keep their events and send them again once there is room: HEC, collectors, files and TCP senders that queue lose nothing. UDP cannot wait, so UDP events are dropped and counted.",
  };

  async function page(box) {
    P.box = box;
    P.draft = null;
    P.plan = null;
    P.msg = null;
    P.parts = null;
    P.drawn = false;
    await refresh();
  }

  async function refresh() {
    clearTimeout(P.timer);
    if (!P.box || !P.box.isConnected) return;
    const r = await api("/api/guard");
    if (!r.ok) { L.failed(P.box, r.body.error); P.parts = null; return; }
    P.data = r.body;
    if (!P.draft) P.draft = JSON.parse(JSON.stringify(r.body.settings));
    if (!P.parts) build();
    drawLive();
    P.timer = setTimeout(refresh, document.hidden ? HIDDEN : PAGE_EVERY);
  }

  const jump = (id) => {
    const n = document.getElementById(id);
    if (!n) return;
    if (n.setOpen && !n.classList.contains("is-open")) n.setOpen(true);
    n.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  function build() {
    const d = P.data;
    const p = P.parts = {
      live: el("span", { class: "rg-live", role: "status" }), attention: el("div"), cards: el("div"),
      gauges: el("div"), gaugesChip: el("span"), ladder: el("div"), nodes: el("div"),
      ro: el("div"), roControls: el("div"), settings: el("div"), history: el("div"), historyChip: el("span"),
    };
    P.box.replaceChildren(el("div", { class: "kit-page rg-page" },
      K.pageHeader({
        title: "Resource protection", icon: "shield", docs: "RESOURCE-PROTECTION.md",
        lead: "Keeps a full disk or full memory from taking Logline down. Every disk Logline writes to and the memory are measured all the time; when one gets too full, Logline holds new events back (or makes room), then carries on by itself once there is room again.",
        actions: [p.live],
      }),
      p.attention, p.cards,
      K.section({ id: "rg-res", title: "Disks and memory", icon: "gauge", status: p.gaugesChip,
        intro: `Measured every ${d.every_s} s on this node. Each bar fills as space is used; the marks show where Logline warns, where it acts, and where it lets go again.`,
        children: [p.gauges, el("div", { class: "kit-sub" }, K.icon("info"), "What happens at each level"), p.ladder] }),
      p.nodes,
      K.section({ id: "rg-rolloff", title: "Make room now", icon: "trash",
        intro: el("span", null, "Delete the oldest days of events on a full disk, by hand. Preview first: it shows each day that would go and changes nothing. ",
          K.tip("Only whole days go, oldest first. Today's events never go, every index keeps its minimum days, and protected indexes are kept. Each deletion is in the audit log.", "About rolling off")),
        children: [p.ro, p.roControls] }),
      K.section({ id: "rg-settings", title: "What to do when it fills", icon: "shield",
        intro: "What Logline does at critical, where the marks are, and what a roll-off must keep. Saved for every node; they act on it within seconds.",
        children: [p.settings] }),
      K.section({ id: "rg-history", title: "History", icon: "history", status: p.historyChip,
        intro: "Every halt, roll-off, shed and change to the settings, newest first, from every node.",
        children: [p.history] })));
    p.roControls.replaceChildren(rollOffControls(d.status || {}));
    p.settings.replaceChildren(settingsForm());
  }

  // still takes the arrival motion off what is drawn again at a poll.
  const still = (n) => { if (P.drawn && n && n.querySelectorAll) { n.classList.remove("kit-rise"); n.querySelectorAll(".kit-rise").forEach((x) => x.classList.remove("kit-rise")); } return n; };

  function drawLive() {
    const d = P.data, st = d.status || {}, p = P.parts;
    p.live.replaceChildren(el("span", { class: "rg-live-dot", "aria-hidden": "true" }), el("span", { text: `Live, checked ${ago(st.checked)}` }));
    p.attention.replaceChildren(still(attention(st)) || "");
    p.cards.replaceChildren(still(cards(d, st)));
    const res = st.resources || [];
    const worst = res.slice().sort((a, b) => rank(b) - rank(a))[0];
    p.gaugesChip.replaceChildren(!res.length ? K.chip("off", "Not measured yet") : K.chip(lv(worst)[0], worst.level === "critical" ? "At critical" : worst.level === "warning" ? "At warning" : "All below warning"));
    p.gauges.replaceChildren(res.length ? el("div", { class: "rg-gauges" }, ...res.map(gauge))
      : K.emptyState({ art: "empty", title: "Nothing measured yet", text: "The first measurement comes within seconds of the engine starting." }));
    p.ladder.replaceChildren(ladders(d.settings || {}, res));
    p.nodes.replaceChildren((d.nodes || []).length ? still(K.section({ id: "rg-nodes", title: "The other nodes", icon: "server",
      intro: "Each node watches its own disks and memory and acts for itself. Open this page on a node to make room there.", children: [nodesTable(d.nodes)] })) : "");
    p.ro.replaceChildren(rollOffStatus(st));
    const hist = d.history || [];
    const bad = hist.filter((e) => e.event === "halt" || e.event === "rolloff-failed").length;
    p.historyChip.replaceChildren(!hist.length ? K.chip("off", "Nothing yet") : bad ? K.chip("warn", `${bad} halted or failed`) : K.chip("ok", "No halts"));
    p.history.replaceChildren(historyList(hist));
    P.drawn = true;
  }
  const rank = (r) => ({ critical: 3, warning: 2 }[r.level] || 1) * 1000 + (r.pct || 0);

  // ---- what needs attention -----------------------------------------------------
  function attention(st) {
    const items = [];
    if (st.halted || st.shedding) items.push(holdBox(st));
    const grace = (st.resources || []).filter((r) => r.grace);
    if (grace.length && !st.halted) items.push(K.callout({ state: "warn", title: "Watched only.",
      text: `${grace.map((r) => r.kind === "memory" ? "The memory" : r.name).join(", ")} ${grace.length === 1 ? "was" : "were"} already past critical when resource protection first started here, so nothing is held back for ${grace.length === 1 ? "it" : "them"}. Free some space, or choose below what is done at critical: saving the settings ends the watch.`,
      action: { label: "Choose what to do", onClick: () => jump("rg-settings") } }));
    if (st.off) items.push(K.callout({ state: "warn", title: "Watch only is on.", text: "Logline measures and shows, but does nothing when a disk or the memory is full.", action: { label: "Change it", onClick: () => jump("rg-settings") } }));
    if (st.vector && !st.halted) items.push(K.callout({ state: "error", title: "Vector's inputs do not follow the hold:", text: st.vector }));
    return items.length ? el("div", { class: "kit-callouts" }, ...items) : null;
  }

  function holdBox(st) {
    const kids = [el("span", { text: cap(st.reason || "") + "." })];
    if (st.halted) kids.push(el("span", { text: " Senders keep their events and send them again; ingestion resumes by itself once there is room." }));
    else kids.push(el("span", { text: " The heaviest searches are stopped and scheduled searches and backfills wait. Events keep flowing." }));
    if (st.held && st.held.length) kids.push(el("ul", { class: "rg-held" }, ...st.held.map((h) => el("li", { text: h }))));
    if (st.udp_counted) kids.push(el("span", { class: "rg-line-note", text: `UDP events dropped since the halt began: ${fmtNum(st.udp_dropped || 0)} (UDP senders cannot be asked to wait).` }));
    if (st.vector) kids.push(el("span", { class: "rg-line-note rg-bad", text: "Vector's inputs do not follow the hold: " + st.vector }));
    if (st.shed && st.shed.length) kids.push(el("span", { class: "rg-line-note", text: "Last shed: " + st.shed.join("; ") + "." }));
    if (st.no_rolloff) kids.push(el("span", { class: "rg-line-note rg-warnword", text: st.no_rolloff + "." }));
    const room = !(st.resources || []).some((r) => r.level === "critical" && r.pct >= r.thresholds.critical);
    kids.push(el("span", { class: "rg-line-note kit-muted", text: room ? "Every resource is below critical now, so Resume works." : "Resume works once every resource is below its critical mark." }));
    if (P.msg) kids.push(el("span", { class: "rg-line-note " + (P.msg.bad ? "rg-bad" : "kit-muted"), text: P.msg.text }));
    const btn = K.button("Resume now", { kind: "primary", size: "sm", icon: "play", disabled: !room,
      title: room ? "Take new events in again now" : "There is no room yet: a resource is still at or past its critical mark",
      onClick: async () => {
        const r = await api("/api/guard/resume", { method: "POST", body: {} });
        P.msg = r.ok ? { text: "Resumed: new events are taken again." } : { bad: true, text: r.body.error };
        setTimeout(() => { refresh(); poll(); }, 1200);
      } });
    return K.callout({ state: "error", title: st.halted ? `New events are held back${st.since ? " since " + hhmm(st.since) + " (" + ago(st.since) + ")" : ""}.` : "Memory is critical: load is being shed.", text: kids, action: btn });
  }

  // ---- the status row --------------------------------------------------------------
  function cards(d, st) {
    const res = st.resources || [], s = d.settings || {};
    const crit = res.filter((r) => r.level === "critical"), warn = res.filter((r) => r.level === "warning");
    let prot;
    if (st.halted) prot = K.statusCard({ state: "error", stateText: "Halted", icon: "shield", title: "Protection", value: "Holding events back",
      detail: cap(st.reason || "") + ".", action: { label: "See why", onClick: () => jump("rg-res") } });
    else if (st.shedding) prot = K.statusCard({ state: "error", stateText: "Shedding", icon: "shield", title: "Protection", value: "Shedding load", detail: cap(st.reason || "") + "." });
    else if (st.off) prot = K.statusCard({ state: "warn", stateText: "Watch only", icon: "shield", title: "Protection", value: "Watch only",
      detail: "Measures and shows, but does nothing when something fills.", action: { label: "Turn it on", onClick: () => jump("rg-settings") } });
    else if (crit.length && crit.every((r) => r.grace)) prot = K.statusCard({ state: "warn", stateText: "Watched only", icon: "shield", title: "Protection", value: "Watching",
      detail: "Past critical since before protection started here: nothing is held back for it.", action: { label: "Choose what to do", onClick: () => jump("rg-settings") } });
    else if (crit.length) prot = K.statusCard({ state: "error", stateText: "Critical", icon: "shield", title: "Protection", value: `${crit.length} at critical`, detail: "Logline is acting on it now." });
    else if (warn.length) prot = K.statusCard({ state: "warn", stateText: "Warning", icon: "shield", title: "Protection", value: "On guard",
      detail: `${warn.length === 1 ? "One resource is" : warn.length + " resources are"} past the warning mark. Nothing is held back yet.` });
    else prot = K.statusCard({ state: "ok", stateText: "Guarding", icon: "shield", title: "Protection", value: "All clear", detail: "Every disk and the memory are below their warning mark." });

    const tile = (r, kind) => {
      if (!r) return K.statusCard({ state: "off", stateText: "Unknown", icon: kind === "memory" ? "server" : "disk", title: kind === "memory" ? "Memory" : "Fullest disk", value: "Not measured" });
      const t = r.thresholds || {};
      const [s, word] = lv(r);
      return K.statusCard({ state: s, stateText: r.grace ? "Watched only" : word, icon: kind === "memory" ? "server" : "disk", title: kind === "memory" ? "Memory" : "Fullest disk",
        value: `${pct(r.pct)} used`, detail: kind === "memory" ? `${fmtBytes(r.free)} free of ${fmtBytes(r.total)}.` : `${r.name}: ${fmtBytes(r.free)} free of ${fmtBytes(r.total)}.`,
        extra: K.meter({ used: r.used, total: r.total, warn: (t.warn || 80) / 100, crit: (t.critical || 90) / 100, format: fmtBytes, label: kind === "memory" ? "Memory" : r.name, text: `Warns at ${t.warn}%, acts at ${t.critical}%` }) });
    };
    const disks = res.filter((r) => r.kind === "disk").sort((a, b) => b.pct - a.pct);
    const mem = res.find((r) => r.kind === "memory");
    const action = K.statusCard({ state: st.off ? "off" : "info", stateText: st.off ? "Off" : "Set", icon: "alert", title: "At critical",
      value: s.disk_action === "rolloff" ? "Make room" : "Hold events back",
      detail: `Disks: ${s.disk_action === "rolloff" ? "delete the oldest days" : "hold new events back"}. Memory: ${s.memory_action === "shed" ? "stop the heaviest searches" : "hold new events back"}.`,
      action: { label: "Change", onClick: () => jump("rg-settings") } });
    return K.statusRow([prot, tile(disks[0], "disk"), tile(mem, "memory"), action]);
  }

  // ---- the meters ---------------------------------------------------------------------
  // One card per filesystem and the memory: how full, against the
  // warning, critical and resume marks, and what it holds.
  function gauge(r) {
    const t = r.thresholds || {};
    const [s, word] = lv(r);
    const facts = [];
    if (r.kind === "disk") {
      if (r.rate_per_min > 0) facts.push(["Filling", `${fmtBytes(r.rate_per_min)} a minute` + (r.full_in_min != null ? `, full in about ${Math.round(r.full_in_min)} min` : "")]);
      else if (r.rate_per_min < 0) facts.push(["Emptying", `${fmtBytes(-r.rate_per_min)} a minute`]);
      if (r.events_bytes > 0) facts.push(["Events here", `${fmtBytes(r.events_bytes)}, largest day ${fmtBytes(r.largest_day)}`]);
      if (r.pending > 0) facts.push(["Being freed", `${fmtBytes(r.pending)} of replaced parts, which ClickHouse deletes within minutes`]);
      else if (!(r.events_bytes > 0)) facts.push(["Events here", "None: deleting old days cannot free this one"]);
    } else if (r.memory) {
      const m = r.memory;
      if (m.clickhouse_limit > 0) facts.push(["ClickHouse", `${fmtBytes(m.clickhouse_used)} of its ${fmtBytes(m.clickhouse_limit)} limit`]);
      if (m.engine) facts.push(["The engine", fmtBytes(m.engine)]);
      facts.push(["Measured", m.source === "host" ? "the host's memory" : `under the limit of ${m.source}`]);
    }
    const weight = (w) => { const i = USE_ORDER.indexOf(w); return i < 0 ? 99 : i; };
    const uses = (r.uses || []).map((u) => u.what).filter((v, i, a) => a.indexOf(v) === i).sort((a, b) => weight(a) - weight(b));
    return el("article", { class: "rg-gauge is-" + s },
      el("div", { class: "rg-gauge-head" },
        el("span", { class: "rg-gauge-icon" }, K.icon(r.kind === "memory" ? "server" : "disk")),
        el("div", { class: "rg-gauge-name" }, el("strong", { class: r.kind === "memory" ? "" : "kit-mono", text: r.kind === "memory" ? "Memory" : r.name }),
          uses.length ? el("span", { class: "rg-gauge-holds", text: "Holds " + uses.join(", ") }) : null),
        el("span", { class: "rg-gauge-pct", text: pct(r.pct) })),
      el("div", { class: "rg-gauge-chips" }, K.chip(s, word), r.early ? K.chip("warn", "Forecast: full soon") : null, r.grace ? K.chip("warn", "Watched only") : null,
        r.since && r.level !== "ok" ? el("span", { class: "kit-muted rg-since", text: `since ${hhmm(r.since)}, ${ago(r.since)}` }) : null),
      levelMeter(r.pct, t, `${r.kind === "memory" ? "Memory" : r.name}: ${pct(r.pct)} used`),
      el("p", { class: "rg-gauge-size", text: `${fmtBytes(r.used)} used of ${fmtBytes(r.total)}, ${fmtBytes(r.free)} free` }),
      facts.length ? K.kvGrid(facts) : null,
      r.headroom === false ? K.callout({ state: "warn", text: "Less free space than the largest day of events: ClickHouse may not find room to merge it." }) : null,
      r.error ? K.callout({ state: "error", text: r.error }) : null);
  }

  // levelMeter is the kit's meter with the three marks a resource has:
  // the bar's zones are tinted from warning and from critical, and the
  // resume point is a dashed line. The legend says each mark in words,
  // so nothing rests on colour or position alone.
  function levelMeter(used, t, label) {
    const at = (cls, from, to) => { const z = el("span", { class: "rg-zone " + cls }); z.style.setProperty("left", clamp(from) + "%"); z.style.setProperty("width", Math.max(0, clamp(to) - clamp(from)) + "%"); return z; };
    const mark = (cls, x, title) => { const m = el("span", { class: "rg-mark " + cls, title }); m.style.setProperty("left", clamp(x) + "%"); return m; };
    const fill = el("span", { class: "rg-fill" });
    const state = used >= t.critical ? "error" : used >= t.warn ? "warn" : "ok";
    fill.style.setProperty("width", clamp(used) + "%");
    const track = el("div", { class: "rg-track", role: "meter", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(Math.round(used)),
      "aria-valuetext": `${pct(used)} used; warns at ${t.warn}%, acts at ${t.critical}%, lets go at ${t.resume}%`, "aria-label": label },
      at("warn", t.warn, t.critical), at("crit", t.critical, 100), fill,
      mark("warn", t.warn, `Warns at ${t.warn}%`), mark("resume", t.resume, `Lets go at ${t.resume}%`), mark("crit", t.critical, `Acts at ${t.critical}%`));
    return el("div", { class: "rg-meter is-" + state }, track,
      el("div", { class: "rg-legend", "aria-hidden": "true" },
        el("span", { class: "rg-key warn" }, el("i"), `Warns ${t.warn}%`),
        el("span", { class: "rg-key crit" }, el("i"), `Acts ${t.critical}%`),
        el("span", { class: "rg-key resume" }, el("i"), `Lets go ${t.resume}%`)));
  }

  // ladders say, for the disks and the memory, what happens at each
  // level in plain words, with where each kind is now.
  function ladders(s, res) {
    const dk = res.filter((r) => r.kind === "disk").sort((a, b) => b.pct - a.pct)[0], mem = res.find((r) => r.kind === "memory");
    const d = s.disk || {}, m = s.memory || {};
    const holdWords = "New events are held back. Senders keep them and send them again later; everyone signed in sees a banner.";
    const off = "Watch only is on: nothing is done, it is only shown here and on the Health page.";
    const diskCrit = s.off ? off : s.disk_action === "rolloff"
      ? `The oldest whole days of events are deleted, oldest first, until the disk is down to ${d.resume}%. New events wait while it runs.`
      : holdWords;
    const memCrit = s.off ? off : s.memory_action === "shed"
      ? "The heaviest running searches are stopped, and scheduled searches and backfills wait. Events keep flowing."
      : holdWords;
    return el("div", { class: "kit-grid two rg-ladders" },
      ladder("Disks", "disk", d, dk, diskCrit, s.disk_action === "rolloff" ? "The roll-off stops and events flow again." : "Events flow again, by themselves.",
        s.early_minutes > 0 ? `A disk past its warning that would be full within ${s.early_minutes} minutes counts as critical early.` : ""),
      ladder("Memory", "server", m, mem, memCrit, s.memory_action === "shed" ? "Searches and scheduled searches run as usual again." : "Events flow again, by themselves.", ""));
  }

  function ladder(title, ic, t, r, critText, resumeText, note) {
    const at = r ? (r.level === "critical" ? 2 : r.level === "warning" ? 1 : 0) : -1;
    const step = (i, s, head, text) => el("li", { class: "rg-step is-" + s + (i === at ? " is-here" : "") },
      el("span", { class: "rg-step-dot", "aria-hidden": "true" }),
      el("div", { class: "rg-step-body" },
        el("div", { class: "rg-step-head" }, el("strong", { text: head }), i === at ? K.chip(s === "off" ? "ok" : s, "Now") : null),
        el("p", { text })));
    return el("div", { class: "rg-ladder" },
      el("h4", { class: "rg-ladder-title" }, K.icon(ic), el("span", { text: title }), r ? el("span", { class: "kit-muted", text: ` ${pct(r.pct)} now` }) : null),
      el("ol", { class: "rg-steps" },
        step(0, "ok", `Under ${t.warn}%`, "Nothing to do."),
        step(1, "warn", `From ${t.warn}%: warning`, "The Health page and logline doctor warn. Nothing is held back or deleted."),
        step(2, "error", `From ${t.critical}%: critical`, critText),
        step(3, "info", `Back down to ${t.resume}%`, resumeText)),
      note ? el("p", { class: "kit-hint", text: note }) : null);
  }

  function nodesTable(nodes) {
    return el("div", { class: "sv-tablewrap rg-tablewrap" }, el("table", { class: "sv-table" },
      el("thead", null, el("tr", null, ...["Node", "State", "Fullest", "Checked"].map((h) => el("th", { text: h })))),
      el("tbody", null, ...nodes.map((n) => {
        const s = n.status || {};
        const worst = (s.resources || []).slice().sort((a, b) => b.pct - a.pct)[0];
        const state = n.stale ? K.chip("off", "Not reporting") : s.halted ? K.chip("error", "Halted") : s.shedding ? K.chip("error", "Shedding") : K.chip(lv(worst)[0], lv(worst)[1]);
        return el("tr", null, el("td", null, el("strong", { text: s.node })), el("td", null, state, s.halted && s.reason ? el("div", { class: "kit-hint", text: s.reason }) : null),
          el("td", { text: worst ? `${worst.kind === "memory" ? "Memory" : worst.name} ${pct(worst.pct)}` : "" }), el("td", { text: ago(s.checked) }));
      }))));
  }

  // ---- make room now -------------------------------------------------------------------
  function rollOffStatus(st) {
    const ro = st.rolloff;
    if (!ro) return "";
    const days = (ro.days || []).length;
    const tail = `${days} day${days === 1 ? "" : "s"}, ${fmtBytes(ro.freed || 0)} freed${days ? " (" + ro.days.join(", ") + ")" : ""}.`;
    if (ro.running) return K.callout({ state: "run", title: `Rolling off ${ro.mount || "the disk"} now.`, text: `Started ${fmtDate(ro.started)}${ro.by ? " by " + ro.by : ""}; ${tail}` });
    return K.callout({ state: ro.error ? "error" : "ok", title: `The last roll-off, ${fmtDate(ro.started)}${ro.by ? " by " + ro.by : ""}:`, text: `${ro.result || ""}${ro.error ? " (" + ro.error + ")" : ""}; ${tail}` });
  }

  function rollOffControls(st) {
    const disks = (st.resources || []).filter((r) => r.kind === "disk" && r.events_bytes > 0);
    if (!disks.length) return K.emptyState({ art: "empty", title: "No disk here holds events", text: "Rolling off frees only a disk with events on it. On this node, free space by hand." });
    const sel = K.select({ options: disks.map((r) => [r.id, `${r.name} (${pct(r.pct)} used)`]), attrs: { id: "rg-fs" } });
    if (P.target) sel.value = P.target;
    sel.addEventListener("change", () => { P.target = sel.value; });
    const target = K.numberUnit({ value: (P.data.settings.disk || {}).resume || 85, min: 1, max: 99, step: 1, unit: "% used" });
    target.control.id = "rg-target";
    const body = () => ({ fs: sel.value, target_pct: Number(target.control.value) || 0 });
    const preview = K.button("Preview", { icon: "play", onClick: async () => {
      P.plan = { loading: true }; drawPlan();
      const r = await api("/api/guard/preview", { method: "POST", body: body() });
      P.plan = r.ok ? { plan: r.body.plan, summary: r.body.summary } : { error: r.body.error };
      drawPlan();
    } });
    const go = K.button("Roll off now", { kind: "danger", icon: "trash", onClick: async () => {
      if (!P.plan || !P.plan.plan || !(P.plan.plan.steps || []).length) { P.plan = { error: "Preview first: the roll-off does what the preview shows." }; drawPlan(); return; }
      const n = P.plan.plan.steps.length;
      if (!window.confirm(`Delete ${n} day(s) of events as the preview shows, oldest first? This cannot be undone.`)) return;
      const r = await api("/api/guard/rolloff", { method: "POST", body: body() });
      P.plan = r.ok ? { plan: r.body.plan, summary: "Started: " + r.body.summary } : { error: r.body.error };
      drawPlan(); setTimeout(refresh, 1000);
    } });
    setTimeout(drawPlan, 0);
    return el("div", { class: "kit-form" },
      el("div", { class: "kit-grid" },
        K.field({ label: "Disk", hint: "Only disks that hold events are listed.", control: sel }),
        K.field({ label: "Free it down to", tip: TIP.target, hint: "The share used when it stops.", control: target })),
      el("div", { class: "kit-actions" }, preview, go, el("span", { class: "kit-hint", text: "Roll off now asks once more before it deletes anything." })),
      el("div", { id: "rg-plan-out" }));
  }

  function drawPlan() {
    const out = $("rg-plan-out");
    if (!out) return;
    const p = P.plan;
    if (!p) { out.replaceChildren(); return; }
    if (p.loading) { out.replaceChildren(el("p", { class: "kit-muted", text: "Reading the days..." })); return; }
    if (p.error) { out.replaceChildren(K.callout({ state: "error", text: p.error })); return; }
    out.replaceChildren(pagePlan(p.plan, p.summary));
  }

  // pagePlan draws a preview: what it reaches, then each day, what goes
  // and what stays, with a bar of what each day frees.
  function pagePlan(plan, summary) {
    const steps = plan.steps || [];
    const head = K.callout({ state: !steps.length ? "warn" : plan.enough ? "ok" : "warn", title: !steps.length ? "Nothing can go." : plan.enough ? "That makes enough room." : "Not enough room.", text: (summary || "") + "." });
    const parts = [head];
    if (!steps.length) {
      if (plan.blocked && plan.blocked.length) parts.push(el("ul", { class: "rg-blocked" }, ...plan.blocked.slice(0, 8).map((b) => el("li", { text: b }))));
      return el("div", { class: "rg-plan kit-rise" }, ...parts);
    }
    const most = Math.max(1, ...steps.map((s) => s.bytes || 0));
    const rows = steps.map((s) => {
      const gone = (s.indexes || []).filter((i) => !i.keep).map((i) => `${i.index} ${fmtNum(i.rows)}`).join(", ");
      const kept = (s.indexes || []).filter((i) => i.keep).map((i) => `${i.index} (${i.why})`).join(", ");
      const bar = el("span", { class: "rg-frees-bar" });
      bar.style.setProperty("width", Math.max(2, Math.round(((s.bytes || 0) / most) * 100)) + "%");
      return el("tr", null, el("td", null, el("strong", { text: s.day })),
        el("td", null, s.action === "move" ? K.chip("info", "Moved to the cold tier") : K.chip("warn", s.pass === 2 ? "Deleted, platform too" : "Deleted")),
        el("td", { class: "num", text: s.action === "move" ? "none" : fmtNum(s.rows) }),
        el("td", { text: s.action === "move" ? "every event, on the tier" : (gone || "none") }),
        el("td", { text: kept || "none" }),
        el("td", { class: "rg-frees" }, el("span", { class: "rg-frees-track", "aria-hidden": "true" }, bar), el("span", { class: "rg-frees-n", text: fmtBytes(s.bytes) })));
    });
    parts.push(el("div", { class: "sv-tablewrap rg-tablewrap" }, el("table", { class: "sv-table rg-plan-table" },
      el("thead", null, el("tr", null, ...["Day", "What", "Events deleted", "Indexes that go", "Kept", "Frees"].map((h) => el("th", { class: h === "Events deleted" ? "num" : null, text: h })))),
      el("tbody", null, ...rows))));
    return el("div", { class: "rg-plan kit-rise" }, ...parts);
  }

  // ---- the settings ----------------------------------------------------------------------
  // A draft until saved.
  function settingsForm() {
    const s = P.draft, def = P.data.defaults;
    const num = (val, min, max, unit, onv) => {
      const n = K.numberUnit({ value: val, min, max, step: 1, unit });
      n.control.addEventListener("input", () => onv(Number(n.control.value)));
      return n;
    };
    const diskSeg = K.segmented({ name: "rg-disk", label: "A disk at critical", value: s.disk_action, onChange: (v) => { s.disk_action = v; },
      options: [
        { value: "halt", label: "Hold new events back", icon: "lock", hint: "The default. Nothing is deleted; senders send again once there is room." },
        { value: "rolloff", label: "Delete the oldest days", icon: "trash", hint: "Makes room by itself, within the limits below. Events keep flowing." },
      ] });
    const memSeg = K.segmented({ name: "rg-memory", label: "Memory at critical", value: s.memory_action, onChange: (v) => { s.memory_action = v; },
      options: [
        { value: "halt", label: "Hold new events back", icon: "lock", hint: "The default. Searches go on." },
        { value: "shed", label: "Stop the heaviest searches", icon: "gauge", hint: "Scheduled searches and backfills wait. Events keep flowing." },
      ] });
    const thresholds = (what, t) => {
      const preview = el("div", { "aria-hidden": "true" });
      const draw = () => preview.replaceChildren(levelMeter(0, t, `${what} marks`));
      const fields = [];
      const check = () => {
        const bad = t.warn >= t.critical ? "The warning must be under critical." : t.resume > t.critical - 2 ? "Let go at least 2 points under critical." : "";
        fields[2].setError(bad);
      };
      const f = (label, key, tipText) => {
        const n = num(t[key], 10, 99, "%", (v) => { t[key] = v; draw(); check(); });
        const fld = K.field({ label, tip: tipText, control: n });
        fields.push(fld);
        return fld;
      };
      const grid = el("div", { class: "kit-grid rg-th-grid" }, f("Warn at", "warn", TIP.warn), f("Act at", "critical", TIP.crit), f("Let go at", "resume", TIP.resume));
      draw();
      return el("div", { class: "rg-th" }, el("div", { class: "rg-th-title" }, K.icon(what === "Disks" ? "disk" : "server"), el("span", { text: what })), grid, preview);
    };
    const mins = el("textarea", { rows: "3", spellcheck: "false", placeholder: "web=30\naudit=365" });
    mins.value = Object.entries(s.index_min_days || {}).map(([k, v]) => `${k}=${v}`).join("\n");
    mins.addEventListener("input", () => {
      const out = {};
      for (const line of mins.value.split(/\n|,/)) { const m = line.trim().match(/^([a-z0-9_-]+)\s*[=:]\s*(\d+)$/); if (m) out[m[1]] = Number(m[2]); }
      s.index_min_days = out;
    });
    const prot = K.input({ value: (s.protected || []).join(", "), placeholder: "audit, security", class: "kit-input kit-mono" });
    prot.addEventListener("input", () => { s.protected = prot.value.split(/[\s,]+/).filter(Boolean); });
    const off = K.toggle({ label: "Watch only", desc: "Measure and show, but do nothing at critical. Not advised.", checked: !!s.off, onChange: (v) => { s.off = v; } });
    const msg = el("div", { class: "rg-save-msg" });
    const save = K.button("Save", { kind: "primary", icon: "check", onClick: async () => {
      save.disabled = true;
      const r = await api("/api/guard/settings", { method: "PUT", body: s });
      save.disabled = false;
      if (r.ok) {
        P.draft = JSON.parse(JSON.stringify(r.body.settings));
        P.saved = "Saved: every node acts on it within seconds.";
        P.parts.settings.replaceChildren(settingsForm());
        refresh(); poll();
      } else msg.replaceChildren(K.callout({ state: "error", text: r.body.error }));
    } });
    const tryIt = K.button("Preview a roll-off with these", { icon: "play", title: "What a roll-off would delete now with the settings as edited here, not saved", onClick: async () => {
      P.plan = { loading: true }; drawPlan();
      const fs = $("rg-fs") ? $("rg-fs").value : "";
      const r = await api("/api/guard/preview", { method: "POST", body: { fs, settings: s } });
      P.plan = r.ok ? { plan: r.body.plan, summary: r.body.summary } : { error: r.body.error };
      drawPlan();
      const out = $("rg-plan-out");
      if (out) out.scrollIntoView({ behavior: "smooth", block: "center" });
    } });
    const reset = K.button("Back to the defaults", { kind: "ghost", icon: "restore", onClick: () => { P.draft = JSON.parse(JSON.stringify(def)); P.parts.settings.replaceChildren(settingsForm()); } });
    if (P.saved) { msg.replaceChildren(K.callout({ state: "ok", text: P.saved })); P.saved = ""; }
    const plat = (P.data.platform_indexes || []).join(", ");
    return el("div", { class: "kit-form rg-settings" },
      el("div", { class: "kit-sub" }, K.icon("alert"), "What Logline does at critical"),
      K.field({ label: "When a disk is critical", tip: TIP.halt, control: diskSeg }),
      K.field({ label: "When the memory is critical", control: memSeg }),
      el("div", { class: "kit-sub" }, K.icon("gauge"), "The marks"),
      el("p", { class: "kit-hint rg-para", text: "In percent used. The bar under each set shows where the marks fall." }),
      el("div", { class: "kit-grid two rg-th-pair" }, thresholds("Disks", s.disk), thresholds("Memory", s.memory)),
      el("div", { class: "kit-grid" }, K.field({ label: "Forecast", tip: TIP.early, hint: "0 turns it off.", control: num(s.early_minutes, 0, 1440, "minutes", (v) => { s.early_minutes = v; }) })),
      el("div", { class: "kit-sub" }, K.icon("lock"), "What a roll-off keeps"),
      el("div", { class: "kit-grid" },
        K.field({ label: "Every index keeps at least", tip: TIP.minDays, hint: "Today's events never go.", control: num(s.min_days, 1, 3650, "days", (v) => { s.min_days = v; }) }),
        K.field({ label: "Longer for some indexes", tip: TIP.perIndex, hint: "One index=days a line.", control: mins }),
        K.field({ label: "Never roll off", tip: TIP.protected, hint: plat ? `The platform's own (${plat}) go last unless listed here.` : "Index names, with commas.", control: prot })),
      el("div", { class: "kit-sub" }, K.icon("off"), "Watch only"),
      el("div", { class: "rg-off" }, off, K.tip(TIP.off, "About watch only")),
      el("div", { class: "kit-actions" }, save, tryIt, el("span", { class: "kit-spacer" }), reset), msg);
  }

  // ---- history ----------------------------------------------------------------------------
  const EVENT_WORDS = { halt: "halted", resume: "resumed", "resume-now": "resumed by hand", rolloff: "rolled off", "rolloff-failed": "roll-off failed", shed: "shed load", settings: "settings changed", grace: "watched only", "grace-end": "guarded again", "request-refused": "request refused" };
  const EVENT_STATE = { halt: "error", "rolloff-failed": "error", rolloff: "warn", shed: "warn", grace: "warn", "request-refused": "warn", settings: "info" };
  function historyList(list) {
    const many = (P.data.nodes || []).length > 0;
    const items = list.slice(0, 100).map((e) => ({ time: e.at, state: EVENT_STATE[e.event] || "ok", stateText: cap(EVENT_WORDS[e.event] || e.event),
      title: e.detail ? cap(e.detail) : cap(EVENT_WORDS[e.event] || e.event),
      detail: `By ${e.by && e.by !== "system" ? e.by : "resource protection"}${many ? `, on node ${e.node}` : ""}.` }));
    return K.timeline({ items, limit: 8, empty: K.emptyState({ art: "done", title: "Nothing has happened yet", text: "No halt, roll-off or change to the settings so far." }) });
  }

  window.LoglineGuard = { page, poll };
  poll();
})();
