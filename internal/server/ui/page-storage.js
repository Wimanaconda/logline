/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings, Storage and backups (docs/INSTALL.md "Growing the disk" and
   "A cold tier", docs/BACKUP.md). What this host keeps its events on and
   how full it is: the disks of the events table, a cold tier, what uses
   each filesystem, the storage checks, and the backups. Read only: the
   disks and tiers are added as root with logline storage, so each part
   says what is set up, what is not, and the command that changes it.
   Built from the settings kit (kit.js). Reads GET /api/health/report,
   /api/storage, /api/backups and /api/guard (the last two may be off or
   out of reach; the page says so and goes on). */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtDate, ago, fmtBytes, can } = L;
  const K = L;

  const mono = (t) => el("span", { class: "kit-mono", text: t });
  const pctOf = (used, total) => (total > 0 ? Math.round((100 * used) / total) : 0);
  const plural = (n, w) => `${fmtNum(n)} ${w}${n === 1 ? "" : "s"}`;
  const CHECK_STATE = { ok: "ok", warn: "warn", fail: "error", skip: "off" };
  const CHECK_WORD = { ok: "OK", warn: "Check", fail: "Failing", skip: "Not used" };
  // The checks of this page, by name: the rest are the Health page's.
  const RELATED = /^(storage|forecast|backup|disk|events table|data|cold tier)/i;

  const TIP = {
    dataDisk: "The filesystem of the engine's data directory. ClickHouse's own disk is here too unless it was moved, and the logs, Vector's buffer and the backups share it.",
    disks: "Disks ClickHouse may put events on. New data goes to the one with the most room; logline storage add-disk adds one without stopping anything.",
    cold: "A bucket or a cheaper mount for events past their hot window. They stay searchable; searches over them are slower.",
    hot: "How many days events stay on this host's own disks before they move to the cold tier. Set on the Retention page.",
    forecast: "The rate is the average of the last complete days. It is an upper bound: the logs, Vector's buffer and the backups take from the same space.",
    retired: "A retired disk takes no new parts. ClickHouse keeps it in its configuration, so its directory must stay; the volume may be unmounted once it is empty.",
    rebalance: "Moves old parts from the fullest disk to the emptiest, a few at a time, until they are within 10 percent of each other.",
    secretFile: "A file that holds only the bucket's secret key, readable by root. It is sealed with this host's master key and never shown again.",
    policy: "The events table's storage policy names its disks. The added disks and tiers take parts only once the table is on the logline policy.",
  };

  async function page(box) {
    const [rep, bk, sv, gd] = await Promise.all([api("/api/health/report"), api("/api/backups"), api("/api/storage"), api("/api/guard")]);
    if (!rep.ok) return L.failed(box, rep.body.error);
    const v = { r: rep.body, b: bk.ok ? bk.body : null, bErr: bk.ok ? "" : (bk.body && bk.body.error) || "",
      s: sv.ok ? sv.body : null, sErr: sv.ok ? "" : (sv.body && sv.body.error) || "", g: gd.ok ? gd.body : null, reload: () => page(box) };
    box.replaceChildren(el("div", { class: "kit-page st-page" },
      K.pageHeader({
        title: "Storage and backups", icon: "database", docs: "INSTALL.md",
        lead: "Where this host keeps its events and how full it is: the disks, a cold tier for older events, and the backups. Disks and tiers are added on the host as root; each part below says what is set up and the command that changes it.",
        actions: [K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => v.reload() })],
      }),
      attention(v),
      cards(v),
      disksSection(v),
      tierSection(v),
      useSection(v),
      eventsSection(v),
      checksSection(v),
      backupsSection(v)));
  }

  const jump = (id) => {
    const n = document.getElementById(id);
    if (!n) return;
    if (n.setOpen && !n.classList.contains("is-open")) n.setOpen(true);
    n.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  // copy is a command to run on the host, with a Copy button (ops.js).
  const copy = (cmd) => (window.LoglineOps && window.LoglineOps.copyBlock ? window.LoglineOps.copyBlock(cmd) : el("pre", { class: "job-output", text: cmd }));
  // step is one way to change something: what it does, and its command.
  const step = (title, text, cmd, t) => el("div", { class: "st-step" },
    el("div", { class: "st-step-head" }, el("strong", { text: title }), t ? K.tip(t, "About " + title.toLowerCase()) : null),
    text ? el("p", { class: "kit-hint", text }) : null, copy(cmd));

  // ---- what needs attention ------------------------------------------------------------
  function attention(v) {
    const items = [];
    for (const k of (v.r.checks || []).filter((k) => RELATED.test(k.name) && k.status === "fail"))
      items.push({ state: "error", title: cap(k.name) + ":", text: sentence(k.message) + (k.fix ? ` Fix: ${sentence(k.fix)}` : ""), action: { label: "See the checks", onClick: () => jump("st-checks") } });
    const s = v.s;
    if (s && s.status && !s.on_policy && ((s.added || []).length || (s.tiers || []).length))
      items.push({ state: "warn", title: "The added disks take nothing yet.", text: "The events table is not on the logline policy. Run sudo logline storage use-policy on the host.", action: { label: "Show me", onClick: () => jump("st-disks") } });
    if (!items.length) return null;
    return el("div", { class: "kit-callouts" }, ...items.map((x) => K.callout(x)));
  }
  const cap = (t) => String(t).replace(/^./, (c) => c.toUpperCase());
  const sentence = (t) => cap(String(t).trim()).replace(/([^.!?])$/, "$1.");
  // A day partition (20261201) as a date.
  const day = (p) => /^\d{8}$/.test(p) ? `${p.slice(0, 4)}-${p.slice(4, 6)}-${p.slice(6)}` : p;

  // dataDisk is the data directory's disk: the engine's own figure, else
  // ClickHouse's default disk (an engine without a data directory of
  // its own, as in development).
  function dataDisk(v) {
    const sys = v.r.system || {};
    if (sys.disk_total) return sys;
    const d = v.s && v.s.status && (v.s.status.disks || []).find((x) => x.name === "default");
    return d && d.total ? { disk_total: d.total, disk_free: d.free, data_dir: d.path.replace(/\/$/, "") } : sys;
  }

  const tierCheck = (v) => (v.r.checks || []).find((k) => k.name === "cold tier");

  // ---- the status row -------------------------------------------------------------------
  // The data disk, the disks of the events table, the cold tier, the
  // room to grow and the backups: each set up or not, with its one step.
  function cards(v) {
    const r = v.r, s = v.s, st = s && s.status;
    const sys = dataDisk(v);

    let data;
    if (sys.disk_total) {
      const used = sys.disk_total - sys.disk_free, frac = used / sys.disk_total;
      const state = frac >= 0.9 ? "error" : frac >= 0.8 ? "warn" : "ok";
      data = K.statusCard({ state, stateText: state === "ok" ? "Room" : state === "warn" ? "Filling" : "Nearly full", icon: "disk", title: "Data disk",
        value: `${fmtBytes(sys.disk_free)} free`, detail: sys.data_dir ? el("span", null, "Holds ", mono(sys.data_dir), ".") : null,
        extra: K.meter({ used, total: sys.disk_total, format: fmtBytes }),
        action: state === "ok" ? null : { label: "Add a disk", onClick: () => jump("st-disks") } });
    } else data = K.statusCard({ state: "off", stateText: "Unknown", icon: "disk", title: "Data disk", value: "Not known", detail: "The engine could not read the space of its data directory." });

    let disks;
    const local = st ? (st.disks || []).filter((d) => d.volume === "default" && !d.retired) : [];
    const added = s ? (s.added || []).filter((d) => !d.retired) : [];
    if (!st) disks = K.statusCard({ state: "off", stateText: "Unknown", icon: "server", title: "Disks", value: "Not read", detail: (s && s.error) || v.sErr || "ClickHouse did not answer." });
    else if (added.length && !s.on_policy) disks = K.statusCard({ state: "warn", stateText: "Not in use", icon: "server", title: "Disks", value: plural(added.length, "disk") + " added",
      detail: "The events table is not on the logline policy, so they take no events yet.", action: { label: "Fix it", onClick: () => jump("st-disks") } });
    else if (!added.length) disks = K.statusCard({ state: "off", stateText: "One disk", icon: "server", title: "Disks", value: "Data disk only",
      detail: "Events live on one disk. Add a disk to grow without moving anything.", action: { label: "Add a disk", onClick: () => jump("st-disks") } });
    else {
      const tot = local.reduce((n, d) => n + d.total, 0), free = local.reduce((n, d) => n + d.free, 0);
      disks = K.statusCard({ state: "ok", stateText: plural(local.length, "disk"), icon: "server", title: "Disks", value: `${fmtBytes(st.free)} free`,
        detail: `Across ${plural(local.length, "disk")} for events.`, extra: tot ? K.meter({ used: tot - free, total: tot, format: fmtBytes }) : null });
    }

    let tier;
    const t = s && s.cold ? (s.tiers || []).find((x) => x.name === s.cold) : null;
    if (!s) tier = K.statusCard({ state: "off", stateText: "Unknown", icon: "cloud", title: "Cold tier", value: "Not read", detail: v.sErr || "" });
    else if (!t) tier = K.statusCard({ state: "off", stateText: "Not set", icon: "cloud", title: "Cold tier", value: "None",
      detail: "Every event stays on this host's disks. A cold tier moves older events to a bucket or a cheaper mount.", action: { label: "Set one up", onClick: () => jump("st-tier") } });
    else if (tierCheck(v) && tierCheck(v).status === "fail") tier = K.statusCard({ state: "error", stateText: "Failing", icon: "cloud", title: "Cold tier", value: mono(t.location),
      detail: sentence(tierCheck(v).message), action: { label: "See the checks", onClick: () => jump("st-checks") } });
    else if (st && !t.known) tier = K.statusCard({ state: "error", stateText: "Not loaded", icon: "cloud", title: "Cold tier", value: mono(t.location),
      detail: "ClickHouse does not know the tier's disk, so nothing moves there. The checks below say why.", action: { label: "See the checks", onClick: () => jump("st-checks") } });
    else if (!s.hot_days) tier = K.statusCard({ state: "warn", stateText: "Idle", icon: "cloud", title: "Cold tier", value: mono(t.location),
      detail: "No hot window is set, so no events move there.", action: can("settings.write") ? { label: "Set a hot window", href: "#settings/retention" } : null });
    else tier = K.statusCard({ state: "ok", stateText: "In use", icon: "cloud", title: "Cold tier", value: mono(t.location),
      detail: `Events older than ${plural(s.hot_days, "day")} move here. It holds ${fmtBytes(t.bytes)}.` });

    let grow;
    const fc = (r.checks || []).find((k) => k.name === "forecast");
    if (!st || !st.daily_bytes) grow = K.statusCard({ state: "off", stateText: "Not yet", icon: "gauge", title: "Room to grow", value: "Not known yet",
      detail: st ? "Not a full day of events yet to measure the rate from." : "The disks could not be read." });
    else {
      const state = fc ? CHECK_STATE[fc.status] || "ok" : st.days_left < 7 ? "error" : st.days_left < 30 ? "warn" : "ok";
      const fit = s.hot_need && s.hot_local ? ` The hot window takes ${pctOf(s.hot_need, s.hot_local)}% of the host's disks.` : "";
      grow = K.statusCard({ state, stateText: state === "ok" ? "Room" : state === "warn" ? "Plan ahead" : "Act now", icon: "gauge", title: "Room to grow",
        value: s.cold && s.hot_days ? `${fmtBytes(st.daily_bytes)} a day` : `${fmtNum(Math.floor(st.days_left))} days left`,
        detail: (s.cold && s.hot_days ? "Older events move to the cold tier." : `Growing ${fmtBytes(st.daily_bytes)} a day, at that rate.`) + fit,
        action: state === "ok" ? null : { label: "What to do", onClick: () => jump("st-checks") } });
    }

    let backups;
    const b = v.b;
    if (!b) backups = K.statusCard({ state: "off", stateText: "Unknown", icon: "archive", title: "Backups", value: "Not read", detail: v.bErr || "" });
    else {
      const bst = b.status || {}, n = (b.backups || []).length;
      const lastOK = bst.last_ok && !String(bst.last_ok).startsWith("0001-") ? bst.last_ok : null;
      const lastFail = bst.last_failure && !String(bst.last_failure).startsWith("0001-") ? bst.last_failure : null;
      const failed = lastFail && (!lastOK || new Date(lastFail) > new Date(lastOK));
      const open = can("operations.run") ? { label: "Open Backups", href: "#settings/backups" } : null;
      if (!b.indexed && !b.status) backups = K.statusCard({ state: "off", stateText: "Not known", icon: "archive", title: "Backups", value: "Not known yet",
        detail: "The next backup, or a change to its target, writes the list this page reads.", action: open });
      else if (failed) backups = K.statusCard({ state: "error", stateText: "Failed", icon: "archive", title: "Backups", value: `Failed ${ago(lastFail)}`, detail: bst.last_failure_error || "", action: open });
      else if (!b.target) backups = K.statusCard({ state: "warn", stateText: "Host only", icon: "archive", title: "Backups", value: lastOK ? cap(ago(lastOK)) : plural(n, "backup"),
        detail: "No target is set: a lost disk takes the backups with it.", action: open });
      else backups = K.statusCard({ state: lastOK || n ? "ok" : "off", stateText: lastOK || n ? "Working" : "None yet", icon: "archive", title: "Backups",
        value: lastOK ? cap(ago(lastOK)) : n ? plural(n, "backup") : "None yet",
        detail: b.target === "none" ? "Kept on this host, as chosen." : el("span", null, "Copied to ", mono(b.location || b.target), b.encrypted ? ", sealed." : "."), action: lastOK || n ? null : open });
    }
    return K.statusRow([data, disks, tier, grow, backups]);
  }

  // ---- disks ------------------------------------------------------------------------------
  function diskRow(d, added) {
    const a = added.find((x) => x.name === d.name);
    const chips = [d.name === "default" ? K.chip("info", "Data disk") : a ? K.chip("ok", `Added ${ago(a.added)}`) : null, d.retired ? K.chip("off", "Retired") : null];
    return el("li", { class: "st-disk" + (d.retired ? " is-retired" : "") },
      el("div", { class: "st-disk-head" }, el("span", { class: "st-disk-icon" }, K.icon("disk")),
        el("div", { class: "st-disk-name" }, el("strong", { text: d.name }), mono(d.path)), el("span", { class: "kit-spacer" }), ...chips.filter(Boolean),
        d.retired ? K.tip(TIP.retired, "About retired disks") : null),
      d.total ? K.meter({ used: d.total - d.free, total: d.total, format: fmtBytes, text: `${fmtBytes(d.free)} free of ${fmtBytes(d.total)}` }) : null,
      el("p", { class: "kit-hint", text: `${plural(d.parts, "part")}, ${fmtBytes(d.bytes)} of events.` }));
  }

  function disksSection(v) {
    const s = v.s, st = s && s.status;
    const added = s ? s.added || [] : [];
    const local = st ? (st.disks || []).filter((d) => d.volume === "default") : [];
    const live = added.filter((d) => !d.retired);
    const status = !st ? { state: "off", text: "Not read" } : live.length && !s.on_policy ? { state: "warn", text: "Not in use" }
      : { state: live.length ? "ok" : "off", text: live.length ? `${local.filter((d) => !d.retired).length} disks` : "Data disk only" };
    const body = [];
    if (!st) body.push(K.callout({ state: "error", title: "The disks cannot be read.", text: (s && s.error) || v.sErr || "ClickHouse did not answer." }));
    else {
      if (live.length && !s.on_policy) body.push(K.callout({ state: "warn", title: "Not on the logline policy.", text: "The events table still uses the default policy, so the added disks take no parts. The last step of add-disk failed; run it alone:" }), copy("sudo logline storage use-policy"));
      if (st.moves_running) body.push(K.callout({ state: "info", title: `${plural(st.moves_running, "move")} running.`, text: "ClickHouse is moving parts between the disks." }));
      body.push(el("ul", { class: "st-disks" }, ...local.map((d) => diskRow(d, added))));
    }
    body.push(el("div", { class: "kit-sub" }, K.icon("plus"), "Add or retire a disk"),
      el("p", { class: "kit-hint st-para", text: "Mount the new disk first (an entry in /etc/fstab, so it comes back after a reboot), then run these on the host as root. Searches and ingest carry on throughout." }),
      el("div", { class: "st-steps" },
        step("Add a disk", "New events go to the disk with the most room; old parts move over to even the disks out.", "sudo logline storage add-disk /mnt/data2", TIP.disks),
        step("Even the disks out", "After a disk filled unevenly, or after --no-rebalance.", "sudo logline storage rebalance", TIP.rebalance),
        live.length ? step("Retire a disk", "Moves its parts to the other disks, then takes nothing new.", `sudo logline storage remove-disk ${live[0].name}`, TIP.retired) : null));
    return K.section({ id: "st-disks", title: "Disks", icon: "server", status,
      intro: el("span", null, "The disks ClickHouse keeps the events on. Every one of them counts toward the room the host has. ", K.tip(TIP.policy, "About the storage policy")),
      children: body });
  }

  // ---- cold tier -------------------------------------------------------------------------
  function tierSection(v) {
    const s = v.s, st = s && s.status;
    const t = s && s.cold ? (s.tiers || []).find((x) => x.name === s.cold) : null;
    const retired = s ? (s.tiers || []).filter((x) => x.retired) : [];
    const tc = tierCheck(v);
    const status = !s ? { state: "off", text: "Not read" } : !t ? { state: "off", text: "Not set" } : tc && tc.status === "fail" ? { state: "error", text: "Failing" } : st && !t.known ? { state: "error", text: "Not loaded" }
      : !s.hot_days ? { state: "warn", text: "Idle" } : { state: "ok", text: "In use" };
    const body = [];
    if (t) {
      body.push(K.kvGrid([
        ["Where", mono(t.location)],
        ["Kind", t.kind === "s3" ? "A bucket (S3-compatible)" : "A mounted directory"],
        ["Holds", `${plural(t.parts, "part")}, ${fmtBytes(t.bytes)}`],
        ["Hot window", s.hot_days ? `${plural(s.hot_days, "day")} on this host first` : "Not set: nothing moves"],
      ]));
      if (t.total) body.push(K.meter({ label: "Space at the tier", used: t.total - t.free, total: t.total, format: fmtBytes }));
      else if (t.unbounded) body.push(el("p", { class: "kit-hint st-para", text: "A bucket has no size limit to show." }));
      if (s.hot_need && s.hot_local) body.push(K.meter({ label: "The hot window's share of this host's disks", used: s.hot_need, total: s.hot_local, format: fmtBytes,
        text: `${plural(s.hot_days, "day")} at ${fmtBytes(st.daily_bytes)} a day take about ${fmtBytes(s.hot_need)} of the ${fmtBytes(s.hot_local)} the disks have for events.` }));
      body.push(el("div", { class: "kit-actions" },
        can("settings.write") ? K.button("Change the hot window", { icon: "clock", href: "#settings/retention" }) : null,
        t.kind === "s3" && can("settings.write") ? K.button("Outbound and proxy", { icon: "external", href: "#settings/egress", title: "How ClickHouse reaches the bucket: a proxy, the trusted CA" }) : null));
    } else if (s) {
      body.push(K.emptyState({ art: "target", title: "No cold tier", text: "Every event stays on this host's disks until retention removes it. A tier keeps older events searchable on cheaper space." }));
    }
    if (retired.length) body.push(el("p", { class: "kit-hint st-para" }, "Retired: ", ...retired.flatMap((x, i) => [i ? ", " : "", mono(x.location), x.parts ? ` (still ${plural(x.parts, "part")})` : ""])));
    body.push(el("div", { class: "kit-sub" }, K.icon(t ? "refresh" : "plus"), t ? "Change it" : "Set one up"),
      el("div", { class: "st-steps" },
        step("A mounted directory", "A second, cheaper disk or a network share, mounted first.", "sudo logline storage add-tier path /mnt/cold"),
        step("A bucket", "Amazon S3, MinIO, Wasabi and the like. Leave out --endpoint for Amazon S3. A local cache in front of it keeps recent reads fast.",
          "sudo logline storage add-tier s3 --bucket my-bucket --region us-east-1 --access-key KEY_ID --secret-key-file /root/tier-secret", TIP.secretFile),
        t ? step("Retire the tier", "Brings its events back to this host's disks first, then takes nothing new.", `sudo logline storage remove-tier ${t.name}`) : null),
      el("p", { class: "kit-hint st-para", text: "Then set the hot window on the Retention page: the days events stay on this host before they move." }));
    return K.section({ id: "st-tier", title: "Cold tier", icon: "cloud", status,
      intro: el("span", null, "Older events, moved off this host's disks and still searchable. ", K.tip(TIP.cold, "About the cold tier")),
      children: body });
  }

  // ---- what uses the space ------------------------------------------------------------------
  const USE_ORDER = ["ClickHouse's data", "Vector's buffer", "the engine's data", "the nightly backups", "ClickHouse's backups", "the logs"];
  function useSection(v) {
    const g = v.g, res = g && g.status ? (g.status.resources || []).filter((x) => x.kind === "disk") : [];
    const body = [];
    let worst = "ok";
    if (res.length) {
      for (const x of res) {
        const th = x.thresholds || {};
        const uses = (x.uses || []).map((u) => u.what).filter((w, i, a) => a.indexOf(w) === i)
          .sort((a, b) => ((USE_ORDER.indexOf(a) + 1) || 99) - ((USE_ORDER.indexOf(b) + 1) || 99));
        const m = K.meter({ label: x.name, used: x.used, total: x.total, format: fmtBytes, warn: (th.warn || 80) / 100, crit: (th.critical || 90) / 100,
          text: `${fmtBytes(x.free)} free of ${fmtBytes(x.total)}${x.full_in_min != null ? `, full in about ${fullIn(x.full_in_min)} at the current rate` : ""}` });
        if (m.classList.contains("is-error")) worst = "error"; else if (m.classList.contains("is-warn") && worst === "ok") worst = "warn";
        body.push(el("div", { class: "st-fs" }, m,
          uses.length ? el("div", { class: "st-uses" }, ...uses.map((u) => el("span", { class: "st-use", text: u }))) : null,
          x.events_bytes ? el("p", { class: "kit-hint", text: `Events here: ${fmtBytes(x.events_bytes)}; the largest day ${fmtBytes(x.largest_day)}.` }) : null,
          x.error ? el("p", { class: "kit-err" }, K.icon("error", "sm"), el("span", { text: x.error })) : null));
      }
    } else {
      const sys = dataDisk(v);
      body.push(sys.disk_total ? K.meter({ label: sys.data_dir || "Data directory", used: sys.disk_total - sys.disk_free, total: sys.disk_total, format: fmtBytes }) : el("p", { class: "kit-muted", text: "Not known." }),
        el("p", { class: "kit-hint st-para", text: "Resource protection is not running in this engine, so only the data directory's disk is shown." }));
    }
    body.push(el("div", { class: "kit-actions" }, can("settings.write") ? K.button("What happens when a disk fills", { icon: "shield", href: "#settings/guard" }) : null));
    return K.section({ id: "st-use", title: "What uses the space", icon: "gauge", status: res.length ? { state: worst, text: worst === "ok" ? "Room" : worst === "warn" ? "Filling" : "Nearly full" } : null,
      intro: el("span", null, "Each filesystem Logline writes to, and what lives on it. ", K.tip(TIP.dataDisk, "About the data disk")), children: body });
  }
  const fullIn = (min) => min < 120 ? `${Math.round(min)} min` : min < 2880 ? `${Math.round(min / 60)} h` : `${Math.round(min / 1440)} days`;

  // ---- the events table -----------------------------------------------------------------------
  function eventsSection(v) {
    const c = v.r.clickhouse || {}, st = v.s && v.s.status;
    const body = c.parts ? K.kvGrid([
      ["Events", fmtNum(c.rows)],
      ["On disk", fmtBytes(c.bytes)],
      ["Compressed", c.uncompressed > c.bytes ? `${(c.uncompressed / c.bytes).toFixed(1)} times, from ${fmtBytes(c.uncompressed)}` : "Not known"],
      ["Days held", c.oldest_day ? `${day(c.oldest_day)} to ${day(c.newest_day)}` : "None"],
      ["Parts", fmtNum(c.parts)],
      st && st.daily_bytes ? ["A day takes", fmtBytes(st.daily_bytes)] : null,
    ]) : c.error ? K.callout({ state: "error", title: "The events table cannot be read.", text: c.error })
      : K.emptyState({ art: "empty", title: "No events yet", text: "Once an input sends events they are counted here." });
    return K.section({ id: "st-events", title: "The events table", icon: "database",
      status: c.parts ? { state: "info", text: fmtBytes(c.bytes) } : c.error ? { state: "error", text: "Not read" } : { state: "off", text: "Empty" },
      intro: "What the events take, how well they compress and which days are kept. Retention decides how long they stay.",
      children: [body, can("settings.write") ? el("div", { class: "kit-actions" }, K.button("Retention", { icon: "calendar", href: "#settings/retention" })) : null] });
  }

  // ---- checks -----------------------------------------------------------------------------------
  function checksSection(v) {
    const r = v.r, related = (r.checks || []).filter((k) => RELATED.test(k.name));
    const rank = { fail: 3, warn: 2, ok: 1, skip: 0 };
    const worst = related.reduce((w, k) => (rank[k.status] || 0) > (rank[w] || 0) ? k.status : w, "skip");
    const n = related.filter((k) => k.status === "fail" || k.status === "warn").length;
    const body = related.length ? el("ul", { class: "st-checks" }, ...related.slice().sort((a, b) => (rank[b.status] || 0) - (rank[a.status] || 0)).map((k) =>
      el("li", { class: "st-check" },
        K.chip(CHECK_STATE[k.status] || "off", CHECK_WORD[k.status] || k.status),
        el("div", { class: "st-check-body" }, el("strong", { text: cap(k.name) }), el("span", { class: "st-check-msg", text: k.message }),
          k.fix && k.status !== "ok" ? el("span", { class: "st-check-fix" }, K.icon("next", "sm"), el("span", { text: k.fix })) : null))))
      : K.emptyState({ art: "done", title: "No checks here", text: r.installed ? "No storage or backup checks reported." : "This host was not set up by logline install, so there are no installation checks." });
    return K.section({ id: "st-checks", title: "Checks", icon: "shield",
      status: !related.length ? { state: "off", text: "None" } : n ? { state: CHECK_STATE[worst], text: `${n} to look at` } : { state: "ok", text: "All passing" },
      intro: "What logline doctor says about the disks, the forecast, the cold tier and the backups, worst first.", children: [body] });
  }

  // ---- backups ------------------------------------------------------------------------------------
  function backupsSection(v) {
    const b = v.b;
    const open = can("operations.run") ? K.button("Open Backups", { kind: "primary", icon: "archive", href: "#settings/backups" }) : null;
    if (!b) return K.section({ id: "st-backups", title: "Backups", icon: "archive", status: { state: "off", text: "Not read" },
      children: [K.callout({ state: "error", title: "The backups cannot be read.", text: v.bErr || "" })] });
    const backups = b.backups || [], st = b.status;
    const target = !b.indexed ? "Not known yet: the next backup writes the list this page reads."
      : b.target === "none" ? "This host, as chosen: nothing is copied off it."
      : !b.target ? "None: the backups stay on this host alone."
      : el("span", null, mono(b.location || b.target), b.encrypted ? ", sealed with the passphrase" : ", not encrypted");
    const last = !st ? "None yet"
      : `${st.name || "A backup"}, ${ago(st.time)}: ${st.ok ? (st.clickhouse ? (st.base ? "an increment" : "a complete copy") : "files only") : `failed: ${st.error}`}${st.copied ? ", copied" : st.copy_error ? `; the copy failed: ${st.copy_error}` : ""}`;
    const contents = (e) => !e.clickhouse ? "Files only" : e.base ? `Changes since ${e.base.replace(/^logline-/, "")}` : "Complete";
    const withTarget = b.target && b.target !== "none";
    const list = backups.length ? el("div", { class: "sv-tablewrap st-tablewrap" }, el("table", { class: "sv-table st-table" },
      el("thead", null, el("tr", null, ...["Backup", "Taken", "Size", "Contents"].concat(withTarget ? ["At the target"] : []).map((h) => el("th", { class: h === "Size" ? "num" : null, text: h })))),
      el("tbody", null, ...backups.map((e) => el("tr", null,
        el("td", null, el("code", { text: e.name })),
        el("td", { title: ago(e.time), text: fmtDate(e.time) }),
        el("td", { class: "num", text: fmtBytes(e.size) }),
        el("td", { title: e.chain && e.chain.length ? `rests on ${e.chain.join(", ")}` : "", text: contents(e) }),
        withTarget ? el("td", null, e.copied ? (e.encrypted ? K.chip("ok", "Sealed") : K.chip("warn", "Plain")) : K.chip("off", "Not copied")) : null)))))
      : K.emptyState({ art: "backup", title: "No backups on this host", text: b.indexed ? "The nightly backup makes the first one." : "Not known yet: the next backup writes the list this page reads.", action: open });
    const total = backups.reduce((n, e) => n + (e.size || 0), 0);
    return K.section({ id: "st-backups", title: "Backups", icon: "archive",
      status: backups.length ? { state: "info", text: `${backups.length} here, ${fmtBytes(total)}` } : { state: "off", text: "None here" },
      intro: el("span", null, "A copy of the settings, the engine's data and the events every night. Taking one, the target, the passphrase and restores are on the Backups page. ",
        K.tip("The nightly backup takes the events table as a complete copy weekly and an increment on the other nights, copies each to the target when one is set (this host then keeps only the current chain), and doctor reads the latest archive back on every run.", "About the nightly backup")),
      actions: open ? [open] : null,
      children: [K.kvGrid([["Target", target], ["Last backup", last], ["On this host", backups.length ? `${plural(backups.length, "backup")}, ${fmtBytes(total)}${b.time ? `, as of ${fmtDate(b.time)}` : ""}` : "None"]]),
        el("div", { class: "kit-sub" }, K.icon("disk"), "On this host"), list,
        !can("operations.run") ? el("p", { class: "kit-hint st-para" }, "From a shell: ", el("code", { text: "sudo logline backup" }), ", ", el("code", { text: "restore" }), " and ", el("code", { text: "backup target" }), ".") : null] });
  }

  window.LoglineStorage = { page };
})();
