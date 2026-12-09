/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings, Service: the three services of this host (the engine,
   ClickHouse, Vector) with their state, version and uptime, a restart
   and their logs, and where each keeps its configuration and data. The
   page reads GET /api/health/report and GET /api/settings; a restart is
   POST /api/services/{name}/restart, through the root helper. Built
   from the settings kit (kit.js). Loaded after app.js and kit.js. */
(function () {
  "use strict";
  const L = window.Logline, A = window.LoglineApp;
  const { el, fmtDate, fmtBytes, ago, docLink } = L;
  const K = L;
  // Called through window.Logline each time, so a test can stand in for it.
  const api = (...a) => L.api(...a);
  const mono = (t) => el("span", { class: "kit-mono", text: t });

  // What each service is, and what a restart does to it (docs/INSTALL.md,
  // "What an upgrade interrupts"), in a sentence or two.
  const SERVICE = {
    engine: { title: "Engine", icon: "server", role: "Serves this page and the API, runs searches, alerts and the schedule.",
      restart: "The page loses the engine for a few seconds and reconnects. A scheduled search due meanwhile runs once when it is back." },
    clickhouse: { title: "ClickHouse", icon: "database", role: "The database that stores the events and answers the searches.",
      restart: "Searches and dashboards fail while it restarts. Events sent meanwhile wait in Vector's disk buffer and are written when it answers." },
    vector: { title: "Vector", icon: "upload", role: "Takes the events in from every input and writes them to ClickHouse.",
      restart: "Inputs refuse connections for a moment; senders that retry lose nothing. UDP syslog sent in those one or two seconds is lost." },
  };
  const TIP = {
    unit: "The systemd unit that runs it. On the host, systemctl status and journalctl -u take this name.",
    restarts: "How many times systemd has restarted it after it stopped on its own since it was started. A number that grows means it keeps failing: read its logs.",
    store: "Where the engine keeps its own documents (users, dashboards, inputs...): files under the data directory, or tables in ClickHouse.",
    vectorConfig: "The engine writes Vector's configuration from the inputs and sourcetypes you set up here; editing those files by hand is overwritten.",
    vectorData: "Vector's disk buffer and the place each file input has read up to.",
    api: "Vector's own status address, on this host only: the engine and logline doctor read it. Nothing outside the host can.",
    metrics: "Where Vector publishes its counters, on this host only; the Health page's input rates come from here.",
    buffer: "How much Vector may hold on disk while ClickHouse cannot take events, so nothing sent is lost during a short outage.",
    sink: "The ClickHouse address Vector writes the events to.",
  };

  async function page(box) {
    const [res, st] = await Promise.all([api("/api/health/report"), A.loadSettings()]);
    if (!res.ok) return L.failed(box, res.body.error);
    const r = res.body;
    const v = { box, r, st: st || {}, msg: el("div", { class: "kit-callouts" }), reload: () => page(box) };
    v.msg.hidden = true;
    box.replaceChildren(el("div", { class: "kit-page sv-page" },
      K.pageHeader({
        title: "Service", icon: "server", docs: "INSTALL.md",
        lead: "The three programs that run Logline on this host: the engine, ClickHouse and Vector. See whether each one is running, restart one, or read what it logged.",
        actions: [K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => v.reload() })],
      }),
      attention(v), v.msg,
      cards(v),
      whereSection(v),
      el("p", { class: "kit-hint svc-more" }, "More: ", docLink("HEALTH.md", "Health"), ", ", docLink("SELF-LOGGING.md", "the engine's own logs"), ".")));
  }

  function attention(v) {
    const r = v.r, items = [];
    if (!r.installed) items.push({ state: "warn", title: "This host was not set up by logline install.", text: "Service status and control are not available here." });
    if (r.helper_error) items.push({ state: "warn", title: "Restart is not available from this page.", text: r.helper_error });
    return items.length ? el("div", { class: "kit-callouts" }, ...items.map((x) => K.callout(x))) : null;
  }

  function say(v, ok, text) {
    v.msg.replaceChildren(K.callout({ state: ok ? "ok" : "error", text }));
    v.msg.hidden = false;
  }

  // ---- one card per service, then the checks ------------------------------------------------
  function cards(v) {
    const r = v.r, versions = r.versions || {};
    const list = (r.services || []).map((svc) => serviceCard(v, svc, versions[svc.name] || ""));
    const checks = r.checks || [];
    const bad = checks.filter((k) => k.status !== "ok").length;
    const failing = checks.filter((k) => k.status === "fail").length;
    list.push(K.statusCard({ state: !checks.length ? "off" : failing ? "error" : bad ? "warn" : "ok", stateText: !checks.length ? "None" : bad ? `${bad} to look at` : "All OK",
      icon: "shield", title: "Health checks", value: checks.length ? `${checks.length - bad} of ${checks.length} OK` : "Not run",
      detail: "The checks logline doctor runs on the host: disks, memory, the services, backups and more.",
      action: { label: bad ? "See what to fix" : "Open Health", href: "#health" } }));
    if (!(r.services || []).length) list.unshift(K.statusCard({ state: "off", stateText: "Unknown", icon: "server", title: "Services",
      value: "Not known", detail: "systemd did not report the services on this host." }));
    return K.statusRow(list);
  }

  function serviceCard(v, svc, version) {
    const info = SERVICE[svc.name] || { title: svc.name, icon: "server", role: "", restart: "" };
    const running = svc.state === "active", starting = svc.state === "activating";
    const state = running ? "ok" : starting ? "warn" : "error";
    const stateText = running ? "Running" : starting ? "Starting" : svc.state === "failed" ? "Failed" : "Stopped";
    const up = svc.since && !String(svc.since).startsWith("0001");
    const facts = [];
    if (up) facts.push(`Up since ${fmtDate(svc.since)} (${ago(svc.since)})`);
    if (svc.memory) facts.push(`${fmtBytes(svc.memory)} of memory`);
    if (svc.pid) facts.push(`process ${svc.pid}`);
    const restarts = svc.restarts ? el("span", { class: "svc-restarts" }, K.chip("warn", `Restarted ${svc.restarts}x`), K.tip(TIP.restarts, "About restarts")) : null;
    const unit = el("p", { class: "svc-unit" }, el("span", { class: "kit-muted", text: "Unit" }), mono(svc.unit || ""),
      el("span", { class: "kit-muted", text: `(${svc.state}${svc.sub ? ", " + svc.sub : ""})` }), K.tip(TIP.unit, "About the unit"));
    let actions = null;
    if (!v.r.helper_error) {
      const logs = K.button("Logs", { size: "sm", icon: "file", title: `The last 200 lines ${info.title} wrote to the journal, on the Health page`,
        onClick: () => { location.hash = "#health"; setTimeout(() => A.showServiceLogs(svc.name), 300); } });
      const restart = K.button("Restart", { size: "sm", kind: "ghost danger", icon: "refresh", onClick: async () => {
        if (!confirm(`Restart ${svc.name}?${svc.name === "engine" ? " The UI will reconnect." : ""}`)) return;
        restart.disabled = true;
        const rr = await api(`/api/services/${svc.name}/restart`, { method: "POST", body: {} });
        say(v, rr.ok, rr.ok ? rr.body.message : rr.body.error);
        setTimeout(v.reload, 3000);
      } });
      actions = el("div", { class: "svc-actions" }, logs, restart, info.restart ? K.tip(info.restart, `What restarting ${info.title} does`) : null);
    }
    return K.statusCard({ state, stateText, icon: info.icon, title: info.title,
      value: version ? mono(version) : (running ? "Version not known" : "Not running"),
      detail: info.role,
      extra: [el("p", { class: "kit-hint svc-facts", text: up ? facts.join(", ") + "." : "Not running." }), unit, restarts, actions] });
  }

  // ---- where things are ---------------------------------------------------------------------
  function whereSection(v) {
    const r = v.r, st = v.st, e = st.engine || {}, vec = st.vector;
    // A tip goes beside the value: kvGrid's labels are text.
    const row = (k, val, tip) => [k, tip ? el("span", { class: "svc-k" }, val, K.tip(tip, "About " + k.toLowerCase())) : val];
    const engine = K.kvGrid([
      row("Version", mono(e.version || (r.versions || {}).engine || "unknown")),
      row("Up for", e.uptime_s != null ? A.fmtSecs(e.uptime_s) : "unknown"),
      row("Data", mono(e.data_dir || "(no store)")),
      e.store ? row("State kept in", e.store, TIP.store) : null,
    ]);
    const vector = vec ? K.kvGrid([
      row("Configuration", mono(vec.config_dir || "/etc/vector"), TIP.vectorConfig),
      row("Written to", mono(vec.out_dir || "")),
      row("Data", mono(vec.data_dir || "default"), TIP.vectorData),
      row("API", vec.api ? mono(vec.api) : "off", TIP.api),
      row("Metrics", mono(vec.metrics || ""), TIP.metrics),
      row("Buffer", vec.buffer_bytes ? fmtBytes(vec.buffer_bytes) : "default", TIP.buffer),
      row("Writes to", mono(vec.clickhouse || ""), TIP.sink),
    ]) : el("p", { class: "kit-muted", text: "Vector is not managed by this engine: the inputs are read-only here." });
    return K.section({ id: "svc-where", title: "Where things are", icon: "folder",
      intro: "The versions, folders and addresses each part uses on this host, for when you work on it from a shell.",
      children: [el("div", { class: "kit-sub" }, K.icon("server"), "Engine"), engine,
        el("div", { class: "kit-sub" }, K.icon("upload"), "Vector"), vector] });
  }

  window.LoglineService = { page };
})();
