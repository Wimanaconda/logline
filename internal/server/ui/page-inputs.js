/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The Inputs page (docs/INGESTION.md, "The Inputs page"), on the settings
   kit (kit.js, page-inputs.css): what is coming in, one card per input
   with its state, the last hour and a bar of the last day; and "Add
   data", a guided flow of five steps (what to collect, its settings,
   what the data is and where it goes, a review in plain words, then the
   first events arriving). Editing an input is the same flow opened on its
   settings. A HEC input's tokens and Review and apply (Vector's
   configuration as a diff) are here too; the Apps view is apps.js's.

   Routes (the hash): #inputs the overview, #inputs/<type> one kind,
   #inputs/add the flow, #inputs/<type>/new the flow at that kind's
   settings, #inputs/<type>/<id> an input's settings, #inputs/<type>/<id>/watch
   its live view, #inputs/hec/<id>/tokens its tokens, #inputs/apps the
   apps. app.js routes #inputs* here; this file reads the rest of the
   hash itself. The page's markup is #page-inputs in index.html. */
(function () {
  "use strict";
  const L = window.Logline;
  const K = L; // the kit's helpers (kit.js) are on window.Logline
  const { $, el, api, can, ago, fmtNum, fmtDate, fmtBytes } = L;
  const enc = encodeURIComponent;
  const plural = (n, one, many) => `${fmtNum(n)} ${n === 1 ? one : many || one + "s"}`;
  const idRe = /^[a-z0-9][a-z0-9_-]{0,62}$/;
  const indexRe = /^[a-z0-9_][a-z0-9_-]{0,62}$/;
  const unitRe = /^[A-Za-z0-9:_.@\\-]{1,255}$/;
  const reduced = () => window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---- the kinds of input --------------------------------------------------------------
  // Each kind's words, icon, defaults, the line to send a test with and
  // the settings its form has: the few that matter first, the rest under
  // "More options". send(host, input, token) is the test line.
  const TLS_CA = "/etc/logline/tls/ca.crt";
  const TYPES = {
    syslog: { label: "Syslog", noun: "syslog input", icon: "network", defaults: { port: 514, protocol: "udp" },
      line: "Firewalls, routers, switches and Linux servers that send syslog.",
      blurb: "Syslog over UDP or TCP from rsyslog, syslog-ng, network gear and appliances. The header gives the event its time and host; the whole line stays in _raw and the syslog sourcetype parses it, structured data included.",
      words: "network device firewall router switch cisco palo alto fortinet fortigate pfsense unifi esxi appliance rsyslog syslog-ng linux server",
      main: ["protocol", "port"], more: ["tls", "bind", "host_from", "host", "source"],
      send: (h, i) => i.tls ? `# rsyslog over TLS (RFC 5425), in /etc/rsyslog.d/50-logline.conf\nglobal(DefaultNetstreamDriver="gtls" DefaultNetstreamDriverCAFile="${TLS_CA}")\naction(type="omfwd" target="${h}" port="${i.port}" protocol="tcp" StreamDriver="gtls" StreamDriverMode="1" StreamDriverAuthMode="anon")\n\n# or one line to try it\necho '<14>1 2026-01-01T00:00:00Z myhost app - - - hello' | openssl s_client -connect ${h}:${i.port} -CAfile ${TLS_CA} -quiet -no_ign_eof`
        : `# one line to try it, from any Linux or macOS machine\nlogger -n ${h} -P ${i.port}${i.protocol === "tcp" ? " -T" : " -d"} "hello from $(hostname)"\n\n# rsyslog, in /etc/rsyslog.d/50-logline.conf (one @ is UDP, @@ is TCP)\n*.* ${i.protocol === "tcp" ? "@@" : "@"}${h}:${i.port}`,
      device: (h, i) => `On a router, firewall or switch: set its syslog server to ${h}, port ${i.port}, ${(i.protocol || "udp").toUpperCase()}.` },
    file: { label: "Files", noun: "file input", icon: "file", defaults: {},
      line: "Log files on this machine, read as they grow.",
      blurb: "Files on this host, named by a glob; Vector reads them from the start and follows them as they grow, remembering its place across restarts. A multiline pattern says which line starts a new event, so stack traces stay together.",
      words: "file log tail nginx apache app application folder directory var log local disk container docker kubernetes",
      main: ["path"], more: ["multiline", "host", "source"],
      send: (h, i) => {
        const dir = fileDir(i.path);
        return dir ? `# On this host: add a line to a file the input reads\necho "$(date) hello from logline" | sudo tee -a ${dir}/logline-test.log\n\n# Vector's user must be able to read the files:\nsudo chmod o+r ${i.path}` : `# Put files under the glob, e.g. /var/log/myapp/*.log\n# Vector's user must be able to read them:\nsudo chmod o+r /var/log/myapp/*.log`;
      } },
    hec: { label: "HTTP Event Collector", noun: "HTTP Event Collector input", icon: "send", defaults: { port: 8088 },
      line: "Apps and scripts send JSON events over HTTP with a token.",
      blurb: "The HTTP Event Collector protocol: clients POST JSON events with a token. One team or application gets one token, with its own default index and sourcetype, the indexes it may write to and an expiry; an event may still name its own index, sourcetype, source and host. The input's first token is made with it; more come from Tokens on its card.",
      words: "http event collector hec token json api app script fluentd fluent bit vector logstash otel opentelemetry webhook",
      main: ["port", "tls"], more: ["bind", "host", "source"],
      send: (h, i, token) => `curl ${i.tls ? `--cacert ${TLS_CA} https` : "http"}://${h}:${i.port}/services/collector/event \\\n  -H 'Authorization: Splunk ${token || "<token>"}' \\\n  -d '{"event":"hello from logline","sourcetype":"${i.sourcetype || "myapp"}","index":"${i.index || "main"}"}'` },
    connector: { label: "Connectors", noun: "connector input", icon: "cloud", defaults: {},
      line: "Okta, GitHub, AWS CloudTrail, Google Cloud and more, read from their APIs.",
      blurb: "Inputs that poll a cloud or SaaS API (Okta, GitHub, AWS, Google Cloud and the like) with a connector from an installed app. The engine runs them on the cluster's leader and keeps a checkpoint, so nothing is read twice; credentials are sealed and never shown again.",
      words: "cloud saas api app connector okta github aws cloudtrail gcp google azure microsoft 365 duo cloudflare poll",
      main: ["connector"], more: [],
      send: () => "# Nothing to send: the engine polls the service's API.\n# The first poll runs within 15 seconds, on the cluster's leader." },
    journald: { label: "Journal", noun: "journal input", icon: "list", defaults: {},
      line: "systemd's journal on this machine: every service, or the ones you pick.",
      blurb: "The systemd journal of this host: every unit, or the ones you pick. The unit, process, pid and priority become fields, and the unit is the source.",
      words: "journal journald systemd service unit linux local this host",
      main: ["units"], more: ["host", "source"],
      send: (h, i) => `# On this host: write a line to the journal\nlogger -t logline-test "hello from logline"\n\n# See what a unit writes:\njournalctl -u ${(i.units && i.units[0]) || "nginx.service"} -n 20` },
    tcp: { label: "TCP", noun: "TCP input", icon: "plug", defaults: { port: 5515 },
      line: "Text or JSON, one event per line, over a TCP connection.",
      blurb: "Newline-delimited lines over a TCP connection: plain text, or JSON objects one per line. The sender's address names the host unless the line names itself.",
      words: "tcp raw socket netcat nc lines text json stream",
      main: ["port", "decoding"], more: ["tls", "bind", "host_from", "host", "source"],
      send: (h, i) => i.tls ? `# one event, over TLS\necho '{"message":"hello","host":"web-1"}' | openssl s_client -connect ${h}:${i.port} -CAfile ${TLS_CA} -quiet -no_ign_eof\n\n# a file, one event per line\nopenssl s_client -connect ${h}:${i.port} -CAfile ${TLS_CA} -quiet -no_ign_eof < /var/log/myapp/app.log`
        : `# one event\necho '{"message":"hello","host":"web-1"}' | nc -q1 ${h} ${i.port}\n\n# a file, one event per line\nnc -q1 ${h} ${i.port} < /var/log/myapp/app.log` },
    udp: { label: "UDP", noun: "UDP input", icon: "pulse", defaults: { port: 5516 },
      line: "One event per packet: quick, and nothing waits for an answer.",
      blurb: "One event per datagram, or one per line with JSON lines. Nothing is acknowledged, so a sender never blocks and a lost datagram is lost.",
      words: "udp datagram packet raw socket netcat nc metrics",
      main: ["port", "decoding"], more: ["bind", "host_from", "host", "source"],
      send: (h, i) => `echo 'hello from logline' | nc -u -w1 ${h} ${i.port}` },
    http: { label: "HTTP", noun: "HTTP input", icon: "globe", defaults: { port: 8089 },
      line: "POST text or JSON bodies to a URL of your choosing.",
      blurb: "A plain HTTP endpoint: POST a body of text, JSON or newline-delimited JSON to the path. For anything that speaks HEC, use the HTTP Event Collector input instead.",
      words: "http https post url endpoint webhook rest json body",
      main: ["port", "http_path", "decoding"], more: ["tls", "bind", "host", "source"],
      send: (h, i) => `curl ${i.tls ? `--cacert ${TLS_CA} https` : "http"}://${h}:${i.port}${i.http_path || "/"} -H 'Content-Type: application/json' \\\n  -d '{"message":"hello from logline","level":"info"}'` },
  };
  const ORDER = ["syslog", "file", "hec", "connector", "journald", "tcp", "udp", "http"];
  const typeOf = (t) => (TYPES[t] ? t : "");
  // The sourcetypes most often used with each kind, offered first where
  // this host has them (its own or the library's).
  const SUGGEST = {
    syslog: ["syslog", "linux_secure", "cisco:asa", "cisco:ios", "fortinet:fortigate", "paloalto:firewall", "pfsense:filterlog", "unifi", "vmware:esxi"],
    file: ["nginx:access", "nginx:error", "apache:access", "apache:error", "linux_secure", "auditd", "docker:json", "kubernetes:container", "java:log4j", "python:logging", "json"],
    hec: ["json", "node:json", "windows:event:json", "suricata:eve", "zeek:json"],
    tcp: ["json", "syslog", "kv", "cef"], udp: ["syslog", "json", "kv", "cef"], http: ["json", "cloudflare:http"], journald: ["journald"],
  };

  // The step-one choices: every kind, plus the collectors (the Agents
  // pages) and, through the connectors, the apps.
  const CHOICES = [
    { key: "syslog", common: true }, { key: "file", common: true }, { key: "hec", common: true },
    { key: "agents", common: true, icon: "server", title: "Collectors on other machines", line: "Install a collector on Linux, Windows or macOS machines; it sends their logs here.",
      words: "agent collector forwarder windows event log macos linux server endpoint remote machine install", href: "#agents/enroll", cap: "agents.read" },
    { key: "connector", common: true, title: "Cloud and app connectors" },
    { key: "journald", title: "This host's journal" }, { key: "tcp", title: "Lines over TCP" }, { key: "udp", title: "Packets over UDP" }, { key: "http", title: "A plain HTTP endpoint" },
  ].map((c) => TYPES[c.key] ? { icon: TYPES[c.key].icon, title: c.title || (c.key === "syslog" ? "Syslog from network devices" : c.key === "file" ? "Files on this host" : TYPES[c.key].label), line: TYPES[c.key].line, words: TYPES[c.key].words, ...c } : c);

  // The words of the tips.
  const TIP = {
    name: "The input's name: lower-case letters, digits, - and _. Every event it takes in carries it as input_id, so you can search for them.",
    port: "The port senders connect to. Ports under 1024 need no extra rights here: Vector may bind them.",
    protocol: "UDP is what most devices send and never makes them wait; TCP does not lose lines when the network is busy, and is needed for TLS.",
    tls: `Senders connect with TLS, using this host's certificate; they trust ${TLS_CA}. Plain senders are refused.`,
    bind: "Which of this host's addresses to listen on. Empty listens on every one (0.0.0.0).",
    host_from: "For an event that does not name its host: the sender's address, or its name looked up in DNS (slower; the address is kept when the lookup fails). A syslog header's host always wins.",
    host: "Gives every event this host name, whatever it says itself. Usually left empty.",
    source: "Gives every event this source. Empty keeps the type's: the port (syslog:514), the file's path, the journal unit.",
    decoding: "How the bytes become events: one per line of text, one JSON object per line (its keys become fields), or a body of JSON lines.",
    path: "An absolute path; * matches any name and ** any folder depth. Vector reads matching files from the start and follows them as they grow.",
    multiline: "A regular expression that a line starting a new event matches: a date at the start, say. Lines that do not match join the event before them, so a stack trace stays one event.",
    units: "systemd units such as sshd.service. Empty reads the whole journal of this host.",
    enabled: "An input that is off keeps its settings but does not listen or read.",
    sourcetype: "Says what the lines are, so they are parsed into fields: syslog, nginx:access, json and so on. Paste a sample below and Guess finds it.",
    index: "Where the events are kept. An index has its own retention and its own access: give each kind of data or team its own.",
    newIndex: "Lower-case letters, digits, - and _. It is made when its first event arrives; set how long it keeps events on the Indexes page.",
    apply: "Writes Vector's configuration from the inputs, so this input starts listening. Vector checks it first and keeps running the old one if it refuses.",
  };

  let data = null; // GET /api/inputs?state=1, with .connectors and .firewall
  let filter = { q: "", state: "" };
  const box = () => $("inputs-body");
  const admin = () => can("inputs.write") && !!(data && data.editable);
  const isEngine = (i) => i.group === "engine";
  const stateOf = (i) => !i.enabled ? "off" : i.errors_1h || i.listen_error ? "error" : i.events_1h ? "ok" : "warn";
  const STATE_WORD = { ok: "Receiving", warn: "Quiet", off: "Off", error: "Errors" };
  // fileDir is the folder a glob reads, up to its first wildcard.
  function fileDir(p) {
    const s = String(p || "");
    const cut = s.search(/[*?[{]/);
    const head = cut < 0 ? s : s.slice(0, cut);
    const d = head.slice(0, head.lastIndexOf("/"));
    return d.startsWith("/") ? d : "";
  }

  // whereText is where an input listens or reads, in words.
  function whereText(i) {
    const on = i.bind && i.bind !== "0.0.0.0" ? ` on ${i.bind}` : "";
    switch (i.type) {
      case "syslog": return `${(i.protocol || "udp").toUpperCase()} port ${i.port}${i.tls ? " with TLS" : ""}${on}`;
      case "tcp": return `TCP port ${i.port}${i.tls ? " with TLS" : ""}${on}`;
      case "udp": return `UDP port ${i.port}${on}`;
      case "hec": return `${i.tls ? "HTTPS" : "HTTP"} port ${i.port}${on}`;
      case "http": return `${i.tls ? "HTTPS" : "HTTP"} port ${i.port}, path ${i.http_path || "/"}${on}`;
      case "file": return i.path || "no files yet";
      case "journald": return (i.units || []).length ? (i.units.length > 2 ? `${i.units.slice(0, 2).join(", ")} and ${i.units.length - 2} more` : i.units.join(", ")) : "the whole journal";
      case "connector": return i.connector || "a connector";
    }
    return i.listen || i.type;
  }
  // listenerKey mirrors Input.Listener() in Go, so the form can warn of a
  // clash before the server refuses the save.
  function listenerKey(o) {
    const bind = o.bind || "0.0.0.0";
    switch (o.type) {
      case "syslog": return `${bind}:${o.port}/${o.protocol || "udp"}`;
      case "udp": return `${bind}:${o.port}/udp`;
      case "tcp": case "hec": case "http": return `${bind}:${o.port}/tcp`;
      default: return "";
    }
  }
  const clashOf = (o) => {
    const key = listenerKey(o);
    return key && o.enabled !== false ? ((data && data.inputs) || []).find((i) => i.id !== o.id && i.enabled && listenerKey(i) === key) : null;
  };
  // freePort is the first port from p up that no other enabled input of
  // the same transport takes.
  function freePort(o, p) {
    for (let n = p; n < p + 200 && n <= 65535; n++) if (!clashOf({ ...o, port: n })) return n;
    return p;
  }
  const searchHref = (q, earliest) => "#" + new URLSearchParams({ q, earliest: earliest || "-24h", latest: "now" }).toString();
  const queryOf = (i) => i.type === "connector" ? `index=${i.index || "main"} connector="${i.id}"` : `${i.type === "hec" ? "index=*" : "index=" + (i.index || "main")} input_id="${i.id}"`;

  // ---- loading and routing ---------------------------------------------------------------
  async function load() {
    const [ins, cst, fw] = await Promise.all([api("/api/inputs?state=1"), api("/api/connectors/status", { noAuthRedirect: true }),
      window.LoglineFirewall ? window.LoglineFirewall.modes() : Promise.resolve(null)]);
    if (!ins.ok) return ins;
    data = ins.body;
    data.connectors = cst.ok ? cst.body.connectors : {};
    data.firewall = fw;
    return ins;
  }

  // The view is read from the hash: app.js hands over type, action and
  // id, which say most of it; /watch is this page's own.
  function viewOf() {
    const [, type = "", rest = "", sub = ""] = location.hash.replace(/^#/, "").split("?")[0].split("/");
    return { type, rest: rest ? decodeURIComponent(rest) : "", sub };
  }

  let gen = 0; // a newer render stops an older one's timers
  async function render() {
    const my = ++gen;
    const v = viewOf();
    const b = box();
    if (v.type === "apps") return appsView(b);
    const r = await load();
    if (my !== gen) return;
    if (!r.ok) { b.replaceChildren(K.pageHeader({ title: "Inputs", icon: "plug", docs: "INGESTION.md" }), K.callout({ state: "error", title: "The inputs could not be read.", text: r.body.error || "" })); return; }
    if (v.type === "add") return wizard(b, { step: 1 });
    const t = typeOf(v.type);
    if (t && v.rest === "new") return wizard(b, { step: 2, type: t });
    if (t && v.rest) {
      const i = data.inputs.find((x) => x.id === v.rest);
      if (!i) return listView(b, t, `There is no input named ${v.rest}.`);
      if (v.sub === "tokens" && i.type === "hec") return tokensView(b, i);
      if (v.sub === "watch") return wizard(b, { step: 5, existing: i, watchOnly: true });
      if (admin() && !isEngine(i)) return wizard(b, { step: 2, existing: i });
      return wizard(b, { step: 5, existing: i, watchOnly: true });
    }
    return listView(b, t);
  }
  const go = (hash) => { if (location.hash === hash) render(); else location.hash = hash; };

  // ---- the overview ----------------------------------------------------------------------
  function listView(b, t, note) {
    const all = data.inputs || [];
    const own = all.filter((i) => !isEngine(i));
    const engine = all.filter(isEngine);
    const add = admin() ? K.button("Add data", { kind: "primary", size: "lg", icon: "plus", onClick: () => go(t && t !== "connector" ? `#inputs/${t}/new` : "#inputs/add") }) : null;
    const head = K.pageHeader({
      title: t ? TYPES[t].label : "Inputs", icon: t ? TYPES[t].icon : "plug", docs: "INGESTION.md",
      lead: t ? TYPES[t].blurb : "Where your data comes in. An input listens on a port, reads files or the journal of this host, or polls a cloud service; each event it takes in is tagged with what it is (its sourcetype) and kept in an index. Add one with Add data and watch its first events arrive.",
      actions: [add, K.button("Apps", { kind: "ghost", icon: "layers", href: "#inputs/apps", title: "Apps bring connectors for cloud and SaaS services" }), K.button("Refresh", { kind: "ghost", icon: "refresh", onClick: () => render() })],
    });
    const parts = [head];
    if (t) parts.push(el("nav", { class: "ip-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#inputs", text: "All inputs" }), K.icon("next", "sm"), el("span", { "aria-current": "page", text: TYPES[t].label })));
    if (note) parts.push(K.callout({ state: "warn", text: note }));
    if (data.editable === false && can("inputs.write")) parts.push(K.callout({ state: "info", title: "Inputs cannot be changed on this engine.", text: "It runs without Vector's settings (no installed Vector), so the list is read-only here." }));
    parts.push(attention());
    const applyBox = el("div", { id: "ip-apply" });
    parts.push(applyBox);
    if (!t && own.length) parts.push(statusRow(own));
    if (t) parts.push(typeBanner(t));
    if (!own.length && !t) {
      parts.push(welcome());
    } else {
      parts.push(listSection(own, t));
    }
    if (engine.length && !t) parts.push(K.section({ id: "ip-engine", title: "Logline's own inputs", icon: "heart", collapsible: true, open: false,
      intro: "The platform's records of itself: the engine's and Vector's logs and the audit trail, made by the installer. They feed the Health page; change them only if you know why.",
      children: [el("div", { class: "ip-grid" }, ...engine.map(card))] }));
    b.replaceChildren(el("div", { class: "kit-page ip-page" }, ...parts.filter(Boolean)));
  }

  // attention is what Vector says needs doing, each with its way out.
  function attention() {
    const v = data.vector;
    if (!v || !can("inputs.write")) return null;
    const items = [];
    const refused = v.last_apply && (v.last_apply.outcome === "refused" || v.last_apply.outcome === "down") ? v.last_apply : null;
    const review = { label: "Review and apply", icon: "play", onClick: () => openApply() };
    if (v.error) items.push({ state: "error", title: "Vector's configuration cannot be made from the inputs and sourcetypes.", text: v.error + " Fix the input or sourcetype it names; Vector runs the previous configuration meanwhile." });
    else if (refused) items.push({ state: "error", title: refused.outcome === "down" ? "Vector stopped on the last configuration." : "Vector refused the last configuration.",
      text: (refused.outcome === "down" ? `Written ${ago(refused.at)}; it is restarted into the same failure until the input is fixed` : `Written ${ago(refused.at)}; it still runs the previous one`) + (refused.error ? ": " + refused.error : " (its log says why)") + ". Fix the input, then review and apply again.", action: review });
    else if (v.pending) items.push({ state: "warn", title: "Changes are waiting to be applied.", text: "Inputs or sourcetypes changed since Vector's configuration was written. Review and apply to put them into effect.", action: review });
    if (v.health === "down") items.push({ state: "error", title: "Vector does not answer its health check.", text: "Nothing is being taken in while it is down. The Health page shows its state; restarting it from the apply panel may help." });
    return items.length ? el("div", { class: "kit-callouts" }, ...items.map((x) => K.callout(x))) : null;
  }

  // The status row: four tiles, each with the one thing to do.
  function statusRow(own) {
    const on = own.filter((i) => i.enabled);
    const by = (s) => own.filter((i) => stateOf(i) === s);
    const recv = by("ok"), quiet = by("warn"), errs = by("error");
    const hour = own.reduce((n, i) => n + (i.events_1h || 0), 0);
    const show = (s) => ({ label: "Show them", kind: "link", onClick: () => { filter.state = s; listView(box(), ""); const n = document.getElementById("ip-list"); if (n) n.scrollIntoView({ behavior: reduced() ? "auto" : "smooth", block: "start" }); } });
    const v = data.vector || {};
    const vectorBad = v.health === "down" || (v.last_apply && (v.last_apply.outcome === "refused" || v.last_apply.outcome === "down"));
    return K.statusRow([
      K.statusCard({ state: on.length ? "ok" : "off", stateText: on.length ? "On" : "None", icon: "plug", title: "Inputs on", value: `${fmtNum(on.length)} of ${fmtNum(own.length)}`,
        detail: own.length - on.length ? `${plural(own.length - on.length, "is", "are")} turned off.` : "Every input is turned on.",
        action: admin() ? { label: "Add data", icon: "plus", onClick: () => go("#inputs/add") } : null }),
      K.statusCard({ state: recv.length ? "ok" : on.length ? "warn" : "off", stateText: recv.length ? "Receiving" : "Nothing yet", icon: "pulse", title: "Receiving now", value: fmtNum(recv.length),
        detail: data.state_error ? "Counts unavailable: " + data.state_error : `${plural(hour, "event")} in the last hour.`, action: recv.length ? show("ok") : null }),
      K.statusCard({ state: quiet.length ? "warn" : "ok", stateText: quiet.length ? "Check" : "None", icon: "clock", title: "Quiet", value: fmtNum(quiet.length),
        detail: quiet.length ? "On, but nothing came in the last hour." : "Every input that is on has data this hour.", action: quiet.length ? show("warn") : null }),
      K.statusCard({ state: errs.length || vectorBad ? "error" : "ok", stateText: errs.length || vectorBad ? "Failing" : "None", icon: "alert", title: "Errors", value: fmtNum(errs.length),
        detail: vectorBad ? "Vector is not running the inputs as written: see the note above." : errs.length ? "Vector logged errors for them in the last hour, or they cannot listen." : `None in the last hour. Vector ${v.health === "ok" ? "is healthy" : v.health === "down" ? "is down" : "health unknown"}.`,
        action: errs.length ? show("error") : vectorBad && can("inputs.write") ? { label: "Review and apply", kind: "link", onClick: () => openApply() } : null }),
    ]);
  }

  // A kind's own page: what it is, how to send to it, and its add.
  function typeBanner(t) {
    const T = TYPES[t];
    const first = (data.inputs || []).find((i) => i.type === t && i.enabled && !isEngine(i)) || { ...T.defaults, type: t, index: "" };
    return K.section({ id: "ip-how", title: "How to send to it", icon: "send", intro: first.id ? `Filled in for ${first.id}, with this host's name.` : "An example with this host's name and the usual port.",
      children: [T.device ? el("p", { class: "kit-hint ip-para", text: T.device(location.hostname, first) }) : null, K.commandBox(T.send(location.hostname, first), { label: `How to send to a ${T.noun}` })].filter(Boolean) });
  }

  // The welcome on a host with nothing coming in yet.
  function welcome() {
    const quick = ["syslog", "file", "hec", "agents"].map((k) => CHOICES.find((c) => c.key === k)).filter((c) => !c.cap || can(c.cap));
    return K.section({ id: "ip-start", title: "Start here", icon: "sparkle", children: [
      K.emptyState({ art: "target", title: "Nothing is coming in yet",
        text: admin() ? "Point your devices' syslog at this host, read a log file, give an app a token or install a collector. Add data walks you through it in about a minute, and shows the first events as they arrive."
          : "An administrator adds inputs here. Once one is set up, its events show on this page as they arrive.",
        action: admin() ? { label: "Add data", icon: "plus", onClick: () => go("#inputs/add") } : null }),
      admin() ? el("div", null, el("p", { class: "kit-sub", text: "Or start with one of these" }), el("div", { class: "ip-choices is-small" }, ...quick.map((c) => choiceCard(c, () => pick(c))))) : null,
    ].filter(Boolean) });
  }
  const pick = (c) => c.href ? (location.hash = c.href) : go(`#inputs/${c.key}/new`);

  // The list: a filter, then the cards by kind.
  function listSection(own, t) {
    const list = own.filter((i) => !t || i.group === t);
    const counts = { "": list.length, ok: 0, warn: 0, off: 0, error: 0 };
    for (const i of list) counts[stateOf(i)]++;
    const grid = el("div", { class: "ip-groups" });
    const q = K.input({ type: "search", placeholder: "Filter by name, port, index or sourcetype", value: filter.q, "aria-label": "Filter the inputs" });
    const chips = el("div", { class: "ip-fchips", role: "group", "aria-label": "Show" });
    const drawChips = () => chips.replaceChildren(...[["", "All"], ["ok", "Receiving"], ["warn", "Quiet"], ["error", "Errors"], ["off", "Off"]].map(([s, word]) =>
      el("button", { type: "button", class: "ip-fchip" + (s ? " is-" + s : ""), "aria-pressed": String(filter.state === s), onclick: () => { filter.state = s; drawChips(); draw(); } },
        s ? K.icon(s === "ok" ? "check-circle" : s === "warn" ? "clock" : s === "error" ? "error" : "off", "sm") : null, el("span", { text: word }), el("span", { class: "ip-fchip-n", text: fmtNum(counts[s]) }))));
    const draw = () => {
      const needle = filter.q.trim().toLowerCase();
      const shown = list.filter((i) => (!filter.state || stateOf(i) === filter.state) &&
        (!needle || [i.id, i.type, i.listen, whereText(i), i.index, i.sourcetype, i.host, i.source, i.connector].join(" ").toLowerCase().includes(needle)));
      const parts = [];
      if (data.state_error) parts.push(K.callout({ state: "warn", title: "Counts unavailable.", text: data.state_error }));
      if (!shown.length) parts.push(list.length ? el("p", { class: "kit-muted ip-none", text: "Nothing matches. Clear the filter to see every input." })
        : K.emptyState({ art: "empty", title: `No ${TYPES[t].noun}s yet`, text: TYPES[t].line, action: admin() ? { label: `Add a ${TYPES[t].noun}`, icon: "plus", onClick: () => go(t === "connector" ? "#inputs/connector/new" : `#inputs/${t}/new`) } : null }));
      // One grid, by kind then name: each card names its kind.
      const rank = (i) => { const k = ORDER.indexOf(i.group); return k < 0 ? 99 : k; };
      const sorted = shown.slice().sort((a, b) => rank(a) - rank(b) || a.id.localeCompare(b.id));
      if (sorted.length) parts.push(el("div", { class: "ip-grid" }, ...sorted.map(card)));
      grid.replaceChildren(...parts);
    };
    q.addEventListener("input", () => { filter.q = q.value; draw(); });
    // The kinds: each one's own page, with how to send to it.
    const kinds = K.select({ options: [["", `Every kind (${fmtNum(own.length)})`], ...ORDER.map((g) => [g, `${TYPES[g].label} (${fmtNum(own.filter((i) => i.group === g).length)})`])], value: t || "",
      onChange: (v) => go(v ? "#inputs/" + v : "#inputs") });
    kinds.setAttribute("aria-label", "Kind of input");
    drawChips();
    draw();
    return K.section({ id: "ip-list", title: t ? `${TYPES[t].label} inputs` : "What is coming in", icon: "pulse",
      intro: "Each input with its state: receiving (events in the last hour), quiet (on, nothing this hour) or off. The bars are the last 24 hours, an hour each.",
      status: { state: counts.error ? "error" : counts.ok ? "ok" : "off", text: counts.error ? `${plural(counts.error, "with errors", "with errors")}` : `${fmtNum(counts.ok)} receiving` },
      children: [el("div", { class: "ip-filter" }, el("span", { class: "ip-filter-q" }, K.icon("search", "sm"), q), kinds, chips), grid] });
  }

  // ---- an input's card ------------------------------------------------------------------
  function card(i) {
    const s = stateOf(i);
    const T = TYPES[i.type];
    const href = T && !isEngine(i) ? `#inputs/${i.type}/${enc(i.id)}` : null;
    const acts = [];
    const w = admin() && !isEngine(i);
    if (w) acts.push(K.button("Edit", { size: "sm", icon: "edit", href }));
    acts.push(K.button("Watch", { size: "sm", kind: "ghost", icon: "pulse", href: `#inputs/${i.type}/${enc(i.id)}/watch`, title: "See its newest events live, and how to send a test one" }));
    if (can("search")) acts.push(K.button("Search", { size: "sm", kind: "ghost", icon: "search", href: searchHref(queryOf(i)), title: "Search its events of the last 24 hours" }));
    if (w && i.type === "hec") acts.push(K.button(`Tokens (${(i.tokens || []).length})`, { size: "sm", kind: "ghost", icon: "key", href: `#inputs/hec/${enc(i.id)}/tokens` }));
    if (w) {
      const sw = K.toggle({ label: "", checked: i.enabled, onChange: async (on) => {
        sw.querySelector("input").disabled = true;
        const r = await api(`/api/inputs/${enc(i.id)}`, { method: "PUT", body: { ...strip(i), enabled: on } });
        if (!r.ok) { alert(r.body.error); }
        render();
      } });
      sw.classList.add("ip-onoff");
      sw.querySelector("input").setAttribute("aria-label", `${i.id} is ${i.enabled ? "on" : "off"}; turn it ${i.enabled ? "off" : "on"}`);
      acts.push(el("span", { class: "kit-spacer" }), sw,
        K.button("", { size: "sm", kind: "ghost danger", icon: "trash", label: `Delete ${i.id}`, title: "Delete", onClick: async () => {
          if (!confirm(`Delete the input ${i.id}? It stops receiving when the change is applied.`)) return;
          const r = await api(`/api/inputs/${enc(i.id)}`, { method: "DELETE" });
          if (!r.ok) alert(r.body.error); else render();
        } }));
    }
    const fw = window.LoglineFirewall ? window.LoglineFirewall.restrictedBadge(data.firewall, i) : null;
    const tags = el("div", { class: "ip-tags" },
      el("span", { class: "ip-tag", title: "The index its events are kept in" }, K.icon("database", "sm"), el("span", { class: "kit-sr", text: "Index " }), el("span", { text: i.index || "main" })),
      i.sourcetype ? el("span", { class: "ip-tag", title: "The sourcetype that parses its events" }, K.icon("tag", "sm"), el("span", { class: "kit-sr", text: "Sourcetype " }), el("span", { text: i.sourcetype })) : el("span", { class: "ip-tag is-muted", text: "sourcetype from the event" }),
      i.host ? el("span", { class: "ip-tag", title: "Every event's host" }, K.icon("server", "sm"), el("span", { text: i.host })) : null,
      fw || null);
    return el("article", { class: "ip-card is-" + s + (i.enabled ? "" : " is-disabled") },
      el("div", { class: "ip-card-top" },
        el("span", { class: "ip-kind", title: T ? T.label : i.type }, K.icon(isEngine(i) ? "heart" : T ? T.icon : "plug")),
        el("div", { class: "ip-card-name" },
          el("h4", null, href ? el("a", { href, text: i.id }) : el("span", { text: i.id })),
          el("p", { class: "kit-hint ip-where", text: `${T ? T.label : i.type} · ${whereText(i)}` })),
        K.chip(s, STATE_WORD[s])),
      el("div", { class: "ip-figs" },
        el("div", { class: "ip-big" }, el("strong", { text: fmtNum(i.events_1h || 0) }), el("span", null, "events in the last hour ", K.tip(`Counted by ${i.counted_by}: every event carries the input that took it in.`, "How it is counted"))),
        spark(i)),
      tags,
      el("p", { class: "kit-hint ip-newest" }, K.icon("clock", "sm"), el("span", { text: i.newest ? `Newest ${ago(i.newest)}` : "None in the last day" })),
      i.errors_1h ? K.callout({ state: "error", title: `${plural(i.errors_1h, "error")} from Vector in the last hour`, text: i.last_error || "" }) : null,
      i.listen_error ? K.callout({ state: "error", title: "Not listening", text: i.listen_error }) : null,
      window.LoglineApps ? window.LoglineApps.cardLine(i, data.connectors) : null,
      el("div", { class: "ip-card-actions" }, ...acts));
  }
  // strip is an input as the API takes it back: the page's own fields off.
  function strip(i) {
    const o = { ...i };
    for (const k of ["listen", "group", "events_1h", "events_24h", "hourly", "newest", "counted_by", "errors_1h", "last_error", "listen_error"]) delete o[k];
    return o;
  }

  // spark is the last day, an hour a bar, with the peak and total in words.
  function spark(i) {
    const h = i.hourly;
    if (!Array.isArray(h) || !h.length) return null;
    const top = Math.max(...h);
    const total = i.events_24h != null ? i.events_24h : h.reduce((a, b) => a + b, 0);
    const peakAt = h.indexOf(top);
    const words = top ? `Events by hour over the last 24 hours: ${fmtNum(total)} in all; the busiest hour, ${h.length - 1 - peakAt === 0 ? "the last one" : `${h.length - 1 - peakAt} hours ago`}, had ${fmtNum(top)}.` : "No events in the last 24 hours.";
    const bars = el("div", { class: "ip-spark-bars" }, ...h.map((n, k) => {
      const b = el("span", { class: "ip-spark-bar" + (n ? "" : " is-zero") });
      b.style.setProperty("height", (n ? Math.max(8, (n / top) * 100) : 4).toFixed(1) + "%");
      b.title = `${h.length - 1 - k === 0 ? "Last hour" : `${h.length - 1 - k} h ago`}: ${fmtNum(n)}`;
      return b;
    }));
    return el("div", { class: "ip-spark" },
      el("div", { class: "ip-spark-frame", role: "img", "aria-label": words }, bars),
      el("div", { class: "ip-spark-scale", "aria-hidden": "true" }, el("span", { text: "24 h ago" }), el("span", { text: `${fmtNum(total)} in 24 h` }), el("span", { text: "now" })));
  }

  // ---- Review and apply ------------------------------------------------------------------
  // Vector's configuration as a diff, then validated and written.
  async function openApply() {
    const host = document.getElementById("ip-apply");
    if (!host) return;
    const [res, fwLines] = await Promise.all([api("/api/vector/diff"), window.LoglineFirewall ? window.LoglineFirewall.applyLines() : Promise.resolve("")]);
    if (!res.ok) { host.replaceChildren(K.callout({ state: "error", title: "The change could not be shown.", text: res.body.error })); return; }
    const msg = el("div", { role: "status" });
    const apply = K.button("Validate and apply", { kind: "primary", icon: "play" });
    apply.addEventListener("click", async () => {
      apply.disabled = true;
      msg.replaceChildren(K.callout({ state: "run", text: "Validating with Vector..." }));
      const r = await api("/api/vector/apply", { body: {} });
      apply.disabled = false;
      if (!r.ok) { msg.replaceChildren(K.callout({ state: "error", title: "Not applied.", text: r.body.error })); return; }
      const o = applyOutcome(r.body);
      msg.replaceChildren(K.callout({ state: o.state, text: o.text, action: o.restart ? { label: "Restart Vector", kind: "danger", onClick: async () => {
        const rr = await api("/api/services/vector/restart", { method: "POST", body: {} });
        msg.append(K.callout({ state: rr.ok ? "ok" : "error", text: rr.ok ? "Restarted." : rr.body.error }));
      } } : null }));
      const keep = msg;
      await load();
      listView(box(), typeOf(viewOf().type));
      const again = document.getElementById("ip-apply");
      if (again) again.replaceChildren(keep);
    });
    const added = res.body.diff.filter((l) => l.op === "+").length, gone = res.body.diff.filter((l) => l.op === "-").length;
    const sec = K.section({ id: "ip-apply-sec", title: "What changes in Vector's configuration", icon: "sliders",
      intro: `Lines marked - go and lines marked + come: ${fmtNum(gone)} out, ${fmtNum(added)} in. Secrets (HEC tokens, the ClickHouse password) are kept in secrets.json and never shown.${res.body.secrets_changed ? " The secrets change too." : ""}`,
      actions: [K.button("Close", { size: "sm", kind: "ghost", icon: "x", onClick: () => host.replaceChildren() })],
      children: [fwLines || null, el("pre", { class: "diff ip-diff", tabindex: "0", "aria-label": "The change" }, ...res.body.diff.map((l) => el("span", { class: l.op === "+" ? "add" : l.op === "-" ? "del" : "", text: `${l.op} ${l.text}\n` }))),
        el("div", { class: "kit-actions" }, apply), msg].filter(Boolean) });
    host.replaceChildren(sec);
    sec.scrollIntoView({ behavior: reduced() ? "auto" : "smooth", block: "start" });
  }
  // applyOutcome says in words what Vector made of an apply: its own
  // counters say whether it took the configuration or refused it (a port
  // in use passes validation and fails at start) and kept the old one;
  // the health check is what is left where there is no exporter to ask.
  function applyOutcome(b) {
    const refused = b.reload === "refused" || b.reload === "down";
    const healthy = !refused && (b.health === "ok" || b.health === "unknown");
    const why = b.reload_error ? ": " + b.reload_error : " (its log says why)";
    const text = b.reload === "down" ? `Configuration written, but Vector stopped after taking it${why}. It is restarted into the same failure until the input is fixed; fix it and apply again.`
      : refused ? `Configuration written, but Vector refused it and still runs the previous one${why}. Fix the input and apply again.`
      : b.reload === "reloaded" ? "Configuration written and Vector reloaded it."
      : b.health === "ok" ? "Configuration written; Vector is healthy, though no reload was counted within ten seconds. If it refused the reload, this page says so on its next load."
      : b.health === "unknown" ? "Configuration written; Vector could not be asked whether it reloaded here."
      : "Configuration written, but Vector does not answer its health check.";
    return { state: healthy ? "ok" : "error", text, refused, restart: !healthy && !refused };
  }

  // ---- Add data: the guided flow ----------------------------------------------------------
  const STEPS = [["what", "What to collect"], ["settings", "Settings"], ["data", "What it is and where it goes"], ["review", "Review"], ["wait", "First events"]];

  async function wizard(b, { step, type, existing, watchOnly }) {
    const my = gen;
    const isNew = !existing;
    const w = {
      step, isNew, watchOnly: !!watchOnly,
      type: existing ? existing.type : type || "",
      d: existing ? strip(existing) : null,
      idTouched: !isNew, created: existing ? existing.id : "", token: "", applied: null,
      sample: "", candidates: null, tried: null,
    };
    // What the steps need, once: sourcetypes, the library, indexes, the
    // installed connectors.
    const [sts, lib, ds, apps] = await Promise.all([api("/api/sourcetypes"), api("/api/library", { noAuthRedirect: true }),
      api("/api/datasources?hours=24", { noAuthRedirect: true }), can("inputs.write") ? api("/api/apps", { noAuthRedirect: true }) : Promise.resolve({ ok: false })]);
    if (my !== gen) return;
    w.own = ((sts.ok && sts.body.sourcetypes) || []).map((s) => s.name);
    w.library = lib.ok ? (lib.body.entries || []).filter((e) => !w.own.includes(e.name)) : [];
    w.indexes = indexList(ds.ok ? ds.body.indexes || [] : []);
    w.conns = [];
    for (const x of (apps.ok ? apps.body.installed : []) || []) for (const c of ((x.app && x.app.connectors) || [])) w.conns.push({ ...c, app: x.title });
    if (w.type && !w.d) w.d = draft(w.type);

    const shell = el("div", { class: "kit-page ip-page ip-flow" });
    b.replaceChildren(shell);
    const draw = () => {
      if (my !== gen) return;
      const title = w.watchOnly ? `Watch ${w.created}` : isNew ? (w.step === 5 ? `${w.created} is set up` : "Add data") : `Edit ${w.created}`;
      const lead = w.watchOnly ? "Its newest events as they arrive, and a line to send a test one." : w.step === 5 ? "It is saved. Send a test event, or point a sender at it, and watch the first events arrive here." : isNew ? "Five short steps: pick what to collect, fill in the few settings it needs, say what the data is and where it goes, check it in plain words, then watch the first events arrive." : "The same steps as adding it, opened on its settings. Nothing changes until you save on the review step.";
      const parts = [K.pageHeader({ title, icon: w.type && TYPES[w.type] ? TYPES[w.type].icon : "plus", lead, docs: "INGESTION.md",
        actions: [K.button(w.step === 5 ? "Back to inputs" : "Cancel", { kind: "ghost", icon: w.step === 5 ? "next" : "x", href: "#inputs" })] })];
      if (!w.watchOnly) parts.push(stepper(w, draw));
      const panel = el("section", { class: "ip-panel kit-rise", "aria-labelledby": "ip-step-title" });
      const body = [stepOne, stepSettings, stepData, stepReview, stepWait][w.step - 1](w, draw);
      panel.append(el("h3", { class: "ip-step-title", id: "ip-step-title", tabindex: "-1" }, w.watchOnly ? "Live events" : `${w.step}. ${STEPS[w.step - 1][1]}`), ...[].concat(body).filter(Boolean));
      parts.push(panel);
      shell.replaceChildren(...parts);
      // Each step puts the focus on its title, so a screen reader hears
      // where it is and Tab starts at the step.
      if (w.focus) { const t = document.getElementById("ip-step-title"); if (t) t.focus({ preventScroll: true }); }
      w.focus = true;
    };
    w.goto = (n) => { w.step = n; draw(); const t = document.getElementById("ip-step-title"); if (t) t.scrollIntoView({ behavior: reduced() ? "auto" : "smooth", block: "nearest" }); };
    w.redraw = draw;
    w.focus = false;
    draw();
  }

  // indexList is the indexes to offer: what holds events, what inputs
  // name, and main first.
  function indexList(found) {
    const names = new Map();
    names.set("main", { name: "main", count: 0 });
    for (const x of found) names.set(x.name, { name: x.name, count: x.count || 0 });
    for (const i of (data && data.inputs) || []) if (i.index && !names.has(i.index)) names.set(i.index, { name: i.index, count: 0 });
    return [...names.values()].sort((a, b) => (a.name === "main" ? -1 : b.name === "main" ? 1 : a.name.startsWith("_") - b.name.startsWith("_") || a.name.localeCompare(b.name)));
  }

  // draft is a new input of a kind, with a free port and a name.
  function draft(type) {
    const d = { id: "", type, enabled: true, index: "", sourcetype: type === "syslog" ? "syslog" : type === "journald" ? "journald" : "", host: "", source: "", ...JSON.parse(JSON.stringify(TYPES[type].defaults)) };
    if (d.port) d.port = freePort(d, d.port);
    if (type === "connector") { d.settings = {}; d.secrets = {}; }
    if (type === "journald") d.units = [];
    d.id = autoName(d);
    return d;
  }
  function autoName(d) {
    let base;
    switch (d.type) {
      case "syslog": base = `syslog-${d.protocol || "udp"}-${d.port}`; break;
      case "file": { const dir = fileDir(d.path).split("/").filter(Boolean).pop(); base = "files" + (dir && dir !== "log" ? "-" + dir : ""); break; }
      case "journald": base = "journal" + ((d.units || []).length === 1 ? "-" + d.units[0].replace(/\.service$/, "") : ""); break;
      case "connector": base = (d.connector || "connector").split("/").pop(); break;
      default: base = `${d.type}-${d.port}`;
    }
    base = base.toLowerCase().replace(/[^a-z0-9_-]+/g, "-").replace(/^[^a-z0-9]+/, "").slice(0, 56) || d.type;
    const taken = new Set(((data && data.inputs) || []).map((i) => i.id));
    let name = base;
    for (let n = 2; taken.has(name); n++) name = `${base}-${n}`;
    return name;
  }

  // stepper is the five steps as a row: done ones can be opened again
  // until the input is saved.
  function stepper(w, draw) {
    const locked = w.step === 5;
    const ol = el("ol", { class: "ip-steps", "aria-label": "Steps" });
    STEPS.forEach(([, title], k) => {
      const n = k + 1;
      const st = n < w.step || (n === 1 && !w.isNew) ? "done" : n === w.step ? "now" : "todo";
      const canGo = !locked && st === "done" && !(n === 1 && !w.isNew);
      const inner = [el("span", { class: "ip-step-num", "aria-hidden": "true" }, st === "done" ? K.icon("check", "sm") : String(n)),
        el("span", { class: "ip-step-text" }, el("span", { class: "ip-step-k", text: `Step ${n}` }), el("span", { class: "ip-step-t", text: title })),
        el("span", { class: "kit-sr", text: st === "done" ? " (done)" : st === "now" ? " (current step)" : "" })];
      const item = canGo ? el("button", { type: "button", class: "ip-step-btn", onclick: () => w.goto(n) }, ...inner) : el("span", { class: "ip-step-btn", "aria-current": st === "now" ? "step" : null }, ...inner);
      ol.append(el("li", { class: "ip-step is-" + st }, item));
    });
    const bar = el("div", { class: "ip-steps-progress", "aria-hidden": "true" }, el("span"));
    bar.firstChild.style.setProperty("width", `${((w.step - 1) / (STEPS.length - 1)) * 100}%`);
    return el("nav", { class: "ip-stepper", "aria-label": "Add data, step " + w.step + " of " + STEPS.length }, bar, ol);
  }
  // nav is a step's footer: Back and the way on.
  const back = (w) => { const b = K.button("Back", { kind: "ghost", icon: "arrow-up", onClick: () => w.goto(w.step - 1), label: "Back to the previous step" }); b.classList.add("ip-back"); return b; };
  const nav = (w, next, nextText, opts = {}) => el("div", { class: "ip-nav" },
    w.step > (w.isNew ? 1 : 2) ? back(w) : null,
    el("span", { class: "kit-spacer" }), opts.extra || null,
    next ? K.button(nextText || "Next", { kind: "primary", size: "lg", icon: opts.icon || "next", onClick: next, disabled: opts.disabled }) : null);

  // choiceCard is a big card for step one.
  const choiceCard = (c, onPick) => el("button", { type: "button", class: "ip-choice" + (c.href ? " is-link" : ""), onclick: onPick },
    el("span", { class: "ip-choice-icon" }, K.icon(c.icon)),
    el("span", { class: "ip-choice-text" }, el("strong", { text: c.title }), el("span", { text: c.line })),
    K.icon(c.href ? "external" : "next", "ip-choice-go"));

  // ---- step 1: what to collect -----------------------------------------------------------
  function stepOne(w) {
    const q = K.input({ type: "search", placeholder: "Search: firewall, nginx, Windows, Okta, JSON...", "aria-label": "Search the kinds of data" });
    const out = el("div");
    const choose = (c) => {
      if (c.href) { location.hash = c.href; return; }
      if (w.type !== c.key || !w.d) { w.type = c.key; w.d = draft(c.key); w.idTouched = false; w.candidates = null; w.tried = null; }
      w.goto(2);
    };
    const list = CHOICES.filter((c) => !c.cap || can(c.cap));
    const draw = () => {
      const words = q.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
      const hits = list.filter((c) => words.every((x) => `${c.title} ${c.line} ${c.words || ""} ${c.key}`.toLowerCase().includes(x)));
      if (words.length) {
        out.replaceChildren(hits.length ? el("div", { class: "ip-choices" }, ...hits.map((c) => choiceCard(c, () => choose(c))))
          : el("div", null, el("p", { class: "kit-muted", text: "Nothing by that name. Most data comes in one of these ways:" }), el("div", { class: "ip-choices" }, ...list.filter((c) => c.common).map((c) => choiceCard(c, () => choose(c))))));
        return;
      }
      out.replaceChildren(
        el("div", { class: "ip-choices is-big" }, ...list.filter((c) => c.common).map((c) => choiceCard(c, () => choose(c)))),
        el("p", { class: "kit-sub", text: "More ways in" }),
        el("div", { class: "ip-choices" }, ...list.filter((c) => !c.common).map((c) => choiceCard(c, () => choose(c)))));
    };
    q.addEventListener("input", draw);
    draw();
    return [el("p", { class: "ip-lead", text: "Pick where the data comes from. Not sure? Search for the device or program." }),
      el("div", { class: "ip-search" }, K.icon("search", "sm"), q), out];
  }

  // ---- step 2: the settings ---------------------------------------------------------------
  function stepSettings(w) {
    const d = w.d, T = TYPES[w.type];
    const fields = {}; // name: the kit field, for errors
    const ctl = {};
    const errs = el("div");
    const idIn = K.input({ value: d.id, pattern: "[a-z0-9][a-z0-9_-]{0,62}", required: "required", disabled: w.isNew ? null : "" });
    idIn.addEventListener("input", () => { d.id = idIn.value.trim(); w.idTouched = true; check(); });
    const rename = () => { if (!w.idTouched && w.isNew) { d.id = autoName(d); idIn.value = d.id; } };
    const clashLine = el("div");
    const check = () => {
      let bad = "";
      if (!idRe.test(d.id)) bad = "Lower-case letters, digits, - and _, starting with a letter or digit.";
      else if (w.isNew && (data.inputs || []).some((i) => i.id === d.id)) bad = `${d.id} is taken.`;
      fields.id.setError(bad);
      if (fields.port) {
        const p = Number(d.port);
        const other = p >= 1 && p <= 65535 ? clashOf(d) : null;
        fields.port.setError(!(p >= 1 && p <= 65535) ? "A port is a number from 1 to 65535." : other ? `${other.id} already listens on ${listenerKey(d)}.` : "");
        clashLine.replaceChildren(other ? K.button(`Use port ${freePort(d, p + 1)} instead`, { size: "sm", icon: "refresh", onClick: () => { d.port = freePort(d, p + 1); ctl.port.control.value = d.port; rename(); check(); } }) : "");
      }
      return !bad;
    };
    const mk = (name) => {
      switch (name) {
        case "protocol": {
          const s = K.segmented({ label: "Protocol", value: d.protocol || "udp", options: [{ value: "udp", label: "UDP", hint: "What most devices send" }, { value: "tcp", label: "TCP", hint: "Nothing lost when busy; TLS" }],
            onChange: (v) => { d.protocol = v; if (v === "udp") d.tls = false; if (ctl.port) ctl.port.querySelector(".kit-num-unit").textContent = v.toUpperCase(); w.redrawMore && w.redrawMore(); rename(); check(); } });
          return K.field({ label: "Protocol", tip: TIP.protocol, control: s });
        }
        case "port": {
          const n = K.numberUnit({ value: d.port, min: 1, max: 65535, unit: w.type === "syslog" ? (d.protocol || "udp").toUpperCase() : w.type === "udp" ? "UDP" : "TCP" });
          n.control.addEventListener("input", () => { d.port = Number(n.control.value) || 0; rename(); check(); });
          ctl.port = n;
          const usual = T.defaults.port;
          const bumped = w.isNew && usual && Number(d.port) !== usual ? clashOf({ ...d, port: usual }) : null;
          return K.field({ label: "Port", tip: TIP.port, control: n, hint: bumped ? `${usual} is taken by ${bumped.id}, so the next free port is filled in.`
            : w.type === "syslog" ? "514 is syslog's usual port: most devices send there." : w.type === "hec" ? "8088 is the collector's usual port." : "Senders connect to this port." });
        }
        case "decoding": {
          const s = K.segmented({ label: "Decoding", value: d.decoding || "text", options: [{ value: "text", label: "Text", hint: "One event a line" }, { value: "json", label: "JSON lines", hint: "Keys become fields" }, { value: "ndjson", label: "JSON body", hint: "Many JSON lines" }],
            onChange: (v) => { d.decoding = v === "text" ? "" : v; } });
          const f = K.field({ label: "What the lines are", tip: TIP.decoding, control: s });
          f.classList.add("ip-span2");
          return f;
        }
        case "http_path": {
          const i = K.input({ value: d.http_path || "", placeholder: "/" });
          i.addEventListener("input", () => { d.http_path = i.value.trim(); });
          return K.field({ label: "Path", hint: "The URL path senders POST to; / by default.", control: i });
        }
        case "tls": {
          const off = w.type === "syslog" && (d.protocol || "udp") !== "tcp";
          return K.toggle({ label: "Use TLS", desc: off ? "Syslog over TCP only: pick TCP above to use it." : `Senders trust ${TLS_CA}.`, checked: !!d.tls && !off, disabled: off, onChange: (v) => { d.tls = v; } });
        }
        case "bind": {
          const i = K.input({ value: d.bind || "", placeholder: "0.0.0.0 (every address)" });
          i.addEventListener("input", () => { d.bind = i.value.trim(); check(); });
          return K.field({ label: "Listen on address", tip: TIP.bind, control: i });
        }
        case "host_from": {
          const s = K.segmented({ label: "Host of an event that names none", value: d.host_from || "ip", options: [{ value: "ip", label: "Sender's address" }, { value: "dns", label: "Sender's name (DNS)" }],
            onChange: (v) => { d.host_from = v === "ip" ? "" : v; } });
          const f = K.field({ label: "Host of an event that names none", tip: TIP.host_from, control: s });
          f.classList.add("ip-span2");
          return f;
        }
        case "host": {
          const i = K.input({ value: d.host || "", placeholder: "from the event" });
          i.addEventListener("input", () => { d.host = i.value.trim(); });
          return K.field({ label: "Fixed host", tip: TIP.host, control: i, hint: "Optional." });
        }
        case "source": {
          const i = K.input({ value: d.source || "", placeholder: "the type's default" });
          i.addEventListener("input", () => { d.source = i.value.trim(); });
          return K.field({ label: "Fixed source", tip: TIP.source, control: i, hint: "Optional." });
        }
        case "path": return fileField(w, rename);
        case "multiline": {
          const i = K.input({ value: d.multiline || "", placeholder: "^\\d{4}-\\d{2}-\\d{2}" });
          const f = K.field({ label: "A line that starts a new event", tip: TIP.multiline, control: i, hint: "Optional. A regular expression." });
          const set = (v) => { d.multiline = v; i.value = v; validate(); };
          const validate = () => { let bad = ""; if (d.multiline) { try { new RegExp(d.multiline); } catch (e) { bad = "Not a valid pattern: " + e.message; } } f.setError(bad); };
          i.addEventListener("input", () => { d.multiline = i.value.trim(); validate(); });
          f.append(el("div", { class: "ip-eg" }, el("span", { class: "kit-hint", text: "For example:" }),
            ...[["^\\d{4}-\\d{2}-\\d{2}", "a date first"], ["^\\[", "a [ first"], ["^\\S", "no indent"]].map(([v, t]) => el("button", { type: "button", class: "ip-eg-chip", onclick: () => set(v) }, el("code", { text: v }), el("span", { text: t })))));
          return f;
        }
        case "units": return unitsField(w, rename);
        case "connector": return connectorField(w, rename);
      }
      return null;
    };
    fields.id = K.field({ label: "Name", tip: TIP.name, control: idIn, hint: w.isNew ? "Filled in for you; change it if you like." : "An input keeps its name." });
    const main = T.main.map((f) => { const n = mk(f); if (f === "port") fields.port = n; return n; }).filter(Boolean);
    const moreBox = el("div", { class: "kit-grid" });
    const drawMore = () => moreBox.replaceChildren(...T.more.map(mk).filter(Boolean),
      K.toggle({ label: "Turned on", desc: TIP.enabled, checked: d.enabled !== false, onChange: (v) => { d.enabled = v; check(); } }));
    w.redrawMore = drawMore;
    drawMore();
    const more = el("details", { class: "ip-more" }, el("summary", null, K.icon("sliders", "sm"), el("span", { text: "More options" }),
      el("span", { class: "kit-hint ip-more-what", text: T.more.length ? T.more.map((f) => ({ tls: "TLS", bind: "address", host_from: "host lookup", host: "fixed host", source: "fixed source", multiline: "multiline" }[f])).join(", ") + ", on or off" : "on or off" })), moreBox);
    const firewall = !w.isNew && ["syslog", "tcp", "udp", "hec", "http"].includes(w.type) && window.LoglineFirewall
      ? K.section({ id: "ip-senders", title: "Allowed senders", icon: "shield", collapsible: true, open: false,
        intro: "Who may send to this input, from the firewall's rules. Saved on its own, at once; the input's Save does not save it.",
        children: [(() => { const s = el("section", { class: "fw-input-section", "aria-label": "Allowed senders" }); window.LoglineFirewall.inputSection(s, w.d, (fw) => { data.firewall = fw; }); return s; })()] }) : null;
    const next = () => {
      let ok = check();
      if (w.type === "file" && !String(d.path || "").trim()) { ok = false; fields.path && fields.path.setError("Name the files to read."); }
      if (w.type === "connector" && !d.connector) { ok = false; errs.replaceChildren(K.callout({ state: "error", text: "Pick a connector." })); }
      if (w.type === "connector" && d.connector && w.connMissing && w.connMissing().length) { ok = false; errs.replaceChildren(K.callout({ state: "error", title: "Fill in the required settings:", text: w.connMissing().join(", ") })); }
      if (!ok) { const bad = document.querySelector(".ip-panel [aria-invalid=true]"); if (bad) bad.focus(); return; }
      w.goto(3);
    };
    if (w.type === "path" || w.type === "file") fields.path = main[0];
    setTimeout(check, 0);
    return [el("p", { class: "ip-lead", text: T.blurb }),
      el("div", { class: "kit-grid ip-main-grid" }, ...main, fields.id), clashLine, errs, more, firewall, nav(w, next)];
  }

  // fileField is the glob with a live preview of what it matches.
  function fileField(w, rename) {
    const d = w.d;
    const i = K.input({ value: d.path || "", placeholder: "/var/log/myapp/*.log" });
    const out = el("div", { class: "ip-preview", "aria-live": "polite" });
    const f = K.field({ label: "Files to read", tip: TIP.path, control: i, hint: "An absolute path; * matches any name.", wide: true });
    let timer = 0;
    const preview = async () => {
      const p = i.value.trim();
      if (!p) { out.replaceChildren(); return; }
      if (!p.startsWith("/")) { f.setError("Start with / : the path is on this host."); return; }
      f.setError("");
      const res = await api("/api/inputs/glob?path=" + enc(p));
      if (i.value.trim() !== p) return;
      if (!res.ok) { out.replaceChildren(K.callout({ state: "warn", text: res.body.error })); return; }
      const m = res.body.matches || [];
      out.replaceChildren(m.length ? el("div", null,
        el("p", { class: "kit-hint" }, K.icon("check-circle", "sm"), ` ${plural(res.body.count || m.length, "match", "matches")} on this host${res.body.truncated ? `; the first ${m.length} shown` : ""}:`),
        el("ul", { class: "ip-files" }, ...m.slice(0, 8).map((x) => el("li", null, K.icon(x.dir ? "folder" : "file", "sm"), el("span", { class: "kit-mono", text: x.path + (x.dir ? "/" : "") }), el("span", { class: "kit-hint", text: x.dir ? "" : `${fmtBytes(x.size)}, ${ago(x.modified)}` })))))
        : K.callout({ state: "warn", title: "Nothing matches on this host yet.", text: "Fine if the files come later. Vector runs as its own user and must be able to read them too." }));
    };
    i.addEventListener("input", () => { d.path = i.value.trim(); rename(); clearTimeout(timer); timer = setTimeout(preview, 500); });
    if (d.path) setTimeout(preview, 0);
    f.append(out);
    return f;
  }

  // unitsField is the units as chips, with this host's to pick from.
  function unitsField(w, rename) {
    const d = w.d;
    const chips = K.chipField({ values: d.units || [], placeholder: "sshd.service", label: "Units", addText: "Add",
      validate: (v) => unitRe.test(v) ? "" : `${v} is not a unit name.`, onChange: (list) => { d.units = list; rename(); } });
    const pick = K.select({ options: [["", "Loading this host's units..."]], disabled: true });
    pick.setAttribute("aria-label", "Pick a unit of this host");
    const note = el("p", { class: "kit-hint" });
    api("/api/inputs/units").then((res) => {
      const units = (res.ok && res.body.units) || [];
      pick.replaceChildren(el("option", { value: "", text: units.length ? `Pick one of ${units.length} units on this host` : "No units listed; type them above" }), ...units.map((u) => el("option", { value: u, text: u })));
      pick.disabled = !units.length;
      if (res.ok && res.body.error) note.textContent = res.body.error;
    });
    pick.addEventListener("change", () => { if (pick.value) { chips.add(pick.value); pick.value = ""; } });
    const f = K.groupField({ label: "Units to read", tip: TIP.units, control: chips, hint: "Empty reads the whole journal." });
    f.classList.add("is-wide");
    f.append(el("div", { class: "ip-unitpick" }, pick), note);
    return f;
  }

  // connectorField picks an installed connector and fills in its settings.
  function connectorField(w, rename) {
    const d = w.d;
    const wrap = el("div", { class: "ip-conn" });
    if (!w.conns.length) {
      wrap.append(K.callout({ state: "info", title: "No connector is installed yet.", text: "Connectors come with apps: install one (Okta, GitHub, AWS CloudTrail, Google Cloud and more), then come back here.",
        action: { label: "Open Apps", icon: "layers", href: "#inputs/apps" } }));
      return wrap;
    }
    const fieldsBox = el("div");
    const ctls = {};
    // One connector installed: it is the one.
    if (w.isNew && !d.connector && w.conns.length === 1) { d.connector = w.conns[0].ref; d.sourcetype = w.conns[0].sourcetype || d.sourcetype; rename(); }
    w.connMissing = () => { const c = w.conns.find((x) => x.ref === d.connector); return c ? c.settings.filter((s) => s.required && !ctls[s.name].value.trim() && !(d.secrets && Object.prototype.hasOwnProperty.call(d.secrets, s.name) && !w.isNew)).map((s) => s.title) : []; };
    const drawFields = () => {
      const c = w.conns.find((x) => x.ref === d.connector);
      for (const k of Object.keys(ctls)) delete ctls[k];
      if (!c) { fieldsBox.replaceChildren(); return; }
      const rows = c.settings.map((s) => {
        const secret = s.type === "secret" || s.type === "json";
        const had = secret && !w.isNew && d.secrets && Object.prototype.hasOwnProperty.call(d.secrets, s.name);
        let x;
        if (s.type === "choice") x = K.select({ options: s.choices, value: (d.settings || {})[s.name] || s.default || s.choices[0] });
        else if (s.type === "json") x = el("textarea", { class: "kit-input ip-textarea", rows: "4", placeholder: had ? "set; leave empty to keep it" : "paste the key file" });
        else x = K.input({ type: s.type === "secret" ? "password" : s.type === "integer" ? "number" : "text", value: secret ? "" : (d.settings || {})[s.name] || "", placeholder: had ? "set; leave empty to keep it" : s.example || s.default || "" });
        if (w.pendingConn && w.pendingConn[s.name] != null) x.value = w.pendingConn[s.name];
        x.addEventListener("input", () => { (w.pendingConn = w.pendingConn || {})[s.name] = x.value; });
        ctls[s.name] = x;
        return K.field({ label: s.title + (s.required ? "" : " (optional)"), control: x, hint: s.help || (secret ? "Sealed on this host and never shown again." : null), wide: s.type === "json" });
      });
      fieldsBox.replaceChildren(el("p", { class: "kit-hint ip-para" }, K.icon("globe", "sm"), ` Talks to ${c.hosts.join(", ")}; events as sourcetype ${c.sourcetype}, polled every ${c.interval}. ${c.description || ""}`),
        el("div", { class: "kit-grid" }, ...rows));
    };
    w.connCollect = () => {
      const settings = {}, secrets = {};
      for (const [k, x] of Object.entries(ctls)) {
        const s = w.conns.find((c) => c.ref === d.connector).settings.find((y) => y.name === k);
        ((s.type === "secret" || s.type === "json") ? secrets : settings)[k] = x.value.trim();
      }
      return { settings, secrets };
    };
    const cards = el("div", { class: "ip-choices is-conn", role: "radiogroup", "aria-label": "Connector" }, ...w.conns.map((c) => {
      const r = el("button", { type: "button", role: "radio", class: "ip-choice", "aria-checked": String(d.connector === c.ref), disabled: !w.isNew && d.connector !== c.ref ? "" : null,
        onclick: () => { if (!w.isNew) return; d.connector = c.ref; d.sourcetype = c.sourcetype || d.sourcetype; w.pendingConn = {}; cards.querySelectorAll("[role=radio]").forEach((n) => n.setAttribute("aria-checked", String(n === r))); rename(); drawFields(); } },
        el("span", { class: "ip-choice-icon" }, K.icon("cloud")), el("span", { class: "ip-choice-text" }, el("strong", { text: c.title }), el("span", { text: c.app })), K.icon("check", "ip-choice-go"));
      return r;
    }));
    drawFields();
    wrap.append(K.groupField({ label: "Connector", control: cards, hint: w.isNew ? "From the apps installed here. More under Apps." : "An input keeps its connector." }), fieldsBox);
    wrap.classList.add("is-wide");
    return wrap;
  }

  // ---- step 3: what the data is and where it goes ------------------------------------------
  function stepData(w) {
    const d = w.d, T = TYPES[w.type];
    // The sourcetype: a box that takes any name, the usual ones for the
    // kind as chips, and Guess from a sample.
    const listId = "ip-st-choices";
    const dl = el("datalist", { id: listId }, ...w.own.map((n) => el("option", { value: n })), ...w.library.map((e) => el("option", { value: e.name, label: `${e.title} (library)` })));
    const st = K.input({ value: d.sourcetype || "", list: listId, placeholder: w.type === "hec" ? "the event's own, else json" : "syslog, nginx:access, json..." });
    const stNote = el("p", { class: "kit-hint ip-stnote" });
    const fromLib = (n) => w.library.find((e) => e.name === n);
    const noteSt = () => {
      const e = fromLib(d.sourcetype);
      stNote.replaceChildren(...(e ? [K.icon("book", "sm"), ` ${e.title}: from the library, added to this host when you create the input.`]
        : d.sourcetype && !w.own.includes(d.sourcetype) ? [K.icon("alert", "sm"), " Not a sourcetype here yet: events keep this name, with nothing parsed until one by that name exists (Sourcetypes page)."] : []));
      chips.querySelectorAll("button").forEach((b) => b.setAttribute("aria-pressed", String(b.dataset.st === d.sourcetype)));
    };
    st.addEventListener("input", () => { d.sourcetype = st.value.trim(); noteSt(); });
    const usual = (SUGGEST[w.type] || []).filter((n) => w.own.includes(n) || fromLib(n));
    const chips = el("div", { class: "ip-stchips", role: "group", "aria-label": "Common sourcetypes" }, ...usual.map((n) => {
      const e = fromLib(n);
      const b = el("button", { type: "button", class: "ip-stchip", "data-st": n, title: e ? e.title : "", onclick: () => { d.sourcetype = n; st.value = n; noteSt(); } }, K.icon("tag", "sm"), el("span", { text: n }));
      return b;
    }));
    const stField = K.field({ label: "Sourcetype", tip: TIP.sourcetype, control: st, hint: w.type === "connector" ? "The connector's own; change it only if you know why." : "What the data is, so its fields are pulled out." });
    stField.append(dl, usual.length ? el("div", null, el("span", { class: "kit-hint", text: `Common for ${T.label.toLowerCase()}:` }), chips) : "", stNote);

    // The index: the ones there are, or a new one.
    const opts = w.indexes.map((x) => [x.name, x.count ? `${x.name} (${fmtNum(x.count)} events today)` : x.name === "main" ? "main (the default)" : x.name]);
    opts.push(["__new__", "A new index..."]);
    const cur = d.index || "main";
    const known = w.indexes.some((x) => x.name === cur);
    const sel = K.select({ options: opts, value: known ? cur : "__new__" });
    const newIn = K.input({ value: known ? "" : cur, placeholder: "web, firewall, team-a", "aria-label": "The new index's name" });
    const newWrap = el("div", { class: "ip-newindex", hidden: known ? "" : null }, newIn);
    const ixField = K.field({ label: "Index", tip: TIP.index, control: sel, hint: "Where its events are kept and searched from." });
    const setIndex = () => {
      const v = sel.value === "__new__" ? newIn.value.trim() : sel.value;
      newWrap.hidden = sel.value !== "__new__";
      d.index = v === "main" ? "" : v;
      let bad = "";
      if (sel.value === "__new__") {
        if (!v) bad = "Name the new index.";
        else if (!indexRe.test(v)) bad = "Lower-case letters, digits, - and _.";
        else if (v.startsWith("_") && !can("settings.write")) bad = "Names starting with _ are the platform's own; they take settings.write.";
      }
      ixField.setError(bad);
      return !bad;
    };
    sel.addEventListener("change", () => { setIndex(); if (sel.value === "__new__") newIn.focus(); });
    newIn.addEventListener("input", setIndex);
    ixField.append(newWrap, el("p", { class: "kit-hint ip-newindex-note", hidden: known ? "" : null }, TIP.newIndex.split(";")[0] + "; ", can("settings.write") ? el("a", { href: "#settings/indexes", text: "set its retention on the Indexes page" }) : "an administrator sets its retention", "."));
    sel.addEventListener("change", () => { ixField.querySelector(".ip-newindex-note").hidden = sel.value !== "__new__"; });

    // A sample: Guess and Try.
    const sample = el("textarea", { class: "kit-input ip-sample", rows: "5", spellcheck: "false", placeholder: w.type === "syslog" ? "<34>Oct 11 22:14:15 mymachine su[230]: 'su root' failed for lonvick on /dev/pts/8" : w.type === "hec" ? '{"event":"user signed in","user":"ann"}' : "Paste a few lines as this input would receive them", "aria-label": "Sample lines" });
    sample.value = w.sample || "";
    sample.addEventListener("input", () => { w.sample = sample.value; });
    const out = el("div", { class: "ip-tryout", "aria-live": "polite" });
    const lines = () => sample.value.split("\n").filter((l) => l.trim());
    const guessBtn = K.button("Guess what it is", { icon: "sparkle", kind: "primary" });
    const tryBtn = K.button("Try it", { icon: "play" });
    const drawGuess = () => {
      if (!w.candidates) return null;
      if (!w.candidates.length) return K.callout({ state: "info", title: "Nothing here recognises these lines.", text: "Pick json or kv if they are structured, or leave the sourcetype empty and build one on the Sourcetypes page later." });
      return el("div", { class: "ip-cands" }, ...w.candidates.slice(0, 4).map((c, k) => {
        const pct = Math.round(c.score * 100);
        const m = K.meter({ used: pct, total: 100, warn: 1.01, crit: 1.01, label: "Confidence", text: c.fields ? `${plural(c.fields, "field")} found in the sample` : "No known fields found" });
        return el("div", { class: "ip-cand" + (k === 0 ? " is-top" : "") },
          el("div", { class: "ip-cand-head" }, el("strong", { class: "kit-mono", text: c.name }), c.library ? el("span", { class: "ip-tag", text: "library" }) : null, k === 0 ? K.chip("ok", "Best match") : null),
          c.title ? el("p", { class: "kit-hint", text: c.title }) : null,
          m,
          c.why ? el("p", { class: "kit-hint", text: c.why }) : null,
          K.button(d.sourcetype === c.name ? "In use" : "Use it", { size: "sm", kind: d.sourcetype === c.name ? "ghost" : "", icon: "check", disabled: d.sourcetype === c.name, onClick: () => { d.sourcetype = c.name; st.value = c.name; noteSt(); out.replaceChildren(drawGuess()); } }));
      }));
    };
    guessBtn.addEventListener("click", async () => {
      const ls = lines();
      if (!ls.length) { out.replaceChildren(K.callout({ state: "info", text: "Paste a line or two first." })); sample.focus(); return; }
      guessBtn.disabled = true;
      out.replaceChildren(K.callout({ state: "run", text: "Looking at the lines..." }));
      const r = await api("/api/sourcetypes/guess", { body: { lines: ls.slice(0, 200) } });
      guessBtn.disabled = false;
      if (!r.ok) { out.replaceChildren(K.callout({ state: "error", text: r.body.error })); return; }
      w.candidates = r.body.candidates || [];
      out.replaceChildren(drawGuess());
    });
    tryBtn.addEventListener("click", async () => {
      const ls = lines();
      if (!ls.length) { out.replaceChildren(K.callout({ state: "info", text: "Paste a line or two first." })); sample.focus(); return; }
      tryBtn.disabled = true;
      out.replaceChildren(K.callout({ state: "run", text: "Running the lines through Vector..." }));
      const o = body(w);
      const stName = fromLib(o.sourcetype) ? "" : o.sourcetype;
      const r = await api("/api/inputs/try", { body: { input: { ...o, sourcetype: stName }, sourcetype: stName, lines: ls.slice(0, 50) } });
      tryBtn.disabled = false;
      if (!r.ok) { out.replaceChildren(K.callout({ state: "error", title: "The trial did not run.", text: r.body.error })); return; }
      out.replaceChildren(tryTable(r.body.events || [], fromLib(o.sourcetype)));
    });
    const tools = [];
    if (can("sourcetypes.workbench")) tools.push(guessBtn);
    if (admin()) tools.push(tryBtn);
    const next = () => { if (!setIndex()) { sel.focus(); return; } w.goto(4); };
    setTimeout(() => { setIndex(); noteSt(); if (w.candidates) out.replaceChildren(drawGuess()); }, 0);
    return [
      el("p", { class: "ip-lead", text: "Two things: what the data is, so its fields are pulled out, and which index keeps it." }),
      el("div", { class: "ip-two" },
        el("div", { class: "ip-box" }, el("h4", { class: "ip-box-title" }, el("span", { class: "ip-box-icon" }, K.icon("tag")), el("span", { text: "What is it?" })), stField),
        el("div", { class: "ip-box" }, el("h4", { class: "ip-box-title" }, el("span", { class: "ip-box-icon" }, K.icon("database")), el("span", { text: "Where does it go?" })), ixField)),
      w.type === "connector" ? null : el("div", { class: "ip-box ip-samplebox" },
        el("h4", { class: "ip-box-title" }, el("span", { class: "ip-box-icon" }, K.icon("sparkle")), el("span", { text: "Not sure? Paste a sample" }), el("span", { class: "kit-hint", text: "Optional" })),
        el("p", { class: "kit-hint ip-para", text: "A few lines as the sender writes them. Guess finds the sourcetype; Try runs them through this input as set so far and shows the events and fields they become." }),
        sample, el("div", { class: "kit-actions" }, ...tools), out),
      nav(w, next)];
  }
  function tryTable(events, lib) {
    if (!events.length) return K.callout({ state: "warn", text: "No events came out: the lines may all be empty, or the input drops them." });
    const rows = events.slice(0, 20).map((e) => {
      const f = Object.entries(e.fields || {});
      return el("tr", null, el("td", { class: "kit-mono", text: e._time ? fmtDate(e._time) : "" }), el("td", { text: e.host || "" }), el("td", { class: "kit-mono", text: e.sourcetype || "" }),
        el("td", null, f.length ? el("div", { class: "ip-fields" }, ...f.slice(0, 14).map(([k, v]) => el("span", { class: "ip-field" }, el("b", { text: k }), "=", el("span", { text: typeof v === "object" ? JSON.stringify(v) : String(v) }))), f.length > 14 ? el("span", { class: "kit-hint", text: `and ${f.length - 14} more` }) : null) : el("span", { class: "kit-muted", text: "no fields" })));
    });
    return el("div", null,
      el("p", { class: "kit-hint" }, K.icon("check-circle", "sm"), ` ${plural(events.length, "event")}${lib ? ". A library sourcetype is tried as the bare input until it is added; create the input to see its fields" : ""}.`),
      el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table ip-try" }, el("thead", null, el("tr", null, ...["Time", "Host", "Sourcetype", "Fields"].map((h) => el("th", { text: h })))), el("tbody", null, ...rows))));
  }

  // body is the input to send: what the steps set, for its kind.
  function body(w) {
    const d = w.d;
    const o = { id: d.id, type: w.type, enabled: d.enabled !== false, index: d.index || "", sourcetype: d.sourcetype || "", host: d.host || "", source: d.source || "" };
    switch (w.type) {
      case "syslog": o.port = Number(d.port) || 0; if (d.protocol === "tcp") o.protocol = "tcp"; if (d.tls && d.protocol === "tcp") o.tls = true; if (d.bind) o.bind = d.bind; if (d.host_from) o.host_from = d.host_from; break;
      case "tcp": o.port = Number(d.port) || 0; if (d.tls) o.tls = true; if (d.bind) o.bind = d.bind; if (d.decoding) o.decoding = d.decoding; if (d.host_from) o.host_from = d.host_from; break;
      case "udp": o.port = Number(d.port) || 0; if (d.bind) o.bind = d.bind; if (d.decoding) o.decoding = d.decoding; if (d.host_from) o.host_from = d.host_from; break;
      case "hec": o.port = Number(d.port) || 0; if (d.tls) o.tls = true; if (d.bind) o.bind = d.bind; break;
      case "http": o.port = Number(d.port) || 0; if (d.tls) o.tls = true; if (d.bind) o.bind = d.bind; if (d.http_path) o.http_path = d.http_path; if (d.decoding) o.decoding = d.decoding; break;
      case "file": o.path = d.path || ""; if (d.multiline) o.multiline = d.multiline; break;
      case "journald": o.units = d.units || []; break;
      case "connector": { o.connector = d.connector; const c = w.connCollect ? w.connCollect() : { settings: d.settings || {}, secrets: {} }; o.settings = c.settings; o.secrets = c.secrets; delete o.host; delete o.source; break; }
    }
    return o;
  }

  // sentence is the input in one plain sentence.
  function sentence(w) {
    const o = body(w);
    const tag = o.sourcetype ? `tag it ${o.sourcetype}` : "leave its sourcetype as it arrives";
    const keep = `keep it in ${o.index || "main"}`;
    const c = w.type === "connector" ? w.conns.find((x) => x.ref === o.connector) : null;
    switch (w.type) {
      case "syslog": return `Listen on ${(o.protocol || "udp").toUpperCase()} ${o.port}${o.tls ? " with TLS" : ""} for syslog, ${tag}, ${keep}.`;
      case "tcp": return `Listen on TCP ${o.port}${o.tls ? " with TLS" : ""} for ${o.decoding ? "JSON" : "text"} lines, ${tag}, ${keep}.`;
      case "udp": return `Listen on UDP ${o.port} for ${o.decoding ? "JSON" : "text"} packets, ${tag}, ${keep}.`;
      case "hec": return `Take HTTP Event Collector events on port ${o.port}${o.tls ? " over HTTPS" : ""}, ${o.sourcetype ? `tag the ones that name no sourcetype ${o.sourcetype}` : "keep the sourcetype each event names"}, keep them in ${o.index || "main"} unless they name an index.`;
      case "http": return `Take HTTP POSTs on port ${o.port}${o.tls ? " over HTTPS" : ""} at ${o.http_path || "/"}, ${tag}, ${keep}.`;
      case "file": return `Read the files matching ${o.path} as they grow, ${tag}, ${keep}.`;
      case "journald": return `Read ${o.units.length ? `the journal of ${o.units.join(", ")}` : "this host's whole journal"}, ${tag}, ${keep}.`;
      case "connector": return `Poll ${c ? c.title : o.connector}${c ? ` every ${c.interval}` : ""}, ${tag}, ${keep}.`;
    }
    return "";
  }

  // ---- step 4: review -------------------------------------------------------------------
  function stepReview(w) {
    const o = body(w), T = TYPES[w.type];
    const v = data.vector || {};
    const c = w.type === "connector" ? w.conns.find((x) => x.ref === o.connector) : null;
    const from = { syslog: "Devices", tcp: "Senders", udp: "Senders", hec: "Apps with a token", http: "Senders", file: "Files on this host", journald: "The journal", connector: c ? c.title : "The service" }[w.type];
    const pic = K.flow({ label: sentence(w), nodes: [
      { icon: T.icon, title: from, text: w.type === "file" ? o.path : w.type === "journald" ? (o.units.length ? o.units.join(", ") : "every unit") : w.type === "connector" ? (c ? c.hosts.join(", ") : "") : "to " + location.hostname, mono: w.type === "file" },
      { icon: "plug", title: o.id, text: whereText(o), kind: "accent" },
      { icon: "tag", title: o.sourcetype || "as sent", text: "sourcetype", mono: true },
      { icon: "database", title: o.index || "main", text: "index", kind: "ok", mono: true }],
      links: [w.type === "file" || w.type === "journald" ? "read" : w.type === "connector" ? "polled" : "send", "tagged", "kept"] });
    const kv = [["Name", o.id], ["Kind", T.label], ["Where", whereText(o)], ["Sourcetype", o.sourcetype || "as each event names it"], ["Index", o.index || "main"]];
    if (o.decoding) kv.push(["Decoding", o.decoding]);
    if (o.host_from) kv.push(["Host of an event naming none", "the sender's name (DNS)"]);
    if (o.host) kv.push(["Fixed host", o.host]);
    if (o.source) kv.push(["Fixed source", o.source]);
    if (o.multiline) kv.push(["New event at", el("code", { text: o.multiline })]);
    if (w.type === "connector" && o.settings) for (const [k, val] of Object.entries(o.settings)) if (val) kv.push([k, val]);
    kv.push(["Turned on", o.enabled ? "Yes" : "No: saved, not listening"]);
    const lib = w.library.find((e) => e.name === o.sourcetype);
    if (lib) kv.push(["Added from the library", lib.title]);
    if (w.type === "hec" && w.isNew) kv.push(["Its first token", "made with it, shown once on the next step"]);
    const err = el("div", { role: "alert" });
    let turnOn = true;
    const applyRow = admin() && o.enabled ? K.checkRow({ label: "Turn it on now", desc: v.pending ? "Applies Vector's configuration. Other changes waiting to be applied go with it." : "Applies Vector's configuration, so it starts at once.", tip: TIP.apply, checked: true, onChange: (x) => { turnOn = x; } }) : null;
    const create = async () => {
      btn.disabled = true;
      err.replaceChildren(K.callout({ state: "run", text: w.isNew ? "Creating the input..." : "Saving..." }));
      if (lib) {
        const imp = await api(`/api/library/${enc(o.sourcetype)}/import`, { body: {} });
        if (!imp.ok) { btn.disabled = false; err.replaceChildren(K.callout({ state: "error", title: "The sourcetype could not be added from the library.", text: imp.body.error, action: { label: "Change it", onClick: () => w.goto(3) } })); return; }
        w.own.push(o.sourcetype);
        w.library = w.library.filter((e) => e.name !== o.sourcetype);
      }
      const r = w.isNew ? await api("/api/inputs", { body: o }) : await api(`/api/inputs/${enc(o.id)}`, { method: "PUT", body: o });
      btn.disabled = false;
      if (!r.ok) {
        const m = r.body.error || "";
        const back = /index|sourcetype/i.test(m) ? 3 : 2;
        err.replaceChildren(K.callout({ state: "error", title: "Not saved.", text: m, action: { label: back === 3 ? "Back to the data step" : "Back to the settings", onClick: () => w.goto(back) } }));
        return;
      }
      w.created = o.id;
      w.token = r.body.token || "";
      w.applied = turnOn && applyRow ? "pending" : null;
      w.savedAt = Date.now();
      history.replaceState(null, "", `#inputs/${w.type}/${enc(o.id)}/watch`);
      w.goto(5);
    };
    const btn = K.button(w.isNew ? "Create the input" : "Save the changes", { kind: "primary", size: "lg", icon: "check" });
    btn.addEventListener("click", create);
    return [el("p", { class: "ip-sentence", text: sentence(w) }), pic, K.kvGrid(kv),
      !admin() ? K.callout({ state: "info", text: can("inputs.write") ? "Inputs cannot be changed on this engine: it runs without Vector's settings." : "Adding or changing inputs needs the inputs.write permission." }) : null,
      applyRow, err, nav(w, null, null, { extra: admin() ? btn : null })];
  }

  // ---- step 5: the first events ------------------------------------------------------------
  function stepWait(w) {
    const i = (data.inputs || []).find((x) => x.id === w.created) || { ...body(w), id: w.created };
    const T = TYPES[i.type] || TYPES.tcp;
    const parts = [];
    const checks = el("ol", { class: "ip-checks", "aria-label": "Progress" });
    const checkItem = (state, title, text) => el("li", { class: "ip-check is-" + state }, el("span", { class: "ip-check-dot" }, K.icon(state === "ok" ? "check" : state === "error" ? "x" : state === "run" ? "run" : "clock", "sm")),
      el("div", null, el("strong", { text: title }), text ? el("p", { class: "kit-hint", text }) : null));
    const status = { saved: w.watchOnly ? null : ["ok", w.isNew ? "Input created" : "Changes saved", sentence(w)], apply: null, data: ["run", "Waiting for the first events", ""] };
    const drawChecks = () => checks.replaceChildren(...[status.saved, status.apply, status.data].filter(Boolean).map((x) => checkItem(...x)));
    if (!w.watchOnly) parts.push(checks);
    if (w.token) {
      parts.push(K.callout({ state: "warn", title: "Its token, shown this once:", text: [el("code", { class: "ip-secret", text: w.token }),
        el("span", { text: "Copy it now for the senders; it is not shown again. It is in the command below. More tokens, one per team or application with its own index and sourcetype: Tokens on the input's card." })] }));
    }
    // How to send a test, with this host's name and the input's port.
    const send = T.send(location.hostname, { ...i, sourcetype: i.sourcetype }, w.token);
    parts.push(el("div", { class: "ip-box" }, el("h4", { class: "ip-box-title" }, el("span", { class: "ip-box-icon" }, K.icon("send")), el("span", { text: i.type === "connector" ? "Nothing to send" : "Send a test event" })),
      T.device ? el("p", { class: "kit-hint ip-para", text: T.device(location.hostname, i) }) : null,
      el("p", { class: "kit-hint ip-para", text: i.type === "file" || i.type === "journald" ? "On this host, in a terminal:" : i.type === "connector" ? "The engine reads the service on its own." : "From a machine that can reach this host:" }),
      K.commandBox(send, { label: "A test to send" })));
    // The live view.
    const radar = el("div", { class: "ip-radar", role: "status" },
      el("span", { class: "ip-radar-dot", "aria-hidden": "true" }, el("i"), el("i"), K.icon("pulse")),
      el("div", null, el("strong", { text: "Waiting for the first events..." }), el("p", { class: "kit-hint", text: "This checks every few seconds. You can leave the page; the input keeps working." })));
    const found = el("div", { class: "ip-found" });
    const tips = el("div");
    parts.push(el("div", { class: "ip-live" }, radar, found, tips));
    const q = queryOf(i);
    parts.push(el("div", { class: "ip-nav" },
      can("search") ? K.button("Search its events", { icon: "search", href: searchHref(q) }) : null,
      admin() && !isEngine(i) ? K.button("Edit it", { kind: "ghost", icon: "edit", href: `#inputs/${i.type}/${enc(i.id)}` }) : null,
      el("span", { class: "kit-spacer" }),
      admin() ? K.button("Add more data", { kind: "ghost", icon: "plus", href: "#inputs/add" }) : null,
      K.button("Done", { kind: "primary", size: "lg", icon: "check", href: "#inputs" })));
    drawChecks();

    // Apply, when asked, then watch.
    const my = gen;
    const alive = () => my === gen && document.body.contains(radar);
    (async () => {
      await null; // after the step is drawn and its timers are set up below
      if (w.applied === "pending") {
        status.apply = ["run", "Turning it on", "Vector checks the new configuration and takes it."];
        drawChecks();
        const st = await api("/api/inputs");
        if (st.ok && st.body.vector && !st.body.vector.pending) { status.apply = ["ok", "Turned on", "Nothing else to apply: Vector already runs it."]; w.applied = "ok"; }
        else {
          const r = await api("/api/vector/apply", { body: {} });
          if (!r.ok) { status.apply = ["error", "Not turned on", r.body.error]; w.applied = "error"; }
          else {
            const o = applyOutcome(r.body);
            status.apply = [o.state === "ok" ? "ok" : "error", o.state === "ok" ? "Turned on" : "Vector did not take it", o.text];
            w.applied = o.state;
          }
        }
        drawChecks();
      } else if (!w.watchOnly && !w.applied) {
        status.apply = ["warn", "Not turned on yet", i.enabled === false ? "It is saved turned off." : "Review and apply on the Inputs page puts it into effect."];
        drawChecks();
      }
      watch();
    })();

    let seenAt = 0, searchOK = can("search");
    const started = Date.now();
    const tick = async () => {
      if (!alive()) return;
      let rows = null, count = null;
      if (searchOK) {
        const r = await api("/api/search", { body: { query: `${q} | head 5`, earliest: "-60m", latest: "now", limit: 5 }, noAuthRedirect: true });
        if (r.ok) rows = r.body.rows || [];
        else if (r.status === 400 || r.status === 403 || r.status === 404) searchOK = false;
      }
      if (!rows || rows.length) {
        const st = await api("/api/inputs?state=1", { noAuthRedirect: true });
        const x = st.ok ? (st.body.inputs || []).find((y) => y.id === i.id) : null;
        if (x) count = x;
      }
      if (!alive()) return;
      const any = (rows && rows.length) || (count && count.events_1h);
      if (any) {
        if (!seenAt) seenAt = Date.now();
        radar.classList.add("is-found");
        radar.querySelector("strong").textContent = "Data is arriving.";
        radar.querySelector("p").textContent = count ? `${plural(count.events_1h || 0, "event")} in the last hour${count.newest ? `, the newest ${ago(count.newest)}` : ""}.` : "Its newest events are below.";
        status.data = ["ok", "First events arrived", ""];
        if (!w.watchOnly) drawChecks();
        tips.replaceChildren();
        if (rows && rows.length) found.replaceChildren(eventsTable(rows));
      } else if (Date.now() - started > 75000) {
        tips.replaceChildren(troubleshoot(i, w));
      }
      const wait = !seenAt ? 4000 : 15000;
      if (Date.now() - started < 30 * 60 * 1000) setTimeout(tick, wait);
      else radar.replaceChildren(el("p", { class: "kit-hint", text: "Stopped watching after 30 minutes. The input's card shows its counts." }));
    };
    const watch = () => tick();
    return parts;
  }
  function eventsTable(rows) {
    return el("div", { class: "ip-events kit-rise" },
      el("h4", { class: "ip-events-title" }, K.icon("list", "sm"), el("span", { text: "Newest events" })),
      el("ol", { class: "ip-evlist" }, ...rows.slice(0, 5).map((r) => el("li", { class: "ip-ev" },
        el("div", { class: "ip-ev-meta" }, el("time", { text: r._time ? fmtDate(r._time) : "" }), r.host ? el("span", { class: "ip-tag", text: r.host }) : null, r.sourcetype ? el("span", { class: "ip-tag", text: r.sourcetype }) : null, r.index ? el("span", { class: "ip-tag is-muted", text: r.index }) : null),
        el("pre", { class: "ip-ev-raw", text: String(r._raw == null ? "" : r._raw).slice(0, 600) })))));
  }
  // troubleshoot is what to check when nothing arrives, for the kind.
  function troubleshoot(i, w) {
    const proto = i.type === "syslog" ? (i.protocol || "udp") : i.type === "udp" ? "udp" : "tcp";
    const items = [];
    if (w.applied === "error") items.push(["The configuration was not taken.", "Vector refused it or stopped: see the line above. Fix the input and apply again from the Inputs page."]);
    if (i.enabled === false) items.push(["It is turned off.", "Turn it on from its card, then apply the change."]);
    if (i.port) {
      items.push([`Is port ${i.port}/${proto} open on this host?`, `A host firewall drops it before it arrives: sudo ufw allow ${i.port}/${proto}, or sudo firewall-cmd --add-port=${i.port}/${proto} --permanent && sudo firewall-cmd --reload. A cloud host's security group must allow it too.`]);
      items.push(["Does the sender use the same port and protocol?", `This input listens on ${whereText(i)}. A device set to another port${i.type === "syslog" ? ", or to TCP when this is UDP (or the other way round)," : ""} sends into nothing.`]);
      if (i.tls) items.push(["TLS on both sides?", `With TLS on, a sender must speak TLS and trust ${TLS_CA}; plain senders are refused. Turn TLS off, or set it up on the sender.`]);
      else if (i.type === "hec" || i.type === "http") items.push(["http or https?", "This input takes plain HTTP: a sender using https:// fails its handshake."]);
      items.push(["Allowed senders", "If the input's firewall scope is in Enforce, only listed addresses get through: Edit, then Allowed senders."]);
    }
    if (i.type === "hec") items.push(["The token", "A 401 answer means no token was sent, 403 a wrong or turned-off one. The header is Authorization with the word before the token, as in the command above."]);
    if (i.type === "file") items.push(["Can Vector read the files?", `It runs as its own user: sudo chmod o+r ${i.path || "the files"}, or add its user to the group that owns them. Preview on the settings step shows what the glob matches.`]);
    if (i.type === "journald") items.push(["The unit names", "A unit that writes nothing sends nothing: journalctl -u <unit> shows what it writes. An empty list reads every unit."]);
    if (i.type === "connector") items.push(["The connector's credentials", "Its card on the Inputs page shows the last poll and any error from the service."]);
    if (i.type !== "file" && i.type !== "journald") items.push(["The sender's clock", "Events are placed by the time they carry: a sender whose clock is hours off lands outside the last hour this watches. Search a wider range to find them."]);
    items.push(["Still nothing?", "Vector's own errors for this input show on its card on the Inputs page within a minute, and in index=_internal sourcetype=vector."]);
    return el("div", { class: "ip-tips" }, el("h4", { class: "ip-tips-title" }, K.icon("info", "sm"), el("span", { text: "Nothing yet? Check these" })),
      el("ul", null, ...items.map(([t, x]) => el("li", null, el("strong", { text: t }), el("span", { text: " " + x })))));
  }

  // ---- a HEC input's tokens ---------------------------------------------------------------
  // One per team or application, each with its own defaults, the indexes
  // it may write to and an expiry. A new token's secret is shown once;
  // the list never carries it.
  let pendingSecret = null;
  async function tokensView(b, input) {
    const w = admin();
    const [res, sts] = await Promise.all([api(`/api/inputs/${enc(input.id)}/tokens?state=1`), api("/api/sourcetypes")]);
    const head = K.pageHeader({ title: `Tokens of ${input.id}`, icon: "key", docs: "INGESTION.md",
      lead: "Each sender gets a token of its own. An event that names no index or sourcetype gets the token's defaults, then the input's; a token limited to some indexes has an event naming another put in its default index, with the asked-for name in index_denied. Changes reach Vector when the configuration is applied.",
      actions: [K.button("Back to inputs", { kind: "ghost", icon: "next", href: "#inputs/hec" })] });
    if (!res.ok) { b.replaceChildren(el("div", { class: "kit-page ip-page" }, head, K.callout({ state: "error", text: res.body.error }))); return; }
    const own = ((sts.ok && sts.body.sourcetypes) || []).map((s) => s.name);
    const tokens = res.body.tokens || [];
    const msg = el("div", { role: "status" });
    const say = (t, s) => msg.replaceChildren(K.callout({ state: s || "error", text: t }));
    const change = async (name, patch) => {
      const r = await api(`/api/inputs/${enc(input.id)}/tokens/${enc(name)}`, { method: "PATCH", body: patch });
      if (!r.ok) { say(r.body.error); return; }
      tokensView(b, input);
    };
    const rows = tokens.map((t) => {
      const expired = t.expires && Date.parse(t.expires) <= Date.now();
      const st = !t.enabled ? ["off", "Off"] : expired ? ["warn", "Expired"] : t.events_1h ? ["ok", "Receiving"] : ["info", "Quiet"];
      const defaults = [t.index && "index=" + t.index, t.sourcetype && "sourcetype=" + t.sourcetype, t.source && "source=" + t.source, t.host && "host=" + t.host].filter(Boolean).join(" ") || "the input's";
      return el("tr", null,
        el("td", null, el("strong", { text: t.name })), el("td", null, K.chip(st[0], st[1])),
        el("td", { class: "kit-mono", text: defaults }), el("td", { text: t.indexes && t.indexes.length ? t.indexes.join(", ") : "any index" }),
        el("td", { text: t.expires ? fmtDate(t.expires) + (expired ? " (expired)" : "") : "never" }),
        el("td", { text: `${fmtNum(t.events_1h || 0)} / ${fmtNum(t.events_24h || 0)}` }),
        el("td", { text: t.last_seen ? ago(t.last_seen) : "none in a day" }),
        w ? el("td", { class: "ip-row-actions" },
          K.button(t.enabled ? "Turn off" : "Turn on", { size: "sm", icon: t.enabled ? "pause" : "play", onClick: () => change(t.name, { enabled: !t.enabled }) }),
          K.button("", { size: "sm", kind: "ghost danger", icon: "trash", label: `Delete ${t.name}`, title: "Delete", onClick: async () => {
            if (!confirm(`Delete the token ${t.name}? Its senders are refused once the change is applied.`)) return;
            const r = await api(`/api/inputs/${enc(input.id)}/tokens/${enc(t.name)}`, { method: "DELETE" });
            if (!r.ok) { say(r.body.error); return; }
            tokensView(b, input);
          } })) : null);
    });
    const table = tokens.length ? el("div", { class: "sv-tablewrap" }, el("table", { class: "sv-table ip-tokens" },
      el("thead", null, el("tr", null, ...["Name", "State", "Defaults", "May write to", "Expires", "Events (1 h / 24 h)", "Last seen"].concat(w ? [""] : []).map((h) => el("th", { text: h })))), el("tbody", null, ...rows)))
      : K.emptyState({ art: "seal", title: "No tokens", text: "Add one below for each sender." });
    const parts = [head, msg];
    if (pendingSecret) {
      parts.push(K.callout({ state: "warn", title: `The token ${pendingSecret.name}, shown this once:`, text: [el("code", { class: "ip-secret", text: pendingSecret.secret }),
        el("span", { text: "Copy it now for the sender; it is not shown again. It is sent as the Authorization header's token and works once the change is applied." })] }));
      pendingSecret = null;
    }
    parts.push(K.section({ id: "ip-tokens", title: "Tokens", icon: "key", status: { state: tokens.length ? "ok" : "off", text: plural(tokens.length, "token") },
      intro: res.body.state_error ? "Counts unavailable: " + res.body.state_error : "Each token's state, its defaults and where it may write.", children: [table] }));
    if (w) {
      const name = K.input({ pattern: "[a-z0-9][a-z0-9_-]{0,62}", required: "required", placeholder: "team-a" });
      const index = K.input({ placeholder: input.index || "main" });
      const dl = el("datalist", { id: "ip-tok-st" }, ...own.map((n) => el("option", { value: n })));
      const sourcetype = K.input({ list: "ip-tok-st", placeholder: "app, json, nginx:access" });
      const source = K.input({ placeholder: "optional" });
      const host = K.input({ placeholder: "optional; fixes every event's host" });
      const indexes = K.chipField({ placeholder: "team, main", label: "Indexes it may write to", validate: (v) => indexRe.test(v) || v === "_*" ? "" : `${v} is not an index name.` });
      const ttl = K.select({ options: [["0", "Never"], ["24", "In 1 day"], ["168", "In 7 days"], ["720", "In 30 days"], ["8760", "In 1 year"]], value: "0" });
      const form = el("form", { class: "kit-form", autocomplete: "off" },
        el("div", { class: "kit-grid" }, K.field({ label: "Name", control: name, hint: "Lower-case letters, digits, - and _." }), K.field({ label: "Expires", control: ttl }),
          K.field({ label: "Default index", control: index, hint: "For an event that names none." }), (() => { const f = K.field({ label: "Default sourcetype", control: sourcetype, hint: "For an event that names none." }); f.append(dl); return f; })(),
          K.field({ label: "Default source", control: source }), K.field({ label: "Fixed host", control: host })),
        K.groupField({ label: "May write to", control: indexes, hint: "Empty: any index. Others land in its default index, marked index_denied.", wide: true }),
        el("div", { class: "kit-actions" }, K.button("Add token", { kind: "primary", icon: "plus", type: "submit" })));
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        const r = await api(`/api/inputs/${enc(input.id)}/tokens`, { body: { name: name.value.trim(), index: index.value.trim(), sourcetype: sourcetype.value.trim(), source: source.value.trim(), host: host.value.trim(), indexes: indexes.values, ttl_hours: Number(ttl.value) } });
        if (!r.ok) { say(r.body.error); return; }
        pendingSecret = { name: r.body.token.name, secret: r.body.secret };
        tokensView(b, input);
      });
      parts.push(K.section({ id: "ip-newtoken", title: "New token", icon: "plus", intro: "For one team or application. Its secret is shown once, when it is made.", children: [form] }));
    }
    b.replaceChildren(el("div", { class: "kit-page ip-page" }, ...parts));
  }

  // ---- the Apps view (apps.js) --------------------------------------------------------------
  function appsView(b) {
    const inner = el("div", { class: "ip-apps" });
    b.replaceChildren(el("div", { class: "kit-page ip-page" },
      K.pageHeader({ title: "Apps", icon: "layers", docs: "APPS.md", lead: "Apps bring connectors for cloud and SaaS services (Okta, GitHub, AWS, Google Cloud...), with the sourcetypes, dashboards and saved searches that go with them. Install one here, then add a connector input with Add data.",
        actions: [can("inputs.write") ? K.button("Add a connector input", { kind: "primary", icon: "plus", href: "#inputs/connector/new" }) : null, K.button("Back to inputs", { kind: "ghost", icon: "next", href: "#inputs" })].filter(Boolean) }),
      inner));
    if (window.LoglineApps) window.LoglineApps.renderApps(inner);
  }

  window.LoglineInputs = { render };
})();
