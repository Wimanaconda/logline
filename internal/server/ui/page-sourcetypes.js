/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings > Sourcetypes and Settings > Workbench (docs/INGESTION.md,
   "Sourcetypes", "The sourcetype library", "The workbench"). Built from
   the settings kit (kit.js, page-sourcetypes.css):

   - Sourcetypes leads with "What is this data?": paste lines, Guess
     (POST /api/sourcetypes/guess) ranks the host's sourcetypes and the
     library's entries, the best ones as cards with how well they fit and
     the fields each reads; Try runs the lines through Vector
     (POST /api/sourcetypes/try) and Use it imports or points to Inputs.
     Then the catalog: the host's sourcetypes and the library as cards,
     grouped by family, searchable and filtered. #settings/sourcetypes/NAME
     opens one: what it is, its fields and samples, the inputs that use
     it, Try, Import, the workbench, a newer version's review and its VRL.
   - Workbench: a sourcetype written as a form in steps (start, sample
     lines, how a line is read, the common names, search time, custom
     VRL), tried through Vector unsaved and saved
     (PUT /api/sourcetypes/{name}), with a bar to run and save that stays
     in view.

   app.js's helpers come from window.Logline; the kit's are there too. */
(function () {
  "use strict";
  const L = window.Logline;
  const K = L;
  const { el, api, can, fmtNum } = L;

  const isAdmin = () => can("sourcetypes.write");
  const canBench = () => can("sourcetypes.workbench");
  const mono = (t) => el("span", { class: "kit-mono", text: t });
  const plural = (n, one, many) => `${fmtNum(n)} ${n === 1 ? one : many || one + "s"}`;
  const applyNote = "It reaches Vector when the configuration is applied: Apply on the Inputs page, or logline vector apply on the host.";

  // ---- families -------------------------------------------------------------------------
  // The library's categories, and the host's own sourcetypes, as the
  // families a person looks for: what kind of thing writes the log.
  const FAMILIES = [
    { id: "yours", title: "Yours", icon: "edit", text: "Written on this host, or a built-in one you changed." },
    { id: "network", title: "Network and firewalls", icon: "network", text: "Firewalls, routers, DNS and DHCP servers." },
    { id: "linux", title: "Linux and Unix", icon: "terminal", text: "System logs, sign-ins, cron, the audit log." },
    { id: "windows", title: "Windows", icon: "grid", text: "Windows event logs, as collectors and shippers send them." },
    { id: "web", title: "Web servers and proxies", icon: "globe", text: "Access and error logs of web servers and load balancers." },
    { id: "cloud", title: "Cloud and containers", icon: "cloud", text: "Cloud audit trails, containers and virtual machines." },
    { id: "security", title: "Security tools", icon: "shield", text: "Intrusion detection, identity providers, audit logs." },
    { id: "apps", title: "Apps, databases and mail", icon: "layers", text: "Application frameworks, databases, queues and mail servers." },
    { id: "generic", title: "Generic formats", icon: "file", text: "Any JSON, key=value, CSV, XML, syslog, CEF or LEEF log." },
    { id: "platform", title: "Logline's own", icon: "pulse", text: "The engine's, Vector's and ClickHouse's own logs." },
  ];
  const FAMILY = Object.fromEntries(FAMILIES.map((f) => [f.id, f]));
  const GENERIC = new Set(["json", "kv", "cef", "csv", "xml", "syslog", "leef"]);
  const PLATFORM = (n) => n.startsWith("logline:") || n === "vector" || n === "clickhouse:server";
  function familyOf(item) {
    const n = item.name;
    if (GENERIC.has(n)) return "generic";
    if (PLATFORM(n)) return "platform";
    if (!item.category) return item.host && !item.host.builtin ? "yours" : "generic";
    if (/windows/.test(n)) return "windows";
    switch (item.category) {
      case "network": return "network";
      case "os": return "linux";
      case "web": return "web";
      case "cloud": case "containers": case "virtualization": return "cloud";
      case "security": return "security";
      default: return "apps";
    }
  }

  // The decoders in plain words: what reads the line first.
  const DECODER_WORDS = {
    none: "Kept as it is", json: "JSON", syslog: "Syslog header", kv: "key=value pairs", cef: "CEF", csv: "CSV", xml: "XML", regex: "A pattern (regex)",
  };

  // Lines to try the guess on, one of each kind.
  const EXAMPLES = [
    { label: "Linux sign-in (syslog)", lines: ["<34>Oct 11 22:14:15 mymachine su[12345]: 'su root' failed for lonvick on /dev/pts/8", "<38>Nov  5 14:22:01 bastion sshd[4242]: Failed password for invalid user admin from 203.0.113.9 port 50522 ssh2"] },
    { label: "Web server access", lines: ['203.0.113.9 - - [05/Nov/2026:14:22:01 +0000] "GET /index.html HTTP/1.1" 200 612 "-" "Mozilla/5.0 (X11; Linux x86_64)"'] },
    { label: "An app's JSON", lines: ['{"time":"2026-11-05T14:22:01Z","level":"info","msg":"user logged in","user":"bob","duration_ms":42}'] },
    { label: "Firewall (FortiGate)", lines: ['date=2026-11-05 time=14:22:01 devname="FGT60F" devid="FGT60FTK1234" logid="0000000013" type="traffic" subtype="forward" level="notice" srcip=10.0.1.5 srcport=51234 dstip=203.0.113.9 dstport=443 action="accept" policyid=1 sentbyte=1200 rcvdbyte=5400'] },
    { label: "CEF", lines: ["CEF:0|Example|Gateway|1.0|100|Login failed|5|src=203.0.113.9 suser=bob act=blocked"] },
    { label: "CSV", lines: ["2026-11-05T14:22:01Z,web-03,GET,/index.html,200,512", "2026-11-05T14:22:02Z,web-03,POST,/login,302,0"] },
  ];

  // ---- the data ----------------------------------------------------------------------------
  // One catalog of the host's sourcetypes and the library's entries: a
  // library entry the host has under its own name is one item.
  async function load() {
    const [sts, lib, ins] = await Promise.all([api("/api/sourcetypes"), api("/api/library"), api("/api/inputs")]);
    if (!sts.ok) return { error: sts.body.error };
    const items = new Map();
    for (const e of lib.ok ? lib.body.entries || [] : []) {
      items.set(e.name, { name: e.name, title: e.title, description: e.description, category: e.category, cim: e.cim || [], version: e.version,
        entry: e, host: null });
    }
    for (const s of sts.body.sourcetypes || []) {
      const it = items.get(s.name) || { name: s.name, title: "", description: "", category: "", cim: [], entry: null };
      it.host = s;
      if (!it.description) it.description = s.description || "";
      items.set(s.name, it);
    }
    // Who gives their events each sourcetype: inputs and HEC tokens.
    const used = {};
    for (const i of ins.ok ? ins.body.inputs || [] : []) {
      if (i.sourcetype) (used[i.sourcetype] = used[i.sourcetype] || []).push({ kind: "input", id: i.id, type: i.type });
      for (const t of i.tokens || []) if (t.sourcetype) (used[t.sourcetype] = used[t.sourcetype] || []).push({ kind: "token", id: `${i.id}/${t.name}`, type: i.type });
    }
    const list = [...items.values()];
    // A copy imported under another name belongs where its recipe does.
    for (const it of list) {
      const from = !it.entry && it.host && it.host.library ? items.get(it.host.library.entry) : null;
      if (from && from.entry) { it.category = from.category; it.title = it.title || `${from.title} (your copy)`; it.cim = from.cim; }
    }
    for (const it of list) {
      it.family = familyOf(it);
      it.used = used[it.name] || [];
      it.update = !!(it.host && it.host.library && it.host.library.update);
    }
    return { list, cim: sts.body.cim || {}, inputsKnown: ins.ok, libraryError: lib.ok ? "" : lib.body.error };
  }

  // origin says where an item comes from, as a chip.
  function origin(it) {
    const h = it.host;
    if (h && h.library) return { state: "ok", text: h.library.missing ? "Imported (entry gone)" : `Imported v${h.library.imported}` };
    if (h && h.builtin) return { state: "ok", text: "Built in" };
    if (h) return { state: "info", text: it.entry ? "Yours, over the built-in" : "Yours" };
    if (it.entry && (it.entry.imported_as || []).length) return { state: "info", text: `Copied as ${it.entry.imported_as.join(", ")}` };
    return { state: "off", text: "In the library" };
  }

  // ---- Settings > Sourcetypes ------------------------------------------------------------
  async function renderSourcetypesPage(box) {
    box = box || document.getElementById("sourcetypes-body");
    const parts = location.hash.replace(/^#/, "").split("?")[0].split("/");
    const one = parts[0] === "settings" && parts[1] === "sourcetypes" && parts[2] ? decodeURIComponent(parts.slice(2).join("/")) : "";
    box.replaceChildren(el("p", { class: "kit-muted", text: "Loading..." }));
    const data = await load();
    if (data.error) return L.failed(box, data.error);
    if (one) return detailPage(box, data, one);
    listPage(box, data);
  }

  // The list keeps its search and filter while the page is redrawn.
  const view = { q: "", family: "", show: "all", lines: "", open: new Set() };
  // A family shows this many cards until it is opened, while the whole
  // catalog is in view: one row on a wide screen.
  const FOLD = 4;

  function listPage(box, data) {
    const list = data.list;
    const onHost = list.filter((x) => x.host);
    const builtins = onHost.filter((x) => x.host.builtin).length;
    const imported = onHost.filter((x) => x.host.library).length;
    const own = onHost.length - builtins - imported;
    const inUse = list.filter((x) => x.used.length).length;
    const users = list.reduce((n, x) => n + x.used.length, 0);
    const entries = list.filter((x) => x.entry);
    const updates = list.filter((x) => x.update);
    const libBox = el("div");
    const drawLib = () => libBox.replaceChildren(libraryView(data, drawLib));

    const cards = K.statusRow([
      K.statusCard({ state: "ok", stateText: "Ready", icon: "tag", title: "On this host", value: plural(onHost.length, "sourcetype"),
        detail: `${fmtNum(builtins)} built in, ${fmtNum(imported)} imported from the library, ${fmtNum(own)} of your own.` }),
      K.statusCard({ state: inUse ? "ok" : "off", stateText: inUse ? "In use" : "None yet", icon: "plug", title: "In use",
        value: inUse ? plural(inUse, "sourcetype") : "Not yet",
        detail: !data.inputsKnown ? "The inputs could not be read." : inUse ? `Given to the events of ${plural(users, "input or token", "inputs and tokens")}.` : "No input gives its events a sourcetype yet.",
        action: { label: "Inputs", kind: "link", href: "#inputs" } }),
      K.statusCard({ state: entries.length ? "ok" : "warn", stateText: entries.length ? "Ready" : "Unavailable", icon: "book", title: "Library",
        value: plural(entries.length, "recipe"), detail: data.libraryError || "Each one written from the format's documentation and tested with sample events." }),
      K.statusCard({ state: updates.length ? "warn" : "ok", stateText: updates.length ? "Waiting" : "Up to date", icon: "refresh", title: "Library updates",
        value: updates.length ? plural(updates.length, "newer version") : "None waiting",
        detail: updates.length ? `For ${updates.map((x) => x.name).join(", ")}: review what changed before you take it.` : "Your imported copies match the library.",
        action: updates.length ? { label: "Review", onClick: () => { view.show = "updates"; view.family = ""; drawLib(); jump("st-library"); } } : null }),
    ]);

    drawLib();
    box.replaceChildren(el("div", { class: "kit-page st-page" },
      K.pageHeader({
        title: "Sourcetypes", icon: "tag", docs: "INGESTION.md",
        lead: "A sourcetype says what kind of log a line is and how to read it: which fields to pull out and where its time is. Every input gives its events one. Paste a few lines to find the right one, or browse the library of ready-made ones.",
        actions: [canBench() ? K.button("Build your own", { icon: "sliders", href: "#settings/workbench" }) : null],
      }),
      canBench() ? guessSection(data) : null,
      cards,
      K.section({ id: "st-library", title: "All sourcetypes", icon: "grid",
        intro: "This host's sourcetypes and the library's recipes in one place, by the kind of thing that writes the log. Open one to see its fields, a sample and where it is used.",
        children: [libBox] })));
  }

  const jump = (id) => {
    const n = document.getElementById(id);
    if (n) n.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "start" });
  };
  const detailHref = (name) => "#settings/sourcetypes/" + encodeURIComponent(name);

  // ---- What is this data? ----------------------------------------------------------------
  function guessSection(data) {
    const lines = el("textarea", { class: "st-paste", rows: "6", spellcheck: "false", "aria-label": "Sample lines",
      placeholder: "Paste a few lines of the log here, one event per line (up to 200).\nExample: <34>Oct 11 22:14:15 mymachine su[12345]: 'su root' failed for lonvick on /dev/pts/8" });
    lines.value = view.lines;
    lines.addEventListener("input", () => { view.lines = lines.value; count(); });
    const counter = el("span", { class: "kit-hint st-count", "aria-live": "polite" });
    const count = () => { const n = pasted().length; counter.textContent = n ? plural(n, "line") : ""; };
    const pasted = () => lines.value.split("\n").map((l) => l.replace(/\r$/, "")).filter((l) => l.trim());
    const out = el("div", { class: "st-guess-out" });
    const go = K.button("Guess", { kind: "primary", size: "lg", icon: "sparkle" });
    const run = async () => {
      const ls = pasted();
      if (!ls.length) { out.replaceChildren(K.callout({ state: "warn", title: "Paste some lines first.", text: "A few lines of the log, as they arrive; or pick one of the examples." })); lines.focus(); return; }
      go.disabled = true;
      out.replaceChildren(el("p", { class: "kit-muted", role: "status", text: "Reading your lines..." }));
      const r = await api("/api/sourcetypes/guess", { body: { lines: ls.slice(0, 200) } });
      go.disabled = false;
      if (!r.ok) { out.replaceChildren(K.callout({ state: "error", title: "The guess failed.", text: r.body.error })); return; }
      out.replaceChildren(matches(data, r.body, ls));
      out.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth", block: "nearest" });
    };
    go.addEventListener("click", run);
    lines.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } });
    const examples = el("div", { class: "st-examples", role: "group", "aria-label": "Examples" },
      el("span", { class: "kit-hint", text: "Or try an example:" }),
      ...EXAMPLES.map((x) => el("button", { type: "button", class: "st-example", text: x.label, onclick: () => { lines.value = x.lines.join("\n"); view.lines = lines.value; count(); run(); } })));
    count();
    return K.section({ id: "st-guess", title: "What is this data?", icon: "sparkle",
      intro: "Paste a few lines and Guess ranks the sourcetypes that could read them, with the fields each one pulls out. Try runs your lines through the real parser before you use one.",
      children: [
        el("div", { class: "st-guess" },
          el("div", { class: "st-guess-in" }, lines,
            el("div", { class: "st-guess-bar" }, go, el("span", { class: "kit-hint", text: "Ctrl+Enter guesses too." }), el("span", { class: "kit-spacer" }), counter)),
          examples),
        out] });
  }

  // fit words a guess score for people: it ranks, it is not a probability.
  // The JSON and key=value shapes score lower than a pattern that
  // matches, so a best match well ahead of the next one is a good fit
  // whatever its score.
  const fit = (s, lead) => (s >= 0.55 ? { word: "Strong fit", cls: "is-strong" } : s >= 0.3 || lead ? { word: "Good fit", cls: "is-good" } : { word: "Possible fit", cls: "is-fair" });
  const leads = (cands, i) => i === 0 && cands.length > 0 && (cands.length === 1 || cands[0].score >= cands[1].score * 1.4) && cands[0].score >= 0.15;

  function fitMeter(score, lead) {
    const f = fit(score, lead);
    const fill = el("span", { class: "st-fit-fill" });
    fill.style.setProperty("width", Math.max(4, Math.min(100, score * 100)).toFixed(0) + "%");
    return el("div", { class: "st-fit " + f.cls },
      el("div", { class: "st-fit-head" }, el("span", { class: "st-fit-word", text: f.word }), el("span", { class: "st-fit-num", text: score.toFixed(2) })),
      el("div", { class: "st-fit-track", role: "meter", "aria-valuemin": "0", "aria-valuemax": "1", "aria-valuenow": score.toFixed(2), "aria-label": "How well it fits", "aria-valuetext": `${f.word}, ${score.toFixed(2)} of 1` }, fill));
  }

  // matches draws the guess: the best three as cards, the rest folded.
  function matches(data, body, lines) {
    const cands = body.candidates || [];
    if (!cands.length) {
      return K.emptyState({ art: "target", title: "Nothing here fits these lines yet.",
        text: `None of this host's sourcetypes or the library's recipes reads these ${plural(body.lines, "line")}. Build one for them in the workbench: start from the lines, pick how a line is read, and try it as you go.`,
        action: canBench() ? { label: "Build one for these lines", icon: "sliders", onClick: () => openWorkbench({ lines }) } : null });
    }
    const trial = el("div", { class: "st-trial-box", "aria-live": "polite" });
    const top = cands.slice(0, 3), rest = cands.slice(3);
    const generic = GENERIC.has(cands[0].name) && !cands[0].library;
    const wrap = el("div", { class: "st-matches" },
      el("p", { class: "st-matches-lead" }, el("strong", { text: cands.length === 1 ? "1 sourcetype fits" : `${fmtNum(cands.length)} sourcetypes fit` }),
        ` your ${plural(body.lines, "line")}, best first.`, K.tip("The fit is how much of each sourcetype's way of reading a line works on yours: its decoder, its patterns and the fields it knows. It ranks them; it is not a probability. Try shows what it really makes of your lines.", "About the fit")),
      generic ? K.callout({ state: "info", title: `Nothing more specific than ${cands[0].name} fits.`, text: `The generic ${cands[0].name} sourcetype reads every ${cands[0].name === "kv" ? "key=value pair" : cands[0].name === "csv" ? "value" : cands[0].name === "xml" ? "element" : "key"} as a field. When this log comes from a product the library does not know, it is a good start; the workbench can name its fields.` }) : null,
      el("div", { class: "st-match-grid" }, ...top.map((c, i) => matchCard(data, c, i, lines, trial, leads(cands, i)))),
      rest.length ? restList(data, rest, lines, trial) : null,
      trial);
    return wrap;
  }

  function matchCard(data, c, i, lines, trial, lead) {
    const it = data.list.find((x) => x.name === c.name);
    const prev = c.preview || [];
    const shown = prev.slice(0, 8);
    const fieldsBox = el("dl", { class: "st-preview" }, ...shown.map((f) => el("div", { class: "st-pv" }, el("dt", { text: f.name }), el("dd", { text: f.value }))));
    let more = null;
    if (prev.length > shown.length) {
      more = el("button", { type: "button", class: "kit-link st-pv-more", text: `Show ${prev.length - shown.length} more` });
      more.addEventListener("click", () => { fieldsBox.replaceChildren(...prev.map((f) => el("div", { class: "st-pv" }, el("dt", { text: f.name }), el("dd", { text: f.value })))); more.remove(); });
    }
    const where = c.library ? { state: "off", text: "In the library" } : { state: "ok", text: "On this host" };
    const useBtn = useAction(c, it, trial);
    const card = el("article", { class: "st-match" + (i === 0 ? " is-best" : "") },
      el("div", { class: "st-match-top" },
        el("span", { class: "st-rank", "aria-hidden": "true", text: String(i + 1) }),
        el("div", { class: "st-match-name" },
          el("h4", { text: c.title || c.name }),
          c.title ? mono(c.name) : null),
        i === 0 ? el("span", { class: "st-best", text: "Best match" }) : null),
      fitMeter(c.score, lead),
      el("div", { class: "st-match-chips" }, K.chip(where.state, where.text), ...(c.cim || []).map((m) => el("span", { class: "st-tagchip", title: "A Common Information Model data model it fills", text: m.replace(/_/g, " ") }))),
      el("p", { class: "st-why" }, el("span", { class: "kit-sr", text: "Why: " }), whyWords(c, lines.length)),
      prev.length ? el("div", { class: "st-fields-label" }, el("span", { text: "Fields it reads from your lines" }),
        K.tip("A first look, read here before the sourcetype's own renaming: Try runs the real parser and shows the final fields.", "About these fields")) : el("p", { class: "kit-hint", text: "It reads the lines as they are, without fields of its own." }),
      prev.length ? fieldsBox : null,
      more,
      el("div", { class: "st-match-actions" },
        K.button("Try it", { kind: i === 0 ? "primary" : "", icon: "play", size: "sm", onClick: () => tryCandidate(c, lines, trial) }),
        useBtn,
        el("a", { class: "kit-link", href: detailHref(c.name), text: "Details" })));
    return card;
  }

  // whyWords says the guess's reason in plain words.
  function whyWords(c, n) {
    const parts = [];
    if (c.decoded != null && n) parts.push(c.decoded === n ? `reads all ${plural(n, "line")}` : `reads ${fmtNum(c.decoded)} of ${plural(n, "line")}`);
    if (c.extracted) parts.push(`its patterns match ${plural(c.extracted, "line")}`);
    if (c.fields) parts.push(`${plural(c.fields, "field")} it knows appear`);
    return parts.length ? parts.join(", ").replace(/^./, (x) => x.toUpperCase()) + "." : c.why;
  }

  // useAction is the way to use a candidate: a library entry is imported
  // (an admin's), one of the host's is given to an input.
  function useAction(c, it, trial) {
    if (!c.library) return K.button("Use it", { icon: "plug", size: "sm", href: "#inputs", title: `Pick ${c.name} as the sourcetype when you add or edit an input` });
    if (!isAdmin()) return K.button("Use it", { icon: "plug", size: "sm", href: detailHref(c.name), title: "An admin imports it; its page shows how" });
    return K.button("Use it", { icon: "download", size: "sm", title: `Import ${c.name} into this host's sourcetypes`, onClick: async (e) => {
      const b = e.currentTarget;
      b.disabled = true;
      const r = await api(`/api/library/${encodeURIComponent(c.name)}/import`, { body: { as: "" } });
      b.disabled = false;
      trial.replaceChildren(r.ok
        ? K.callout({ state: "ok", title: `Imported ${r.body.sourcetype.name}.`, text: `Pick it as the sourcetype of an input. It is yours to change. ${applyNote}`, action: { label: "Go to Inputs", href: "#inputs" } })
        : K.callout({ state: "error", title: `${c.name} was not imported.`, text: r.body.error }));
      trial.scrollIntoView({ block: "nearest" });
    } });
  }

  function restList(data, rest, lines, trial) {
    const rows = rest.map((c) => el("li", { class: "st-rest-row" },
      el("div", { class: "st-rest-name" }, el("strong", { text: c.title || c.name }), c.title ? mono(c.name) : null),
      el("span", { class: "st-rest-fit" }, el("span", { class: "st-rest-bar", "aria-hidden": "true" }, barFill(c.score)), el("span", { class: "kit-hint", text: `${fit(c.score).word}, ${c.score.toFixed(2)}` })),
      el("span", { class: "st-rest-actions" },
        K.button("Try", { size: "sm", kind: "ghost", icon: "play", onClick: () => tryCandidate(c, lines, trial) }),
        el("a", { class: "kit-link", href: detailHref(c.name), text: "Details" }))));
    return el("details", { class: "st-rest" }, el("summary", null, K.icon("list", "sm"), el("span", { text: `${plural(rest.length, "other match", "other matches")}, weaker` })),
      el("ul", { class: "st-rest-list" }, ...rows));
  }
  const barFill = (score) => { const f = el("span"); f.style.setProperty("width", Math.max(4, Math.min(100, score * 100)).toFixed(0) + "%"); return f; };

  async function tryCandidate(c, lines, box) {
    const ls = lines.slice(0, 50);
    box.replaceChildren(el("p", { class: "kit-muted", role: "status", text: `Running your lines through Vector as ${c.name}...` }));
    box.scrollIntoView({ block: "nearest" });
    const t = await api("/api/sourcetypes/try", { body: c.library ? { library: c.name, lines: ls } : { sourcetype: c.name, lines: ls } });
    if (!t.ok) { box.replaceChildren(K.callout({ state: "error", title: `Vector could not try ${c.name}.`, text: t.body.error })); return; }
    box.replaceChildren(el("h4", { class: "st-trial-title" }, K.icon("play", "sm"), el("span", { text: `What ${c.name} makes of your lines` })),
      lines.length > 50 ? K.callout({ state: "info", text: `The first 50 of your ${fmtNum(lines.length)} lines were tried: a trial takes 50 at most.` }) : "",
      trialView(t.body.events, c.cim || []));
  }

  // ---- the catalog --------------------------------------------------------------------------
  function libraryView(data, redraw) {
    const q = view.q.trim().toLowerCase();
    const show = view.show;
    const keep = (x) => (show === "host" ? !!x.host : show === "library" ? !x.host : show === "updates" ? x.update : show === "used" ? x.used.length > 0 : true)
      && (!q || [x.name, x.title, x.description, x.category, FAMILY[x.family].title, ...(x.cim || [])].join(" ").toLowerCase().includes(q));
    const shown = data.list.filter(keep);
    const counts = {};
    for (const x of shown) counts[x.family] = (counts[x.family] || 0) + 1;
    const search = K.input({ type: "search", value: view.q, placeholder: "Search: nginx, firewall, Authentication...", "aria-label": "Search the sourcetypes" });
    search.addEventListener("input", () => {
      view.q = search.value;
      const pos = search.selectionStart;
      redraw();
      const s = document.querySelector("#st-library .st-search input");
      if (s) { s.focus(); try { s.setSelectionRange(pos, pos); } catch (e) { /* a search box may refuse */ } }
    });
    const showSel = K.select({ value: show, options: [["all", "Everything"], ["host", "On this host"], ["library", "Library, not imported"], ["used", "Used by an input"], ["updates", "With a newer version"]],
      onChange: (v) => { view.show = v; redraw(); }, attrs: { "aria-label": "Show" } });
    const famChips = el("div", { class: "st-fams", role: "group", "aria-label": "Families" },
      famButton("", "All", "grid", shown.length, redraw),
      ...FAMILIES.filter((f) => counts[f.id]).map((f) => famButton(f.id, f.title, f.icon, counts[f.id], redraw)));
    const fam = view.family && counts[view.family] ? view.family : "";
    // Folded only while everything is in view: a search, a filter or a
    // family shows all it finds.
    const folding = !fam && !q && show === "all";
    const groups = FAMILIES.filter((f) => (!fam || f.id === fam) && counts[f.id]).map((f) => {
      // The host's own first, then by name.
      const all = shown.filter((x) => x.family === f.id).sort((a, b) => (!!b.host - !!a.host) || (b.used.length - a.used.length) || a.name.localeCompare(b.name));
      const fold = folding && !view.open.has(f.id) && all.length > FOLD + 1;
      const ul = el("ul", { class: "st-cards", id: "st-cards-" + f.id }, ...(fold ? all.slice(0, FOLD) : all).map(itemCard));
      const more = fold ? el("button", { type: "button", class: "kit-link st-group-more", "aria-controls": ul.id, onclick: () => { view.open.add(f.id); ul.replaceChildren(...all.map(itemCard)); more.remove(); } },
        el("span", { text: `Show all ${fmtNum(all.length)}` }), K.icon("chevron", "sm")) : null;
      return el("section", { class: "st-group", "aria-labelledby": "st-g-" + f.id },
        el("h4", { class: "st-group-title", id: "st-g-" + f.id }, el("span", { class: "st-group-icon" }, K.icon(f.icon)), el("span", { text: f.title }), el("span", { class: "st-group-count", text: fmtNum(counts[f.id]) })),
        el("p", { class: "kit-hint st-group-text", text: f.text }), ul, more);
    });
    const empty = !shown.length ? K.emptyState({ art: "empty", title: q ? `Nothing matches "${view.q.trim()}".` : "Nothing to show here.",
      text: show !== "all" ? "The filter above hides the rest." : "Try fewer words, or a format's name.",
      action: { label: "Show everything", onClick: () => { view.q = ""; view.show = "all"; view.family = ""; redraw(); } } }) : null;
    return el("div", { class: "st-lib" },
      el("div", { class: "st-toolbar" }, el("div", { class: "st-search" }, K.icon("search"), search), K.field({ label: "Show", control: showSel })),
      famChips, empty, ...groups);
  }

  function famButton(id, title, ic, n, redraw) {
    const on = (view.family || "") === id;
    return el("button", { type: "button", class: "st-fam" + (on ? " is-on" : ""), "aria-pressed": String(on), onclick: () => { view.family = id; redraw(); } },
      K.icon(ic, "sm"), el("span", { text: title }), el("span", { class: "st-fam-n", text: fmtNum(n) }));
  }

  function itemCard(x) {
    const o = origin(x);
    const f = FAMILY[x.family];
    return el("li", { class: "st-card" + (x.host ? " is-host" : "") },
      el("a", { class: "st-card-link", href: detailHref(x.name) },
        el("div", { class: "st-card-top" },
          el("span", { class: "st-card-icon" }, K.icon(f.icon)),
          el("div", { class: "st-card-name" }, el("strong", { text: x.title || x.name }), x.title ? mono(x.name) : null)),
        x.description ? el("p", { class: "st-card-desc", text: firstSentence(x.description) }) : null,
        el("div", { class: "st-card-chips" }, K.chip(o.state, o.text),
          x.update ? K.chip("warn", `v${x.host.library.latest} is out`) : null,
          x.used.length ? el("span", { class: "st-tagchip", text: `Used by ${plural(x.used.length, "input")}` }) : null,
          ...(x.cim || []).slice(0, 2).map((m) => el("span", { class: "st-tagchip", text: m.replace(/_/g, " ") })))));
  }
  // The first sentence of a description; the card clamps it to two lines.
  const firstSentence = (s) => { const t = String(s).split(/(?<=\.)\s/)[0]; return t.length > 220 ? t.slice(0, 217) + "..." : t; };

  // ---- one sourcetype ------------------------------------------------------------------------
  async function detailPage(box, data, name) {
    const it = data.list.find((x) => x.name === name);
    const back = el("a", { class: "kit-link st-back", href: "#settings/sourcetypes" }, K.icon("next", "sm st-back-ic"), el("span", { text: "All sourcetypes" }));
    if (!it) {
      box.replaceChildren(el("div", { class: "kit-page st-page" }, back, K.emptyState({ art: "empty", title: `There is no sourcetype ${name}.`, text: "It may have been deleted, or the link is old.",
        action: { label: "All sourcetypes", href: "#settings/sourcetypes" } })));
      return;
    }
    const [libR, stR] = await Promise.all([it.entry ? api(`/api/library/${encodeURIComponent(name)}`) : null, it.host ? api(`/api/sourcetypes/${encodeURIComponent(name)}`) : null]);
    const entry = libR && libR.ok ? libR.body.entry : null;
    const def = stR && stR.ok ? stR.body.sourcetype : null;
    const vrl = (stR && stR.ok && stR.body.vrl) || (libR && libR.ok && libR.body.vrl) || "";
    const st = def || entry || {};
    const f = FAMILY[it.family];
    const o = origin(it);
    const msg = el("div", { class: "kit-callouts", "aria-live": "polite" });
    const say = (state, title, text, action) => { msg.replaceChildren(K.callout({ state, title, text, action })); msg.scrollIntoView({ block: "nearest" }); };

    // The fields: the entry's list, or what the definition names.
    const fields = entry ? entry.fields || [] : namedFields(st);
    const samples = entry && !entry.sample_events ? entry.samples || [] : [];

    const facts = K.kvGrid([
      ["Reads a line as", DECODER_WORDS[st.decoder || "none"] || st.decoder],
      ["Family", f.title],
      ["Where it comes from", o.text],
      entry ? ["Library version", `v${entry.version}`] : null,
      (st.cim && st.cim.models && st.cim.models.length) || (it.cim || []).length ? ["Common names (CIM)", ((st.cim && st.cim.models) || it.cim).map((m) => m.replace(/_/g, " ")).join(", ")] : null,
      st.timestamp && st.timestamp.field ? ["Event time from", el("span", null, mono(st.timestamp.field), st.timestamp.format ? el("span", { class: "kit-hint", text: ` as ${st.timestamp.format}` }) : null)] : null,
      st.multiline ? ["Events of several lines", el("span", null, "Start at ", mono(st.multiline))] : null,
    ]);

    const sections = [];
    sections.push(K.section({ id: "st-about", title: "What it is", icon: f.icon,
      children: [el("p", { class: "st-desc", text: it.description || "No description." }), facts,
        entry && entry.docs && entry.docs.length ? el("p", { class: "kit-hint st-docs" }, "Written from: ", ...entry.docs.flatMap((d, i) => [i ? ", " : "", el("a", { href: d, target: "_blank", rel: "noopener noreferrer", text: d.replace(/^https:\/\//, "").replace(/\/$/, "") })])) : null] }));

    const upgradeBox = el("div");
    if (it.update) sections.push(K.section({ id: "st-upgrade", title: `Version ${it.host.library.latest} is out`, icon: "refresh", status: { state: "warn", text: "Waiting" },
      intro: "The library has a newer version of this recipe. See what changed, then take it or keep yours.", children: [upgradeBox] }));
    sections.push(K.section({ id: "st-fields", title: "Fields it pulls out", icon: "table",
      intro: fields.length ? `${plural(fields.length, "field")} its events get, as they are named in searches.` : "It names no fields of its own: its decoder's keys become the fields.",
      children: fields.length ? [el("ul", { class: "st-field-list" }, ...fields.map((x) => el("li", null, mono(x))))] : [] }));

    if (samples.length || (entry && entry.sample_events)) {
      sections.push(K.section({ id: "st-sample", title: "What its data looks like", icon: "file",
        intro: entry.sample_events ? "Its samples are journal records, not lines: paste lines of your own below to try it." : `${plural(Math.min(samples.length, 4), "sample")} of its own, written from the format's documentation.`,
        children: samples.length ? [el("pre", { class: "st-sample", tabindex: "0", "aria-label": "Sample events", text: samples.slice(0, 4).join("\n") })] : [] }));
    }

    sections.push(K.section({ id: "st-used", title: "Where it is used", icon: "plug",
      status: it.used.length ? { state: "ok", text: "In use" } : { state: "off", text: "Not used" },
      intro: "The inputs and HEC tokens that give their events this sourcetype.",
      children: [it.used.length ? el("ul", { class: "st-used" }, ...it.used.map((u) => el("li", null, K.icon(u.kind === "token" ? "key" : "plug", "sm"), el("span", { text: u.kind === "token" ? "Token " : "Input " }), mono(u.id), u.type ? el("span", { class: "kit-hint", text: ` (${u.type})` }) : null)))
        : el("p", { class: "kit-hint" }, it.host ? "No input uses it yet. Pick it as the sourcetype when you add or edit an input. " : "Import it first; then pick it when you add or edit an input. ", el("a", { href: "#inputs", text: "Inputs" }))] }));

    if (canBench()) sections.push(trySection(it, entry, samples));


    // Make it yours: import, the workbench.
    const actions = [];
    if (entry && isAdmin()) {
      // A copy under the entry's own name is there already: another one
      // needs a name of its own.
      const copies = (it.entry && it.entry.imported_as) || [];
      const taken = !!(it.host && !it.host.builtin);
      const as = K.input({ placeholder: taken ? entry.name + "_2" : entry.name, "aria-label": "Import under the name" });
      const imp = K.button(it.host && it.host.builtin ? "Import a copy to change" : copies.length ? "Import another copy" : "Import it", { kind: taken ? "" : "primary", icon: "download" });
      imp.addEventListener("click", async () => {
        if (taken && !as.value.trim()) { more.open = true; as.focus(); say("warn", "Give the copy a name of its own.", `This host has ${entry.name} already; another copy needs another name.`); return; }
        imp.disabled = true;
        const r = await api(`/api/library/${encodeURIComponent(entry.name)}/import`, { body: { as: as.value.trim() } });
        imp.disabled = false;
        if (!r.ok) { say("error", "Not imported.", r.body.error); return; }
        say("ok", `Imported as ${r.body.sourcetype.name}, library version ${entry.version}.`, `It is yours to change. ${applyNote}`, { label: "Go to Inputs", href: "#inputs" });
      });
      const more = el("details", { class: "st-more", open: taken ? "" : null }, el("summary", null, K.icon("sliders", "sm"), el("span", { text: "Import under another name" })),
        K.field({ label: "Name", hint: taken ? "A name this host does not have yet. Letters, digits, : _ . and -." : "Empty keeps the library's name. Letters, digits, : _ . and -.", control: as }));
      actions.push(el("div", { class: "st-make" },
        el("div", { class: "st-make-main" }, imp, el("p", { class: "kit-hint", text: entry.builtin ? "This one ships built in. Importing makes a copy of your own that replaces the built-in one."
          : taken ? `This host has it as ${entry.name}${copies.length > 1 ? ` (and ${copies.filter((c) => c !== entry.name).join(", ")})` : ""}. Another copy, under another name, can be changed apart from it.`
          : "Importing copies it into this host's sourcetypes, where inputs can use it and you can change it." })),
        more));
    }
    if (canBench()) {
      const editable = it.host && !it.host.builtin;
      actions.push(el("div", { class: "kit-actions" },
        K.button(editable && isAdmin() ? "Edit in the workbench" : "Open in the workbench", { icon: "sliders", onClick: () => openWorkbench(it.host ? { sourcetype: name } : { library: name }) }),
        it.host ? null : el("span", { class: "kit-hint", text: "Saving it there makes an imported copy you can change." })));
    }
    if (actions.length) sections.push(K.section({ id: "st-make", title: "Make it yours", icon: "edit",
      intro: "Use it as it is, or copy it and change how it reads a line.", children: actions }));

    if (vrl) sections.push(K.section({ id: "st-vrl", title: "What runs inside Vector", icon: "terminal", collapsible: true, open: false,
      intro: "The VRL program this sourcetype compiles to, for the curious and for debugging.",
      children: [el("pre", { class: "st-code", tabindex: "0", "aria-label": "VRL", text: vrl })] }));

    const chips = el("div", { class: "st-head-chips" }, K.chip(o.state, o.text), it.update ? K.chip("warn", `v${it.host.library.latest} is out`) : null,
      el("span", { class: "st-tagchip", text: DECODER_WORDS[st.decoder || "none"] || st.decoder }));
    box.replaceChildren(el("div", { class: "kit-page st-page st-detail" },
      back,
      K.pageHeader({ title: it.title || it.name, icon: f.icon, lead: el("span", null, it.title ? mono(it.name) : null, chips) }),
      msg, ...sections));
    if (it.update) loadUpgrade(name, upgradeBox, say);
  }

  // namedFields lists the fields a definition names: its regexes' groups,
  // its columns, the numeric ones and the time field.
  function namedFields(st) {
    const out = new Set();
    const groups = (re) => { for (const m of String(re || "").matchAll(/\(\?P?<([A-Za-z_][A-Za-z0-9_]*)>/g)) out.add(m[1]); };
    groups(st.regex);
    (st.extract || []).forEach(groups);
    (st.columns || []).forEach((c) => out.add(c));
    (st.numeric || []).forEach((c) => out.add(c));
    if (st.timestamp && st.timestamp.field) out.add(st.timestamp.field);
    if (st.decoder === "syslog") ["app", "pid", "severity", "facility", "msgid", "message"].forEach((c) => out.add(c));
    if (st.cim && st.cim.map) Object.keys(st.cim.map).forEach((c) => out.add(c));
    if (st.cim && st.cim.static) Object.keys(st.cim.static).forEach((c) => out.add(c));
    return [...out];
  }

  function trySection(it, entry, samples) {
    const lines = el("textarea", { class: "st-paste", rows: String(Math.min(8, Math.max(3, samples.length + 1))), spellcheck: "false", "aria-label": "Lines to try" ,
      placeholder: "Paste lines of your own, one event per line (up to 50)" });
    lines.value = samples.join("\n");
    const out = el("div", { "aria-live": "polite" });
    const run = async (body) => {
      out.replaceChildren(el("p", { class: "kit-muted", role: "status", text: "Running through Vector..." }));
      const r = await api("/api/sourcetypes/try", { body });
      if (!r.ok) { out.replaceChildren(K.callout({ state: "error", title: "Vector could not try it.", text: r.body.error })); return; }
      // Pasted lines for a file-input entry ran under the entry's sample
      // path; the fields that come from the path are that path's.
      const note = r.body.source ? K.callout({ state: "info", text: `Run as a ${r.body.input} input reading ${r.body.source}, so the fields taken from the file path are that sample path's; your own input takes them from its files.` }) : null;
      out.replaceChildren(...[trialView(r.body.events, entry && entry.cim ? entry.cim.models : it.cim || []), note].filter(Boolean));
    };
    const pastedLines = () => lines.value.split("\n").map((l) => l.replace(/\r$/, "")).filter((l) => l.trim());
    const target = it.host ? { sourcetype: it.name } : { library: it.name };
    const tryBtn = K.button("Try these lines", { kind: "primary", icon: "play", onClick: () => {
      const ls = pastedLines();
      if (!ls.length && entry) { run({ library: entry.name }); return; }
      if (!ls.length) { out.replaceChildren(K.callout({ state: "warn", title: "Paste some lines first." })); return; }
      run(Object.assign({}, target, { lines: ls.slice(0, 50) }));
    } });
    return K.section({ id: "st-try", title: "Try it", icon: "play",
      intro: "Runs the lines through Vector exactly as an input would, and shows the fields each event gets. Nothing is saved.",
      children: [lines, el("div", { class: "kit-actions" }, tryBtn,
        entry ? K.button("Try its own samples", { icon: "file", onClick: () => run({ library: entry.name }) }) : null,
        canBench() ? K.button("Build from these lines", { kind: "ghost", icon: "sliders", onClick: () => openWorkbench(Object.assign(it.host ? { sourcetype: it.name } : { library: it.name }, { lines: pastedLines() })) }) : null), out] });
  }

  async function loadUpgrade(name, box, say) {
    box.replaceChildren(el("p", { class: "kit-muted", text: "Loading what changed..." }));
    const res = await api(`/api/sourcetypes/${encodeURIComponent(name)}/upgrade`);
    if (!res.ok) { box.replaceChildren(K.callout({ state: "error", text: res.body.error })); return; }
    const st = res.body.state;
    const act = async (keep, btn) => {
      btn.disabled = true;
      const r = await api(`/api/sourcetypes/${encodeURIComponent(name)}/upgrade`, { body: { keep } });
      btn.disabled = false;
      if (!r.ok) { say("error", "Nothing changed.", r.body.error); return; }
      say("ok", keep ? "Kept as it is." : `Upgraded to version ${st.latest}.`, keep ? "This version will not be offered again; a later one will." : applyNote);
      box.replaceChildren(K.callout({ state: "ok", text: keep ? "Kept yours." : `Now on version ${st.latest}.` }));
    };
    const take = K.button(`Take version ${st.latest}`, { kind: "primary", icon: "download" });
    take.addEventListener("click", () => act(false, take));
    const keep = K.button("Keep mine", { icon: "check" });
    keep.addEventListener("click", () => act(true, keep));
    box.replaceChildren(
      el("p", { class: "kit-hint" }, `${st.entry} v${st.imported} to v${st.latest}:`),
      el("ul", { class: "st-changes" }, ...(st.changes || []).map((c) => el("li", null, el("strong", { text: `Version ${c.version}: ` }), c.note))),
      el("p", { class: "kit-hint", text: "Lines marked - are in your copy only and are dropped by an upgrade; lines marked + come with the new version." }),
      el("pre", { class: "st-code st-diff", tabindex: "0", "aria-label": "What changes" }, ...res.body.diff.map((l) => el("span", { class: l.op === "+" ? "add" : l.op === "-" ? "del" : "", text: `${l.op} ${l.text}\n` }))),
      isAdmin() ? el("div", { class: "kit-actions" }, take, keep) : el("p", { class: "kit-hint", text: "An admin can take it or keep yours." }));
  }

  // ---- what a trial made of the lines --------------------------------------------------------
  // Each event with its time, host and fields as chips, the fields the
  // search-time half adds, and the CIM gaps. A line the decoder could not
  // read says so on its row and above: it is stored as raw text with no
  // decoded fields.
  function trialView(events, models) {
    const failed = events.filter((t) => t.parse_error);
    const ok = events.length - failed.length;
    const allFields = new Set();
    for (const t of events) for (const k of Object.keys((t.event && t.event.fields) || {})) if (k !== "input_id") allFields.add(k);
    const head = failed.length
      ? K.callout({ state: "warn", title: `${fmtNum(failed.length)} of ${plural(events.length, "line")} not parsed.`,
        text: `The ${failed[0].parse_error.decoder} decoder cannot read ${failed.length === 1 ? "it" : "them"}, so ${failed.length === 1 ? "it would be" : "they would be"} stored as raw text with no decoded fields. Another sourcetype may fit better.` })
      : K.callout({ state: "ok", title: `All ${plural(events.length, "line")} parsed.`, text: `${plural(allFields.size, "field")} in all. Each event below shows the fields the events table gets for it.` });
    const summary = el("div", { class: "st-trial-sum" },
      K.bar([{ value: ok, state: "ok", text: "Parsed" }, { value: failed.length, state: "error", text: "Not parsed" }], { label: "Lines" }));
    const rows = events.map((t, i) => {
      const ev = t.event || {};
      const fs = Object.keys(ev.fields || {}).filter((k) => k !== "input_id").sort();
      const val = (v) => (typeof v === "object" ? JSON.stringify(v) : String(v));
      const st = t.search_time ? Object.keys(t.search_time).sort() : [];
      const missing = t.cim_missing ? Object.entries(t.cim_missing).map(([m, x]) => `${m.replace(/_/g, " ")}: missing ${x.join(", ")}`).join("; ") : "";
      return el("li", { class: "st-ev" + (t.parse_error ? " is-bad" : "") },
        el("div", { class: "st-ev-head" },
          el("span", { class: "st-ev-n", text: `#${i + 1}` }),
          K.chip(t.parse_error ? "error" : "ok", t.parse_error ? "Not parsed" : "Parsed"),
          el("span", { class: "st-ev-meta" }, K.icon("clock", "sm"), el("span", { text: ev._time ? L.fmtDate(ev._time) : "no time" })),
          el("span", { class: "st-ev-meta" }, K.icon("server", "sm"), el("span", { text: ev.host || "" })),
          models && models.length ? (missing ? K.chip("warn", "CIM gaps") : K.chip("ok", "CIM complete")) : null),
        t.parse_error ? el("p", { class: "st-ev-err", text: `The ${t.parse_error.decoder} decoder cannot read this line: ${t.parse_error.error}` }) : null,
        fs.length ? el("dl", { class: "st-preview st-ev-fields" }, ...fs.map((k) => el("div", { class: "st-pv" }, el("dt", { text: k }), el("dd", { text: val(ev.fields[k]) }))))
          : el("p", { class: "kit-hint", text: "No fields: the line is kept as it is." }),
        st.length ? el("div", { class: "st-ev-st" }, el("span", { class: "st-fields-label" }, el("span", { text: "Added when searched" })),
          el("dl", { class: "st-preview is-search" }, ...st.map((k) => el("div", { class: "st-pv" }, el("dt", { text: k }), el("dd", { text: val(t.search_time[k]) }))))) : null,
        missing ? el("p", { class: "kit-hint st-ev-cim", text: missing }) : null);
    });
    return el("div", { class: "st-trial" }, head, summary, el("ol", { class: "st-evs" }, ...rows));
  }

  // ---- the workbench ---------------------------------------------------------------------------
  // A sourcetype written out as a form, tried on sample lines through
  // Vector (POST /api/sourcetypes/try with the definition, unsaved) and
  // saved as one of the host's own (PUT /api/sourcetypes/{name}). It
  // starts blank, from one of the host's sourcetypes, or from a library
  // entry, which saves as an imported copy of it.
  const DECODERS = [
    { value: "none", label: "As it is", icon: "file", hint: "Keep the line whole; patterns below pull fields." },
    { value: "json", label: "JSON", icon: "layers", hint: "One JSON object; its keys become fields." },
    { value: "syslog", label: "Syslog", icon: "server", hint: "RFC 3164 or 5424 header, then the message." },
    { value: "kv", label: "key=value", icon: "list", hint: "Pairs like user=bob status=200 (logfmt)." },
    { value: "csv", label: "CSV", icon: "table", hint: "Comma-separated values, named by columns." },
    { value: "xml", label: "XML", icon: "filter", hint: "One XML document; elements become fields." },
    { value: "cef", label: "CEF", icon: "shield", hint: "ArcSight Common Event Format." },
    { value: "regex", label: "A pattern", icon: "search", hint: "A regex whose named groups become fields." },
  ];
  const TIP = {
    name: "How searches and inputs name it: sourcetype=myapp:access. Letters, digits, colon, underscore, dot and dash.",
    regex: "A regular expression (RE2, as Vector runs it) over the whole line. Every named group, (?P<name>...), becomes a field. An optional group that does not match is no field at all.",
    columns: "The names of the values, in order. Values past the last name are column4, column5 and so on by their place.",
    extract: "More regexes, one per line, run over the raw line after the decoder; every named group becomes a field. Use them to add fields to a JSON or syslog line.",
    multiline: "For a log whose events span lines, such as a stack trace: a line that matches starts a new event, the others continue it. A file input without its own takes it.",
    numeric: "Fields stored as numbers, so they sort and sum as numbers: bytes, status, duration.",
    tsField: "The field that holds the event's own time. Without one, the time from the transport (the syslog header, HEC) or the arrival is kept.",
    tsFormat: "strftime, such as %d/%b/%Y:%H:%M:%S %z. Empty tries ISO 8601, YYYY-MM-DD HH:MM:SS and epoch seconds or milliseconds.",
    tsTz: "The zone of a time written without one, such as UTC or Europe/Paris.",
    cim: "The Common Information Model gives the same meaning to fields across formats (src, dest, user, action), so one search or dashboard reads them all.",
    host: "The host the trial says the lines came from. Nothing is sent anywhere.",
  };
  let workbenchStart = null; // what the next render loads: {sourcetype} or {library}, with lines
  function openWorkbench(start) { workbenchStart = start; location.hash = "#settings/workbench"; }
  const pairLines = (m) => Object.entries(m || {}).map(([k, v]) => `${k} = ${v}`).join("\n");
  const parsePairs = (text) => {
    const out = {};
    for (const l of text.split("\n")) {
      const i = l.indexOf("=");
      if (i < 0 || !l.trim()) continue;
      const k = l.slice(0, i).trim(), v = l.slice(i + 1).trim();
      if (k) out[k] = v;
    }
    return Object.keys(out).length ? out : undefined;
  };
  const listOf = (text, sep) => text.split(sep).map((x) => x.trim()).filter(Boolean);
  const fieldName = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;

  async function renderWorkbench(box) {
    box = box || document.getElementById("workbench-body");
    box.replaceChildren(el("p", { class: "kit-muted", text: "Loading..." }));
    const [sts, lib] = await Promise.all([api("/api/sourcetypes"), api("/api/library")]);
    if (!sts.ok) return L.failed(box, sts.body.error);
    const cim = sts.body.cim || {};
    const own = sts.body.sourcetypes || [], entries = lib.ok ? lib.body.entries || [] : [];
    const start = workbenchStart; workbenchStart = null;

    // What is being edited: the definition's origin decides what Save does.
    let origin = { kind: "new" }; // new | own {builtin, library} | library {name, version}
    const f = {};
    const text = (name, attrs) => { f[name] = K.input(attrs); return f[name]; };
    const area = (name, rows, attrs) => { f[name] = el("textarea", Object.assign({ rows: String(rows), spellcheck: "false", class: "st-area" }, attrs)); return f[name]; };
    text("name", { placeholder: "myapp:access", pattern: "[A-Za-z0-9][A-Za-z0-9:_.\\-]{0,62}" });
    text("description", { placeholder: "What the source is and what the fields mean" });
    let decoder = "none";
    const decoderSeg = K.segmented({ name: "wb-decoder", label: "How a line is read", value: decoder, options: DECODERS, onChange: (v) => { decoder = v; syncDecoder(); } });
    area("regex", 2, { placeholder: "^(?P<timestamp>\\S+) (?P<level>[A-Z]+) (?P<message>.*)$" });
    const columns = K.chipField({ label: "Columns", placeholder: "time, host, method", addText: "Add",
      validate: (v) => (fieldName.test(v) ? "" : `${v} is not a field name: letters, digits and _, not starting with a digit.`) });
    area("extract", 3, { placeholder: "One regex per line, run against the raw line after the decoder; every named group becomes a field" });
    text("multiline", { placeholder: "^\\d{4}-\\d{2}-\\d{2} " });
    const numeric = K.chipField({ label: "Numeric fields", placeholder: "bytes, status, duration", validate: (v) => (fieldName.test(v) ? "" : `${v} is not a field name.`) });
    text("ts_field", { placeholder: "timestamp" });
    text("ts_format", { placeholder: "%d/%b/%Y:%H:%M:%S %z (empty: best effort)" });
    text("ts_tz", { placeholder: "UTC, Europe/Paris" });
    const models = Object.keys(cim).sort().map((m) => {
      const r = K.checkRow({ label: m.replace(/_/g, " "), desc: `Needs ${(cim[m].Required || []).join(", ") || "nothing in particular"}.`, name: "cim-" + m });
      r.control.value = m;
      return r;
    });
    area("cim_map", 3, { placeholder: "CIM field = extracted field, one per line:\nsrc = clientip\nhttp_method = method" });
    area("cim_static", 2, { placeholder: "CIM field = constant, one per line:\napp = sshd" });
    area("vrl", 4, { placeholder: "Custom VRL appended after the declarative parts; .fields holds the extracted fields" });
    area("st_extract", 3, { placeholder: "One regex per line, run against _raw when the events are searched; every named group becomes a field" });
    area("st_aliases", 2, { placeholder: "alias = field, one per line:\nsrc_ip = clientip" });
    area("st_calc", 2, { placeholder: "field = eval expression, one per line:\nkb = bytes / 1024" });
    area("st_lookups", 2, { placeholder: "a lookup command without the word, one per line:\nhosts host OUTPUT team AS owner" });
    area("lines", 7, { class: "st-paste", placeholder: "Sample lines (up to 50): one event per line, or split as a file input would when there is a multiline pattern" });
    text("host", { value: "test-host" });
    const F = K.field;
    const regexField = F({ label: "The pattern", tip: TIP.regex, hint: "Named groups, (?P<name>...), become fields.", control: f.regex, wide: true });
    const columnsField = K.groupField({ label: "Columns", tip: TIP.columns, hint: "Optional. Enter or Add takes a name; commas add several.", control: columns, wide: true });
    const syncDecoder = () => { regexField.hidden = decoder !== "regex"; columnsField.hidden = decoder !== "csv"; };

    const originNote = el("div");
    const msg = el("div", { class: "kit-callouts", "aria-live": "polite" });
    const say = (t, ok, title) => { msg.replaceChildren(K.callout({ state: ok ? "ok" : "error", title: title || null, text: t })); msg.scrollIntoView({ block: "nearest" }); };
    const out = el("div", { class: "st-wb-out", "aria-live": "polite" });
    const vrlPre = el("pre", { class: "st-code", tabindex: "0", "aria-label": "VRL" });
    const vrlBox = el("details", { class: "st-more", hidden: "" }, el("summary", null, K.icon("terminal", "sm"), el("span", { text: "The VRL it compiles to" })), vrlPre);
    const pickedModels = () => models.filter((r) => r.control.checked).map((r) => r.control.value);

    const fill = (st) => {
      f.name.value = st.name || ""; f.description.value = st.description || "";
      decoder = st.decoder || "none"; decoderSeg.value = decoder; f.regex.value = st.regex || "";
      columns.setValues(st.columns || []);
      f.extract.value = (st.extract || []).join("\n"); numeric.setValues(st.numeric || []);
      f.multiline.value = st.multiline || "";
      f.ts_field.value = st.timestamp ? st.timestamp.field || "" : ""; f.ts_format.value = st.timestamp ? st.timestamp.format || "" : ""; f.ts_tz.value = st.timestamp ? st.timestamp.timezone || "" : "";
      const picked = new Set(st.cim ? st.cim.models || [] : []);
      for (const r of models) r.control.checked = picked.has(r.control.value);
      f.cim_map.value = pairLines(st.cim && st.cim.map); f.cim_static.value = pairLines(st.cim && st.cim.static);
      f.vrl.value = st.vrl || "";
      const stt = st.search_time || {};
      f.st_extract.value = (stt.extract || []).join("\n"); f.st_aliases.value = pairLines(stt.aliases); f.st_calc.value = pairLines(stt.calculated); f.st_lookups.value = (stt.lookups || []).join("\n");
      syncDecoder();
      out.replaceChildren(); vrlBox.hidden = true; msg.replaceChildren();
      drawOrigin();
    };
    const collect = () => {
      const st = { name: f.name.value.trim(), description: f.description.value.trim() || undefined, decoder };
      if (st.decoder === "regex") st.regex = f.regex.value.trim();
      if (st.decoder === "csv" && columns.values.length) st.columns = columns.values;
      const extract = listOf(f.extract.value, "\n"); if (extract.length) st.extract = extract;
      if (numeric.values.length) st.numeric = numeric.values;
      if (f.multiline.value.trim()) st.multiline = f.multiline.value.trim();
      if (f.ts_field.value.trim()) st.timestamp = { field: f.ts_field.value.trim(), format: f.ts_format.value.trim() || undefined, timezone: f.ts_tz.value.trim() || undefined };
      const picked = pickedModels();
      const map = parsePairs(f.cim_map.value), stat = parsePairs(f.cim_static.value);
      if (picked.length || map || stat) st.cim = { models: picked, map, static: stat };
      if (f.vrl.value.trim()) st.vrl = f.vrl.value.trim();
      const stx = listOf(f.st_extract.value, "\n"), sta = parsePairs(f.st_aliases.value), stc = parsePairs(f.st_calc.value), stl = listOf(f.st_lookups.value, "\n");
      if (stx.length || sta || stc || stl.length) st.search_time = { extract: stx.length ? stx : undefined, aliases: sta, calculated: stc, lookups: stl.length ? stl : undefined };
      if (origin.kind === "library") st.library = { name: origin.name, version: origin.version };
      else if (origin.kind === "own" && origin.library) st.library = origin.library;
      return st;
    };
    const del = K.button("Delete", { kind: "danger", icon: "trash" });
    const drawOrigin = () => {
      const t = origin.kind === "new" ? { title: "A new sourcetype.", text: "Saving creates it under the name below." }
        : origin.kind === "library" ? { title: `From the library: ${origin.name} v${origin.version}.`, text: "Saving makes a copy of your own (an import) under the name below, which you can change and which is offered the recipe's newer versions." }
        : origin.builtin ? { title: `${origin.name} ships built in.`, text: "Saving under the same name overrides it with your version; under another name makes a new one." }
        : origin.library ? { title: `Your copy of ${origin.library.name} (version ${origin.library.version}).`, text: "Saving keeps that link, so a newer library version is still offered and its diff shows your changes." }
        : { title: `${origin.name}.`, text: "One of this host's own sourcetypes." };
      originNote.replaceChildren(K.callout({ state: "info", title: t.title, text: t.text }));
      del.hidden = !(isAdmin() && origin.kind === "own" && !origin.builtin);
    };
    const load = async (what) => {
      if (what.sourcetype) {
        const r = await api(`/api/sourcetypes/${encodeURIComponent(what.sourcetype)}`);
        if (!r.ok) { say(r.body.error, false); return; }
        origin = { kind: "own", name: what.sourcetype, builtin: !!r.body.builtin, library: r.body.sourcetype.library || null };
        fill(r.body.sourcetype);
      } else if (what.library) {
        const r = await api(`/api/library/${encodeURIComponent(what.library)}`);
        if (!r.ok) { say(r.body.error, false); return; }
        const e = r.body.entry;
        origin = { kind: "library", name: e.name, version: e.version };
        fill(e);
        if (!what.lines && !e.sample_events) f.lines.value = e.samples.join("\n");
      } else {
        origin = { kind: "new" };
        fill({});
      }
      if (what.lines && what.lines.length) f.lines.value = what.lines.join("\n");
    };

    // Start from: this host's sourcetypes, then the library.
    const pick = el("select", { class: "kit-select" }, el("option", { value: "", text: "A blank page" }),
      el("optgroup", { label: "This host" }, ...own.map((s) => el("option", { value: "own:" + s.name, text: s.name + (s.builtin ? " (built in)" : s.library ? " (from " + s.library.entry + ")" : "") }))),
      el("optgroup", { label: "The library" }, ...entries.map((e) => el("option", { value: "lib:" + e.name, text: `${e.name}: ${e.title}` }))));
    const loadBtn = K.button("Load", { icon: "download", onClick: () => { const v = pick.value; load(v.startsWith("own:") ? { sourcetype: v.slice(4) } : v.startsWith("lib:") ? { library: v.slice(4) } : {}); } });

    const run = async () => {
      // With a multiline pattern the blank lines inside an event stay;
      // the engine splits the text as a file input would.
      const all = f.lines.value.split("\n").map((l) => l.replace(/\r$/, ""));
      const lines = f.multiline.value.trim() ? all : all.filter((l) => l.trim());
      if (!lines.some((l) => l.trim())) { say("Paste some sample lines first, in step 2.", false); f.lines.focus(); return; }
      msg.replaceChildren();
      out.replaceChildren(el("p", { class: "kit-muted", role: "status", text: "Running through Vector..." }));
      runBtn.disabled = true;
      const r = await api("/api/sourcetypes/try", { body: { definition: collect(), lines, host: f.host.value.trim() || "test-host" } });
      runBtn.disabled = false;
      jump("wb-try");
      if (!r.ok) { out.replaceChildren(K.callout({ state: "error", title: "It did not run.", text: r.body.error })); return; }
      out.replaceChildren(trialView(r.body.events, pickedModels()));
      vrlPre.textContent = r.body.vrl || ""; vrlBox.hidden = !r.body.vrl;
    };
    const save = async () => {
      const st = collect();
      if (!st.name) { say("Give it a name, in step 3.", false); f.name.focus(); return; }
      if (origin.kind === "library" && st.name === origin.name && entries.some((e) => e.name === st.name && e.builtin)) {
        // Saving an entry that ships built in under its own name is the
        // override the Import button makes; allowed, said plainly.
        st.name = origin.name;
      }
      const r = await api(`/api/sourcetypes/${encodeURIComponent(st.name)}`, { method: "PUT", body: st });
      if (!r.ok) { say(r.body.error, false, "Not saved."); return; }
      origin = { kind: "own", name: st.name, builtin: false, library: r.body.sourcetype.library || null };
      drawOrigin();
      say(applyNote, true, `${r.body.created ? "Created" : "Saved"} ${st.name}.`);
    };
    del.addEventListener("click", async () => {
      if (!confirm(`Delete the sourcetype ${origin.name}? Inputs that use it are refused until they are pointed elsewhere.`)) return;
      const r = await api(`/api/sourcetypes/${encodeURIComponent(origin.name)}`, { method: "DELETE" });
      if (!r.ok) { say(r.body.error, false, "Not deleted."); return; }
      say(applyNote, true, `Deleted ${origin.name}.`);
      origin = { kind: "new" }; drawOrigin();
    });
    const runBtn = K.button("Run through Vector", { kind: "primary", icon: "play", onClick: run });
    const saveBtn = isAdmin() ? K.button("Save", { icon: "check", onClick: save }) : null;
    const bar = el("div", { class: "st-wb-bar", role: "region", "aria-label": "Run and save" },
      runBtn, saveBtn, del, el("span", { class: "kit-spacer" }),
      isAdmin() ? el("span", { class: "kit-hint", text: "Nothing is saved until Save." }) : el("span", { class: "kit-hint", text: "Saving needs the sourcetypes.write permission." }));

    const S = (n, o) => K.section(Object.assign({}, o, { title: `${n}. ${o.title}` }));
    box.replaceChildren(el("div", { class: "kit-page st-page st-wb" },
      el("a", { class: "kit-link st-back", href: "#settings/sourcetypes" }, K.icon("next", "sm st-back-ic"), el("span", { text: "Sourcetypes" })),
      K.pageHeader({ title: "Sourcetype workbench", icon: "sliders", docs: "INGESTION.md",
        lead: "Build your own sourcetype and watch what it makes of real lines before you save it. Every run goes through Vector exactly as production parses events." }),
      K.howSteps([
        { icon: "layers", title: "Start", text: "From a blank page, one of this host's, or a library recipe." },
        { icon: "file", title: "Paste lines", text: "A few real lines of the log." },
        { icon: "sliders", title: "Say how to read them", text: "The decoder, patterns, numbers and time." },
        { icon: "play", title: "Run and save", text: "See each event's fields, then save it." },
      ], { label: "How the workbench works" }),
      msg,
      S(1, { id: "wb-start", title: "Start from", icon: "layers",
        intro: "Load one to change it or to learn from it. Loading replaces what is in the form.",
        children: [el("div", { class: "st-wb-start" }, F({ label: "Start from", control: pick }), loadBtn), originNote] }),
      S(2, { id: "wb-lines", title: "Paste sample lines", icon: "file",
        intro: "Real lines of the log, as they arrive. They are only used for the trial.",
        children: [f.lines, el("div", { class: "kit-grid" }, F({ label: "Host the lines come from", tip: TIP.host, control: f.host }))] }),
      S(3, { id: "wb-read", title: "Say how to read a line", icon: "sliders",
        intro: "Its name, then how a line is read: a decoder first, then patterns for more fields.",
        children: [
          el("div", { class: "kit-grid two" }, F({ label: "Name", tip: TIP.name, control: f.name }), F({ label: "Description", hint: "Optional.", control: f.description })),
          K.groupField({ label: "How a line is read", hint: "The decoder runs first, on the whole line.", control: decoderSeg }),
          regexField, columnsField,
          el("details", { class: "st-more", open: "" }, el("summary", null, K.icon("plus", "sm"), el("span", { text: "More fields, numbers and the time" })),
            el("div", { class: "kit-form" },
              F({ label: "Extra patterns", tip: TIP.extract, hint: "One regex per line.", control: f.extract, wide: true }),
              el("div", { class: "kit-grid two" },
                K.groupField({ label: "Numeric fields", tip: TIP.numeric, control: numeric }),
                F({ label: "Events of several lines start with", tip: TIP.multiline, hint: "Optional regex.", control: f.multiline })),
              el("div", { class: "kit-grid" },
                F({ label: "Time field", tip: TIP.tsField, control: f.ts_field }),
                F({ label: "Time format", tip: TIP.tsFormat, control: f.ts_format }),
                F({ label: "Time zone", tip: TIP.tsTz, control: f.ts_tz }))))] }),
      S(4, { id: "wb-cim", title: "Name the common fields (CIM)", icon: "tag", collapsible: true, open: false,
        intro: el("span", null, "Optional. Give the fields the shared names searches and dashboards use. ", K.tip(TIP.cim, "About CIM")),
        children: [
          K.groupField({ label: "Data models it fills", control: el("div", { class: "kit-checks st-cim" }, ...models) }),
          el("div", { class: "kit-grid two" }, F({ label: "Field map", hint: "CIM field = extracted field.", control: f.cim_map }), F({ label: "Constants", hint: "CIM field = a fixed value.", control: f.cim_static }))] }),
      S(5, { id: "wb-search", title: "Add fields at search time", icon: "search", collapsible: true, open: false,
        intro: "Optional. Applied when events are searched, to the events already stored too; nothing is written at index time. A field the event already has keeps its value where a pattern does not match.",
        children: [
          F({ label: "Patterns over the raw event", hint: "One regex per line.", control: f.st_extract, wide: true }),
          el("div", { class: "kit-grid two" }, F({ label: "Aliases", hint: "alias = field.", control: f.st_aliases }), F({ label: "Calculated fields", hint: "field = eval expression.", control: f.st_calc })),
          F({ label: "Automatic lookups", hint: "Applied after the fields above; each names its outputs.", control: f.st_lookups, wide: true })] }),
      S(6, { id: "wb-vrl", title: "Custom VRL", icon: "terminal", collapsible: true, open: false,
        intro: "Optional, for what the steps above cannot say. Appended after them; .fields holds the fields so far.",
        children: [F({ label: "VRL", control: f.vrl, wide: true })] }),
      S(7, { id: "wb-try", title: "Run it and look", icon: "play",
        intro: "Run through Vector sends the sourcetype as it stands with the lines from step 2. Each event shows the fields it gets.",
        children: [out, vrlBox] }),
      bar));
    syncDecoder();
    await load(start || {});
  }

  window.LoglineSourcetypes = { render: renderSourcetypesPage, workbench: renderWorkbench, openWorkbench };
})();
