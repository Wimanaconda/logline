/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The agents' configurations (docs/AGENT.md, "Configurations"): the list,
   the builder that writes a configuration in the agents' own format
   without a hand-written file (files and directories with globs, include
   and exclude patterns, recursion, multiline rules, encoding, where to
   start, the sourcetype and index; the systemd journal; the Windows
   event logs), with the configuration as an agent gets it, the problems
   beside their fields, a diff against what a group runs, the versions,
   and a staged rollout to a group. Built from the settings kit (kit.js).
   Loaded after agents.js, which routes #agents/configs here. */
(function () {
  "use strict";
  const L = window.Logline;
  const K = L;
  const { el, api, ago, failed } = L;
  const can = (c) => L.can(c);
  let H = null; // agents.js's helpers

  // Multiline rules a click away; anything else is a regular expression.
  const MULTILINE = [
    ["", "One line, one event"],
    ["date", "A line that starts with a date or a time starts an event", "^(\\d{4}-\\d{2}-\\d{2}|\\d{2}/\\d{2}/\\d{4}|[A-Z][a-z]{2} +\\d{1,2} \\d{2}:\\d{2})"],
    ["unindented", "A line that does not start with a space or a tab starts an event (stack traces)", "^\\S"],
    ["bracket", "A line that starts with [ starts an event", "^\\["],
    ["json", "A line that starts with { starts an event", "^\\{"],
    ["custom", "A regular expression of my own"],
  ];
  const ENCODINGS = [["", "UTF-8, or UTF-16 after a byte-order mark"], ["utf-8", "UTF-8"], ["utf-16le", "UTF-16 little-endian"], ["utf-16be", "UTF-16 big-endian"], ["latin-1", "Latin-1 (ISO 8859-1)"]];
  const PRIORITIES = [["", "Every priority"], ["emerg", "emerg (0)"], ["alert", "alert (1) and above"], ["crit", "crit (2) and above"], ["err", "err (3) and above"], ["warning", "warning (4) and above"], ["notice", "notice (5) and above"], ["info", "info (6) and above"], ["debug", "debug (7), all"]];
  const CHANNELS = ["Security", "System", "Application", "Setup", "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-Windows Defender/Operational", "Microsoft-Windows-TaskScheduler/Operational"];
  const TYPES = [["file", "Files and directories"], ["journald", "systemd journal (Linux)"], ["wineventlog", "Windows event logs"]];
  const TYPE_ICON = { file: "folder", journald: "linux", wineventlog: "windows" };
  const enc = encodeURIComponent;
  const TIP = {
    id: "The input's name inside the configuration; collectors see it as configuration/id.",
    sourcetype: "How its events are parsed and named; empty takes the type's default.",
    index: "Where its events are kept; empty takes the group's default index.",
    multiline: "When one event spans several lines (a stack trace, a JSON document), the rule for the line that starts the next event.",
    exclude: "Files to leave out, by a pattern on the name or the full path: rotated or compressed copies, for instance.",
    start: "For files already there when the collector starts: only what is written from now, or everything in them.",
    older: "Skips files not written to for this many hours, so an old log directory is not read in full.",
    source: "The source field of its events; empty takes the file's path.",
    query: "An XPath filter on the events, as Windows' Event Viewer writes them.",
    canary: "The collectors that take the new version first. Only when they pass does it go to the rest.",
    batch: "After the canaries, the rest go in batches of this share of the group.",
    health: "A collector passes when it reports the configuration taken, then keeps checking in for this long with no input of it failing.",
    wait: "The pause between stages.",
    failures: "How many collectors may fail before the rollout halts and every collector goes back.",
    pause: "After the canaries pass, the rollout waits for Continue on the Rollouts tab.",
  };

  function route(box, rest, params, helpers) {
    H = helpers;
    if (!rest.length) return listPage(box);
    return builderPage(box, rest[0] === "new" ? "" : rest[0], params);
  }

  // ---- the list -----------------------------------------------------------------

  async function listPage(box) {
    const r = await api("/api/agent-configs");
    if (!r.ok) return failed(box, r.body.error);
    const list = r.body.configs || [];
    const writable = can("agents.write");
    const cards = list.map((x) => {
      const ro = (x.rollouts || [])[0];
      return el("article", { class: "ag-config kit-rise" },
        el("div", { class: "ag-config-head" }, el("span", { class: "ag-config-icon" }, H.ico("file")),
          el("div", { class: "ag-config-name" }, el("a", { href: "#agents/configs/" + enc(x.name), text: x.name }), x.description ? el("p", { class: "kit-muted", text: x.description }) : null),
          el("span", { class: "kit-spacer" }), K.chip("info", `v${x.latest}`)),
        el("dl", { class: "ag-group-facts" },
          el("div", null, el("dt", { text: "Inputs" }), el("dd", { text: H.plural(x.inputs, "input") })),
          el("div", null, el("dt", { text: "Runs on" }), el("dd", null, x.groups.length ? el("span", { class: "ag-tags" }, ...x.groups.map((g) => el("a", { class: "ag-tag is-group", href: "#agents?group=" + enc(g.name), text: g.version ? `${g.name} v${g.version}` : `${g.name} (first rollout)` }))) : el("span", { class: "kit-muted", text: "No group yet" }))),
          el("div", null, el("dt", { text: "Rollout" }), el("dd", null, ro ? K.chip(H.CR_KIND[ro.state] || "off", `${H.cap(ro.state)}: v${ro.to} to ${ro.group}`) : el("span", { class: "kit-muted", text: "None" }))),
          el("div", null, el("dt", { text: "Changed" }), el("dd", { text: `${ago(x.updated)} by ${x.updated_by || "?"}` }))));
    });
    box.replaceChildren(H.sec({ id: "ag-configs", title: "Configurations", icon: "file", status: { state: list.length ? "ok" : "off", text: H.plural(list.length, "configuration") },
      intro: el("span", null, "A configuration is what collectors read, as versions: every save that changes it is the next one. A group runs it at the version deployed to it, and a new version reaches the group's collectors in stages, with a rollback when they fail. ",
        K.tip("Every change is a commit in the configuration history (agent-configs/).", "About the history")),
      actions: writable ? [H.btn("New configuration", { kind: "primary", size: "sm", icon: "plus", href: "#agents/configs/new" })] : null,
      children: [list.length ? el("div", { class: "ag-groups" }, ...cards)
        : K.emptyState({ art: "empty", title: "No configurations yet", text: "Build one: say which files, journal units or event logs to read. Then deploy a version to a group, a canary set first.",
          action: writable ? { label: "New configuration", href: "#agents/configs/new" } : null })] }));
  }

  // ---- the builder --------------------------------------------------------------

  async function builderPage(box, name, params) {
    let config = null, groups = [], rollouts = [];
    if (name) {
      const r = await api("/api/agent-configs/" + enc(name));
      if (!r.ok) return failed(box, r.body.error);
      config = r.body.config;
      groups = r.body.groups || [];
      rollouts = r.body.rollouts || [];
    }
    const writable = can("agents.write");
    const latest = config ? config.versions[config.versions.length - 1] : null;
    const msg = el("div");
    const nameIn = K.input({ value: name, placeholder: "web-logs", pattern: "[a-z0-9][a-z0-9_-]{0,62}", required: "required", disabled: name ? "disabled" : null });
    const desc = K.input({ value: config ? config.description || "" : "", placeholder: "what it reads, and from which hosts" });
    const noteIn = K.input({ placeholder: "what changed, for the history" });
    const inputsBox = el("div", { class: "ag-inputs-list" });
    const cards = [];
    const preview = el("pre", { class: "ag-json ag-preview" });
    const problemsBox = el("div", { class: "ag-problems" });
    const notesBox = el("div");
    let checkTimer = null, checkSeq = 0;

    const inputs = () => cards.map((c) => c.value());
    function changed() {
      clearTimeout(checkTimer);
      checkTimer = setTimeout(check, 350);
    }
    async function check() {
      const n = ++checkSeq;
      const r = await api("/api/agent-configs/check", { method: "POST", body: { name: nameIn.value.trim() || "<name>", inputs: inputs() } });
      if (n !== checkSeq || !r.ok) return;
      preview.textContent = r.body.rendered;
      cards.forEach((c) => c.clearProblems());
      const general = [];
      for (const p of r.body.problems || []) {
        if (p.input >= 0 && cards[p.input]) cards[p.input].problem(p.field, p.message);
        else general.push(p.message);
      }
      const nprob = (r.body.problems || []).length;
      problemsBox.replaceChildren(nprob ? K.callout({ state: "error", title: `${H.plural(nprob, "problem")}:`, text: `each is shown beside its field.${general.length ? " " + general.join("; ") : ""}` })
        : K.callout({ state: "ok", title: "No problems:", text: "a collector takes this configuration as it is." }));
      notesBox.replaceChildren(...(r.body.notes || []).map((t) => el("p", { class: "kit-hint ag-para", text: t })));
      if (diffReady) diff();
    }
    let diffReady = false;
    const add = (spec) => {
      const card = inputCard(spec, changed, (op) => {
        const i = cards.indexOf(card);
        if (op === "remove") { cards.splice(i, 1); card.node.remove(); }
        if (op === "up" && i > 0) { cards.splice(i, 1); cards.splice(i - 1, 0, card); inputsBox.insertBefore(card.node, cards[i].node); }
        if (op === "down" && i < cards.length - 1) { cards.splice(i, 1); cards.splice(i + 1, 0, card); inputsBox.insertBefore(cards[i].node, card.node); }
        if (op === "copy") { const v = card.value(); v.id = (v.id || "input") + "-copy"; add(v); }
        renumber();
        changed();
      });
      cards.push(card);
      inputsBox.append(card.node);
      renumber();
      return card;
    };
    const renumber = () => cards.forEach((c, i) => c.number(i + 1));
    (latest ? latest.inputs : []).forEach(add);
    if (!latest && params.get("from") == null) add({ id: "app", type: "file", paths: ["/var/log/app/*.log"] });
    const addButtons = el("div", { class: "ag-add-input" }, el("span", { class: "kit-label", text: "Add an input:" }),
      ...TYPES.map(([t, label]) => H.btn(label, { size: "sm", icon: TYPE_ICON[t], onClick: () => { add({ id: "", type: t }); changed(); } })));

    // The diff: against a version or what a group runs.
    const against = K.select({ options: [], attrs: { "aria-label": "Compare with" } });
    for (const g of groups) if (g.version) against.append(el("option", { value: "g:" + g.name, text: `What ${g.name} runs (v${g.version})` }));
    for (const v of (config ? config.versions : []).slice().reverse()) against.append(el("option", { value: "v:" + v.version, text: `Version ${v.version}` }));
    const diffBox = el("div", { class: "ag-diff" });
    async function diff() {
      if (!against.value) { diffBox.replaceChildren(el("p", { class: "kit-hint", text: "Nothing to compare with yet: this configuration has no saved version." })); return; }
      const [kind, val] = [against.value.slice(0, 1), against.value.slice(2)];
      const body = { inputs: inputs() };
      if (kind === "g") body.group = val; else body.from = Number(val);
      const r = await api(`/api/agent-configs/${enc(nameIn.value.trim() || name)}/diff`, { method: "POST", body });
      if (!r.ok) { diffBox.replaceChildren(H.note(r.body.error, "error")); return; }
      diffView(diffBox, r.body);
    }
    against.addEventListener("change", diff);

    const save = H.btn(latest ? `Save as version ${latest.version + 1}` : "Save version 1", { kind: "primary", type: "submit", icon: "check" });
    const form = el("form", { class: "kit-form ag-builder-form", autocomplete: "off" },
      el("div", { class: "kit-grid two" }, K.field({ label: "Name", hint: name ? "A configuration's name does not change." : "Lower case, digits, - and _.", control: nameIn }), K.field({ label: "Description", control: desc })),
      H.sub("layers", "Inputs"),
      el("p", { class: "kit-hint ag-para", text: "Each input is one thing to read. The panel shows the configuration as a collector gets it, and every problem shows beside its field." }),
      inputsBox, writable ? addButtons : null,
      writable ? el("div", { class: "ag-savebar" }, K.field({ label: "Note for this version", hint: "Shown in the versions below.", control: noteIn }),
        el("div", { class: "kit-actions" }, save,
          config && !groups.length ? H.btn("Delete configuration", { kind: "ghost danger", icon: "trash", onClick: async () => {
            if (!confirm(`Delete ${name} and its versions? No group runs it.`)) return;
            const r = await api("/api/agent-configs/" + enc(name), { method: "DELETE" });
            if (!r.ok) { msg.replaceChildren(H.note(r.body.error, "error")); return; }
            location.hash = "#agents/configs";
          } }) : null)) : null);
    if (!writable) form.querySelectorAll("input, select, textarea, button").forEach((x) => { x.disabled = true; });
    form.addEventListener("input", changed);
    form.addEventListener("change", changed);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const n = nameIn.value.trim();
      save.disabled = true;
      const r = await api("/api/agent-configs/" + enc(n), { method: "PUT", body: { description: desc.value.trim(), inputs: inputs(), note: noteIn.value.trim(), base: latest ? latest.version : 0 } });
      save.disabled = false;
      if (r.status === 409) {
        msg.replaceChildren(K.callout({ state: "error", text: r.body.error, action: { label: "Open the latest", onClick: () => builderPage(box, n, new URLSearchParams()) } }));
        return;
      }
      if (!r.ok) { msg.replaceChildren(H.note(r.body.error, "error")); window.scrollTo(0, 0); return; }
      const v = r.body.version;
      history.replaceState(null, "", "#agents/configs/" + enc(n));
      await builderPage(box, n, new URLSearchParams());
      box.querySelector(".ag-builder-msg").replaceChildren(H.note(latest && v.version === latest.version
        ? `Saved: the inputs are those of version ${v.version}, so no new version was made.`
        : `Saved version ${v.version}. Groups run the version deployed to them: deploy it below.`));
    });

    const side = el("aside", { class: "ag-builder-side" },
      el("div", { class: "ag-side-card" }, el("h4", { class: "ag-panel-title" }, H.ico("file"), el("span", { text: "As a collector gets it" })), problemsBox, notesBox, preview),
      el("div", { class: "ag-side-card" }, el("h4", { class: "ag-panel-title" }, H.ico("layers"), el("span", { text: "Compare" })), K.field({ label: "With", control: against }), diffBox));
    const versionItems = config ? config.versions.slice().reverse().map((v) => {
      const acts = [];
      if (v.version > config.versions[0].version) acts.push(H.btn("Changes", { size: "sm", kind: "ghost", onClick: async () => {
        const r = await api(`/api/agent-configs/${enc(name)}/diff`, { method: "POST", body: { from: v.version - 1, to: v.version } });
        if (r.ok) diffView(diffBox, r.body); else diffBox.replaceChildren(H.note(r.body.error, "error"));
        diffBox.scrollIntoView({ block: "nearest" });
      } }));
      if (writable && v.version !== latest.version) acts.push(H.btn("Load into the builder", { size: "sm", kind: "ghost", icon: "restore", title: "Its inputs in the builder; saving makes them the next version", onClick: () => {
        cards.splice(0).forEach((x) => x.node.remove());
        v.inputs.forEach(add);
        noteIn.value = `back to version ${v.version}`;
        changed();
        form.scrollIntoView({ block: "start" });
      } }));
      return { time: v.created, state: v.version === latest.version ? "ok" : "off", stateText: v.version === latest.version ? "Latest" : "Earlier",
        title: `Version ${v.version}`, detail: el("span", { class: "ag-ver-detail" }, el("span", { text: `${v.note ? v.note + " · " : ""}${H.plural(v.inputs.length, "input")}${v.by ? ", by " + v.by : ""}` }), ...acts) };
    }) : [];
    const running = rollouts.filter((x) => x.state === "running" || x.state === "paused");
    box.replaceChildren(
      el("nav", { class: "ag-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#agents/configs", text: "Configurations" }), H.ico("next", "sm"), el("span", { text: name || "New" })),
      el("div", { class: "ag-builder-msg" }), msg,
      H.sec({ id: "ag-builder", title: name ? `Build ${name}` : "A new configuration", icon: "edit", status: latest ? { state: "info", text: `Latest: v${latest.version}` } : { state: "off", text: "Not saved yet" },
        intro: "Build what the collectors read. Saving makes a version; nothing reaches a collector until a version is deployed to a group.",
        children: [el("div", { class: "ag-builder" }, form, side)] }),
      config ? H.sec({ id: "ag-versions", title: "Versions", icon: "history", status: { state: "info", text: H.plural(config.versions.length, "version") },
        intro: "Every save that changed it, newest first. Load an earlier one into the builder to go back to it.", children: [K.timeline({ items: versionItems, limit: 6 })] }) : "",
      config ? H.sec({ id: "ag-deploy", title: "Groups and rollouts", icon: "upload", status: running.length ? { state: "run", text: "Rolling out" } : { state: groups.length ? "ok" : "off", text: groups.length ? `On ${H.plural(groups.length, "group")}` : "On no group" },
        intro: "The groups that run it, and a new version going out to one: a canary set first, then the rest.",
        children: [deployView(name, config, groups, rollouts, writable, params, () => builderPage(box, name, new URLSearchParams()))] }) : "");
    diffReady = true;
    check();
  }

  // diffView draws a diff's lines.
  function diffView(box, d) {
    if (!d.changed) { box.replaceChildren(el("p", { class: "kit-hint", text: `No change between ${d.from || "nothing"} and ${d.to}.` })); return; }
    const pre = el("pre", { class: "diff" });
    for (const l of d.lines || []) pre.append(el("span", { class: l.op === "+" ? "add" : l.op === "-" ? "del" : "same", text: `${l.op} ${l.text}\n` }));
    box.replaceChildren(el("p", { class: "kit-hint ag-para", text: `From ${d.from || "nothing deployed"} to ${d.to}: + is added, - is taken away.` }), pre);
  }

  // inputCard is one input of the builder: the fields of its type, the
  // problems beside them, and its value in the agents' format.
  function inputCard(spec, onChange, move) {
    spec = JSON.parse(JSON.stringify(spec || {}));
    const node = el("div", { class: "ag-input" });
    const fields = {};
    const field = (label, key, control, hint, tip, wide) => {
      const f = K.field({ label, hint, tip, control, wide });
      (fields[key] = fields[key] || []).push(f);
      return f;
    };
    const type = K.select({ options: TYPES, value: spec.type || "file" });
    const id = K.input({ value: spec.id || "", placeholder: "app-logs", pattern: "[a-z0-9][a-z0-9_.-]{0,62}" });
    const sourcetype = K.input({ value: spec.sourcetype || "", placeholder: "the type's default" });
    const index = K.input({ value: spec.index || "", placeholder: "the group's default" });
    const start = K.select({ options: [["end", "New lines only"], ["beginning", "From the beginning"]], value: spec.start_at || "end" });

    // Files: a directory with patterns, or paths and globs.
    const dir = parseDirectory(spec.paths || []);
    const mode = K.segmented({ name: "ag-mode-" + Math.random().toString(36).slice(2, 8), label: "Read", value: dir || !(spec.paths || []).length ? "dir" : "globs",
      options: [{ value: "dir", label: "A directory", icon: "folder", hint: "Files in it that match patterns." }, { value: "globs", label: "Paths and globs", icon: "file", hint: "Any paths, with * and **." }] });
    const directory = K.input({ value: dir ? dir.dir : "", placeholder: "/var/log/app or C:\\logs\\app" });
    const include = el("textarea", { rows: "2", placeholder: "*.log" });
    include.value = dir ? dir.include.join("\n") : "*.log";
    const recursive = K.checkRow({ label: "And its subdirectories", desc: "Down to eight levels.", checked: dir ? dir.recursive : false });
    const paths = el("textarea", { rows: "3", placeholder: "/var/log/*.log\n/srv/**/logs/*.log\nC:\\logs\\**\\*.log" });
    paths.value = (spec.paths || []).join("\n");
    const exclude = el("textarea", { rows: "2", placeholder: "*.gz\n*.[0-9]" });
    exclude.value = (spec.exclude || []).join("\n");
    const mlPreset = MULTILINE.find((m) => m[2] && m[2] === spec.multiline);
    const multiline = K.select({ options: MULTILINE.map(([v, t]) => [v, t]), value: !spec.multiline ? "" : mlPreset ? mlPreset[0] : "custom" });
    const mlCustom = K.input({ value: spec.multiline && !mlPreset ? spec.multiline : "", placeholder: "^\\d{4}-\\d{2}-\\d{2}" });
    const encoding = K.select({ options: ENCODINGS, value: spec.encoding || "" });
    const older = K.numberUnit({ value: spec.ignore_older_h || null, min: 0, unit: "hours" });
    older.control.placeholder = "never";
    const source = K.input({ value: spec.source || "", placeholder: "the file's path" });
    // The journal.
    const units = el("textarea", { rows: "2", placeholder: "sshd.service\nnginx.service" });
    units.value = (spec.units || []).join("\n");
    const priority = K.select({ options: PRIORITIES, value: spec.priority || "" });
    // Windows event logs.
    const chans = CHANNELS.map((c) => K.checkRow({ label: c.replace(/^Microsoft-Windows-/, ""), checked: (spec.channels || []).includes(c) }));
    chans.forEach((r, i) => { r.control.value = CHANNELS[i]; r.title = CHANNELS[i]; });
    const otherChans = el("textarea", { rows: "2", placeholder: "Microsoft-Windows-DNS-Client/Operational" });
    otherChans.value = (spec.channels || []).filter((c) => !CHANNELS.includes(c)).join("\n");
    const query = K.input({ value: spec.query || "", placeholder: "*[System[(Level<=3)]]" });
    const render = K.checkRow({ label: "Render each event's message text", desc: "Costs CPU on a busy Security log.", checked: !!spec.render_message });

    const typed = el("div", { class: "ag-typed" });
    const glyph = el("span", { class: "ag-input-icon" });
    // Every field is made once; draw shows the ones of the type.
    const ff = {
      mode: K.field({ label: "Read", control: mode }),
      dir: field("Directory", "paths", directory), include: field("Files in it", "paths", include, "Patterns, one a line: *.log, access-*.txt."),
      paths: field("Paths and globs", "paths", paths, "One a line: * and ? within a name, [a-z], and ** for any depth.", null, true),
      exclude: field("Leave out", "exclude", exclude, "Patterns on the name or the full path, one a line.", TIP.exclude),
      multiline: field("Events", "multiline", multiline, null, TIP.multiline), mlCustom: field("A line matching this starts an event", "multiline", mlCustom),
      encoding: field("Encoding", "encoding", encoding), start: field("Start", "start_at", start, null, TIP.start),
      older: field("Skip files not written for", "ignore_older_h", older, null, TIP.older), source: field("Source", "source", source, null, TIP.source),
      units: field("Units", "units", units, "One a line; all when empty."), priority: field("Priority", "priority", priority),
      channels: el("div", { class: "kit-field" }, el("div", { class: "kit-field-label" }, el("span", { class: "kit-label", text: "Channels" })), el("div", { class: "ag-chans" }, ...chans)),
      other: field("Other channels", "channels", otherChans, "One a line.", null, true), query: field("XPath filter", "query", query, "Every event when empty.", TIP.query),
    };
    const draw = () => {
      const t = type.value;
      glyph.replaceChildren(H.ico(TYPE_ICON[t] || "file"));
      if (t === "file") {
        const where = mode.value === "dir" ? [el("div", { class: "kit-grid two" }, ff.dir, ff.include), recursive] : [ff.paths];
        typed.replaceChildren(ff.mode, ...where,
          el("div", { class: "kit-grid two" }, ff.exclude, ff.multiline),
          multiline.value === "custom" ? ff.mlCustom : el("span"),
          el("div", { class: "kit-grid" }, ff.encoding, ff.start, ff.older, ff.source));
      } else if (t === "journald") {
        typed.replaceChildren(el("div", { class: "kit-grid two" }, ff.units, ff.priority), el("div", { class: "kit-grid" }, ff.start));
      } else {
        typed.replaceChildren(ff.channels, ff.other, el("div", { class: "kit-grid two" }, ff.query, ff.start), render);
      }
    };
    type.addEventListener("change", () => { draw(); onChange(); });
    mode.addEventListener("change", () => {
      if (mode.value === "globs") paths.value = renderPaths().join("\n");
      else {
        const d = parseDirectory(lines(paths.value));
        if (d) { directory.value = d.dir; include.value = d.include.join("\n"); recursive.control.checked = d.recursive; }
      }
      draw(); onChange();
    });
    multiline.addEventListener("change", () => { draw(); onChange(); });
    const num = el("span", { class: "ag-input-num" });
    const head = el("div", { class: "ag-input-head" }, glyph, num, el("span", { class: "kit-spacer" }),
      el("div", { class: "ag-input-tools" },
        H.btn("", { size: "sm", kind: "ghost", icon: "arrow-up", label: "Move up", title: "Move up", onClick: () => move("up") }),
        H.btn("", { size: "sm", kind: "ghost", icon: "arrow-down", label: "Move down", title: "Move down", onClick: () => move("down") }),
        H.btn("", { size: "sm", kind: "ghost", icon: "copy", label: "Copy this input", title: "Copy", onClick: () => move("copy") }),
        H.btn("", { size: "sm", kind: "ghost danger", icon: "trash", label: "Remove this input", title: "Remove", onClick: () => move("remove") })));
    const ident = el("div", { class: "kit-grid" }, field("Id", "id", id, null, TIP.id), field("Type", "type", type), field("Sourcetype", "sourcetype", sourcetype, null, TIP.sourcetype), field("Index", "index", index, null, TIP.index));
    draw();
    node.append(head, ident, typed);

    function renderPaths() {
      const d = directory.value.trim().replace(/[\\/]+$/, "");
      if (!d) return [];
      const sep = d.includes("\\") || /^[A-Za-z]:/.test(d) ? "\\" : "/";
      const pats = lines(include.value);
      return (pats.length ? pats : ["*"]).map((p) => recursive.control.checked ? `${d}${sep}**${sep}${p}` : `${d}${sep}${p}`);
    }
    const value = () => {
      const t = type.value;
      // Fields the builder does not show are kept as they were.
      const out = Object.assign({}, spec, { id: id.value.trim(), type: t });
      for (const k of ["sourcetype", "index", "start_at", "paths", "exclude", "multiline", "encoding", "ignore_older_h", "source", "units", "priority", "channels", "query", "render_message"]) delete out[k];
      if (sourcetype.value.trim()) out.sourcetype = sourcetype.value.trim();
      if (index.value.trim()) out.index = index.value.trim();
      if (start.value === "beginning") out.start_at = "beginning";
      if (t === "file") {
        out.paths = mode.value === "dir" ? renderPaths() : lines(paths.value);
        const ex = lines(exclude.value); if (ex.length) out.exclude = ex;
        const ml = multiline.value === "custom" ? mlCustom.value.trim() : (MULTILINE.find((m) => m[0] === multiline.value) || [])[2];
        if (ml) out.multiline = ml;
        if (encoding.value) out.encoding = encoding.value;
        if (Number(older.control.value) > 0) out.ignore_older_h = Number(older.control.value);
        if (source.value.trim()) out.source = source.value.trim();
      } else if (t === "journald") {
        const u = lines(units.value); if (u.length) out.units = u;
        if (priority.value) out.priority = priority.value;
      } else {
        out.channels = chans.filter((b) => b.control.checked).map((b) => b.control.value).concat(lines(otherChans.value));
        if (query.value.trim()) out.query = query.value.trim();
        if (render.control.checked) out.render_message = true;
      }
      return out;
    };
    const said = new Map();
    const clearProblems = () => { for (const f of Object.values(fields).flat()) f.setError(""); said.clear(); node.classList.remove("has-problem"); };
    const problem = (fieldName, text) => {
      const list = fields[fieldName] && fields[fieldName].filter((f) => document.body.contains(f));
      const f = (list && list[0]) || fields.id[0];
      const t = said.has(f) ? said.get(f) + "; " + text : text;
      said.set(f, t);
      f.setError(t);
      node.classList.add("has-problem");
    };
    const number = (n) => { num.textContent = `Input ${n}`; };
    return { node, value, clearProblems, problem, number };
  }

  const lines = (s) => (s || "").split(/\r?\n/).map((x) => x.trim()).filter(Boolean);

  // parseDirectory reads paths that are one directory's patterns back
  // into the builder's directory form; null when they are not.
  function parseDirectory(paths) {
    if (!paths.length) return null;
    let dir = null, rec = null;
    const include = [];
    for (const p of paths) {
      const m = p.match(/^(.*?)([\\/])(\*\*[\\/])?([^\\/]+)$/);
      if (!m || /[*?[]/.test(m[1])) return null;
      const r = !!m[3];
      if (dir === null) { dir = m[1]; rec = r; }
      if (m[1] !== dir || r !== rec) return null;
      include.push(m[4]);
    }
    return { dir: dir || "/", include, recursive: rec };
  }

  // ---- deploying to groups --------------------------------------------------------

  function deployView(name, config, groups, rollouts, writable, params, reload) {
    const msg = el("div");
    const running = rollouts.filter((r) => r.state === "running" || r.state === "paused");
    const parts = [msg];
    parts.push(groups.length ? el("ul", { class: "ag-rows" }, ...groups.map((g) => el("li", { class: "ag-row" },
      H.ico("users"), el("a", { href: "#agents?group=" + enc(g.name), text: g.name }), g.version ? K.chip("ok", `Runs v${g.version}`) : K.chip("run", "First rollout runs"),
      el("span", { class: "kit-spacer" }),
      writable ? H.btn("Take off", { size: "sm", kind: "ghost danger", icon: "x", onClick: async () => {
        if (!confirm(`Take ${name} off ${g.name}? Its collectors stop reading its inputs at their next check-in.`)) return;
        const r = await api(`/api/agent-groups/${enc(g.name)}/configs/${enc(name)}`, { method: "DELETE" });
        if (!r.ok) { msg.replaceChildren(H.note(r.body.error, "error")); return; }
        reload();
      } }) : null))) : el("p", { class: "kit-hint", text: "No group runs it yet." }));
    for (const ro of running) parts.push(H.configRolloutCard(ro, writable, reload));
    if (rollouts.length > running.length) parts.push(el("p", { class: "kit-hint" }, "Earlier rollouts are on the ", el("a", { href: "#agents/rollouts", text: "Rollouts" }), " tab."));
    if (writable) parts.push(deployForm(name, config, groups, params, msg));
    return el("div", null, ...parts);
  }

  // deployForm starts a staged rollout of a version to a group: a canary
  // set (a share of the group, or agents picked by name) first, then the
  // rest in batches, each agent held to a health window.
  function deployForm(name, config, groups, params, msg) {
    const groupSel = K.select({ options: [["", "Loading the groups..."]], attrs: { required: "required" } });
    const versionSel = K.select({ options: config.versions.slice().reverse().map((v) => [String(v.version), `Version ${v.version}${v.note ? ": " + v.note : ""}`]) });
    const how = K.segmented({ name: "ag-canary-how", label: "First stage", value: "percent", options: [
      { value: "percent", label: "A share of the group", icon: "gauge", hint: "Picked for you." },
      { value: "pick", label: "Collectors I pick", icon: "check", hint: "By name, below." }] });
    const percent = K.numberUnit({ value: 10, min: 1, max: 100, unit: "% of the group" });
    const batch = K.numberUnit({ value: 100, min: 1, max: 100, unit: "% of the group" });
    const wait = K.numberUnit({ value: 30, min: 0, max: 86400, unit: "seconds" });
    const health = K.numberUnit({ value: 60, min: 10, max: 3600, unit: "seconds" });
    const failures = K.numberUnit({ value: 0, min: 0, unit: "collectors" });
    const pause = K.toggle({ label: "Wait for me after the canaries", desc: "Continue on the Rollouts tab sends it to the rest.", checked: true });
    const pauseIn = pause.querySelector("input");
    const pickBox = el("div", { class: "ag-picks" });
    const runs = el("p", { class: "kit-hint ag-para" });
    const go = H.btn("Start the rollout", { kind: "primary", type: "submit", icon: "play" });
    let picks = [];
    (async () => {
      const r = await H.loadOverview();
      const all = r.ok ? H.overview().groups || [] : [];
      groupSel.replaceChildren(el("option", { value: "", text: "Choose a group..." }), ...all.map((g) => el("option", { value: g.name, text: g.name })));
      const want = params.get("deploy");
      if (want) { groupSel.value = want; describe(); }
    })();
    function describe() {
      const g = groups.find((x) => x.name === groupSel.value);
      runs.textContent = !groupSel.value ? "" : g ? `${groupSel.value} runs version ${g.version || "none yet"} of ${name}.` : `${groupSel.value} does not run ${name} yet: the rollout adds it.`;
      if (how.value === "pick") loadPicks();
    }
    async function loadPicks() {
      if (!groupSel.value) { pickBox.replaceChildren(el("p", { class: "kit-hint", text: "Choose a group first." })); return; }
      const r = await api(`/api/agent-fleet?group=${enc(groupSel.value)}&limit=500&sort=name`);
      if (!r.ok) { pickBox.replaceChildren(H.note(r.body.error, "error")); return; }
      picks = (r.body.agents || []).map((a) => [a, K.checkRow({ label: a.name, desc: (H.STATUS[a.status] || [0, a.status])[1] })]);
      pickBox.replaceChildren(picks.length ? el("div", { class: "ag-pick-list" }, ...picks.map(([, b]) => b))
        : el("p", { class: "kit-hint", text: "The group has no collectors." }), r.body.total > 500 ? el("p", { class: "kit-hint", text: "The first 500 by name." }) : "");
    }
    groupSel.addEventListener("change", describe);
    const percentRow = el("div", { class: "kit-grid" }, K.field({ label: "Canaries", tip: TIP.canary, hint: "At least one collector.", control: percent }));
    how.addEventListener("change", () => { percentRow.hidden = how.value !== "percent"; pickBox.hidden = how.value !== "pick"; describe(); });
    pickBox.hidden = true;
    const form = el("form", { class: "ag-panel kit-form", autocomplete: "off" },
      el("h4", { class: "ag-panel-title" }, H.ico("upload"), el("span", { text: "Deploy a version to a group" })),
      el("div", { class: "kit-grid" }, K.field({ label: "Group", control: groupSel }), K.field({ label: "Version", control: versionSel })),
      runs,
      K.field({ label: "First stage", tip: TIP.canary, control: how }), percentRow, pickBox,
      el("div", { class: "kit-grid" }, K.field({ label: "Then the rest, in batches of", tip: TIP.batch, control: batch }), K.field({ label: "Health window", tip: TIP.health, control: health }),
        K.field({ label: "Wait between stages", tip: TIP.wait, control: wait }), K.field({ label: "Failures allowed before it halts", tip: TIP.failures, control: failures })),
      el("div", { class: "ag-toggle-row" }, pause, K.tip(TIP.pause, "About waiting")),
      K.callout({ state: "info", text: "A collector passes when it reports the new configuration taken, then keeps checking in for the health window with no input of this configuration failing and no configuration error. A collector of 1.3 or later also tries it for 30 seconds and goes back on its own when an input fails. Failures past the allowance halt the rollout, and every collector goes back to the version the group ran. Collectors not checking in now are left out and take the version once it is deployed." }),
      el("div", { class: "kit-actions" }, go));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (!groupSel.value) { msg.replaceChildren(H.note("Choose a group to deploy to.", "error")); msg.scrollIntoView({ block: "nearest" }); return; }
      const body = { version: Number(versionSel.value), batch_percent: H.numOr0(batch.control.value), wait_s: H.numOr0(wait.control.value), health_s: H.numOr0(health.control.value),
        max_failures: H.numOr0(failures.control.value), pause: pauseIn.checked };
      if (how.value === "pick") {
        body.canary = picks.filter(([, b]) => b.control.checked).map(([a]) => a.id);
        if (!body.canary.length) { msg.replaceChildren(H.note("Pick at least one collector for the first stage.", "error")); return; }
      } else body.canary_percent = H.numOr0(percent.control.value);
      go.disabled = true;
      const r = await api(`/api/agent-groups/${enc(groupSel.value)}/configs/${enc(name)}`, { method: "POST", body });
      go.disabled = false;
      if (!r.ok) { msg.replaceChildren(H.note(r.body.error, "error")); msg.scrollIntoView({ block: "nearest" }); return; }
      location.hash = "#agents/rollouts";
    });
    return form;
  }

  window.LoglineAgentConfig = { route, parseDirectory };
})();
