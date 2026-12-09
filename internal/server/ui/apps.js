/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Apps and connector inputs (docs/APPS.md): the Apps view of the Inputs
   page (installed, built in, the library on logline.cloud, a file), the
   connector input's editor, built from its connector's settings, and the
   line a connector input's card shows about its last poll. Loaded after
   app.js, which hands over its helpers as window.Logline. */
(function () {
  "use strict";
  const L = window.Logline;
  const { $, el, api, fmtNum, ago, docLink } = L;
  const can = (c) => L.can(c);

  const sourceText = (s) => s.kind === "builtin" ? "built in" : s.kind === "library" ? `library, ${s.official ? "official" : "published by " + s.publisher}` : "a file, not signed";
  // reviewText says who looked at an app before it got here, in the words
  // `logline apps list` prints: the library's staff on a date, nobody yet
  // for a library version from before review existed, nobody at all for a
  // file from elsewhere.
  const reviewDate = (t) => new Date(t).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric" });
  const reviewText = (s) => s.kind === "builtin" ? "Built into the engine." : s.kind === "library" ? (s.reviewed ? `Reviewed by ${s.reviewer || "staff"} on ${reviewDate(s.reviewed)}.` : "Published to the library before review existed.") : `Unreviewed: a file from outside the library, published by ${s.publisher || "an unnamed publisher"}, that nobody looked at.`;
  const reviewMark = (s) => s.kind === "file" ? el("span", { class: "badge warn", text: "unreviewed" }) : null;

  async function renderApps(box) {
    const res = await api("/api/apps");
    if (!res.ok) { box.replaceChildren(el("p", { class: "error", text: res.body.error })); return; }
    const d = res.body;
    const writable = can("apps.write");
    const msg = el("div");
    const say = (text, cls) => msg.replaceChildren(el("p", { class: cls || "notice", text }));
    const reload = (note) => renderApps(box).then(() => { if (note) box.prepend(el("p", { class: "notice", text: note })); });
    const installedNames = new Map(d.installed.map((x) => [x.name, x]));
    const parts = [
      el("p", null, "Apps bring connectors, which poll a cloud or SaaS API for its logs, with the sourcetypes that parse them and the dashboards and saved searches that use them. A connector is data, not code: it talks only to the hosts it names, shown before anything is installed. Details: ", docLink("APPS.md"), "."),
      msg,
      el("h3", { text: `Installed (${d.installed.length})` }),
    ];
    if (!d.installed.length) parts.push(el("p", { class: "muted", text: "None yet: install one below, then add a connector input." }));
    for (const x of d.installed) parts.push(installedCard(x, d, writable, say, reload));
    parts.push(el("h3", { text: "Built in" }));
    const builtin = d.builtin.filter((a) => !installedNames.has(a.name) || installedNames.get(a.name).version !== a.version);
    if (!builtin.length) parts.push(el("p", { class: "muted", text: d.builtin.length ? "Every built-in app is installed at its version." : "This engine carries none." }));
    for (const a of builtin) {
      const cur = installedNames.get(a.name);
      parts.push(appCard(a, cur ? `Upgrade from ${cur.version}` : "Install", writable, () => install({ builtin: a.name }, a, say, reload)));
    }
    parts.push(el("h3", { text: "The library" }), libraryView(writable, say, reload));
    if (writable) parts.push(el("h3", { text: "From a file" }), fileView(say, reload));
    box.replaceChildren(...parts);
  }

  function summary(a) {
    const bits = [];
    if ((a.connectors || []).length) bits.push(`${a.connectors.length} connector${a.connectors.length === 1 ? "" : "s"}`);
    if ((a.sourcetypes || []).length) bits.push(`${a.sourcetypes.length} sourcetype${a.sourcetypes.length === 1 ? "" : "s"}`);
    if ((a.dashboards || []).length) bits.push(`${a.dashboards.length} dashboard${a.dashboards.length === 1 ? "" : "s"}`);
    if ((a.searches || []).length) bits.push(`${a.searches.length} saved search${a.searches.length === 1 ? "" : "es"}`);
    return bits.join(", ");
  }

  function appCard(a, label, writable, onInstall) {
    return el("div", { class: "card app-card" },
      el("div", { class: "title" }, el("span", { text: `${a.title} ${a.version}` }), el("span", { class: "muted", text: " " + a.publisher })),
      el("p", { class: "muted", text: a.description }),
      el("div", { class: "meta", text: summary(a) }),
      (a.hosts || []).length ? el("div", { class: "meta", text: "Talks to: " + a.hosts.join(", ") }) : null,
      writable ? el("div", { class: "actions" }, el("button", { class: "small", type: "button", text: label, onclick: onInstall })) : null);
  }

  function installedCard(x, d, writable, say, reload) {
    const a = x.app || {};
    const builtin = d.builtin.find((b) => b.name === x.name);
    const newer = x.source.kind === "builtin" && builtin && builtin.version !== x.version ? builtin : null;
    const acts = [];
    if (writable && newer) acts.push(el("button", { class: "small", type: "button", text: `Upgrade to ${newer.version}`, onclick: () => install({ builtin: x.name }, newer, say, reload) }));
    if (writable && x.source.kind === "library") acts.push(el("button", { class: "small", type: "button", text: "Check the library", onclick: () => install({ library: x.source.item }, null, say, reload) }));
    if (writable) acts.push(el("button", { class: "small danger", type: "button", text: "Remove", onclick: async () => {
      if (!confirm(`Remove ${x.title}? What it installed and you did not change goes; what you changed stays.`)) return;
      const r = await api("/api/apps/" + encodeURIComponent(x.name), { method: "DELETE" });
      if (!r.ok) { say(r.body.error, "error"); return; }
      reload(resultText(r.body.result) + (r.body.pending ? " Apply the inputs so Vector stops using its sourcetypes." : ""));
    } }));
    return el("div", { class: "card app-card" },
      el("div", { class: "title" }, el("span", { text: `${x.title} ${x.version}` }), el("span", { class: "muted", text: " " + sourceText(x.source) + " " }), reviewMark(x.source)),
      el("div", { class: "meta", text: reviewText(x.source) }),
      x.error ? el("p", { class: "error", text: x.error }) : el("div", { class: "meta", text: summary(a) }),
      (x.hosts || []).length ? el("div", { class: "meta", text: "Talks to: " + x.hosts.join(", ") }) : null,
      el("div", { class: "meta", text: (x.inputs || []).length ? "Used by " + x.inputs.join(", ") : "No connector input uses it yet." }),
      el("div", { class: "meta small", text: `installed ${ago(x.installed_at)} by ${x.installed_by}` }),
      acts.length ? el("div", { class: "actions" }, ...acts) : null);
  }

  function resultText(r) {
    const n = (k) => (r[k] || []).length;
    const parts = [`${r.app} ${r.from ? r.from + " to " : ""}${r.version}`];
    if (n("created")) parts.push(`${n("created")} added`);
    if (n("updated")) parts.push(`${n("updated")} updated`);
    if (n("adopted")) parts.push(`${n("adopted")} already there`);
    if (n("removed")) parts.push(`${n("removed")} removed`);
    if (n("kept")) parts.push(`kept as you changed them: ${r.kept.join(", ")}`);
    return parts.join("; ") + ".";
  }

  // install asks the engine what it would install (the app, its source
  // and hosts) and installs on a yes.
  async function install(req, known, say, reload) {
    const pre = await api("/api/apps/install", { method: "POST", body: { ...req, dry_run: true } });
    if (!pre.ok) { say(pre.body.error, "error"); return; }
    const a = pre.body.app, src = pre.body.source;
    const lines = [`Install ${a.title} ${a.version} (${sourceText(src)})?`, summary(a) + "."];
    if ((a.hosts || []).length) lines.push("Its connectors talk to: " + a.hosts.join(", ") + ", and to nothing else.");
    if (src.kind === "file") lines.push("It is not signed by the library, so nobody reviewed it: install it only if you trust where it came from.");
    else if (src.kind === "library") lines.push(reviewText(src));
    if (!confirm(lines.join("\n\n"))) return;
    // Connectors that name addresses rather than host names reach
    // services inside the network: a second, explicit yes (#416).
    const addrs = pre.body.address_hosts || [];
    if (addrs.length) {
      if (!confirm(`Its connectors reach addresses, not host names: ${addrs.join(", ")}.\n\nInstall it only if these are services inside your network. Its calls are then exempt from the outbound address policy's private and loopback rules (cloud metadata and this deployment's own ports stay refused).`)) return;
      req = { ...req, internal_endpoints: true };
    }
    say("Installing...", "muted");
    const r = await api("/api/apps/install", { method: "POST", body: req });
    if (!r.ok) { say(r.body.error + (r.body.objects ? " (" + r.body.objects.join(", ") + ")" : ""), "error"); return; }
    reload(resultText(r.body.result) + (r.body.pending ? " Apply the inputs (All inputs, Apply) so Vector parses with its sourcetypes." : "") + ((a.connectors || []).length ? " Add a connector input under Connectors to start collecting." : ""));
  }

  function libraryView(writable, say, reload) {
    const q = el("input", { type: "search", placeholder: "okta, aws, audit" });
    const out = el("div");
    const search = async () => {
      out.replaceChildren(el("p", { class: "muted", text: "Asking the library..." }));
      const r = await api("/api/apps/library?q=" + encodeURIComponent(q.value.trim()));
      if (!r.ok) { out.replaceChildren(el("p", { class: "muted", text: r.body.error })); return; }
      const items = r.body.apps || [];
      if (!items.length) { out.replaceChildren(el("p", { class: "muted", text: "Nothing in the library matches." })); return; }
      // Each entry is an approved version: the library lists and serves
      // nothing else, so there is no state to filter on here.
      out.replaceChildren(...items.map((it) => el("div", { class: "card app-card" },
        el("div", { class: "title" }, el("span", { text: `${it.name} v${it.latest_version}` }), el("span", { class: "muted", text: " " + (it.official ? "official" : "by " + it.publisher) })),
        el("p", { class: "muted", text: it.description || "" }),
        el("div", { class: "meta", text: reviewText({ kind: "library", reviewed: it.reviewed }) }),
        el("div", { class: "meta", text: [(it.connects || []).join(", "), `${fmtNum(it.downloads || 0)} downloads`].filter(Boolean).join("; ") }),
        writable ? el("div", { class: "actions" }, el("button", { class: "small", type: "button", text: "Install", onclick: () => install({ library: it.item }, null, say, reload) })) : null)));
    };
    const form = el("form", { class: "form inline" }, el("label", null, "Search the library on logline.cloud", q), el("div", null, el("button", { class: "small", type: "submit", text: "Search" })));
    form.addEventListener("submit", (e) => { e.preventDefault(); search(); });
    return el("div", null,
      el("p", { class: "muted", text: "The library lists and serves the versions its staff approved, and nothing else: a version under review, declined or withdrawn never reaches an engine. Each entry says when it was reviewed; one published before the library reviewed apps says so." }),
      form, out);
  }

  function fileView(say, reload) {
    const f = el("input", { type: "file", accept: ".json,application/json" });
    const go = el("button", { class: "small", type: "button", text: "Install from the file" });
    go.addEventListener("click", async () => {
      const file = f.files && f.files[0];
      if (!file) { say("Pick a file first.", "error"); return; }
      if (file.size > 2 << 20) { say("An app is at most 1 MiB.", "error"); return; }
      let doc;
      try { doc = JSON.parse(await file.text()); } catch (err) { say("The file is not JSON.", "error"); return; }
      install({ document: doc, unsigned: !doc.signature }, null, say, reload);
    });
    return el("div", null,
      el("p", { class: "muted", text: "A library download is signed and installs as the library would install it, review state included. Any other file is unsigned: nobody reviewed it, the page says so before and after the install, and you install it only if you trust where it came from." }),
      el("div", { class: "form inline" }, el("label", null, "An app file, or a library download", f), el("div", null, go)));
  }

  // ---- the connector input's editor -------------------------------------------

  async function openConnectorEditor(existing, done) {
    const box = $("input-editor");
    const res = await api("/api/apps");
    const conns = [];
    for (const x of (res.ok ? res.body.installed : [])) for (const c of ((x.app && x.app.connectors) || [])) conns.push({ ...c, app: x.title });
    box.hidden = false;
    if (!conns.length) {
      box.replaceChildren(el("h3", { text: "New connector input" }), el("p", { class: "muted" }, "No connector is installed yet. Install an app under ", el("a", { href: "#inputs/apps", text: "Apps" }), " first."),
        el("button", { class: "small", type: "button", text: "Close", onclick: () => { box.hidden = true; } }));
      return;
    }
    const isNew = !existing;
    const d = existing || { id: "", enabled: true, settings: {}, secrets: {}, index: "" };
    const id = el("input", { value: d.id, placeholder: "okta-prod", pattern: "[a-z0-9][a-z0-9_\\-]{0,62}", required: "required" });
    if (!isNew) id.disabled = true;
    const pick = el("select", null, ...conns.map((c) => el("option", { value: c.ref, text: `${c.app}: ${c.title}` })));
    if (d.connector) pick.value = d.connector;
    if (!isNew) pick.disabled = true;
    const index = el("input", { value: d.index || "", placeholder: "main" });
    const enabled = el("input", { type: "checkbox" }); enabled.checked = d.enabled !== false;
    const fieldsBox = el("div");
    let ctls = {};
    const draw = () => {
      const c = conns.find((x) => x.ref === pick.value);
      ctls = {};
      const rows = [];
      for (const s of c.settings) {
        const secret = s.type === "secret" || s.type === "json";
        const had = secret && d.secrets && Object.prototype.hasOwnProperty.call(d.secrets, s.name);
        let ctl;
        if (s.type === "choice") { ctl = el("select", null, ...s.choices.map((v) => el("option", { value: v, text: v }))); ctl.value = (d.settings || {})[s.name] || s.default || s.choices[0]; }
        else if (s.type === "json") ctl = el("textarea", { rows: "4", placeholder: had ? "set; leave empty to keep it" : "paste the key file" });
        else ctl = el("input", { type: s.type === "secret" ? "password" : s.type === "integer" ? "number" : "text", autocomplete: "off",
          value: secret ? "" : ((d.settings || {})[s.name] || ""), placeholder: had ? "set; leave empty to keep it" : (s.example || s.default || "") });
        ctls[s.name] = { ctl, secret };
        rows.push(el("label", null, s.title + (s.required ? "" : " (optional)"), ctl, s.help ? el("span", { class: "muted small", text: s.help }) : null));
      }
      fieldsBox.replaceChildren(...[
        c.description ? el("p", { class: "muted", text: c.description }) : null,
        el("p", { class: "meta", text: `Talks to ${c.hosts.join(", ")}; events as sourcetype ${c.sourcetype}, polled every ${c.interval}.` }),
        el("div", { class: "form-grid" }, ...rows)].filter(Boolean));
    };
    pick.addEventListener("change", draw);
    draw();
    const msg = el("div");
    const save = el("button", { class: "primary", type: "submit", text: isNew ? "Add connector input" : "Save" });
    const form = el("form", { class: "form wide", autocomplete: "off" },
      el("h3", { text: isNew ? "New connector input" : `Connector input ${d.id}` }),
      el("div", { class: "form-grid" }, el("label", null, "Id", id), el("label", null, "Connector", pick), el("label", null, "Index", index),
        el("label", { class: "check" }, enabled, " Enabled")),
      fieldsBox, msg,
      el("div", { class: "actions" }, save, el("button", { class: "small", type: "button", text: "Cancel", onclick: () => { box.hidden = true; done && done(false); } })));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const settings = {}, secrets = {};
      for (const [k, { ctl, secret }] of Object.entries(ctls)) (secret ? secrets : settings)[k] = ctl.value.trim();
      const body = { id: id.value.trim(), type: "connector", enabled: enabled.checked, index: index.value.trim(), connector: pick.value, settings, secrets };
      save.disabled = true;
      const r = isNew ? await api("/api/inputs", { method: "POST", body }) : await api("/api/inputs/" + encodeURIComponent(d.id), { method: "PUT", body });
      save.disabled = false;
      if (!r.ok) { msg.replaceChildren(el("p", { class: "error", text: r.body.error })); return; }
      box.hidden = true;
      done && done(true);
    });
    box.replaceChildren(form);
  }

  // cardLine is a connector input's last poll, for its card.
  function cardLine(i, st) {
    if (i.type !== "connector") return null;
    const x = (st || {})[i.id];
    if (!x) return el("div", { class: "meta small", text: `${i.connector}; not started yet${i.enabled ? " (within 15 s, on the cluster's leader)" : ""}` });
    const bits = [`${i.connector}`, x.state];
    if (x.last_poll) bits.push(`polled ${ago(x.last_poll)}, ${fmtNum(x.last_count)} new`);
    if (x.committed) bits.push(`read up to ${new Date(x.committed).toLocaleString()}`);
    return el("div", null, el("div", { class: "meta small", text: bits.join("; ") }),
      x.error ? el("div", { class: "input-error", text: x.error }) : null);
  }

  window.LoglineApps = { renderApps, openConnectorEditor, cardLine };
})();
