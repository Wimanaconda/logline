/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Logline API tokens on the Account page (docs/AUTH.md, "API tokens";
   #364). Loaded after app.js, which hands over its helpers as
   window.Logline and calls LoglineTokens.render() when the page opens.
   Two parts: the tokens table (each token's restrictions in words, its
   expiry and last use, revoke), and the builder: presets that fill the
   options, then the name, scope, expiry, indexes, capabilities, saved
   search and shared results, with a live summary of what the token will
   and will not do and an example request. Every option is checked again
   by the server; the builder only says early what it would refuse. The
   styles are the sv-* rules and the tb-* rules in app.css. */
(function () {
  "use strict";
  const L = window.Logline;
  const { $, el, api, ago, fmtDate } = L;

  // The index pattern rule and the cover check, as internal/auth has them.
  const PATTERN = /^[a-z0-9_*][a-z0-9_*-]{0,62}$/;
  const allIndexes = (mine) => mine.includes("*") && mine.includes("_*");
  const covers = (mine, p) => allIndexes(mine) || mine.includes(p) || (p.startsWith("_") ? mine.includes("_*") : mine.includes("*"));
  const MAX_DAYS = 3650;

  const EXPIRY = [["1", "A day"], ["7", "A week"], ["30", "30 days"], ["90", "90 days"], ["365", "A year"], ["0", "Never"], ["date", "On a date"]];
  // Capabilities grouped as the Roles page's table runs; one not listed
  // here lands under Other, so a new capability still shows.
  const GROUPS = [
    ["Search", ["search"]],
    ["Dashboards", ["dashboards.read", "dashboards.write", "dashboards.share", "dashboards.admin"]],
    ["Saved searches and alerts", ["searches.save", "searches.share", "searches.schedule", "searches.admin", "alerts.write"]],
    ["Alert inbox", ["inbox.read", "inbox.triage", "inbox.admin"]],
    ["Lookups, macros, fields and summaries", ["lookups.write", "macros.write", "fields.write", "summaries.write", "summaries.admin"]],
    ["Data coming in", ["inputs.read", "inputs.write", "sourcetypes.workbench", "sourcetypes.write", "agents.read", "agents.write", "apps.write"]],
    ["Operations", ["health.read", "services.control", "operations.run", "upgrades.run", "config.history", "settings.write"]],
    ["Accounts and tokens", ["tokens.write", "tokens.admin", "users.write", "roles.write"]],
  ];
  const PRESETS = {
    scripts: { title: "Search from scripts", sub: "Runs searches and search jobs over the API, nothing else.", name: "Search script",
      apply: (s) => Object.assign(s, { scope: "search", expiry: "90", capMode: "all", saved: "" }) },
    screen: { title: "A dashboard screen", sub: "Shows dashboards on a wall screen: views them and runs their searches.", name: "Dashboard screen",
      apply: (s) => Object.assign(s, { scope: "full", expiry: "365", capMode: "some", caps: new Set(["search", "dashboards.read"]), saved: "" }) },
    saved: { title: "One saved search's results", sub: "Fetches one saved search's results for a wallboard or a ticketing tool.", name: "",
      apply: (s, d) => Object.assign(s, { scope: "search", expiry: "365", capMode: "all", saved: s.saved || (d.saved[0] ? d.saved[0].id : "") }) },
    full: { title: "Full API access", sub: "Acts as you on every endpoint you may use. Keep it short-lived.", name: "Full access",
      apply: (s) => Object.assign(s, { scope: "full", expiry: "30", capMode: "all", saved: "" }) },
    custom: { title: "Custom", sub: "Set every option yourself.", name: "", apply: (s) => s },
  };

  let data = { tokens: [], caps: [], saved: [], seen: [] };
  let st = null;
  let created = null; // { token, secret } shown once

  const owner = () => ((L.me() && L.me().access && L.me().access.indexes) || []);
  const ownerCaps = () => data.caps.map((c) => c.name);
  const has = (c) => ownerCaps().includes(c);

  function fresh() {
    const s = { preset: "", name: "", nameTouched: false, scope: "search", expiry: "90", date: "", idxMode: "all", indexes: [], capMode: "all", caps: new Set(),
      saved: "", shared: true, sharedTouched: false };
    return s;
  }
  const presetOK = (id) => ({ scripts: has("search"), screen: has("search") && has("dashboards.read"), saved: has("search") && data.saved.length > 0, full: true, custom: true })[id];

  // ---- what a token can do, in words ---------------------------------------
  const savedTitle = (id) => { const s = data.saved.find((x) => x.id === id); return s ? `"${s.title}"` : id; };
  const list = (xs) => xs.length <= 2 ? xs.join(" and ") : xs.slice(0, -1).join(", ") + " and " + xs[xs.length - 1];
  function expiryText(t) {
    if (!t.expires_at || t.expires_at.startsWith("0001-")) return { text: "never", cls: "quiet" };
    const ms = new Date(t.expires_at).getTime() - Date.now();
    if (ms <= 0) return { text: "expired " + fmtDate(t.expires_at), cls: "bad" };
    const days = Math.round(ms / 86400000);
    return { text: `${fmtDate(t.expires_at)} (${days < 1 ? "today" : days === 1 ? "in a day" : `in ${days} days`})`, cls: days <= 7 ? "warn" : "" };
  }
  function restrictions(t) {
    const parts = [];
    if (t.saved_search) parts.push(`only the results of the saved search ${savedTitle(t.saved_search)}`);
    else parts.push(t.scope === "search" ? "search endpoints only" : "the whole API, as you");
    if ((t.capabilities || []).length) parts.push("capabilities " + t.capabilities.join(", "));
    parts.push((t.indexes || []).length ? "indexes " + t.indexes.join(", ") : "all your indexes");
    if (!t.saved_search) parts.push(t.shared_results ? "reads results others share" : "no shared results");
    return parts;
  }

  // ---- the tokens table ------------------------------------------------------
  function renderTable() {
    const box = $("tokens-table");
    if (!data.tokens.length) { box.replaceChildren(el("p", { class: "muted", text: "No tokens yet. Make one below; it acts as you, within what you choose." })); return; }
    const head = el("tr", null, ...["Name", "What it can do", "Expires", "Last used", ""].map((h) => el("th", { text: h })));
    const rows = data.tokens.map((t) => {
      const exp = expiryText(t);
      const revoke = el("button", { class: "sv-btn sm ghost danger", type: "button", text: "Revoke", "aria-label": `Revoke the token ${t.name}`, onclick: async () => {
        if (!confirm(`Revoke the token "${t.name}"? Anything using it stops working at once.`)) return;
        const r = await api(`/api/tokens/${encodeURIComponent(t.id)}`, { method: "DELETE" });
        if (!r.ok) { alert(r.body.error || "The token could not be revoked."); return; }
        render();
      } });
      return el("tr", null,
        el("td", { class: "c-name", "data-label": "Name" }, el("b", { text: t.name }), el("div", { class: "sv-sub", text: `${t.scope} token, made ${fmtDate(t.created_at)}` })),
        el("td", { class: "c-what", "data-label": "What it can do" }, el("ul", { class: "tb-limits" }, ...restrictions(t).map((p) => el("li", { text: p })))),
        el("td", { class: "c-exp", "data-label": "Expires" }, exp.cls ? el("span", { class: "sv-pill " + exp.cls, text: exp.text }) : document.createTextNode(exp.text)),
        el("td", { class: "c-used", "data-label": "Last used" }, document.createTextNode(t.last_used && !t.last_used.startsWith("0001-") ? ago(t.last_used) : "never")),
        el("td", { class: "c-act" }, revoke));
    });
    box.replaceChildren(el("div", { class: "tb-tablewrap" }, el("table", { class: "tb-table" }, el("thead", null, head), el("tbody", null, ...rows))));
  }

  // ---- the builder -----------------------------------------------------------
  let uid = 0;
  const nid = (p) => `tb-${p}-${++uid}`;
  function field(label, hint, ...body) {
    const id = body[0] && body[0].id;
    return el("div", { class: "sv-field" }, el(id ? "label" : "span", { class: "sv-label", for: id || null, text: label }), ...body, hint ? el("p", { class: "sv-hint", text: hint }) : null);
  }
  function radios(name, options, value, cls, onchange) {
    const group = el("div", { class: "sv-seg " + (cls || ""), role: "radiogroup", "aria-label": name });
    const n = nid(name);
    for (const [v, t, sub, disabled] of options) {
      const inp = el("input", { type: "radio", name: n, value: v, id: nid(name) });
      inp.checked = v === value;
      inp.disabled = !!disabled;
      inp.addEventListener("change", () => onchange(v));
      group.append(el("label", { class: "sv-seg-opt" + (disabled ? " off" : ""), for: inp.id, title: disabled || null }, inp,
        el("span", { class: "sv-seg-face" }, el("span", { class: "sv-seg-title", text: t }), sub ? el("span", { class: "sv-seg-sub", text: sub }) : null)));
    }
    Object.defineProperty(group, "disabled", {
      set: (d) => { group.classList.toggle("disabled", !!d); for (const i of group.querySelectorAll("input")) i.disabled = !!d; },
    });
    return group;
  }

  // ttlHours is the expiry as the API takes it, or an error.
  function ttlHours() {
    if (st.expiry !== "date") return { hours: Number(st.expiry) * 24 };
    if (!st.date) return { err: "Pick the day it stops working." };
    const [y, m, d] = st.date.split("-").map(Number);
    const end = new Date(y, m - 1, d, 23, 59, 59);
    const hours = (end.getTime() - Date.now()) / 3600000;
    if (!(hours > 0)) return { err: "That day has passed; pick one from today on." };
    if (hours > MAX_DAYS * 24) return { err: "A token lasts ten years at most." };
    return { hours, end };
  }
  const chosenIndexes = () => st.idxMode === "all" ? [] : st.indexes;
  const sharedDefault = () => chosenIndexes().length === 0;
  function problems() {
    const out = {};
    if (!st.name.trim()) out.name = "Give it a name you will recognise in this table.";
    else if (st.name.trim().length > 100) out.name = "At most 100 characters.";
    const t = ttlHours();
    if (t.err) out.expiry = t.err;
    if (st.idxMode === "some" && !st.indexes.length) out.indexes = "Pick at least one index or pattern, or let it read all yours.";
    if (st.capMode === "some" && !st.caps.size) out.caps = "Pick at least one capability, or let it hold all yours.";
    else if (st.capMode === "some" && !st.caps.has("search") && (st.saved || st.scope === "search")) out.caps = st.saved ? "A token for a saved search's results needs search." : "A search token needs search; tick it, or make the token full.";
    if (st.preset === "saved" && !st.saved) out.saved = "Pick the saved search.";
    return out;
  }

  // What the token will and will not do, from the options as they are.
  function summary() {
    const yes = [], no = [];
    const idx = chosenIndexes();
    const caps = st.capMode === "some" ? [...st.caps] : ownerCaps();
    const holds = (c) => caps.includes(c);
    if (st.saved) {
      yes.push(`Fetch the results of the saved search ${savedTitle(st.saved)}, run as you at each call.`);
      no.push("Call any other endpoint, or run any other search.");
    } else if (st.scope === "search") {
      if (holds("search")) yes.push("Run searches and search jobs, and read the data sources and fields.");
      no.push("Call anything outside the search endpoints: dashboards, saved searches, settings.");
    } else {
      yes.push(st.capMode === "some" ? `Call the API as you with ${list(caps)}.` : "Call every endpoint you may use, as you.");
      if (st.capMode === "some") {
        const left = ownerCaps().filter((c) => !st.caps.has(c));
        if (left.length) no.push(`Use the rest of your capabilities: ${left.join(", ")}.`);
      }
    }
    if (holds("search") || st.saved) {
      yes.push(idx.length ? `Read events in ${list(idx)} only, as far as you may read them.` : `Read every index you may read (now ${list(owner())}).`);
      if (idx.length) no.push("Read events in any other index.");
      if (!st.saved && st.shared) yes.push("Read search results other people share by link.");
      if (!st.saved && !st.shared) no.push("Read search results other people share by link, beyond what it reads without the share.");
    }
    const t = ttlHours();
    yes.push(st.expiry === "0" ? "Keep working until you revoke it." : t.end || t.hours ? `Work until ${new Date(t.end || Date.now() + t.hours * 3600000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })}.` : "Work until the day you pick.");
    no.push("Make tokens or change your password.", "Do more than you can yourself: if your access shrinks, so does the token's.");
    return { yes, no };
  }
  // The ways to reach this engine with curl (#456). A public certificate
  // or plain HTTP needs no option. The installer's local CA does: on the
  // engine's own host, --cacert with localhost (a name the certificate
  // always carries); from anywhere else, the key pin, which checks the
  // server's key without needing the CA or the name. -k alone is offered
  // only when the pin is unknown, and says what it gives up.
  function curlTargets() {
    const tls = data.tls || { public: true };
    if (location.protocol !== "https:" || tls.public) return [{ label: "", opts: "", origin: location.origin }];
    const port = location.port ? `:${location.port}` : "";
    const out = [{ label: "On the engine's host", opts: "--cacert /etc/logline/tls/ca.crt ", origin: `https://localhost${port}` }];
    if (tls.pin) out.push({ label: "From another machine (checks the engine's key pin)", opts: `-k --pinnedpubkey '${tls.pin}' `, origin: location.origin });
    else out.push({ label: "From another machine (-k skips the certificate check: copy /etc/logline/tls/ca.crt there and use --cacert instead when you can)", opts: "-k ", origin: location.origin });
    return out;
  }
  function example(secret, target) {
    const t = target || curlTargets()[0];
    const auth = `-H "Authorization: Bearer ${secret || "ll_..."}"`;
    const c = `curl ${t.opts}${auth}`;
    const origin = t.origin;
    if (st.saved) return `${c} \\\n  ${origin}/api/saved/${st.saved}/results`;
    const caps = st.capMode === "some" ? [...st.caps] : ownerCaps();
    if (st.scope === "full" && !caps.includes("search")) return caps.includes("dashboards.read") ? `${c} \\\n  ${origin}/api/dashboards` : `${c} \\\n  ${origin}/api/auth/me`;
    if (st.scope === "full" && st.preset === "screen") return `${c} \\\n  ${origin}/api/dashboards`;
    const idx = chosenIndexes().find((i) => !i.includes("*")) || "web";
    const body = JSON.stringify({ query: `index=${idx} | stats count by sourcetype`, earliest: "-24h", wait_s: 10 });
    return `${c} -H "Content-Type: application/json" \\\n  -d '${body}' \\\n  ${origin}/api/v1/jobs`;
  }
  function examples(secret) {
    return curlTargets().map((t) => ({ label: t.label, text: example(secret, t) }));
  }

  async function copy(text, btn) {
    const was = btn.textContent;
    try { await navigator.clipboard.writeText(text); btn.textContent = "Copied"; }
    catch (e) { btn.textContent = "Select it and copy"; }
    setTimeout(() => { btn.textContent = was; }, 1600);
  }

  function renderCreated() {
    const box = $("token-secret");
    if (!created) { box.hidden = true; box.replaceChildren(); return; }
    const code = el("code", { class: "tb-secret", text: created.secret });

    box.replaceChildren(
      el("div", { class: "tb-created-head" }, el("b", { text: `Token "${created.token.name}" is made.` }), el("span", { class: "spacer" }),
        el("button", { class: "sv-btn sm ghost", type: "button", text: "Done", onclick: () => { created = null; renderCreated(); } })),
      el("p", { class: "sv-hint", text: "Copy it now: only its hash is stored, so it cannot be shown again. Keep it where a password would go." }),
      el("div", { class: "tb-copyrow" }, code, el("button", { class: "sv-btn sm primary", type: "button", text: "Copy token", onclick: (e) => copy(created.secret, e.currentTarget) })),
      el("p", { class: "sv-hint", text: "Try it:" }),
      ...created.examples.flatMap((x) => [
        x.label ? el("p", { class: "sv-hint", text: `${x.label}:` }) : null,
        el("div", { class: "tb-copyrow" }, el("pre", { class: "tb-curl", text: x.text }), el("button", { class: "sv-btn sm", type: "button", text: "Copy", onclick: (e) => copy(x.text, e.currentTarget) })),
      ].filter(Boolean)));
    box.hidden = false;
  }

  function renderBuilder() {
    const box = $("token-builder");
    if (!st) {
      box.replaceChildren(el("button", { class: "sv-btn primary", type: "button", text: "New token", onclick: () => { st = fresh(); pickPreset(presetOK("scripts") ? "scripts" : "full"); } }));
      return;
    }
    const bad = problems();
    const touched = st.tried;
    const err = (k) => touched && bad[k] ? el("p", { class: "sv-err", role: "alert", text: bad[k] }) : null;
    const mark = (f, k) => { if (touched && bad[k]) f.classList.add("invalid"); return f; };
    const redraw = () => renderBuilder();
    const custom = () => { if (st.preset !== "custom") st.preset = "custom"; };

    // What it is for.
    const presets = radios("What it is for", Object.entries(PRESETS).map(([id, p]) => [id, p.title, p.sub, presetOK(id) ? "" : id === "saved" ? "You can see no saved search with results." : "Your role does not hold what this needs."]), st.preset, "cards", (v) => pickPreset(v));

    // Name.
    const name = el("input", { id: nid("name"), maxlength: "100", autocomplete: "off", placeholder: "ci pipeline", value: st.name });
    name.addEventListener("input", () => { st.name = name.value; st.nameTouched = true; live(); });

    // Scope.
    const scope = radios("Scope", [["search", "Search"], ["full", "Full"]], st.scope, "", (v) => { st.scope = v; custom(); redraw(); });
    if (st.saved) scope.disabled = true;

    // Expiry.
    const expiry = radios("Expires", EXPIRY.map(([v, t]) => [v, t]), st.expiry, "chips", (v) => { st.expiry = v; custom(); redraw(); });
    const today = new Date();
    const iso = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
    const date = el("input", { type: "date", id: nid("date"), min: iso(today), max: iso(new Date(today.getTime() + (MAX_DAYS - 1) * 86400000)), value: st.date, "aria-label": "Expiry date" });
    date.addEventListener("change", () => { st.date = date.value; st.expiry = "date"; custom(); redraw(); });
    date.hidden = st.expiry !== "date";

    // Indexes.
    const idxMode = radios("Indexes", [["all", "All you may read"], ["some", "Only these"]], st.idxMode, "", (v) => { st.idxMode = v; custom(); syncShared(); redraw(); });
    const idxBox = el("div", { class: "tb-picks" });
    if (st.idxMode === "some") {
      const known = [...new Set([...owner(), ...data.seen.filter((i) => covers(owner(), i)), ...st.indexes])];
      const label = (p) => p === "*" ? "every ordinary index" : p === "_*" ? "the platform's own" : p.includes("*") ? "pattern" : "";
      for (const p of known) {
        const cb = el("input", { type: "checkbox", value: p });
        cb.checked = st.indexes.includes(p);
        cb.addEventListener("change", () => { st.indexes = cb.checked ? [...st.indexes, p] : st.indexes.filter((x) => x !== p); custom(); syncShared(); redraw(); });
        idxBox.append(el("label", { class: "tb-pick" }, cb, el("code", { text: p }), label(p) ? el("span", { class: "muted", text: label(p) }) : null));
      }
      const pat = el("input", { class: "mono", id: nid("pattern"), placeholder: "app-* or an index name", autocomplete: "off", spellcheck: "false" });
      const patMsg = el("p", { class: "sv-err", role: "alert", hidden: "" });
      const add = () => {
        const p = pat.value.trim().toLowerCase();
        if (!p) return;
        let why = "";
        if (!PATTERN.test(p)) why = "Use a-z, 0-9, underscore, dash and * as a wildcard, 63 characters at most.";
        else if (!covers(owner(), p)) why = `That is outside what you may read (${owner().join(", ")}).`;
        if (why) { patMsg.textContent = why; patMsg.hidden = false; pat.focus(); return; }
        if (!st.indexes.includes(p)) st.indexes = [...st.indexes, p];
        custom(); syncShared(); redraw();
        const again = $("token-builder").querySelector(".tb-addpat input"); if (again) again.focus();
      };
      pat.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); add(); } });
      idxBox.append(el("div", { class: "tb-addpat" }, pat, el("button", { class: "sv-btn sm", type: "button", text: "Add", onclick: add })), patMsg);
    }

    // Capabilities.
    const capMode = radios("Capabilities", [["all", "All of yours"], ["some", "Only these"]], st.capMode, "", (v) => {
      st.capMode = v; if (v === "some" && !st.caps.size && has("search")) st.caps = new Set(["search"]); custom(); redraw(); });
    const capBox = el("div", { class: "tb-caps" });
    if (st.capMode === "some") {
      const placed = new Set();
      const groups = GROUPS.map(([g, names]) => [g, names.filter((n) => has(n))]);
      const rest = ownerCaps().filter((c) => !GROUPS.some(([, ns]) => ns.includes(c)));
      if (rest.length) groups.push(["Other", rest]);
      for (const [g, names] of groups) {
        if (!names.length) continue;
        const items = names.map((n) => {
          placed.add(n);
          const info = data.caps.find((c) => c.name === n) || { description: "" };
          const cb = el("input", { type: "checkbox", value: n });
          cb.checked = st.caps.has(n);
          cb.addEventListener("change", () => { if (cb.checked) st.caps.add(n); else st.caps.delete(n); custom(); live(); });
          const note = n === "tokens.write" ? "; a token itself never makes a token" : "";
          return el("label", { class: "cap" }, cb, el("code", { text: n }), el("span", { class: "muted", text: info.description + note }));
        });
        capBox.append(el("fieldset", { class: "tb-capgroup" }, el("legend", { text: g }), el("div", { class: "caps" }, ...items)));
      }
    }

    // Saved search.
    const saved = el("select", { id: nid("saved") }, el("option", { value: "", text: "None: any search it may run" }), ...data.saved.map((s) => el("option", { value: s.id, text: s.title })));
    saved.value = st.saved;
    saved.disabled = !data.saved.length;
    saved.addEventListener("change", () => { st.saved = saved.value; if (st.saved) st.scope = "search"; if (st.preset === "saved" && !st.saved) st.preset = "custom"; if (st.saved && st.preset !== "saved") custom(); redraw(); });

    // Shared results.
    const shared = el("input", { type: "checkbox", id: nid("shared") });
    shared.checked = st.shared;
    shared.addEventListener("change", () => { st.shared = shared.checked; st.sharedTouched = true; custom(); live(); });
    const sharedHint = sharedDefault() ? "On by default for a token that reads all your indexes." : "Off by default once the indexes are narrowed: a token kept to some indexes most likely should not read other people's results either.";

    const sumBox = el("div", { class: "tb-summary", "aria-live": "polite" });
    const curlBox = el("pre", { class: "tb-curl" });
    const msg = el("p", { class: "sv-err", role: "alert", hidden: "" });
    const create = el("button", { class: "sv-btn primary", type: "submit", text: "Create token" });

    function live() {
      const s = summary();
      sumBox.replaceChildren(
        el("div", { class: "tb-yes" }, el("h4", { text: "It can" }), el("ul", null, ...s.yes.map((x) => el("li", { text: x })))),
        el("div", { class: "tb-no" }, el("h4", { text: "It cannot" }), el("ul", null, ...s.no.map((x) => el("li", { text: x })))));
      curlBox.textContent = examples().map((x) => (x.label ? `# ${x.label}\n` : "") + x.text).join("\n\n");
      if (st.tried) { const n = Object.keys(problems()).length; msg.hidden = !n; msg.textContent = n ? "Fix the marked options first." : ""; }
    }

    const form = el("form", { class: "sv-form tb-builder", autocomplete: "off", novalidate: "" },
      el("div", { class: "sv-card" },
        el("div", { class: "sv-card-head" }, el("h3", { text: "New API token" }), el("span", { class: "spacer" }),
          el("button", { class: "sv-btn sm ghost", type: "button", text: "Cancel", onclick: () => { st = null; renderBuilder(); } })),
        el("p", { class: "sv-hint tb-lede", text: "A token acts as you, cut down to what you choose here. It never does more than you can at the moment it is used." }),
        el("div", { class: "sv-section-body" },
          field("What is it for?", "A preset fills the options below; change any of them after.", presets),
          el("div", { class: "sv-grid" },
            mark(field("Name", "Shown in your tokens table and the audit log.", name, err("name")), "name"),
            field("Scope", st.saved ? "A token for one saved search can fetch only its results." : st.scope === "search" ? "The search endpoints only: searches, search jobs, the data sources and fields." : "Every endpoint its capabilities allow, as you.", scope)),
          mark(field("Expires", "It stops working at the end of the day you pick, or after the time you choose.", expiry, date, err("expiry")), "expiry"),
          mark(field("Indexes", st.idxMode === "all" ? `Everything you may read (${list(owner())}), as your access is at each use.` : "Kept to the indexes and patterns you pick, within what you may read at each use.", idxMode, idxBox, err("indexes")), "indexes"),
          mark(field("Capabilities", st.capMode === "all" ? "What your roles hold at each use." + (st.scope === "search" && !st.saved ? " A search token still reaches the search endpoints only." : "") : "Kept to the ones you tick; you can only tick what you hold.", capMode, capBox, err("caps")), "caps"),
          el("div", { class: "sv-grid" },
            mark(field("Saved search", data.saved.length ? "Limits the token to fetching this search's results (GET /api/saved/<id>/results)." : "You can see no saved search with results.", saved, err("saved")), "saved"),
            field("Shared results", sharedHint, el("label", { class: "inline-check tb-check", for: shared.id }, shared, " May read search results other people share by link"))),
          el("div", { class: "tb-preview" },
            el("div", null, el("span", { class: "sv-label", text: "What this token will do" }), sumBox),
            el("div", null, el("span", { class: "sv-label", text: "Try it with" }), curlBox, el("p", { class: "sv-hint", text: "The token is shown once, when it is made, with this request filled in." })))),
        el("div", { class: "tb-actions" }, msg, el("span", { class: "spacer" }), create)));
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      st.tried = true;
      if (Object.keys(problems()).length) { renderBuilder(); const f = $("token-builder").querySelector(".sv-field.invalid input, .sv-field.invalid select"); if (f) f.focus(); return; }
      const t = ttlHours();
      const body = { name: st.name.trim(), scope: st.saved ? "search" : st.scope, ttl_hours: t.hours, shared_results: st.shared };
      if (st.idxMode === "some") body.indexes = st.indexes;
      if (st.capMode === "some") { body.capabilities = [...st.caps]; body.exact_capabilities = true; }
      if (st.saved) body.saved_search = st.saved;
      create.disabled = true;
      const r = await api("/api/tokens", { body });
      create.disabled = false;
      if (!r.ok) { msg.textContent = r.body.error || "The token could not be made."; msg.hidden = false; return; }
      created = { token: r.body.token, secret: r.body.secret, examples: examples(r.body.secret) };
      st = null;
      renderCreated();
      await render();
      $("token-secret").scrollIntoView({ block: "nearest", behavior: "smooth" });
    });
    box.replaceChildren(form);
    live();
  }

  // The shared-results box follows the default until the owner ticks or
  // unticks it.
  function syncShared() { if (!st.sharedTouched) st.shared = sharedDefault(); }

  function pickPreset(id) {
    const p = PRESETS[id];
    st.preset = id;
    p.apply(st, data);
    if (id === "saved" && st.saved && !st.nameTouched) st.name = "Results of " + (data.saved.find((s) => s.id === st.saved) || { title: st.saved }).title;
    else if (p.name && !st.nameTouched) st.name = p.name;
    syncShared();
    renderBuilder();
  }

  // render loads the tokens and what the builder offers, and draws both.
  async function render() {
    const me = L.me();
    const searcher = L.can("search");
    const [tok, sv, ds] = await Promise.all([
      api("/api/tokens"),
      searcher ? api("/api/saved") : Promise.resolve({ ok: false }),
      searcher && !data.seen.length ? api("/api/datasources?hours=168") : Promise.resolve({ ok: false }),
    ]);
    data.tokens = (tok.ok && tok.body.tokens) || [];
    data.tls = (tok.ok && tok.body.tls) || null;
    data.caps = (tok.ok && tok.body.capabilities) || ((me && me.access && me.access.capabilities) || []).map((n) => ({ name: n, description: "" }));
    data.saved = ((sv.ok && sv.body.searches) || []).filter((s) => s.query);
    if (ds.ok) data.seen = (ds.body.indexes || []).map((i) => i.name);
    renderTable();
    renderBuilder();
    renderCreated();
  }

  window.LoglineTokens = { render, reset: () => { st = null; created = null; } };
})();
