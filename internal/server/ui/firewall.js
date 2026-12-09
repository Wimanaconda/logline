/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The firewall in the UI (docs/FIREWALL.md, #403). Loaded after app.js
   and kit.js, whose helpers it uses; it hands over window.LoglineFirewall:

   - page(el): Settings, Firewall, built from the settings kit. Up front
     two directions to choose from, each a card with its policy in a
     sentence and a picture of the host with what may come in or go out:
     - Coming in (the firewall's own rules): your way in, how a
       connection is judged, Everything (the rules of every listener at
       once: the addresses always allowed and the ones denied
       everywhere), then a card per listener (Web UI and API, the
       collectors' API, each network input) with its mode, entries and
       last hour; a card opens to its editor (the mode, the allowed and
       denied entries with what each matched in the last day, the
       recent senders with Add to allowed and Add to denied, and folded
       away the connection limit and TLS minimum where the listener has
       them). Save always previews first (D-FW-21): whom the changed
       rules would refuse among the last day's senders, then Save or
       Back. A check of one address.
     - Going out: where the outbound settings stand (the proxy, the
       allow-list, the address policy, the last day's refusals) read
       from GET /api/egress, with the way to the Outbound and proxy page,
       which keeps them (egress.js; nothing is set from here).
   - health(res): every page's trial banner (D-FW-22), from /api/health:
     the countdown with Keep the new rules and Undo now, and what
     happens when the new rules refuse this browser.
   - inputSection(el, input): an input form's Allowed senders, the same
     editor and the same preview for the input's scope, saved to
     firewall.json (D-FW-23).
   - modes() and applyLines(): the Inputs page's "restricted" badge and
     the firewall changes an apply carries.

   The styles are the fw-* rules in firewall.css. */
(function () {
  "use strict";
  const L = window.Logline, K = L;
  const { el, api, fmtNum, fmtTime, ago } = L;
  const can = (c) => L.can(c);
  const NS = "http://www.w3.org/2000/svg";
  let uid = 0;
  const nid = (p) => `fw-${p}-${++uid}`;

  const MODES = [["off", "Off"], ["monitor", "Monitor"], ["enforce", "Enforce"]];
  const MODE_ICON = { off: "off", monitor: "gauge", enforce: "lock" };
  const MODE_STATE = { off: "off", monitor: "info", enforce: "ok" };
  const MODE_WORD = { off: "Off", monitor: "Monitor", enforce: "Enforced" };
  const SETS = [["@private", "Private networks"], ["@cluster", "Cluster nodes"], ["@trusted-proxies", "Trusted proxies"]];
  const SET_NOTE = { "@private": "10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, fc00::/7", "@cluster": "the addresses of the cluster's nodes", "@trusted-proxies": "the trusted proxies of the Authentication page" };
  const TYPES = { syslog: "Syslog", tcp: "TCP", udp: "UDP", hec: "HTTP Event Collector", http: "HTTP" };
  const modeOf = (s) => (s && s.mode) || "off";
  const tlsOf = (s) => (s && s.tls_min) || "1.2";
  const clone = (o) => JSON.parse(JSON.stringify(o == null ? {} : o));
  const plural = (n, w, ws) => `${fmtNum(n)} ${n === 1 ? w : (ws || w + "s")}`;
  const isLoopback = (a) => /^127\./.test(a) || a === "::1";
  const clock = (ms) => { const s = Math.max(0, Math.ceil(ms / 1000)); return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`; };
  const hhmm = (t) => fmtTime(new Date(t).toISOString()).slice(11, 16);
  const mono = (t) => el("span", { class: "kit-mono", text: t });
  const cap = (t) => String(t).replace(/^./, (c) => c.toUpperCase());

  // The words of the tips.
  const TIP = {
    entry: "An address (203.0.113.7), a network (10.0.0.0/8), a DNS name (vpn.example.com, looked up again every 5 minutes) or a named set such as Private networks.",
    loopback: "127.0.0.1 and ::1 are always let in, whatever the rules say, so an SSH tunnel to the host (ssh -L 8443:127.0.0.1:443 host) is always a way back in.",
    always: "For an address that belongs everywhere: a monitoring host, the admins' VPN, a jump host. It is added to every listener's allowed list; a listener with no allowed list lets everyone in anyway. A denied entry still wins.",
    deny: "A denied entry is checked before any allowed list, so it refuses even an address an allowed list names.",
    mode: "Monitor first: it counts and logs whom the rules would refuse and refuses nobody. Leave it a day, look at Who connected, then choose Enforce.",
    tls: "The oldest TLS version a client may use. 1.2 is the default and what most clients speak; 1.3 refuses older clients.",
    conn: "How many connections the input holds open at once; 0 is no limit. Past it, new senders wait or retry.",
    peers: "The addresses seen on this listener in the last 24 hours on every node, with how many requests each made and what the rules did with them.",
    vector: "This input's port is Vector's, not the engine's: its rules go into Vector's configuration, so they take effect when the inputs are applied (Inputs, Review and apply). Monitor counts nothing there: Review and save shows whom the rules would refuse.",
    trial: "A change that could lock you out of this page runs as a trial: confirm it from the banner within three minutes, or every engine puts the rules before it back.",
  };

  // ---- scopes: names, what they govern, what their listener supports ----------
  const scopeLabel = (name) => name === "all" ? "Everything" : name === "ui" ? "Web UI and API" : name === "agents" ? "Collectors" : name.replace(/^input:/, "");
  function scopeIcon(info) {
    if (info.scope === "all") return "layers";
    if (info.scope === "ui") return "globe";
    if (info.scope === "agents") return "network";
    return { syslog: "server", hec: "webhook", http: "webhook", tcp: "plug", udp: "plug" }[info.type] || "plug";
  }
  function scopeWhat(info) {
    if (info.scope === "all") return "Rules for every listener at once.";
    if (info.scope === "ui") return "This page, the API and the command line: everything on the main port but the collectors' API.";
    if (info.scope === "agents") return "The API your collectors check in and send through, on the main port. Collectors (collection agents) are the small program you install on other machines to collect their logs and send them here.";
    if (info.missing) return "No input has this id; its rules apply once one does.";
    const parts = [`${TYPES[info.type] || info.type} input`];
    if (info.port) parts.push(`port ${info.port}${info.type === "syslog" ? "/" + (info.protocol || "udp") : ""}`);
    if (info.tls) parts.push("TLS");
    if (!info.enabled) parts.push("disabled");
    return parts.join(", ") + ".";
  }
  const isVector = (info) => info && info.enforced_by === "vector";
  // What the listener supports, and why not where it does not: the
  // connection limit on the inputs that take connections, the TLS
  // minimum on the main listener and on the engine's own TLS inputs.
  function limitsOf(info) {
    const out = { conn: false, connWhy: "", tls: false, tlsWhy: "" };
    const name = info.scope;
    if (name === "all") return out;
    if (name === "ui") { out.tls = true; out.connWhy = "The main listener closes idle connections after 2 minutes and refuses headers over 64 KiB; it has no connection limit of its own."; return out; }
    if (name === "agents") { out.tlsWhy = "The collectors share the main listener: its TLS minimum is set on Web UI and API."; return out; }
    if (info.missing) { out.connWhy = out.tlsWhy = "Set once the input exists."; return out; }
    const t = info.type, udp = t === "udp" || (t === "syslog" && info.protocol !== "tcp");
    if (udp) out.connWhy = "UDP has no connections to limit.";
    else if (t === "http") out.connWhy = "Vector's HTTP listener has no connection limit.";
    else out.conn = true;
    if (isVector(info)) out.tlsWhy = "Vector's listeners do not offer a minimum TLS version; Vector negotiates TLS 1.2 or later.";
    else if (!info.tls) out.tlsWhy = "This input does not use TLS.";
    else out.tls = true;
    return out;
  }
  function entryKind(m) {
    if (m.startsWith("@")) return "set";
    if (m.includes("/")) return "network";
    if (m.includes(":") || /^[\d.]+$/.test(m)) return "address";
    return "name";
  }
  const KIND_ICON = { set: "layers", network: "network", address: "server", name: "globe" };

  // checkEntry is what the server would say about an entry before it is
  // asked: the same forms as firewall.ParseEntry, and on a Vector input
  // what its configuration cannot hold (D-FW-17). The server checks it
  // again; this only says it sooner.
  const V4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  function isV6(s) {
    if (!s.includes(":") || !/^[0-9a-f:.]+$/i.test(s)) return false;
    try { new URL(`http://[${s}]/`); return true; } catch (e) { return false; }
  }
  function checkEntry(raw, info) {
    const m = String(raw || "").trim();
    if (!m) return "Type an address, a network or a DNS name, or pick a named set.";
    if (m.startsWith("@")) {
      const set = m.toLowerCase();
      if (!SETS.some((s) => s[0] === set)) return `${m}: the named sets are @private, @cluster and @trusted-proxies.`;
      if (isVector(info) && set !== "@private") return `${m} changes without an apply, so a Vector input takes only Private networks among the named sets.`;
      return "";
    }
    if (m.includes("/")) {
      const [a, b, ...rest] = m.split("/");
      const v4 = V4.test(a), v6 = !v4 && isV6(a);
      if (rest.length || !(v4 || v6) || !/^\d{1,3}$/.test(b) || Number(b) > (v4 ? 32 : 128)) return `${m} is not a network: write it as 10.0.0.0/8 or 2001:db8::/32.`;
      return "";
    }
    if (m.includes(":") || /^[\d.]+$/.test(m)) return V4.test(m) || isV6(m) ? "" : `${m} is not an address: write it as 203.0.113.7 or 2001:db8::7, without a port.`;
    if (m.includes("*")) return "A DNS name is matched by the addresses it looks up to, so it cannot have a wildcard.";
    const name = m.toLowerCase().replace(/\.$/, "");
    if (name.length > 253 || !name.split(".").every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?$/.test(l))) return `${m} is not an address, a network or a DNS name.`;
    if (isVector(info)) return `${m} is a DNS name: a Vector input takes addresses and networks only, since its rules change only with an apply.`;
    return "";
  }

  // ---- comparing rules, as internal/firewall does ----------------------------
  const sameList = (a, b) => { a = a || []; b = b || []; return a.length === b.length && a.every((e, i) => e.match === b[i].match && (e.note || "") === (b[i].note || "")); };
  const sameScope = (a, b) => modeOf(a) === modeOf(b) && tlsOf(a) === tlsOf(b) && ((a && a.max_connections) || 0) === ((b && b.max_connections) || 0) && sameList(a && a.allow, b && b.allow) && sameList(a && a.deny, b && b.deny);
  function changedScopes(ctx) {
    const names = new Set([...Object.keys(ctx.base), ...Object.keys(ctx.draft)]);
    return [...names].filter((n) => !sameScope(ctx.base[n], ctx.draft[n])).sort(scopeOrder);
  }
  const scopeOrder = (a, b) => { const r = (n) => n === "all" ? 0 : n === "ui" ? 1 : n === "agents" ? 2 : 3; return r(a) - r(b) || a.localeCompare(b); };
  const subset = (a, b) => { const inB = new Set((b || []).map((e) => e.match)); return (a || []).every((e) => inB.has(e.match)); };
  // alwaysOf mirrors firewall.AlwaysAllowed: all's allow entries hold
  // while all is on.
  const alwaysOf = (all) => (modeOf(all) === "off" ? [] : (all && all.allow) || []);
  // tightens mirrors firewall.Tightens: a change that could refuse
  // someone the rules before it let in on ui or all runs as a trial.
  function tightens(old, nw) {
    const o = old.ui || {}, n = nw.ui || {};
    if (tlsOf(n) > tlsOf(o)) return true;
    if (modeOf(n) === "enforce") {
      if (modeOf(o) !== "enforce") { if ((n.allow || []).length || (n.deny || []).length) return true; }
      else if (!subset(n.deny, o.deny) || ((n.allow || []).length && (!(o.allow || []).length || !subset(o.allow, n.allow)))) return true;
    }
    const oa = old.all || {}, na = nw.all || {};
    if (modeOf(na) === "enforce" && (modeOf(oa) !== "enforce" ? (na.deny || []).length > 0 : !subset(na.deny, oa.deny))) return true;
    if (modeOf(n) === "enforce" && (n.allow || []).length) return !subset(alwaysOf(oa), alwaysOf(na));
    return false;
  }

  // A context is one editing session over the document: the page's, or
  // an input form's for its one scope.
  function newCtx(body, only) {
    const doc = body.document || { version: 0, scopes: {} };
    return { data: body, version: doc.version || 0, base: clone(doc.scopes), draft: clone(doc.scopes), only, open: {}, matches: {}, peers: {}, filter: {}, seed: {}, rows: {}, notes: {}, more: {}, moreOpen: {}, dir: "in" };
  }
  function reload(ctx, body, keepDraft) {
    const doc = body.document || { version: 0, scopes: {} };
    const keep = keepDraft && ctx.version === (doc.version || 0);
    ctx.data = body; ctx.version = doc.version || 0; ctx.base = clone(doc.scopes);
    if (!keep) { ctx.draft = clone(doc.scopes); ctx.notes = {}; ctx.seed = {}; }
  }
  const infoOf = (ctx, name) => (ctx.data.scopes || []).find((s) => s.scope === name) || { scope: name, missing: true, enforced_by: "vector" };
  function scopeList(ctx) {
    const list = (ctx.data.scopes || []).slice();
    for (const name of Object.keys(ctx.draft)) if (!list.some((s) => s.scope === name)) list.push(infoOf(ctx, name));
    return list.sort((a, b) => scopeOrder(a.scope, b.scope));
  }
  const draftOf = (ctx, name) => ctx.draft[name] || (ctx.draft[name] = {});

  // ---- what each entry matched: a preview of the scope as enforced -----------
  // The preview judges the last day's senders by the rules as if
  // enforced and names the entry that decided; counting those by entry
  // is what each entry matched. A scope that is off is asked about as
  // enforced, so its entries still show what they would match.
  function forMatch(scopes, name) {
    const s = clone(scopes);
    if (s[name] && modeOf(s[name]) === "off") s[name].mode = "enforce";
    return s;
  }
  function countMatches(name, body) {
    const by = {};
    let truncated = false;
    for (const sc of Object.values((body && body.scopes) || {})) {
      if ((sc.refused || []).length < sc.refused_count || (sc.allowed || []).length < sc.allowed_count) truncated = true;
      for (const row of [...(sc.refused || []), ...(sc.allowed || [])]) {
        const v = row.verdict || {};
        if (!v.entry || v.scope !== name) continue;
        const o = by[v.entry.match] || (by[v.entry.match] = { addresses: 0, requests: 0 });
        o.addresses++; o.requests += row.count || 0;
      }
    }
    return { by, truncated };
  }
  const onlyFor = (name) => name === "all" ? undefined : [name];
  async function loadMatches(ctx, name) {
    const res = await api("/api/firewall/preview", { body: { scopes: forMatch(ctx.draft, name), only: onlyFor(name) } });
    ctx.matches[name] = res.ok ? countMatches(name, res.body) : { error: res.body.error };
    redraw(ctx, name);
  }
  async function loadPeers(ctx, name) {
    const res = await api("/api/firewall/peers?scope=" + encodeURIComponent(name));
    ctx.peers[name] = res.ok ? { list: (res.body.scopes || {})[name] || [], nodes: res.body.nodes || [] } : { error: res.body.error };
    redraw(ctx, name);
  }

  // ---- redrawing one scope, keeping the focus where it was --------------------
  const nodeFor = (ctx, info) => ctx.only ? scopeBlock(ctx, info) : info.scope === "all" ? allBlock(ctx, info) : scopeRow(ctx, info);
  function redraw(ctx, name) {
    const box = ctx.rows[name];
    if (!box || !box.isConnected) return;
    const active = document.activeElement;
    const key = active && box.contains(active) ? active.getAttribute("data-fk") : null;
    const fresh = nodeFor(ctx, infoOf(ctx, name));
    box.replaceWith(fresh);
    if (key) { const again = fresh.querySelector(`[data-fk="${CSS.escape(key)}"]`); if (again) again.focus(); }
    drawBar(ctx);
  }

  // The mode as the kit's tiles: real radios, so the arrow keys move
  // between them, each with a line of what it does.
  function modeHint(name, v) {
    if (name === "all") return { off: "Everything's lists hold nothing; they are kept.", monitor: "Always allowed holds; denied entries are only counted.", enforce: "Always allowed holds; denied entries are refused everywhere." }[v];
    return { off: "Nothing is checked; everyone gets in.", monitor: "Counts whom the rules would refuse; refuses nobody.", enforce: "Refuses what the rules refuse." }[v];
  }
  function modeControl(ctx, name) {
    const g = K.segmented({ name: nid("mode"), label: `Mode of ${scopeLabel(name)}`, value: modeOf(ctx.draft[name]),
      options: MODES.map(([v, t]) => ({ value: v, label: t, hint: modeHint(name, v), icon: MODE_ICON[v] })),
      onChange: (v) => {
        const d = draftOf(ctx, name);
        d.mode = v;
        ctx.notes[name] = v === "enforce" && !(d.allow || []).length && !(d.deny || []).length ? "Enforce with no entries refuses nobody." : "";
        redraw(ctx, name);
      } });
    g.classList.add("fw-mode");
    g.querySelectorAll("input").forEach((r) => r.setAttribute("data-fk", `mode:${name}:${r.value}`));
    return K.groupField({ label: "Mode", tip: TIP.mode, control: g });
  }

  function lastHour(ctx, name) {
    const c = (ctx.data.counts || {})[name];
    const total = c ? (c.allowed || 0) + (c.refused || 0) + (c.would_refuse || 0) : 0;
    if (!total) return el("p", { class: "kit-hint fw-quiet", text: "Nobody connected in the last hour on this node." });
    return el("div", { class: "fw-hour" }, el("span", { class: "fw-hour-label", text: "Last hour on this node" }),
      K.bar([{ value: c.allowed || 0, state: "ok", text: "Allowed" }, { value: c.refused || 0, state: "error", text: "Refused" }, { value: c.would_refuse || 0, state: "warn", text: "Would refuse" }], { label: "The last hour on this node" }));
  }
  function badges(ctx, info) {
    const name = info.scope, s = ctx.draft[name] || {};
    const out = [];
    if (!sameScope(ctx.base[name], ctx.draft[name])) out.push(K.chip("info", "Unsaved"));
    if (info.pending) out.push(K.chip("warn", "Waits for an apply"));
    if (s.disabled) out.push(K.chip("warn", "Off from the host"));
    const trial = ctx.data.trial && ctx.data.trial.state === "running" && (ctx.data.document || {}).trial;
    if (trial && !sameScope((trial.previous || {})[name], ctx.base[name])) out.push(K.chip("warn", "On trial"));
    return out;
  }
  const modeChip = (s) => K.chip(MODE_STATE[modeOf(s)], MODE_WORD[modeOf(s)]);

  // ---- Everything: the rules of every listener at once --------------------------
  function allBlock(ctx, info) {
    const s = ctx.draft.all || {};
    const sec = K.section({ id: "fw-everything", title: "Everything", icon: "layers",
      intro: ["Rules for every listener at once, checked before each listener's own. Block an address everywhere, or let a trusted one (a monitoring host, your VPN) into every listener that has an allowed list. ", K.tip(TIP.always, "About Everything")],
      status: modeChip(s),
      children: [
        el("div", { class: "fw-badges" }, ...badges(ctx, info)),
        modeControl(ctx, "all"),
        ctx.notes.all ? el("p", { class: "fw-note", role: "status", text: ctx.notes.all }) : null,
        el("div", { class: "fw-lists" }, entriesBlock(ctx, info, "allow"), entriesBlock(ctx, info, "deny")),
      ] });
    ctx.rows.all = sec;
    return sec;
  }

  // ---- a listener's card on the page --------------------------------------------
  function scopeRow(ctx, info) {
    const name = info.scope, s = ctx.draft[name] || {};
    const open = !!ctx.open[name];
    const edId = `fw-ed-${name.replace(/[^a-z0-9_-]/gi, "_")}`;
    const titleId = edId + "-t";
    const toggle = K.button(open ? "Close" : "Edit rules", { icon: open ? "chevron" : "edit", size: "sm", kind: open ? "ghost" : "", onClick: () => {
      ctx.open[name] = !open;
      if (!open && !ctx.matches[name]) loadMatches(ctx, name);
      if (!open && !ctx.peers[name]) loadPeers(ctx, name);
      redraw(ctx, name);
    } });
    toggle.setAttribute("aria-expanded", String(open));
    toggle.setAttribute("aria-controls", edId);
    toggle.setAttribute("data-fk", `toggle:${name}`);
    toggle.setAttribute("aria-describedby", titleId);
    const nAllow = (s.allow || []).length, nDeny = (s.deny || []).length;
    const entries = nAllow || nDeny
      ? [nAllow ? el("span", { class: "fw-count" }, K.icon("check-circle", "sm"), el("span", { text: plural(nAllow, "allowed entry", "allowed entries") })) : null,
        nDeny ? el("span", { class: "fw-count" }, K.icon("error", "sm"), el("span", { text: plural(nDeny, "denied entry", "denied entries") })) : null]
      : [el("span", { class: "fw-count is-none", text: "No entries" })];
    const row = el("article", { class: "fw-card is-" + MODE_STATE[modeOf(s)] + (open ? " is-open" : "") + (info.missing ? " is-missing" : ""), "aria-labelledby": titleId },
      el("div", { class: "fw-card-head" },
        el("span", { class: "fw-card-icon" }, K.icon(scopeIcon(info))),
        el("div", { class: "fw-card-text" },
          el("h4", { class: "fw-card-title", id: titleId, text: scopeLabel(name) }),
          el("p", { class: "fw-card-what", text: scopeWhat(info) })),
        el("div", { class: "fw-card-side" }, modeChip(s), toggle)),
      el("div", { class: "fw-card-facts" }, ...entries, ...badges(ctx, info), isVector(info) ? el("span", { class: "fw-count is-none" }, "Held by Vector ", K.tip(TIP.vector, "About Vector's inputs")) : null),
      lastHour(ctx, name),
      ctx.notes[name] ? el("p", { class: "fw-note", role: "status", text: ctx.notes[name] }) : null,
      open ? el("div", { class: "fw-editor", id: edId }, ...editorParts(ctx, info)) : null);
    ctx.rows[name] = row;
    return row;
  }

  // ---- the editor: mode, entries, recent senders, more options --------------------
  function editorParts(ctx, info) {
    return [
      modeControl(ctx, info.scope),
      el("div", { class: "fw-lists" }, entriesBlock(ctx, info, "allow"), entriesBlock(ctx, info, "deny")),
      peersBlock(ctx, info),
      limitsBlock(ctx, info),
    ];
  }

  function entryDetail(ctx, m) {
    const kind = entryKind(m);
    if (kind === "set") return { text: `${SETS.find((x) => x[0] === m)[1]}: ${SET_NOTE[m]}` };
    if (kind !== "name") return null;
    const st = ((ctx.data.status || {}).names || {})[m] || (ctx.data.names || {})[m];
    if (!st) return { text: "DNS name: looked up when the rules are saved" };
    const addrs = (st.addresses || []).join(", ");
    if (st.error) return { bad: true, text: `Does not resolve (${st.error})${addrs ? "; its last good answer, " + addrs + ", is used" : "; it matches nothing until it does"}` };
    return { text: `Looks up to ${addrs || "no addresses"}${st.resolved ? ", " + ago(st.resolved) : ""}` };
  }

  function entriesBlock(ctx, info, list) {
    const name = info.scope;
    const s = ctx.draft[name] || {};
    const items = s[list] || [];
    const all = name === "all";
    const always = all ? [] : alwaysOf(ctx.draft.all);
    const title = list === "allow" ? (all ? "Always allowed" : "Allowed") : (all ? "Denied everywhere" : "Denied");
    const what = list === "allow"
      ? (all ? "Let into every listener that has an allowed list of its own."
        : items.length ? `Only these may connect${always.length ? `, with Everything's ${plural(always.length, "always-allowed entry", "always-allowed entries")}` : ""}, and loopback.` : "Empty: everyone who is not denied may connect.")
      : (all ? "Refused on every listener, whatever a listener's allowed list says." : "Refused, whatever the allowed list says.");
    const m = ctx.matches[name];
    const matched = (e) => {
      if (!m) return "counting...";
      if (m.error) return "count unavailable";
      const x = m.by[e.match];
      if (!x) return "matched nobody in the last day";
      return `matched ${m.truncated ? "at least " : ""}${plural(x.addresses, "address", "addresses")}, ${plural(x.requests, "request")}`;
    };
    const ul = items.length ? el("ul", { class: "fw-entries", "aria-label": `${title}: ${scopeLabel(name)}` }, ...items.map((e, i) => {
      const d = entryDetail(ctx, e.match);
      return el("li", { class: "fw-entry" + (d && d.bad ? " is-bad" : "") },
        el("span", { class: "fw-entry-icon" }, K.icon(d && d.bad ? "alert" : KIND_ICON[entryKind(e.match)], "sm")),
        el("div", { class: "fw-entry-text" },
          el("span", { class: "fw-entry-main" }, mono(e.match), e.note ? el("span", { class: "fw-entry-note", text: e.note }) : null),
          d ? el("span", { class: "fw-entry-detail", text: d.text }) : null,
          el("span", { class: "fw-entry-seen", text: matched(e) })),
        el("button", { type: "button", class: "kit-chipfield-x fw-entry-x", title: "Remove", "aria-label": `Remove ${e.match} from ${title.toLowerCase()} of ${scopeLabel(name)}`, "data-fk": `rm:${name}:${list}:${i}`, onclick: () => {
          const arr = draftOf(ctx, name)[list] || [];
          arr.splice(i, 1);
          ctx.notes[name] = `Removed ${e.match}. Not saved yet.`;
          loadMatches(ctx, name);
          redraw(ctx, name);
          const n = ctx.rows[name] && ctx.rows[name].querySelector(`[data-fk="add:${CSS.escape(name)}:${list}"]`);
          if (n && !ctx.rows[name].contains(document.activeElement)) n.focus();
        } }, K.icon("x")));
    })) : el("p", { class: "fw-entries-empty", text: list === "allow" ? (all ? "None yet." : "None: everyone who is not denied gets in.") : "None yet." });
    return el("section", { class: "fw-list is-" + list, "aria-label": `${title} of ${scopeLabel(name)}` },
      el("div", { class: "fw-list-head" }, el("span", { class: "fw-list-icon" }, K.icon(list === "allow" ? "check-circle" : "error")),
        el("h4", { text: title }), el("span", { class: "fw-list-n", text: fmtNum(items.length) }),
        K.tip(list === "allow" ? (all ? TIP.always : TIP.loopback) : TIP.deny, `About ${title.toLowerCase()}`)),
      el("p", { class: "kit-hint", text: what }), ul, addForm(ctx, info, list));
  }

  // The add form: an address, network or DNS name, or a named set, with
  // an optional note. It is checked here, then by the server (the
  // preview refuses what the rules would refuse, naming the entry),
  // before it joins the list.
  function addForm(ctx, info, list) {
    const name = info.scope;
    const seed = ctx.seed[name] && ctx.seed[name].list === list ? ctx.seed[name] : null;
    const vec = isVector(info);
    const text = K.input({ value: seed ? seed.match : null, placeholder: vec ? "203.0.113.7 or 10.0.0.0/8" : "203.0.113.7, 10.0.0.0/8 or vpn.example.com", "data-fk": `add:${name}:${list}` });
    const note = K.input({ maxlength: "200", placeholder: "Optional: what it is", "data-fk": `note:${name}:${list}` });
    const msg = el("p", { class: "kit-err fw-addmsg", role: "status", hidden: "" }, K.icon("error", "sm"), el("span"));
    const say = (t) => { msg.hidden = !t; msg.lastChild.textContent = t || ""; if (t) text.setAttribute("aria-invalid", "true"); else text.removeAttribute("aria-invalid"); };
    const label = list === "allow" ? (name === "all" ? "Add to always allowed" : "Add to allowed") : "Add to denied";
    const go = K.button(label, { kind: "primary", size: "sm", icon: "plus", type: "submit" });
    async function add(match) {
      const why = checkEntry(match, info);
      if (why) { say(why); text.focus(); return; }
      const cur = draftOf(ctx, name);
      if ((cur[list] || []).some((e) => e.match.toLowerCase() === match.toLowerCase())) { say(`${match} is on the list already.`); return; }
      const cand = clone(ctx.draft);
      const s = cand[name] || (cand[name] = {});
      s[list] = [...(s[list] || []), { match, note: note.value.trim() || undefined }];
      // Monitor first: a scope's first allowed list starts in monitor,
      // as the API does when the mode is left out.
      let first = "";
      const saved = ctx.base[name] || {};
      if (list === "allow" && !(saved.allow || []).length && modeOf(saved) !== "enforce" && modeOf(s) === "off") {
        s.mode = "monitor";
        first = name === "all" ? " Everything turns on in Monitor: always allowed holds at once, and its denied entries are only counted until you choose Enforce."
          : " A first allowed list starts in Monitor: nobody is refused until you choose Enforce.";
      }
      go.disabled = true;
      const res = await api("/api/firewall/preview", { body: { scopes: forMatch(cand, name), only: onlyFor(name) } });
      go.disabled = false;
      if (!res.ok) { say(res.body.error || "The entry was refused."); text.focus(); return; }
      ctx.draft = cand;
      ctx.matches[name] = countMatches(name, res.body);
      const got = ctx.matches[name].by[match];
      ctx.notes[name] = `Added ${match} to ${list === "allow" ? (name === "all" ? "always allowed" : "the allowed entries") : "the denied entries"}${got ? `; it matched ${plural(got.addresses, "address", "addresses")} in the last day` : ""}.${first} Not saved yet.`;
      delete ctx.seed[name];
      redraw(ctx, name);
      const again = ctx.rows[name] && ctx.rows[name].querySelector(`[data-fk="add:${CSS.escape(name)}:${list}"]`);
      if (again) again.focus();
    }
    text.addEventListener("input", () => { if (!msg.hidden) say(""); });
    const have = new Set(((ctx.draft[name] || {})[list] || []).map((e) => e.match));
    const sets = SETS.filter(([v]) => (!vec || v === "@private") && !have.has(v));
    const form = el("form", { class: "fw-add", autocomplete: "off", onsubmit: (ev) => { ev.preventDefault(); add(text.value.trim()); } },
      el("div", { class: "fw-add-grid" },
        K.field({ label: "New entry", tip: vec ? TIP.entry + " A Vector input takes addresses, networks and Private networks only." : TIP.entry, control: text }),
        K.field({ label: "Note", control: note }),
        el("div", { class: "fw-add-go" }, go)),
      msg,
      sets.length ? el("div", { class: "fw-sets" }, el("span", { class: "kit-hint", text: "Or add a named set:" }),
        ...sets.map(([v, t]) => { const b = K.button(t, { size: "sm", kind: "ghost", icon: "plus", title: SET_NOTE[v], onClick: () => add(v) }); b.setAttribute("data-fk", `set:${name}:${list}:${v}`); return b; })) : null);
    return form;
  }

  // More options: the TLS minimum and the connection limit, folded away.
  function limitsBlock(ctx, info) {
    const name = info.scope;
    if (name === "all") return null;
    const lim = limitsOf(info);
    const s = ctx.draft[name] || {};
    const rows = [];
    if (lim.tls) {
      const sel = K.select({ options: [["1.2", "TLS 1.2 (the default)"], ["1.3", "TLS 1.3"]], value: tlsOf(s), attrs: { "data-fk": `tls:${name}` },
        onChange: (v) => { const d = draftOf(ctx, name); if (v === "1.2") delete d.tls_min; else d.tls_min = v; redraw(ctx, name); } });
      rows.push(K.field({ label: "Minimum TLS version", tip: TIP.tls, control: sel,
        hint: name === "ui" ? "Read at every handshake, no restart; it holds for the collectors too, who share the port. Raising it runs as a trial." : "The input's listener restarts when it changes." }));
    } else if (lim.tlsWhy) rows.push(el("p", { class: "kit-hint" }, el("strong", { text: "Minimum TLS version: " }), lim.tlsWhy));
    if (lim.conn) {
      const n = K.numberUnit({ value: s.max_connections || 0, min: 0, max: 1000000, step: 1, unit: "connections" });
      n.control.setAttribute("data-fk", `conn:${name}`);
      n.control.addEventListener("change", () => {
        const v = Math.max(0, Math.min(1000000, Math.floor(Number(n.control.value) || 0)));
        const d = draftOf(ctx, name); if (v) d.max_connections = v; else delete d.max_connections;
        redraw(ctx, name);
      });
      rows.push(K.field({ label: "Connection limit", tip: TIP.conn, control: n,
        hint: (info.type === "hec" ? "0 is none. Past it the input answers 503, busy, and closes the connection; senders retry." : "0 is none. Past it Vector takes no new connection until one closes.") }));
    } else if (lim.connWhy) rows.push(el("p", { class: "kit-hint" }, el("strong", { text: "Connection limit: " }), lim.connWhy));
    const set = [s.tls_min ? "TLS " + s.tls_min : "", s.max_connections ? plural(s.max_connections, "connection") + " at most" : ""].filter(Boolean).join(", ");
    const d = el("details", { class: "fw-more" },
      el("summary", null, K.icon("sliders", "sm"), el("span", { text: "More options: TLS version and connection limit" }), set ? el("span", { class: "fw-more-set", text: set }) : null),
      el("div", { class: "fw-more-body" }, ...rows));
    if (ctx.moreOpen[name]) d.open = true;
    d.addEventListener("toggle", () => { ctx.moreOpen[name] = d.open; });
    return d;
  }

  // Who connected: the peers of the scope on every node.
  const PEERS_SHOWN = 10;
  function peersBlock(ctx, info) {
    const name = info.scope;
    const p = ctx.peers[name];
    const filter = ctx.filter[name] || "all";
    const group = nid("pf");
    const filters = el("fieldset", { class: "fw-seg" }, el("legend", { class: "kit-sr", text: "Show" }),
      ...[["all", "Everyone"], ["refused", "Refused"], ["would", "Would refuse"]].map(([v, t]) => {
        const inp = el("input", { type: "radio", name: group, value: v, "data-fk": `pf:${name}:${v}` });
        inp.checked = v === filter;
        inp.addEventListener("change", () => { if (inp.checked) { ctx.filter[name] = v; redraw(ctx, name); } });
        return el("label", { class: "fw-seg-opt" }, inp, el("span", { text: t }));
      }));
    const refresh = K.button("Refresh", { size: "sm", kind: "ghost", icon: "refresh", onClick: () => loadPeers(ctx, name) });
    refresh.setAttribute("data-fk", `pr:${name}`);
    const head = el("div", { class: "fw-peers-head" }, el("h4", null, K.icon("users", "sm"), el("span", { text: "Who connected, last 24 hours" }), K.tip(TIP.peers, "About who connected")), filters, refresh);
    let body;
    if (!p) body = el("p", { class: "kit-hint", text: "Loading..." });
    else if (p.error) body = K.callout({ state: "error", text: p.error });
    else {
      const list = p.list.filter((x) => filter === "refused" ? x.refused > 0 : filter === "would" ? x.would_refuse > 0 : true);
      const cap200 = list.slice(0, 200);
      const shown = ctx.more[name] ? cap200 : cap200.slice(0, PEERS_SHOWN);
      body = list.length ? el("div", null,
        el("div", { class: "table-wrap fw-tw" }, el("table", { class: "grid fw-peers" },
          el("caption", { class: "kit-sr", text: `Who connected to ${scopeLabel(name)}` }),
          el("thead", null, el("tr", null, ...["Address", "Requests", "Allowed", "Refused", "Would refuse", "Last seen", "Nodes", ""].map((c, i) => el("th", { scope: "col", text: c, class: i >= 1 && i <= 4 ? "num" : i === 7 ? "fw-act" : "" })))),
          el("tbody", null, ...shown.map((x) => el("tr", null,
            el("td", { "data-label": "Address" }, el("code", { text: x.address }), x.forwarded ? el("span", { class: "fw-kind", text: " with forwarding headers" }) : ""),
            el("td", { class: "num", "data-label": "Requests", text: fmtNum(x.count || 0) }),
            el("td", { class: "num", "data-label": "Allowed", text: fmtNum(x.allowed || 0) }),
            el("td", { class: "num", "data-label": "Refused", text: fmtNum(x.refused || 0) }),
            el("td", { class: "num", "data-label": "Would refuse", text: fmtNum(x.would_refuse || 0) }),
            el("td", { "data-label": "Last seen", text: ago(x.last) }),
            el("td", { "data-label": "Nodes", text: (x.nodes || []).join(", ") }),
            el("td", { class: "fw-act" },
              name === "all" ? "" : el("button", { type: "button", class: "small", text: "Add to allowed", "aria-label": `Add ${x.address} to the allowed entries of ${scopeLabel(name)}`, onclick: () => seedEntry(ctx, name, "allow", x.address) }),
              el("button", { type: "button", class: "small", text: "Add to denied", "aria-label": `Add ${x.address} to the denied entries of ${scopeLabel(name)}`, onclick: () => seedEntry(ctx, name, "deny", x.address) }))))))),
        cap200.length > shown.length ? K.button(`Show all ${fmtNum(cap200.length)}`, { size: "sm", kind: "ghost", onClick: () => { ctx.more[name] = true; redraw(ctx, name); } }) : null,
        list.length > cap200.length ? el("p", { class: "kit-hint", text: `${fmtNum(list.length)} addresses; the 200 most frequent are shown.` }) : null)
        : el("p", { class: "kit-hint", text: filter === "all" ? "Nobody was seen on this listener in the last 24 hours." : "None in the last 24 hours." });
    }
    const vec = isVector(info) ? el("p", { class: "kit-hint", text: "Vector's inputs: the addresses as recorded on the events, so a syslog header's hostname or a name looked up for the host replaces the sender's address there." }) : null;
    return el("section", { class: "fw-peers-box", "aria-label": "Who connected" }, head, vec, body);
  }
  function seedEntry(ctx, name, list, addr) {
    ctx.seed[name] = { list, match: addr };
    ctx.open[name] = true;
    redraw(ctx, name);
    const f = ctx.rows[name] && ctx.rows[name].querySelector(`[data-fk="note:${CSS.escape(name)}:${list}"]`);
    if (f) { f.scrollIntoView({ block: "center" }); f.focus(); }
  }

  // ---- the save bar, the preview and the save ---------------------------------
  function drawBar(ctx) {
    const bar = ctx.bar;
    if (!bar) return;
    const changed = changedScopes(ctx);
    if (!changed.length || ctx.reviewing) { bar.hidden = true; return; }
    bar.replaceChildren(
      el("span", { class: "fw-bar-icon" }, K.icon("edit")),
      el("span", { class: "fw-bar-text" }, el("strong", { text: "Unsaved changes: " }), changed.map(scopeLabel).join(", ") + "."),
      K.button("Review and save", { kind: "primary", size: "sm", icon: "check", onClick: () => review(ctx) }),
      K.button("Discard", { kind: "ghost", size: "sm", onClick: () => { ctx.draft = clone(ctx.base); ctx.notes = {}; ctx.matches = {}; ctx.redrawAll(); } }));
    bar.hidden = false;
  }

  const verdictWords = (v) => {
    if (!v) return "";
    const by = v.entry ? `${v.entry.match}${v.entry.note ? " (" + v.entry.note + ")" : ""}, ${v.reason}` : v.reason;
    return by || "";
  };
  const NOW_WORDS = { allow: "allowed", refuse: "refused", would_refuse: "would refuse (monitor)" };
  function previewTable(rows, refusing, vector, label) {
    return el("div", { class: "table-wrap fw-tw" }, el("table", { class: "grid fw-preview" },
      el("caption", { class: "kit-sr", text: label }),
      el("thead", null, el("tr", null, ...["Address", "Requests", "Last seen", "Nodes", "Now", "Decided by"].map((c, i) => el("th", { scope: "col", text: c, class: i === 1 ? "num" : "" })))),
      el("tbody", null, ...rows.map((r) => el("tr", { class: r.would_change ? "fw-change" : "" },
        el("td", { "data-label": "Address" }, el("code", { text: r.address }), r.would_change ? K.chip(refusing ? "error" : "ok", refusing ? "Newly refused" : "Newly allowed") : "", vector ? el("div", { class: "fw-kind", text: "as recorded on the events" }) : ""),
        el("td", { class: "num", "data-label": "Requests", text: fmtNum(r.count || 0) }),
        el("td", { "data-label": "Last seen", text: ago(r.last) }),
        el("td", { "data-label": "Nodes", text: (r.nodes || []).join(", ") }),
        el("td", { "data-label": "Now", text: NOW_WORDS[r.now] || r.now || "" }),
        el("td", { "data-label": "Decided by", text: verdictWords(r.verdict) }))))));
  }

  async function review(ctx) {
    const box = ctx.reviewBox;
    const changed = changedScopes(ctx);
    if (!changed.length) return;
    ctx.reviewing = true;
    drawBar(ctx);
    const heading = el("h3", { class: "fw-review-title", tabindex: "-1" }, K.icon("search"), el("span", { text: "Before saving: whom these rules would refuse" }));
    box.replaceChildren(heading, el("p", { class: "kit-hint", text: "Reading the last 24 hours of senders on every node..." }));
    box.hidden = false;
    heading.focus();
    // A change to Everything touches every listener, so every scope is
    // asked about; otherwise only the scopes that changed.
    const withAll = changed.includes("all");
    const res = await api("/api/firewall/preview", { body: { scopes: ctx.draft, only: withAll ? undefined : changed } });
    const back = K.button("Back to editing", { kind: "ghost", onClick: () => closeReview(ctx) });
    if (!res.ok) {
      box.replaceChildren(heading, K.callout({ state: "error", title: "The preview failed.", text: res.body.error || "" }), el("div", { class: "kit-actions" }, back));
      heading.focus();
      return;
    }
    const scopes = res.body.scopes || {};
    const show = withAll ? [...new Set([...changed, ...Object.keys(scopes).filter((n) => (scopes[n].refused || []).length)])].sort(scopeOrder) : changed;
    const parts = [heading, el("p", { class: "kit-hint", text: `Each changed listener's senders of the last ${res.body.window_h || 24} hours, judged by the new rules as if they were enforced, on ${plural((res.body.nodes || []).length, "node")}. Addresses whose answer would change are marked.` })];
    for (const name of show) {
      const info = infoOf(ctx, name), sc = scopes[name];
      const mode = modeOf(ctx.draft[name]);
      const sec = el("section", { class: "fw-review-scope", "aria-label": scopeLabel(name) },
        el("h4", null, K.icon(scopeIcon(info), "sm"), el("span", { text: scopeLabel(name) }), modeChip(ctx.draft[name]), changed.includes(name) ? null : el("span", { class: "kit-hint", text: "unchanged; affected by Everything" })));
      if (mode !== "enforce" && changed.includes(name)) sec.append(el("p", { class: "kit-hint", text: mode === "monitor" ? "Saved in Monitor, these rules refuse nobody; below is whom enforcing them would refuse." : "Saved Off, these rules refuse nobody; below is whom they would refuse if enforced." }));
      if (!sc) sec.append(el("p", { class: "kit-hint", text: name === "all" ? "Everything holds no senders of its own; whom it refuses shows under each listener." : "Nobody was seen on this listener in the last 24 hours." }));
      else {
        sec.append(sc.refused_count
          ? el("div", null, K.callout({ state: "error", title: `Would refuse ${plural(sc.refused_count, "address", "addresses")}, ${plural(sc.refused_requests || 0, "request")}.`, text: sc.refused.length < sc.refused_count ? `The first ${sc.refused.length} are shown.` : "" }), previewTable(sc.refused, true, isVector(info), `Would refuse on ${scopeLabel(name)}`))
          : K.callout({ state: "ok", title: "Nobody seen in the last 24 hours would be refused." }));
        if (sc.allowed_count) sec.append(el("details", { class: "fw-more" }, el("summary", null, K.icon("check-circle", "sm"), el("span", { text: `Would still allow ${plural(sc.allowed_count, "address", "addresses")}, ${plural(sc.allowed_requests || 0, "request")}` })), previewTable(sc.allowed, false, isVector(info), `Would still allow on ${scopeLabel(name)}`)));
      }
      parts.push(sec);
    }
    const baseline = ctx.data.trial && ctx.data.trial.state === "running" && ctx.data.document.trial ? ctx.data.document.trial.previous || {} : ctx.base;
    if (tightens(baseline, ctx.draft)) parts.push(K.callout({ state: "warn", title: "This runs as a trial.", text: "It tightens the web UI's own rules: confirm it within three minutes from the banner at the top of every page, or every engine puts the rules before it back." }));
    if (changed.some((n) => isVector(infoOf(ctx, n)) && n !== "all")) parts.push(K.callout({ state: "info", text: "Vector's inputs take their rules when the inputs are applied: Inputs, Review and apply." }));
    const out = el("div", { class: "fw-saveout", role: "status" });
    const save = K.button("Save", { kind: "primary", icon: "check", onClick: () => doSave(ctx, out, save) });
    parts.push(el("div", { class: "kit-actions" }, save, back), out);
    box.replaceChildren(...parts);
    heading.focus(); // moved by the redraw, which drops the focus
  }
  function closeReview(ctx) {
    ctx.reviewing = false;
    ctx.reviewBox.hidden = true;
    ctx.reviewBox.replaceChildren();
    drawBar(ctx);
  }

  async function doSave(ctx, out, button) {
    button.disabled = true;
    const res = await api("/api/firewall", { method: "PUT", body: { version: ctx.version, scopes: ctx.draft } });
    button.disabled = false;
    if (res.ok) {
      const warnings = res.body.warnings || [];
      const trial = res.body.trial || {};
      ctx.data.document = res.body.document;
      ctx.data.trial = trial;
      reload(ctx, { ...ctx.data, document: res.body.document }, false);
      ctx.notes = {};
      ctx.matches = {};
      ctx.reviewing = false;
      ctx.reviewBox.hidden = true;
      if (trial.state === "running") startTrial({ remaining_s: trial.remaining_s, until: trial.until, by: trial.by });
      ctx.flash = K.callout({ state: trial.state === "running" ? "warn" : "ok",
        title: trial.state === "running" ? "Saved, on trial." : "Saved.",
        text: [trial.state === "running" ? "Confirm the new rules from the banner within three minutes, or they are undone." : "Every engine follows within 10 seconds.",
          warnings.length ? el("ul", { class: "fw-warnings" }, ...warnings.map((w) => el("li", { text: w }))) : null] });
      ctx.refresh();
      return;
    }
    if (res.status === 409 && res.body.kind === "self_block") {
      const v = res.body.verdict || {};
      const addr = res.body.address;
      const fix = (v.scope || "ui") === "ui" && v.entry == null ? K.button(`Add ${addr} to Web UI and API's allowed entries`, { kind: "primary", size: "sm", icon: "plus", onClick: () => {
        const s = draftOf(ctx, "ui");
        s.allow = [...(s.allow || []), { match: addr, note: "my address" }];
        ctx.notes.ui = `Added ${addr} to the allowed entries. Not saved yet.`;
        ctx.redrawAll(true);
        review(ctx);
      } }) : null;
      out.replaceChildren(el("div", { class: "fw-block", role: "alert" },
        K.callout({ state: "error", title: "Not saved: this change would refuse you.", text: res.body.error }),
        K.kvGrid([["Your address", mono(addr)], ["Refused on", scopeLabel(v.scope || "ui")], ["Decided by", verdictWords(v)]]),
        fix ? el("div", { class: "kit-actions" }, fix) : null));
      return;
    }
    if (res.status === 409 && res.body.kind === "stale") {
      // Someone saved since: their rules are read again and this page's
      // changes laid over them, to review and save again.
      const mine = {};
      for (const n of changedScopes(ctx)) mine[n] = ctx.draft[n];
      const fresh = await api("/api/firewall");
      if (!fresh.ok) { out.replaceChildren(K.callout({ state: "error", text: res.body.error })); return; }
      reload(ctx, fresh.body, false);
      for (const [n, s] of Object.entries(mine)) { if (s === undefined) delete ctx.draft[n]; else ctx.draft[n] = s; }
      ctx.flash = K.callout({ state: "warn", title: "Someone else saved the rules since you read them.", text: `Now version ${ctx.version}. Their changes are loaded and yours are laid over them for ${Object.keys(mine).map(scopeLabel).join(", ")}; review and save again.` });
      ctx.reviewing = false;
      ctx.reviewBox.hidden = true;
      ctx.redrawAll();
      return;
    }
    out.replaceChildren(K.callout({ state: "error", text: res.body.error || `The save failed (${res.status}).` }));
  }

  // ---- the page -----------------------------------------------------------------
  let pageCtx = null;
  async function page(root) {
    root.replaceChildren(el("p", { class: "muted", text: "Loading..." }));
    const [res, up, eg] = await Promise.all([api("/api/firewall"), api("/api/firewall/peers?scope=ui"), api("/api/egress")]);
    if (!res.ok) { root.replaceChildren(K.callout({ state: "error", title: "The firewall cannot be read.", text: res.body.error || "" })); return; }
    // Unsaved changes survive a visit to another page, as long as nobody
    // saved in between; the open cards and the direction stay.
    if (pageCtx) { reload(pageCtx, res.body, true); pageCtx.peers = {}; pageCtx.matches = {}; }
    else pageCtx = newCtx(res.body, null);
    const ctx = pageCtx;
    ctx.uiPeers = up.ok ? ((up.body.scopes || {}).ui || []) : [];
    ctx.egress = eg.ok ? eg.body : { error: eg.body.error || `The outbound settings cannot be read (${eg.status}).` };
    ctx.root = root;
    ctx.refresh = () => page(root);
    ctx.redrawAll = (keepReview) => drawPage(ctx, keepReview);
    drawPage(ctx);
  }
  function drawPage(ctx, keepReview) {
    const root = ctx.root;
    ctx.rows = {};
    ctx.bar = ctx.bar || el("div", { class: "fw-bar", role: "region", "aria-label": "Unsaved changes", hidden: "" });
    if (!keepReview || !ctx.reviewBox) ctx.reviewBox = el("section", { class: "kit-sec fw-review", "aria-label": "Review before saving", hidden: "" });
    if (!keepReview) ctx.reviewing = false;
    const inPanel = el("div", { class: "fw-panel", id: "fw-panel-in", role: "tabpanel", "aria-labelledby": "fw-tab-in" },
      firstRule(ctx), youSection(ctx), K.howSteps(HOW, { label: "How a connection is judged" }),
      allBlock(ctx, infoOf(ctx, "all")), listenersSection(ctx), ctx.reviewBox, ctx.bar, checkSection(ctx));
    const outPanel = el("div", { class: "fw-panel", id: "fw-panel-out", role: "tabpanel", "aria-labelledby": "fw-tab-out" }, ...outbound(ctx));
    inPanel.hidden = ctx.dir !== "in";
    outPanel.hidden = ctx.dir !== "out";
    root.replaceChildren(el("div", { class: "kit-page fw-page" },
      K.pageHeader({ title: "Firewall", icon: "shield", docs: "FIREWALL.md",
        lead: "Who may connect to Logline on this host, and what Logline may reach out to. Pick a direction to see and change its rules. Logline sets them in its own listeners and calls; the host's own firewall (ufw, nftables, a cloud security group) is not changed.",
        actions: [K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => ctx.refresh() })] }),
      attention(ctx),
      chooser(ctx, inPanel, outPanel),
      inPanel, outPanel));
    for (const info of scopeList(ctx)) {
      const open = info.scope === "all" || ctx.open[info.scope];
      if (open && !ctx.matches[info.scope]) loadMatches(ctx, info.scope);
      if (ctx.open[info.scope] && info.scope !== "all" && !ctx.peers[info.scope]) loadPeers(ctx, info.scope);
    }
    drawBar(ctx);
  }

  const HOW = [
    { icon: "check-circle", title: "Loopback gets in", text: "127.0.0.1 and ::1 always do, so a tunnel to the host is a way back in." },
    { icon: "error", title: "Denied entries refuse", text: "Everything's first, then the listener's own." },
    { icon: "lock", title: "Allowed lists decide", text: "With one, only those (and Everything's always allowed) get in; without, everyone else does." },
    { icon: "gauge", title: "Monitor, then enforce", text: "Monitor only counts whom the rules would refuse; Enforce refuses them." },
  ];

  // What needs attention, most important first, each with its way out.
  function attention(ctx) {
    const d = ctx.data, st = d.status || {};
    const items = [];
    if (ctx.flash) { items.push(ctx.flash); ctx.flash = null; }
    if (d.store_error) items.push(K.callout({ state: "error", title: "The rules cannot be read from the store.", text: `${d.store_error}. This engine keeps the rules it has.` }));
    if (!st.loaded && st.error) items.push(K.callout({ state: "error", title: "No rules are in force on this engine.", text: st.error }));
    if (st.off) items.push(K.callout({ state: "warn", title: "The firewall is off on this node.", text: `LOGLINE_FIREWALL=off is set on ${st.node || "this node"}: the rules there are counted and logged, and nobody is refused.` }));
    if (st.cache_in_use) items.push(K.callout({ state: "warn", title: "This engine enforces its cached copy of the rules.", text: "The store could not be read when it started." }));
    for (const [name, s] of Object.entries(ctx.base)) {
      if (s && s.disabled) items.push(K.callout({ state: "warn", title: `${scopeLabel(name)} was turned off from the host.`, text: `By ${s.disabled.by || "someone"}${s.disabled.at ? " at " + fmtTime(s.disabled.at).slice(0, 16) : ""}${s.disabled.via ? " (" + s.disabled.via + ")" : ""}; its entries are kept. Choose a mode to turn it on again.` }));
    }
    for (const [name, ns] of Object.entries(st.names || d.names || {})) {
      if (ns && ns.error) items.push(K.callout({ state: "warn", title: `The DNS name ${name} does not resolve.`, text: `${ns.error}. ${(ns.addresses || []).length ? "Its last good answer is used." : "It matches nothing until it does."}` }));
    }
    const up = ctx.uiPeers || [];
    if (up.length && up.every((p) => isLoopback(p.address) && p.forwarded)) {
      items.push(K.callout({ state: "warn", title: "A reverse proxy on this host is not trusted.", text: "Every request to the web UI in the last day came from loopback with forwarding headers, so every client looks like 127.0.0.1 and the rules cannot tell them apart.",
        action: { label: "Add it to the trusted proxies", href: "#settings/auth", kind: "link" } }));
    }
    return items.length ? el("div", { class: "kit-callouts" }, ...items) : null;
  }

  // ---- the two directions ---------------------------------------------------------
  // laneOf is how one kind of traffic stands: open, watched (monitor),
  // listed (only allowed ones), some blocked, or blocked.
  const LANE_WORD = { open: "open", watch: "watching", listed: "allowed only", deny: "some blocked", closed: "blocked" };
  function laneOf(s, all) {
    const m = modeOf(s), allow = (s && s.allow) || [], deny = (s && s.deny) || [];
    if (m === "enforce" && allow.length) return "listed";
    if ((m === "enforce" && deny.length) || (modeOf(all) === "enforce" && ((all && all.deny) || []).length)) return "deny";
    if (m === "monitor" && (allow.length || deny.length)) return "watch";
    if (modeOf(all) === "monitor" && ((all && all.deny) || []).length) return "watch";
    return "open";
  }
  const LANE_RANK = { open: 0, watch: 1, deny: 2, listed: 3, closed: 4 };
  function inbound(ctx) {
    const base = ctx.base, all = base.all || {};
    const list = scopeList(ctx).filter((i) => i.scope !== "all" && !i.missing);
    let restricted = 0, watched = 0;
    for (const i of list) {
      const s = base[i.scope] || {}, m = modeOf(s), n = (s.allow || []).length + (s.deny || []).length;
      if (m === "enforce" && n) restricted++;
      else if (m === "monitor" && n) watched++;
    }
    const inputs = list.filter((i) => i.scope.startsWith("input:"));
    const inputLane = inputs.length ? inputs.map((i) => laneOf(base[i.scope], all)).reduce((a, b) => (LANE_RANK[b] > LANE_RANK[a] ? b : a), "open") : laneOf(null, all);
    const allOn = modeOf(all) !== "off";
    const nDeny = allOn ? (all.deny || []).length : 0, nAlways = alwaysOf(all).length;
    let sentence;
    if (!restricted && !watched && !nDeny) sentence = "Open: anyone who can reach this host's ports may connect. Nothing is restricted yet.";
    else sentence = [restricted ? `${restricted} of ${list.length} listeners restricted` : `No listener restricted`, watched ? `${watched} in Monitor` : "",
      nDeny ? `${plural(nDeny, "entry", "entries")} denied everywhere` : "", nAlways ? `${plural(nAlways, "entry", "entries")} always allowed` : ""].filter(Boolean).join(", ") + ".";
    const state = restricted ? "ok" : watched || nDeny ? "info" : "off";
    return { sentence, state, stateText: restricted ? "Restricted" : watched ? "Monitoring" : nDeny ? "Some denied" : "Open",
      lanes: [{ label: "Web UI", lane: laneOf(base.ui, all) }, { label: "Collectors", lane: laneOf(base.agents, all) }, { label: "Inputs", lane: inputLane }] };
  }
  function envProxy(env) {
    for (const k of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]) if (env && env[k]) return env[k];
    return "";
  }
  const proxyHost = (u) => { try { const x = new URL(u); return x.host || u; } catch (e) { return u; } };
  function outboundView(ctx) {
    const b = ctx.egress || {};
    if (b.error) return { error: b.error, sentence: "The outbound settings cannot be read here.", state: "warn", stateText: "Unknown", lanes: [{ label: "Websites", lane: "open" }, { label: "Private IPs", lane: "open" }, { label: "Metadata", lane: "closed" }] };
    const g = b.egress || {};
    const m = g.mode || "environment";
    const ep = envProxy(b.environment);
    const proxy = m === "manual" ? proxyHost(g.url || "") : m === "environment" && ep ? proxyHost(ep) : "";
    const via = proxy ? `through the proxy ${proxy}` : "direct";
    const a = g.allow || { mode: "off", hosts: [] };
    const nHosts = (a.hosts || []).length;
    const allowWords = a.mode === "enforce" ? `only to the ${plural(nHosts, "host")} on its allow-list` : a.mode === "monitor" ? `to any host, counting those not on its allow-list of ${plural(nHosts, "host")}` : "to any host";
    const priv = (g.policy || {}).private || "monitor";
    const privWords = { monitor: "private addresses are counted", enforce: "private addresses are refused but for internal services", allow: "private addresses are allowed" }[priv] || "";
    const blocked = (b.blocked || []).reduce((n, x) => n + (x.blocked || 0), 0) + (b.policy_blocked || []).reduce((n, x) => n + (x.blocked || 0), 0);
    return {
      g, a, priv, proxy, mode: m, blocked, nHosts,
      sentence: `Calls go ${via}, ${allowWords}; ${privWords}. Cloud metadata and this host's own ports are always refused.`,
      state: a.mode === "enforce" ? "ok" : a.mode === "monitor" || priv === "enforce" ? "info" : "off",
      stateText: a.mode === "enforce" ? "Restricted" : a.mode === "monitor" ? "Monitoring" : "Open",
      lanes: [{ label: "Websites", lane: a.mode === "enforce" ? "listed" : a.mode === "monitor" ? "watch" : "open" },
        { label: "Private IPs", lane: priv === "enforce" ? "deny" : priv === "monitor" ? "watch" : "open" },
        { label: "Metadata", lane: "closed" }],
    };
  }

  // diagram is the host with its lanes of traffic, coming in from the
  // left or going out to the right, each with its gate in words; the
  // card's sentence says the same for a screen reader.
  function svgEl(tag, attrs, text) {
    const n = document.createElementNS(NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
    if (text != null) n.textContent = text;
    return n;
  }
  function diagram(dir, lanes) {
    const svg = svgEl("svg", { viewBox: "0 0 340 132", class: "fw-dia is-" + dir, "aria-hidden": "true", focusable: "false" });
    const inb = dir === "in";
    const host = inb ? { x: 236, y: 10 } : { x: 6, y: 10 };
    svg.append(svgEl("rect", { x: host.x, y: host.y, width: 98, height: 112, rx: 12, class: "fw-dia-host" }));
    const ic = K.icon("server");
    [["x", host.x + 35], ["y", host.y + 26], ["width", 28], ["height", 28]].forEach(([k, v]) => ic.setAttribute(k, v));
    ic.setAttribute("class", "sv-ic fw-dia-hosticon");
    svg.append(ic, svgEl("text", { x: host.x + 49, y: host.y + 76, class: "fw-dia-hostname", "text-anchor": "middle" }, "This host"),
      svgEl("text", { x: host.x + 49, y: host.y + 92, class: "fw-dia-sub", "text-anchor": "middle" }, inb ? "its listeners" : "its calls"));
    lanes.forEach((ln, i) => {
      const y = 30 + i * 36;
      const g = svgEl("g", { class: "fw-dia-lane is-" + ln.lane });
      const x1 = inb ? 70 : 110, x2 = inb ? 230 : 262;
      g.append(svgEl("line", { x1, y1: y, x2, y2: y, class: "fw-dia-line" }));
      g.append(svgEl("path", { d: `M${x2 - 7} ${y - 5}L${x2} ${y}L${x2 - 7} ${y + 5}`, class: "fw-dia-head" }));
      g.append(svgEl("text", { x: inb ? 4 : 268, y: y + 4, class: "fw-dia-label" }, ln.label));
      const gx = (x1 + x2) / 2, word = LANE_WORD[ln.lane];
      const w = 14 + word.length * 5.6;
      g.append(svgEl("rect", { x: gx - w / 2, y: y - 9, width: w, height: 18, rx: 9, class: "fw-dia-gate" }));
      g.append(svgEl("text", { x: gx, y: y + 3.5, class: "fw-dia-word", "text-anchor": "middle" }, word));
      svg.append(g);
    });
    return svg;
  }

  // chooser: the two directions as tabs, each a big card.
  function chooser(ctx, inPanel, outPanel) {
    const views = { in: inbound(ctx), out: outboundView(ctx) };
    const tabs = [];
    const pick = (dir, focus) => {
      ctx.dir = dir;
      inPanel.hidden = dir !== "in";
      outPanel.hidden = dir !== "out";
      for (const t of tabs) {
        const on = t.dataset.dir === dir;
        t.setAttribute("aria-selected", String(on));
        t.tabIndex = on ? 0 : -1;
        t.classList.toggle("is-on", on);
        if (on && focus) t.focus();
      }
    };
    const card = (dir, title, sub, ic) => {
      const v = views[dir];
      const tid = "fw-tab-" + dir;
      const t = el("button", { type: "button", role: "tab", id: tid, class: "fw-dir" + (ctx.dir === dir ? " is-on" : ""), "aria-selected": String(ctx.dir === dir), "aria-controls": "fw-panel-" + dir,
        "aria-describedby": tid + "-s", tabindex: ctx.dir === dir ? "0" : "-1", "data-dir": dir },
        el("span", { class: "fw-dir-top" }, el("span", { class: "fw-dir-icon" }, K.icon(ic)),
          el("span", { class: "fw-dir-names" }, el("strong", { class: "fw-dir-title", text: title }), el("span", { class: "fw-dir-sub", text: sub })),
          K.chip(v.state, v.stateText)),
        el("span", { class: "fw-dir-sentence", id: tid + "-s", text: v.sentence }),
        diagram(dir, v.lanes),
        el("span", { class: "fw-dir-cta" }, el("span", { text: ctx.dir === dir ? "Showing below" : "Show the rules" }), K.icon("arrow-down", "sm")));
      t.addEventListener("click", () => { pick(dir); for (const x of tabs) x.querySelector(".fw-dir-cta span").textContent = x.dataset.dir === dir ? "Showing below" : "Show the rules"; });
      t.addEventListener("keydown", (e) => {
        if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End"].includes(e.key)) {
          e.preventDefault();
          const next = e.key === "Home" ? "in" : e.key === "End" ? "out" : dir === "in" ? "out" : "in";
          pick(next, true);
          for (const x of tabs) x.querySelector(".fw-dir-cta span").textContent = x.dataset.dir === next ? "Showing below" : "Show the rules";
        }
      });
      tabs.push(t);
      return t;
    };
    return el("div", { class: "fw-dirs", role: "tablist", "aria-label": "Direction" },
      card("in", "Coming in", "Ingress: who may connect here", "arrow-in"),
      card("out", "Going out", "Egress: what Logline may reach", "arrow-out"));
  }

  // ---- coming in: your way in, the listeners, the check ------------------------------
  // firstRule is the way to start on a host with no rules yet: open Web
  // UI and API, the listener that matters most, at its editor.
  function firstRule(ctx) {
    const any = Object.values(ctx.base).some((s) => s && ((s.allow || []).length || (s.deny || []).length));
    if (any) return null;
    return K.callout({ state: "info", title: "Nothing is restricted yet.",
      text: "A good first rule: open Web UI and API, add your networks to Allowed (or Private networks) and save; it starts in Monitor. Leave it a day, look at who would have been refused, then choose Enforce.",
      action: { label: "Start with Web UI and API", icon: "next", onClick: () => {
        ctx.open.ui = true;
        if (!ctx.matches.ui) loadMatches(ctx, "ui");
        if (!ctx.peers.ui) loadPeers(ctx, "ui");
        redraw(ctx, "ui");
        const add = ctx.rows.ui && ctx.rows.ui.querySelector('[data-fk="add:ui:allow"]');
        if (add) { ctx.rows.ui.scrollIntoView({ behavior: "smooth", block: "start" }); setTimeout(() => add.focus({ preventScroll: true }), 350); }
      } } });
  }
  function youSection(ctx) {
    const c = ctx.data.caller || {};
    return K.section({ id: "fw-you", title: "Your way in", icon: "key",
      intro: "Every save is checked against the address you reach this page from: a change that would lock you out is refused.",
      children: K.kvGrid([
        ["Your address", mono(c.address || "unknown")],
        ["Through", c.proxy ? el("span", null, "the trusted proxy ", mono(c.proxy)) : "no proxy: straight to the engine"],
        ["Always allowed", el("span", null, "Loopback, 127.0.0.1 and ::1 ", K.tip(TIP.loopback, "About loopback"))],
      ]) });
  }
  function listenersSection(ctx) {
    const cards = scopeList(ctx).filter((i) => i.scope !== "all").map((info) => scopeRow(ctx, info));
    const enforced = scopeList(ctx).filter((i) => i.scope !== "all" && modeOf(ctx.base[i.scope]) === "enforce").length;
    return K.section({ id: "fw-listeners", title: "Listeners", icon: "network",
      intro: "Each port Logline listens on has its own rules. Open one to choose its mode, say who is allowed and denied, and see who connected in the last day. Changes are saved together, after a preview of whom they would refuse.",
      status: enforced ? { state: "ok", text: `${enforced} enforced` } : { state: "off", text: "None enforced" },
      children: cards.length ? el("div", { class: "fw-cards" }, ...cards) : K.emptyState({ art: "empty", title: "No listeners", text: "Nothing listens yet." }) });
  }

  function checkSection(ctx) {
    const addr = K.input({ placeholder: "203.0.113.7", required: "" });
    const scope = K.select({ options: scopeList(ctx).filter((i) => i.scope !== "all").map((i) => [i.scope, scopeLabel(i.scope)]) });
    const out = el("div", { class: "fw-check-out", role: "status" });
    const ACT = { allow: "Allowed", refuse: "Refused", would_refuse: "Allowed now; refused once enforced (the listener is in Monitor)" };
    const ST = { allow: "ok", refuse: "error", would_refuse: "warn" };
    const form = el("form", { class: "fw-check", autocomplete: "off", onsubmit: async (e) => {
      e.preventDefault();
      const res = await api("/api/firewall/check", { body: { address: addr.value.trim(), scope: scope.value } });
      if (!res.ok) { out.replaceChildren(K.callout({ state: "error", text: res.body.error })); return; }
      const b = res.body, v = b.verdict || {}, x = b.if_enforced || {};
      const more = [];
      if (x.action !== v.action) more.push(`With every listener enforced: ${(ACT[x.action] || x.action).toLowerCase()}, ${verdictWords(x)}.`);
      if (b.closed_at_accept) more.push("Its connections are closed as they are accepted, before the TLS handshake.");
      if (b.trusted_proxy) more.push("It is a trusted proxy: its own connections are never refused, and the clients it forwards are judged instead.");
      out.replaceChildren(K.callout({ state: ST[v.action] || "info", title: `${ACT[v.action] || v.action} on ${scopeLabel(b.scope)}.`, text: [`Decided by: ${verdictWords(v)}.`, ...more.map((t) => el("span", { class: "fw-check-more", text: t }))] }));
    } },
      el("div", { class: "fw-add-grid fw-check-grid" }, K.field({ label: "Address", control: addr }), K.field({ label: "On", control: scope }),
        el("div", { class: "fw-add-go" }, K.button("Check", { kind: "primary", size: "sm", icon: "search", type: "submit" }))), out);
    return K.section({ id: "fw-check", title: "Check an address", icon: "search", intro: "Which rule decides an address on a listener, by the rules in force now (not your unsaved changes).", children: form });
  }

  // ---- going out: where the outbound settings stand ---------------------------------
  function outbound(ctx) {
    const v = outboundView(ctx);
    const open = K.button("Open Outbound and proxy", { kind: "primary", icon: "arrow-out", href: "#settings/egress" });
    if (v.error) return [K.section({ id: "fw-out", title: "Going out", icon: "arrow-out", intro: "What Logline may reach out to. These settings live on the Outbound and proxy page.",
      children: [K.callout({ state: "warn", title: "The outbound settings cannot be read here.", text: v.error }), el("div", { class: "kit-actions" }, open)] })];
    const a = v.a, priv = v.priv;
    const cards = K.statusRow([
      K.statusCard({ state: v.proxy ? "ok" : "off", stateText: v.mode === "manual" ? "Manual" : v.mode === "off" ? "Off" : "Environment", icon: "server", title: "Proxy", value: v.proxy ? mono(v.proxy) : "Direct",
        detail: v.proxy ? "Every call goes through it, but the no-proxy hosts." : "Calls go straight to where they are going." }),
      K.statusCard({ state: a.mode === "enforce" ? "ok" : a.mode === "monitor" ? "info" : "off", stateText: cap(a.mode || "off"), icon: "shield", title: "Allow-list", value: a.mode === "off" || !a.mode ? "Any host" : plural(v.nHosts, "host"),
        detail: a.mode === "enforce" ? "Only these hosts may be called." : a.mode === "monitor" ? "Calls to other hosts go through and are counted." : "Logline may call any host." }),
      K.statusCard({ state: priv === "enforce" ? "ok" : priv === "monitor" ? "info" : "off", stateText: cap(priv), icon: "lock", title: "Private addresses",
        value: { monitor: "Counted", enforce: "Refused", allow: "Allowed" }[priv] || priv,
        detail: "For webhooks, chat and paging and connectors: whether they may reach addresses inside your network." }),
      K.statusCard({ state: v.blocked ? "warn" : "ok", stateText: v.blocked ? "Refused some" : "None refused", icon: "alert", title: "Last day", value: v.blocked ? plural(v.blocked, "call") + " refused" : "Nothing refused",
        detail: "Calls the allow-list or the address policy stopped." }),
    ]);
    const route = K.flow({ label: `This engine, ${v.proxy ? "through the proxy " + v.proxy : "direct"}, to the internet`, nodes: [
      { icon: "server", title: "This engine", text: "webhooks, feeds, updates", kind: "accent" },
      v.proxy ? { icon: "route", title: "Proxy", text: v.proxy, mono: true } : { icon: "next", title: "Direct", text: "no proxy", kind: "muted" },
      { icon: "shield", title: "Checks", text: a.mode === "enforce" ? "listed hosts only" : a.mode === "monitor" ? "every host, counted" : "any host" },
      { icon: "globe", title: "The internet", text: "and your network", kind: "ok" },
    ], links: ["", "", ""] });
    return [K.section({ id: "fw-out", title: "Going out", icon: "arrow-out",
      intro: "What Logline may reach out to: webhooks, chat and paging, connectors, threat feeds, the release server. The proxy, the allow-list and the address policy are set on the Outbound and proxy page; here is where they stand.",
      children: [cards, route,
        K.howSteps([
          { icon: "server", title: "Proxy", text: "How calls leave: direct, or through your organisation's proxy." },
          { icon: "shield", title: "Allow-list", text: "Which host names Logline may call. Monitor first, then enforce." },
          { icon: "lock", title: "Address policy", text: "Which addresses a call may reach. Cloud metadata and this host's own ports are always refused." },
        ], { label: "What Going out controls" }),
        el("div", { class: "kit-actions" }, open, el("span", { class: "kit-hint", text: "Change the proxy, the allow-list and the address policy there; test a URL step by step." }))] })];
  }

  // ---- an input's Allowed senders -----------------------------------------------
  async function inputSection(box, input, onSaved) {
    const name = "input:" + input.id;
    const head = el("h4", { class: "fw-input-title" }, K.icon("shield", "sm"), el("span", { text: "Allowed senders" }));
    if (!can("settings.write")) {
      box.replaceChildren(head, el("p", { class: "kit-hint", text: "Who may send to this input is set on the Firewall page, by an account with settings.write." }));
      return;
    }
    box.replaceChildren(head, el("p", { class: "kit-hint", text: "Loading the firewall's rules..." }));
    const res = await api("/api/firewall");
    if (!res.ok) { box.replaceChildren(head, K.callout({ state: "error", text: res.body.error || "The firewall cannot be read." })); return; }
    const ctx = newCtx(res.body, name);
    ctx.open[name] = true;
    ctx.root = box;
    const draw = () => {
      ctx.rows = {};
      ctx.bar = el("div", { class: "fw-bar fw-bar-inline", role: "region", "aria-label": "Unsaved changes to the allowed senders", hidden: "" });
      ctx.reviewBox = el("section", { class: "kit-sec fw-review", "aria-label": "Review before saving", hidden: "" });
      const flash = ctx.flash || "";
      ctx.flash = null;
      box.replaceChildren(head,
        el("p", { class: "kit-hint" }, "Who may send to this input: saved with the firewall's rules (firewall.json), not with the input, and previewed the same way. Every listener's rules are on the ",
          el("a", { href: "#settings/firewall", text: "Firewall page" }), "."),
        flash, scopeBlock(ctx, infoOf(ctx, name)), ctx.reviewBox, ctx.bar);
      drawBar(ctx);
    };
    ctx.redrawAll = draw;
    // After a save the section reads the rules again, and the page's
    // cards get their badges from them (onSaved).
    ctx.refresh = async () => {
      const r = await api("/api/firewall");
      if (r.ok) { reload(ctx, r.body, false); if (onSaved) onSaved({ scopes: (r.body.document || {}).scopes || {}, info: r.body.scopes || [] }); }
      draw(); loadMatches(ctx, name); loadPeers(ctx, name);
    };
    draw();
    loadMatches(ctx, name);
    loadPeers(ctx, name);
  }
  // The input form's block: the mode and the editor, always open.
  function scopeBlock(ctx, info) {
    const name = info.scope;
    const blk = el("div", { class: "fw-inline" },
      el("div", { class: "fw-card-facts" }, el("span", { class: "kit-hint", text: scopeWhat(info) }), modeChip(ctx.draft[name]), ...badges(ctx, info)),
      lastHour(ctx, name),
      isVector(info) ? el("p", { class: "kit-hint", text: TIP.vector }) : null,
      ctx.notes[name] ? el("p", { class: "fw-note", role: "status", text: ctx.notes[name] }) : "",
      el("div", { class: "fw-editor" }, ...editorParts(ctx, info)));
    ctx.rows[name] = blk;
    return blk;
  }

  // ---- the Inputs page's badge and the apply's list ------------------------------
  async function modes() {
    if (!can("settings.write")) return null;
    const res = await api("/api/firewall", { noAuthRedirect: true });
    if (!res.ok) return null;
    return { scopes: (res.body.document || {}).scopes || {}, info: res.body.scopes || [] };
  }
  function restrictedBadge(fw, input) {
    const s = fw && fw.scopes["input:" + input.id];
    if (!s || modeOf(s) !== "enforce") return "";
    return el("span", { class: "badge fw-restricted", text: "restricted", title: `Only allowed senders: the firewall's rules for this input are enforced (${(s.allow || []).length} allowed, ${(s.deny || []).length} denied)` });
  }
  // The firewall changes an apply carries: the inputs whose rules are
  // saved and not yet in Vector's configuration (scopes[].pending).
  async function applyLines() {
    const fw = await modes();
    const pending = fw ? fw.info.filter((i) => i.pending) : [];
    if (!pending.length) return "";
    return el("div", { class: "fw-apply" }, el("p", { text: "Firewall rules this apply carries:" }),
      el("ul", null, ...pending.map((i) => { const s = fw.scopes[i.scope] || {}; return el("li", { text: `${scopeLabel(i.scope)}: ${modeOf(s)}, ${plural((s.allow || []).length, "allowed entry", "allowed entries")}, ${plural((s.deny || []).length, "denied entry", "denied entries")}` }); })));
  }

  // ---- the trial banner on every page (D-FW-22) --------------------------------
  const T = { end: 0, until: "", by: "", state: "", tick: 0, poll: 0, msg: "" };
  const banner = () => document.getElementById("firewall-banner");
  function startTrial(tr) {
    const left = tr.remaining_s != null ? Number(tr.remaining_s) * 1000 : Date.parse(tr.until) - Date.now();
    const fresh = T.state !== "running";
    T.end = Date.now() + left; T.until = tr.until; T.by = tr.by || ""; T.state = "running";
    if (!T.tick) T.tick = setInterval(drawBanner, 1000);
    if (!T.poll) T.poll = setInterval(pollTrial, 5000);
    drawBanner(fresh);
  }
  function stopTimers() { clearInterval(T.tick); clearInterval(T.poll); T.tick = 0; T.poll = 0; }
  function settle(state, msg) {
    T.state = state; T.msg = msg || "";
    if (state !== "refused") stopTimers();
    drawBanner(true);
    if (state === "kept" || state === "gone") setTimeout(() => { if (T.state === state) { T.state = ""; drawBanner(true); } }, 6000);
    if (pageCtx && pageCtx.root && pageCtx.root.isConnected && state !== "refused") pageCtx.refresh();
  }
  function drawBanner(full) {
    const b = banner();
    if (!b) return;
    if (!T.state) { b.hidden = true; b.replaceChildren(); return; }
    const left = T.end - Date.now();
    if (T.state === "running" && left <= 0) { settle("ended"); return; }
    if (T.state === "running") {
      const time = b.querySelector(".fw-clock");
      if (time && !full) { time.textContent = clock(left); return; }
      b.className = "fw-banner";
      b.replaceChildren(
        el("span", { class: "fw-banner-text" }, "The new web UI rules are on trial. Confirm within ", el("strong", { class: "fw-clock", "aria-live": "off", text: clock(left) }),
          ` or they are undone${T.by && L.me() && T.by !== L.me().name ? ` (saved by ${T.by})` : ""}.`),
        el("button", { type: "button", class: "small primary", text: "Keep the new rules", onclick: confirmTrial }),
        el("button", { type: "button", class: "small", text: "Undo now", onclick: undoTrial }),
        T.msg ? el("span", { class: "fw-banner-msg", text: T.msg }) : "");
    } else {
      // Past the end (and a poll's grace) the rules before the trial are
      // back; a browser still refused is refused by those as well.
      const after = Date.now() > T.end + 10000;
      const words = {
        refused: after ? `The trial ended at ${hhmm(T.end)} and the rules before it are back, but this browser is still refused: those rules do not allow its address either.`
          : `These rules refused this browser; they are undone at ${hhmm(T.end)} without a confirm.`,
        ended: "The trial ended without a confirm: every engine is back on the rules before it.",
        kept: "The new rules are kept.",
        gone: "The trial is over: the rules were kept or undone elsewhere.",
      };
      const text = T.msg || words[T.state] || "";
      // The clock ticks on; the status region is written again only when
      // its words change, so a screen reader hears them once.
      if (!full && b.dataset.said === T.state + text) return;
      b.dataset.said = T.state + text;
      b.className = "fw-banner " + (T.state === "kept" ? "ok" : T.state === "refused" ? "bad" : "");
      b.replaceChildren(el("span", { class: "fw-banner-text", text }),
        T.state === "refused" ? "" : el("button", { type: "button", class: "linkish", text: "Dismiss", onclick: () => { T.state = ""; drawBanner(true); } }));
    }
    b.hidden = false;
  }
  async function pollTrial() {
    let res;
    try { res = await api("/api/health", { noAuthRedirect: true }); } catch (e) { res = { status: 0, body: {} }; }
    if (res.status === 0 || (res.status === 403 && res.body.kind === "firewall")) {
      // Refused, it keeps asking: once the trial ends without a confirm
      // the rules before it let this browser in again, and it says so.
      if (T.state === "running") settle("refused");
      return;
    }
    const tr = res.body && res.body.firewall && res.body.firewall.trial;
    if (tr) { startTrial(tr); return; }
    if (T.state === "running" || T.state === "refused") settle(Date.now() >= T.end ? "ended" : "gone");
  }
  async function confirmTrial() {
    let res;
    try { res = await api("/api/firewall/confirm", { body: {} }); } catch (e) { res = { status: 0, body: {} }; }
    if (res.ok) { settle("kept"); return; }
    if (res.status === 0 || res.body.kind === "firewall") { settle("refused"); return; }
    if (res.body.kind === "trial_ended") { settle("ended", res.body.error); return; }
    if (res.body.kind === "no_trial") { settle("gone"); return; }
    T.msg = res.body.error || "The confirm failed."; drawBanner(true);
  }
  // Undo puts the rules before the trial back at once: a change that
  // only loosens to them is saved with no trial. Each scope names its
  // mode, since a change that leaves one out keeps the current one.
  async function undoTrial() {
    let cur;
    try { cur = await api("/api/firewall"); } catch (e) { cur = { status: 0, body: {} }; }
    if (cur.status === 0 || cur.body.kind === "firewall") { settle("refused"); return; }
    const doc = cur.body.document || {};
    if (!cur.ok || !doc.trial) { T.msg = cur.ok ? "" : (cur.body.error || "The rules cannot be read."); if (cur.ok) settle("gone"); else drawBanner(true); return; }
    const prev = clone(doc.trial.previous);
    for (const s of Object.values(prev)) s.mode = modeOf(s);
    const res = await api("/api/firewall", { method: "PUT", body: { version: doc.version, scopes: prev } });
    if (res.ok) { settle("gone", "Undone: every engine is back on the rules before the trial."); return; }
    T.msg = res.body.error || "The undo failed."; drawBanner(true);
  }
  // health is called with every /api/health answer the top bar reads.
  function health(res) {
    if (!res) return;
    if (res.status === 403 && res.body && res.body.kind === "firewall") { if (T.state === "running") settle("refused"); return; }
    if (!res.status || !can("settings.write")) return;
    const fw = (res.body && res.body.firewall) || {};
    if (fw.trial) startTrial(fw.trial);
    else if (T.state === "running" || T.state === "refused") settle(Date.now() >= T.end ? "ended" : "gone");
  }

  window.LoglineFirewall = { page, health, inputSection, modes, restrictedBadge, applyLines, startTrial };
})();
