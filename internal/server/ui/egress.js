/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings, Outbound and proxy (docs/OUTBOUND.md). Loaded after app.js
   and kit.js; app.js calls window.LoglineEgress.settings(box) for the
   page. Built from the settings kit: the header, a row of status cards
   (the proxy, the trusted certificates, the allow-list, the address
   policy, the destinations), then:

   - What it calls out to: the route drawn (this engine, the proxy or
     direct, the destinations), and every destination the configuration
     names grouped by what uses it, how a call to it goes, whether the
     allow-list names it, what the address policy says, and its last
     outcome, with Test and Test all (one at a time);
   - the one form, saved together: the mode (environment, manual, off),
     the proxy's URL, user name and password (write-only), the no_proxy
     list; Trusted certificates: paste or upload PEM, the certificates
     listed with their expiry and fingerprint, each removable; the
     allow-list (#405): off, monitor or enforce, the hosts with a note
     each, Add the destinations in use, the last day's refusals per host,
     and the would_block answer's list with its Save anyway; the address
     policy (#416): the private mode, the internal services and the last
     day's refusals per address. Save answers with a test of the release
     server through the new setting and never blocks the save (D-PX-12);
   - ClickHouse's part (the cold tier's bucket) on this node, with Apply
     to ClickHouse, which restarts it;
   - Test a URL, step by step, naming the issuer when a TLS-inspecting
     proxy re-signs the traffic.

   The styles are the eg-* rules in egress.css. */
(function () {
  "use strict";
  const L = window.Logline, K = L;
  const { el, api, ago, failed } = L;
  const NS = "http://www.w3.org/2000/svg";
  // fill puts kids in box, leaving out the empty ones.
  const fill = (box, ...kids) => box.replaceChildren(...kids.filter((k) => k != null && k !== false && k !== ""));
  const mono = (t) => el("span", { class: "kit-mono", text: t });

  // Icons the kit does not have, drawn as its are.
  const GLYPHS = {
    globe: [{ c: [12, 12, 8.5] }, "M3.5 12h17", "M12 3.5c2.4 2.3 3.6 5.2 3.6 8.5s-1.2 6.2-3.6 8.5c-2.4-2.3-3.6-5.2-3.6-8.5s1.2-6.2 3.6-8.5z"],
    chat: ["M4 5.5h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H10l-5 3.5v-3.5H4a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1z", "M7.5 10h9", "M7.5 13.5h6"],
    route: [{ c: [6, 18, 2.5] }, { c: [18, 6, 2.5] }, "M8.5 18H15a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h6.5"],
    mail: [{ r: [3, 5.5, 18, 13, 2] }, "M3.5 7l8.5 6 8.5-6"],
    search: [{ c: [11, 11, 6.5] }, "M20 20l-4.2-4.2"],
    webhook: [{ c: [7, 17, 2.5] }, { c: [17, 17, 2.5] }, { c: [12, 7, 2.5] }, "M10.8 9.2L8.2 14.8", "M13.2 9.2l2.6 5.6", "M9.5 17h5"],
    plug: ["M9 3.5v5", "M15 3.5v5", "M6.5 8.5h11v3a5.5 5.5 0 0 1-11 0z", "M12 17v3.5"],
  };
  function glyph(name, cls) {
    if (!GLYPHS[name]) return K.icon(name, cls);
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "sv-ic" + (cls ? " " + cls : ""));
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    for (const part of GLYPHS[name]) {
      let n;
      if (typeof part === "string") { n = document.createElementNS(NS, "path"); n.setAttribute("d", part); }
      else if (part.c) { n = document.createElementNS(NS, "circle"); ["cx", "cy", "r"].forEach((k, i) => n.setAttribute(k, part.c[i])); }
      else { n = document.createElementNS(NS, "rect"); ["x", "y", "width", "height", "rx"].forEach((k, i) => n.setAttribute(k, part.r[i])); }
      svg.append(n);
    }
    return svg;
  }
  // sec is the kit's section, with an icon of this page's set where the
  // kit has none.
  function sec(o) {
    const own = o.icon && GLYPHS[o.icon];
    const s = K.section(Object.assign({}, o, { icon: own ? null : o.icon }));
    if (own) {
      const h = s.querySelector(".kit-sec-title");
      (h.querySelector(".kit-sec-toggle") || h).prepend(el("span", { class: "kit-sec-icon" }, glyph(o.icon)));
    }
    return s;
  }

  const MODE_TEXT = {
    environment: ["Environment", "Use the proxy the engine's environment names (HTTPS_PROXY and NO_PROXY in engine.env). The default."],
    manual: ["Manual", "Send every call through the proxy below, except the no-proxy hosts."],
    off: ["Off", "Every call goes direct, even when the environment names a proxy."],
  };
  const MODE_ICON = { environment: "terminal", manual: "server", off: "off" };
  const STEP_TEXT = { allow: "Allow-list", dns: "Name lookup", connect: "Connect", proxy: "Proxy CONNECT", proxy_tls: "TLS to the proxy", tls: "TLS handshake", http: "HTTP answer" };
  const ALLOW_TEXT = {
    off: ["Off", "Any host may be reached. The default."],
    monitor: ["Monitor", "A call to a host not on the list goes through, and is logged and counted."],
    enforce: ["Enforce", "A call to a host not on the list is refused, with an error that names this setting."],
  };
  const ALLOW_ICON = { off: "off", monitor: "gauge", enforce: "shield" };
  const PRIVATE_TEXT = {
    monitor: ["Monitor", "Webhooks, destinations and connectors may reach private addresses; each call is logged and counted. The default."],
    enforce: ["Enforce", "They may not, except the internal services below; the refusal names this setting."],
    allow: ["Allow", "They may, without a count."],
  };
  const PRIVATE_ICON = { monitor: "gauge", enforce: "lock", allow: "check-circle" };
  const POLICY_TEXT = { allowed: "Address allowed", refused: "Address refused", monitor: "Private address, counted", unresolved: "Address judged at the call" };
  // What uses a destination, as an icon.
  const FEATURE_ICON = { "Upgrade": "refresh", "Support": "info", "Apps": "archive", "Chat and paging": "chat", "Alert webhooks": "webhook", "Threat intelligence": "shield",
    "Vulnerabilities": "alert", "URL lookups": "search", "Single sign-on": "lock", "Connectors": "plug", "ACME": "seal", "Cold tier": "database", "Backups": "cloud", "Email": "mail", "Configuration history": "history" };

  const TIP = {
    url: "Where the proxy listens: http:// for a plain proxy, https:// for TLS to the proxy, or socks5://. A host and a port, with no user name or password in it.",
    user: "Basic authentication only. For NTLM or Kerberos, run a local authenticating proxy (cntlm, px) on this host and point the URL at 127.0.0.1.",
    noProxy: "A name covers the names under it; .suffix, addresses and CIDRs work too, each with an optional :port. Loopback, this cluster's nodes and the ClickHouse host are always direct.",
    ca: "A TLS-inspecting proxy (Zscaler, Blue Coat, a corporate firewall) re-signs the traffic with its own root. Add that root here, or your private CA's, and the engine trusts it for every outbound call.",
    allowHosts: "An exact name (logline.cloud), *.suffix for every name below it (*.slack.com, not slack.com itself), an address or a CIDR, one a line, a note after a space. At most 512.",
    allowMatch: "Matched against the name in the URL or setting, never a lookup. Loopback, this cluster's nodes and the ClickHouse host are inside the deployment and never checked.",
    policy: "Judged on the address dialed, and again at every redirect, whatever the name. Every feature is refused cloud metadata, link-local, multicast and this deployment's own ports. Email, LDAP, single sign-on and backups may reach private addresses.",
    internal: "Hosts that webhooks, destinations and connectors may reach at a private or loopback address: a name, *.suffix, an address or a CIDR, or a name or address with a port (127.0.0.1:8088) for that port only. A destination can be marked as one on its own page.",
    clickhouse: "A cold tier in a bucket is written by ClickHouse itself, which follows the proxy and the trusted certificates through its own configuration on each node. The allow-list does not check its calls.",
    test: "A test sends no credentials and only reaches the host: it shows each step (the lookup, the connection, the proxy, TLS, the answer) and how long it took.",
  };

  // hostOnly is a destination's host without its port.
  const hostOnly = (h) => { const m = /^\[([^\]]+)\](?::\d+)?$/.exec(h) || /^([^:]+):\d+$/.exec(h); return m ? m[1] : h; };
  // The list as the textarea holds it: one entry a line, a note after it.
  const parseAllow = (text) => text.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#")).map((l) => {
    const i = l.search(/\s/);
    return i < 0 ? { match: l } : { match: l.slice(0, i), note: l.slice(i).trim() };
  });
  const formatAllow = (hosts) => (hosts || []).map((h) => h.note ? `${h.match}  ${h.note}` : h.match).join("\n");
  const textarea = (attrs, value) => { const t = el("textarea", Object.assign({ spellcheck: "false", class: "eg-text" }, attrs)); t.value = value || ""; return t; };
  const proxyHost = (u) => { try { const x = new URL(u); return x.host || u; } catch (e) { return u; } };
  const plural = (n, w, ws) => `${n} ${n === 1 ? w : (ws || w + "s")}`;
  const jump = (id) => {
    const n = document.getElementById(id);
    if (!n) return;
    if (n.setOpen && !n.classList.contains("is-open")) n.setOpen(true);
    n.scrollIntoView({ behavior: "smooth", block: "start" });
  };

  // testView draws a test's answer: the route, each step with its time
  // as a bar, the verdict.
  function testView(r) {
    if (!r) return el("div");
    const route = r.route || {};
    const head = el("div", { class: "eg-test-head" },
      K.chip(r.ok ? "ok" : "error", r.ok ? "Reached" : "Failed"),
      el("code", { class: "eg-test-url", text: r.url || "" }),
      el("span", { class: "kit-muted", text: route.via === "proxy" ? `through ${route.proxy}` : `direct${route.reason ? " (" + route.reason + ")" : ""}` }));
    const steps = r.steps || [];
    const list = K.stepTimes(steps.map((s) => Object.assign({}, s, { name: STEP_TEXT[s.name] || s.name })));
    const verdict = r.ok ? el("p", { class: "kit-hint", text: `HTTP ${r.status} in ${r.ms} ms.` }) : el("p", { class: "kit-err" }, K.icon("error", "sm"), el("span", { text: r.error || "failed" }));
    const msg = r.message ? K.callout({ state: "warn", title: "The traffic is re-signed.", text: r.message }) : null;
    return el("div", { class: "eg-test kit-rise" }, head, steps.length ? list : null, verdict, msg);
  }

  async function runTest(url) {
    const r = await api("/api/egress/test", { method: "POST", body: { url } });
    if (!r.ok) return { ok: false, url, error: r.body.error, steps: [] };
    return r.body;
  }

  // ---- the page ---------------------------------------------------------------
  async function settings(box, note, lastTest) {
    const [res, dr] = await Promise.all([api("/api/egress"), api("/api/egress/destinations")]);
    if (!res.ok) return failed(box, res.body.error);
    const g = res.body.egress || {};
    const env = res.body.environment || {};
    const view = { box, g, env, res, dests: dr.ok ? dr.body : null, destsError: dr.ok ? "" : dr.body.error, reload: (n, t) => settings(box, n, t) };

    // The proxy.
    const mode = K.segmented({ name: "eg-mode", label: "Proxy mode", value: g.mode || "environment", onChange: () => syncMode(),
      options: (res.body.modes || ["environment", "manual", "off"]).map((m) => ({ value: m, label: MODE_TEXT[m] ? MODE_TEXT[m][0] : m, hint: MODE_TEXT[m] ? MODE_TEXT[m][1] : "", icon: MODE_ICON[m] })) });
    const modeValue = () => mode.value || "environment";
    const url = K.input({ value: g.url || "", placeholder: "http://proxy.corp.example:8080", class: "kit-input kit-mono" });
    const user = K.input({ value: g.username || "", placeholder: "Empty: no credentials" });
    const pass = K.input({ type: "password", autocomplete: "new-password", placeholder: g.password_set ? "Set; leave empty to keep it" : "" });
    const clearPass = K.checkRow({ label: "Remove the stored password", desc: "Saves the proxy without one." });
    const noProxy = textarea({ rows: "4", placeholder: ".corp.example\n10.0.0.0/8\nidp.corp.example:443" }, (g.no_proxy || []).join("\n"));
    const manualBox = el("div", { class: "kit-form eg-manual" },
      el("div", { class: "kit-grid" },
        K.field({ label: "Proxy URL", tip: TIP.url, hint: "http://, https:// or socks5://, a host and a port.", control: url }),
        K.field({ label: "User name", tip: TIP.user, hint: "Optional. Basic authentication.", control: user }),
        K.field({ label: "Password", hint: "Kept encrypted with the master key; never shown again.", control: pass })),
      g.password_set ? clearPass : null,
      K.field({ label: "No proxy", tip: TIP.noProxy, hint: "One a line: names, .suffix, addresses, CIDRs.", control: noProxy, wide: true }));
    const envRows = Object.entries(env);
    const envNote = envRows.length
      ? K.callout({ state: "info", title: "The environment names a proxy.", text: el("span", null, ...envRows.flatMap(([k, v], i) => [i ? ", " : "", el("code", { text: `${k}=${v}` })]), ". The CLI and the nightly backup read the same variables from engine.env.") })
      : K.callout({ state: "info", title: "The environment names no proxy,", text: "so this mode goes direct. Proxy variables go in engine.env (docs/INSTALL.md), or choose Manual." });
    const envBox = el("div", null, envNote);
    const syncMode = () => { manualBox.hidden = modeValue() !== "manual"; envBox.hidden = modeValue() !== "environment"; };

    // Trusted certificates.
    const removedCAs = new Set();
    const keptBundle = () => (g.cas || []).filter((c) => !removedCAs.has(c.sha256)).map((c) => c.pem).join("");
    const pending = K.callout({ state: "warn", title: "Removed.", text: "Save to apply." });
    pending.hidden = true;
    const caList = (g.cas || []).length ? el("ul", { class: "eg-cas" }, ...(g.cas || []).map((c) => {
      const exp = c.expired ? K.chip("error", "Expired " + c.not_after.slice(0, 10)) : c.expires_soon ? K.chip("warn", "Expires " + c.not_after.slice(0, 10)) : K.chip("ok", "Until " + c.not_after.slice(0, 10));
      const row = el("li", { class: "eg-ca" });
      const rm = K.button("Remove", { kind: "ghost danger", size: "sm", icon: "trash", label: "Remove " + c.subject });
      rm.addEventListener("click", () => { removedCAs.add(c.sha256); pending.hidden = false; row.classList.add("is-removed"); rm.disabled = true; });
      row.append(el("span", { class: "eg-ca-icon" }, K.icon("seal")),
        el("div", { class: "eg-ca-text" }, el("div", { class: "eg-ca-name" }, el("span", { text: c.subject }), c.in_system ? el("span", { class: "kit-muted", text: " (the system trusts it already)" }) : null),
          el("div", { class: "kit-hint" }, "Issued by ", c.issuer, " · ", el("span", { class: "kit-mono", title: c.sha256, text: "SHA-256 " + c.sha256.slice(0, 16) + "…" }))),
        exp, rm);
      return row;
    })) : K.emptyState({ art: "seal", title: "Only the system's roots", text: "Nothing added. Add your proxy's root when it inspects TLS, or a private CA's." });
    const pem = textarea({ rows: "5", placeholder: "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----" });
    const file = K.input({ type: "file", accept: ".pem,.crt,.cer,application/x-pem-file" });
    file.addEventListener("change", async () => { if (file.files[0]) pem.value = (pem.value ? pem.value + "\n" : "") + await file.files[0].text(); });

    // The allow-list.
    const allowNow = g.allow || { mode: "off", hosts: [] };
    let allowTouched = false;
    const allowMode = K.segmented({ name: "eg-amode", label: "Allow-list mode", value: allowNow.mode || "off", onChange: () => { allowTouched = true; },
      options: (res.body.allow_modes || ["off", "monitor", "enforce"]).map((m) => ({ value: m, label: ALLOW_TEXT[m] ? ALLOW_TEXT[m][0] : m, hint: ALLOW_TEXT[m] ? ALLOW_TEXT[m][1] : "", icon: ALLOW_ICON[m] })) });
    const allowModeValue = () => allowMode.value || "off";
    const allowText = textarea({ rows: "7", placeholder: "logline.cloud  releases and support\n*.slack.com  alerts\n203.0.113.0/24" }, formatAllow(allowNow.hosts));
    const fillBtn = K.button("Add the destinations in use", { icon: "plus" });
    const fillMsg = el("span", { class: "kit-hint", "aria-live": "polite" });
    fillBtn.addEventListener("click", async () => {
      fillBtn.disabled = true;
      const r = await api("/api/egress/destinations");
      fillBtn.disabled = false;
      if (!r.ok) { fillMsg.textContent = r.body.error; return; }
      const have = new Set(parseAllow(allowText.value).map((h) => h.match.toLowerCase()));
      const lines = [];
      for (const d of r.body.destinations || []) {
        if (d.through) continue; // ClickHouse's own call: the list does not check it
        const h = hostOnly(d.host).toLowerCase();
        if (!h || have.has(h) || h === "localhost" || h.startsWith("127.") || h === "::1") continue;
        have.add(h);
        lines.push(`${h}  ${d.feature}${d.name ? ": " + d.name : ""}`);
      }
      if (lines.length) allowText.value = (allowText.value.trim() ? allowText.value.trim() + "\n" : "") + lines.join("\n");
      fillMsg.textContent = lines.length ? `Added ${lines.length}; Save to apply.` : "Every destination in use is on the list already.";
    });
    const blocked = res.body.blocked || [];
    const refusals = (rows, head, cells, none) => rows.length ? el("div", { class: "sv-tablewrap eg-tablewrap" }, el("table", { class: "sv-table eg-table" },
      el("thead", null, el("tr", null, ...head.map((h, i) => el("th", { class: i >= head.length - 3 && i < head.length - 1 ? "num" : null, text: h })))),
      el("tbody", null, ...rows.map((b) => el("tr", null, ...cells(b)))))) : el("p", { class: "eg-none" }, K.icon("check-circle", "sm"), el("span", { text: none }));
    const num = (n) => el("td", { class: "num", text: String(n || 0) });
    const blockedBox = refusals(blocked, ["Host", "Used by", "Refused", "Would refuse", "Last"],
      (b) => [el("td", null, el("code", { text: b.host })), el("td", { text: (b.purposes || []).join(", ") }), num(b.blocked), num(b.would_block), el("td", { class: "eg-nowrap", text: ago(b.last) })],
      "No call was refused, or would have been, in the last day.");
    const wouldBox = el("div", { "aria-live": "polite" });

    // The outbound address policy (#416).
    const polNow = g.policy || { private: "monitor", internal: [] };
    const privMode = K.segmented({ name: "eg-pmode", label: "Private addresses", value: polNow.private || "monitor",
      options: (res.body.private_modes || ["monitor", "enforce", "allow"]).map((m) => ({ value: m, label: PRIVATE_TEXT[m] ? PRIVATE_TEXT[m][0] : m, hint: PRIVATE_TEXT[m] ? PRIVATE_TEXT[m][1] : "", icon: PRIVATE_ICON[m] })) });
    const privValue = () => privMode.value || "monitor";
    const internalText = textarea({ rows: "4", placeholder: "chat.corp.example  Mattermost\n10.20.0.0/16  the lab network" }, formatAllow(polNow.internal));
    // Entries the first start of 1.6 added for destinations that reached
    // loopback before (D416-15): shown until reviewed.
    const keptNow = polNow.kept || [];
    let keptReviewed = false;
    const reviewBtn = K.button("Mark reviewed", { size: "sm", icon: "check" });
    reviewBtn.addEventListener("click", () => { keptReviewed = true; reviewBtn.disabled = true; reviewBtn.lastChild.textContent = "Marked reviewed: save to keep it"; });
    const keptBox = keptNow.length ? K.callout({ state: "warn", title: "Kept from before 1.6; review.",
      text: `The first start of 1.6 found webhooks, destinations or connectors reaching loopback and kept them working as internal services at their own host and port: ${keptNow.join(", ")}. Remove a line no longer needed, or mark them reviewed, then save.`, action: reviewBtn }) : null;
    const pblocked = res.body.policy_blocked || [];
    const pblockedBox = refusals(pblocked, ["Address", "Rule", "Used by", "Refused", "Would refuse", "Last"],
      (b) => [el("td", null, el("code", { text: b.host })), el("td", { text: (b.rules || []).join(", ") }), el("td", { text: (b.purposes || []).join(", ") }), num(b.blocked), num(b.would_block), el("td", { class: "eg-nowrap", text: ago(b.last) })],
      "The policy refused no call, and would have refused none, in the last day.");

    const msg = el("div", { class: "eg-save-msg", "aria-live": "polite" });
    const saveBtn = K.button("Save", { kind: "primary", type: "submit", icon: "check" });
    const allowState = allowNow.mode === "enforce" ? { state: "ok", text: "Enforced" } : allowNow.mode === "monitor" ? { state: "info", text: "Monitor" } : { state: "off", text: "Off" };
    const privState = { monitor: { state: "info", text: "Monitor" }, enforce: { state: "ok", text: "Enforced" }, allow: { state: "off", text: "Allow" } }[polNow.private || "monitor"] || { state: "info", text: polNow.private };
    const form = el("form", { class: "eg-form", autocomplete: "off" },
      sec({ id: "eg-proxy", title: "Proxy", icon: "server", status: modeStatus(g, env),
        intro: "How calls leave this host: through the proxy the environment names, through one set here, or direct.",
        children: [el("div", { class: "kit-form" }, K.field({ label: "Mode", control: mode }), envBox), manualBox] }),
      sec({ id: "eg-ca", title: "Trusted certificates", icon: "seal", status: caStatus(g),
        intro: el("span", null, "Roots added to the system's, for every outbound TLS connection in every mode. At most 64, each a CA certificate that has not expired. ", K.tip(TIP.ca, "About trusted certificates")),
        children: [caList, pending, el("div", { class: "kit-sub" }, K.icon("plus"), "Add certificates"),
          el("div", { class: "kit-form" }, K.field({ label: "PEM", hint: "Paste one or more, or choose a file below.", control: pem, wide: true }), file)] }),
      sec({ id: "eg-allow", title: "Allow-list", icon: "shield", status: allowState,
        intro: el("span", null, "The hosts the engine and its commands may reach. A first list is saved in Monitor unless Enforce is chosen; enforcing one that blocks a destination in use asks first. ", K.tip(TIP.allowMatch, "About how hosts match")),
        children: [el("div", { class: "kit-form" }, K.field({ label: "Mode", control: allowMode }),
          K.field({ label: "Hosts", tip: TIP.allowHosts, hint: "One a line, an optional note after a space.", control: allowText, wide: true })),
          el("div", { class: "kit-actions" }, fillBtn, fillMsg),
          el("div", { class: "kit-sub" }, K.icon("history"), "Refused in the last day"), blockedBox] }),
      sec({ id: "eg-policy", title: "Address policy", icon: "lock", status: privState,
        intro: el("span", null, "Which addresses a call may reach, whatever its name. Webhooks, chat and paging and connectors may never reach loopback; private addresses follow the mode. ", K.tip(TIP.policy, "About the address policy")),
        children: [el("div", { class: "kit-form" }, K.field({ label: "Private addresses", control: privMode }),
          K.field({ label: "Internal services", tip: TIP.internal, hint: "One a line, an optional note after a space.", control: internalText, wide: true }), keptBox), el("div", { class: "kit-sub" }, K.icon("history"), "Refused by the policy in the last day"), pblockedBox] }),
      wouldBox,
      el("div", { class: "sv-savebar" }, el("div", { class: "sv-savebar-in" }, saveBtn,
        el("span", { class: "kit-hint eg-save-note", text: "Saves the proxy, the certificates, the allow-list and the policy together, then tests the release server through them." }), msg)));
    const submit = async (confirmBlocked) => {
      saveBtn.disabled = true;
      fill(msg, el("span", { class: "kit-muted", text: "Saving, then testing the release server through it…" }));
      const body = { mode: modeValue(), url: url.value.trim(), username: user.value.trim(), no_proxy: noProxy.value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean),
        ca_bundle: keptBundle() + (pem.value.trim() ? "\n" + pem.value.trim() + "\n" : ""), version: g.version || "",
        allow: { mode: allowTouched ? allowModeValue() : "", hosts: parseAllow(allowText.value) },
        policy: { private: privValue(), internal: parseAllow(internalText.value), ...(keptReviewed ? { kept: [] } : {}) } };
      if (confirmBlocked) body.confirm_blocked = confirmBlocked;
      if (pass.value) body.password = pass.value;
      else if (clearPass.control.checked) body.password = "";
      const put = await api("/api/egress", { method: "PUT", body });
      saveBtn.disabled = false;
      if (!put.ok && put.body.kind === "would_block") {
        fill(msg);
        const ds = put.body.destinations || [];
        const go = K.button(`Save, blocking ${ds.length === 1 ? "it" : "these " + ds.length}`, { kind: "danger" });
        go.addEventListener("click", () => submit(ds.map((d) => d.host)));
        fill(wouldBox, el("div", { class: "eg-would kit-rise" },
          K.callout({ state: "error", title: "Enforcing this list blocks destinations the configuration uses.", text: "Add them to the list (Add the destinations in use), keep the list in Monitor, or save anyway." }),
          el("ul", { class: "eg-would-list" }, ...ds.map((d) => el("li", null, el("code", { text: d.host }), " ", el("span", { class: "kit-muted", text: (d.features || []).join("; ") })))),
          el("div", { class: "kit-actions" }, go)));
        wouldBox.scrollIntoView({ behavior: "smooth", block: "nearest" });
        return;
      }
      if (!put.ok) { fill(msg, el("p", { class: "kit-err" }, K.icon("error", "sm"), el("span", { text: put.body.error }))); return; }
      view.reload("Saved. Outbound calls use it from now on.", put.body.test);
    };
    form.addEventListener("submit", (e) => { e.preventDefault(); submit(null); });

    // ClickHouse's own calls: the cold tier's bucket.
    let chBox = null;
    const ch = res.body.clickhouse;
    if (ch) {
      const chMsg = el("div", { "aria-live": "polite" });
      const lines = [];
      if (ch.error) lines.push(K.callout({ state: "error", text: ch.error }));
      else if (!ch.current) lines.push(K.callout({ state: "warn", text: ch.applies ? "ClickHouse uses an older proxy setting for the cold tier's bucket than the one on this page." : "ClickHouse still has outbound files the setting no longer needs." }));
      else lines.push(K.callout({ state: "ok", text: `ClickHouse follows this setting: ${ch.reason}.` }));
      for (const n of ch.notes || []) lines.push(K.callout({ state: "error", text: n }));
      let apply = null;
      if (!ch.current && !ch.error) {
        apply = K.button("Apply to ClickHouse", { kind: "primary", icon: "refresh" });
        apply.addEventListener("click", async () => {
          const took = ch.restart_ms ? `The last apply's restart on this node took ${(ch.restart_ms / 1000).toFixed(1)} s.` : "A restart usually takes a few seconds, longer with many parts.";
          if (!confirm(`Apply the outbound setting to ClickHouse on this node? ClickHouse restarts: searches fail and events wait in Vector's buffer until it answers again. ${took}`)) return;
          apply.disabled = true;
          fill(chMsg, el("p", { class: "kit-muted", text: "Writing ClickHouse's configuration and restarting it…" }));
          const r = await api("/api/egress/clickhouse", { method: "POST", body: {} });
          apply.disabled = false;
          if (!r.ok) { fill(chMsg, el("p", { class: "kit-err" }, el("span", { text: r.body.error }))); return; }
          view.reload(r.body.result);
        });
      }
      chBox = sec({ id: "eg-ch", title: "ClickHouse, the cold tier", icon: "database",
        status: ch.error ? { state: "error", text: "Problem" } : ch.current ? { state: "ok", text: "Follows it" } : { state: "warn", text: "Out of date" },
        intro: el("span", null, "ClickHouse writes the cold tier's bucket itself. On a cluster, apply on each node's page, one node at a time. ", K.tip(TIP.clickhouse, "About ClickHouse's calls")),
        children: [el("div", { class: "kit-callouts" }, ...lines), apply ? el("div", { class: "kit-actions" }, apply) : null, chMsg] });
    }

    // Test a URL.
    const testURL = K.input({ value: "https://logline.cloud", class: "kit-input kit-mono", "aria-label": "URL to test" });
    const testOut = el("div", { "aria-live": "polite" });
    const testBtn = K.button("Test", { kind: "primary", type: "submit", icon: "play" });
    const testForm = el("form", { class: "eg-testform", autocomplete: "off" }, K.field({ label: "URL", control: testURL }), testBtn);
    testForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      testBtn.disabled = true;
      fill(testOut, el("div", { class: "sv-working" }, el("span", { class: "sv-spinner", "aria-hidden": "true" }), "Testing…"));
      fill(testOut, testView(await runTest(testURL.value.trim())));
      testBtn.disabled = false;
      drawDestinations(view);
    });

    view.destBox = el("div");
    view.statusBox = el("div");
    const changed = g.updated && !String(g.updated).startsWith("0001-") ? el("span", { class: "eg-changed" }, ` Changed ${ago(g.updated)} by ${g.updated_by}.`) : null;
    box.replaceChildren(el("div", { class: "kit-page eg-page" },
      header(changed),
      res.body.load_error ? K.callout({ state: "error", title: "The stored setting did not load.", text: res.body.load_error }) : null,
      note || lastTest ? el("div", { class: "kit-callouts" }, note ? K.callout({ state: "ok", title: note }) : null, lastTest ? el("div", { class: "eg-saved-test" }, el("div", { class: "kit-label", text: "The save's test of the release server" }), testView(lastTest)) : null) : null,
      view.statusBox,
      sec({ id: "eg-map", title: "What it calls out to", icon: "globe", status: destsStatus(view.dests),
        intro: "Every outside destination the configuration names, what uses it and how a call to it goes. Email, LDAP, SFTP and the history's SSH push are not HTTP and always go direct.",
        children: [view.destBox] }),
      form,
      chBox,
      sec({ id: "eg-test", title: "Test a URL", icon: "play",
        intro: el("span", null, "Try any address through the setting as saved, step by step. ", K.tip(TIP.test, "About the test")),
        children: [testForm, testOut] })));
    syncMode();
    drawDestinations(view, view.dests);
    drawCards(view);
  }

  function header(changed) {
    const h = K.pageHeader({ title: "Outbound and proxy", docs: "OUTBOUND.md",
      lead: ["Every call the engine makes to the outside: updates, support cases, alerts to chat and paging, feeds, single sign-on, backups to a bucket. Choose the proxy they go through, the certificates they trust and where they may go. Traffic inside the deployment never leaves.", changed] });
    h.prepend(el("div", { class: "kit-head-icon" }, glyph("globe")));
    return h;
  }

  // ---- the status row ----------------------------------------------------------
  function envProxy(env) {
    for (const k of ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"]) if (env[k]) return env[k];
    return "";
  }
  function modeStatus(g, env) {
    const m = g.mode || "environment";
    if (m === "manual") return { state: "ok", text: "Manual" };
    if (m === "off") return { state: "off", text: "Off" };
    return envProxy(env) ? { state: "ok", text: "From the environment" } : { state: "off", text: "Direct" };
  }
  function caStatus(g) {
    const cas = g.cas || [];
    if (!cas.length) return { state: "off", text: "System roots" };
    if (cas.some((c) => c.expired)) return { state: "error", text: "One expired" };
    if (cas.some((c) => c.expires_soon)) return { state: "warn", text: "Expiring" };
    return { state: "ok", text: plural(cas.length, "added", "added") };
  }
  const failing = (d) => d.last && (d.last.error || d.last.status >= 500);
  function destsStatus(data) {
    if (!data) return { state: "warn", text: "Not loaded" };
    const rows = data.destinations || [];
    if (!rows.length) return { state: "off", text: "None" };
    const bad = rows.filter(failing).length;
    return bad ? { state: "error", text: `${bad} failing` } : { state: "ok", text: plural(rows.length, "destination") };
  }
  function drawCards(v) {
    const g = v.g, env = v.env, res = v.res;
    const m = g.mode || "environment";
    const ep = envProxy(env);
    let proxy;
    if (m === "manual") proxy = K.statusCard({ state: "ok", stateText: "Manual", icon: "server", title: "Proxy", value: mono(proxyHost(g.url || "")),
      detail: `Every call goes through it${(g.no_proxy || []).length ? `, except ${plural(g.no_proxy.length, "no-proxy entry", "no-proxy entries")}` : ""}.${g.username ? ` Signs in as ${g.username}.` : ""}` });
    else if (m === "off") proxy = K.statusCard({ state: "off", stateText: "Off", icon: "server", title: "Proxy", value: "Direct",
      detail: "Every call goes direct, even when the environment names a proxy.", action: { label: "Set a proxy", onClick: () => jump("eg-proxy") } });
    else if (ep) proxy = K.statusCard({ state: "ok", stateText: "Environment", icon: "server", title: "Proxy", value: mono(proxyHost(ep)), detail: "Named by the engine's environment (engine.env)." });
    else proxy = K.statusCard({ state: "off", stateText: "Direct", icon: "server", title: "Proxy", value: "No proxy",
      detail: "The environment names none, so calls go direct.", action: { label: "Set a proxy", onClick: () => jump("eg-proxy") } });

    const cas = g.cas || [];
    const cs = caStatus(g);
    const ca = K.statusCard({ state: cs.state, stateText: cs.text, icon: "seal", title: "Trusted certificates", value: cas.length ? plural(cas.length, "root") : "None added",
      detail: cas.length ? cas.map((c) => c.subject).slice(0, 2).join("; ") + (cas.length > 2 ? "; and more" : "") : "Only the system's roots. Add your proxy's when it inspects TLS.",
      action: cs.state === "error" || cs.state === "warn" ? { label: "Review them", onClick: () => jump("eg-ca") } : null });

    const a = g.allow || { mode: "off", hosts: [] };
    const blocks = res.blocked || [];
    const would = blocks.reduce((n, b) => n + (b.would_block || 0), 0), refused = blocks.reduce((n, b) => n + (b.blocked || 0), 0);
    let allow;
    if (a.mode === "enforce") allow = K.statusCard({ state: refused ? "warn" : "ok", stateText: "Enforced", icon: "shield", title: "Allow-list", value: plural((a.hosts || []).length, "host"),
      detail: refused ? `${plural(refused, "call")} refused in the last day.` : "Nothing refused in the last day.", action: refused ? { label: "See them", onClick: () => jump("eg-allow") } : null });
    else if (a.mode === "monitor") allow = K.statusCard({ state: would ? "warn" : "info", stateText: "Monitor", icon: "shield", title: "Allow-list", value: plural((a.hosts || []).length, "host"),
      detail: would ? `${plural(would, "call")} to hosts not on it in the last day; they went through.` : "Every call in the last day was to a host on it.", action: would ? { label: "Review", onClick: () => jump("eg-allow") } : null });
    else allow = K.statusCard({ state: "off", stateText: "Off", icon: "shield", title: "Allow-list", value: "Any host",
      detail: "The engine may reach any host.", action: { label: "Set one up", onClick: () => jump("eg-allow") } });

    const p = g.policy || { private: "monitor" };
    const pb = res.policy_blocked || [];
    const pRefused = pb.reduce((n, b) => n + (b.blocked || 0) + (b.would_block || 0), 0);
    const ps = { monitor: "info", enforce: "ok", allow: "off" }[p.private || "monitor"] || "info";
    const policy = K.statusCard({ state: pRefused && ps !== "off" ? "warn" : ps, stateText: (PRIVATE_TEXT[p.private || "monitor"] || [p.private])[0], icon: "lock", title: "Address policy",
      value: plural((p.internal || []).length, "internal service"),
      detail: pRefused ? `${plural(pRefused, "call")} to a refused or private address in the last day.` : "No refused or private address in the last day." });

    const data = v.dests;
    let dest;
    if (!data) dest = K.statusCard({ state: "warn", stateText: "Not loaded", icon: "external", title: "Destinations", value: "Unknown", detail: v.destsError || "" });
    else {
      const rows = data.destinations || [];
      const viaProxy = rows.filter((d) => (d.route || {}).via === "proxy").length;
      const bad = rows.filter(failing).length;
      const tried = rows.filter((d) => d.last).length;
      const detail = `${viaProxy} through the proxy, ${rows.length - viaProxy} direct.`;
      const testAll = { label: "Test all", icon: "play", onClick: () => { jump("eg-map"); if (v.testAll) v.testAll(); } };
      dest = bad ? K.statusCard({ state: "error", stateText: `${bad} failing`, icon: "external", title: "Destinations", value: plural(rows.length, "destination"), detail, action: testAll })
        : !rows.length ? K.statusCard({ state: "off", stateText: "None", icon: "external", title: "Destinations", value: "None", detail: "The configuration names no outside destination." })
        : !tried ? K.statusCard({ state: "info", stateText: "Not tried", icon: "external", title: "Destinations", value: plural(rows.length, "destination"), detail, action: testAll })
        : K.statusCard({ state: "ok", stateText: "Reached", icon: "external", title: "Destinations", value: plural(rows.length, "destination"), detail });
    }
    v.statusBox.replaceChildren(K.statusRow([proxy, ca, allow, policy, dest]));
  }

  // ---- what it calls out to ------------------------------------------------------
  // The route as a picture (this engine, the proxy or direct, the
  // destinations), then the destinations grouped by what uses them.
  async function drawDestinations(v, preloaded) {
    let data = preloaded;
    if (!data) {
      const r = await api("/api/egress/destinations");
      if (!r.ok) { v.destBox.replaceChildren(K.callout({ state: "error", text: r.body.error })); return; }
      data = r.body;
      v.dests = data;
    }
    const box = v.destBox;
    const rows = data.destinations || [];
    if (!rows.length) { fill(box, K.emptyState({ art: "target", title: "Nothing goes out", text: "The configuration names no outside destination." })); return; }
    const g = v.g;
    const allowMode = data.allow_mode || "off";
    const viaProxy = rows.filter((d) => (d.route || {}).via === "proxy").length;
    const ep = envProxy(v.env);
    const mode = g.mode || "environment";
    const proxyName = mode === "manual" ? proxyHost(g.url || "") : mode === "environment" && ep ? proxyHost(ep) : "";
    const map = K.flow({ label: `This engine sends ${viaProxy} of ${rows.length} destinations through ${proxyName || "no proxy"}${allowMode !== "off" ? ", checked by the allow-list in " + allowMode : ""}.`,
      nodes: [{ icon: "server", title: "This engine", text: "and its commands" },
        proxyName ? { icon: "route", title: "Proxy", text: proxyName, kind: "accent", mono: true, grow: 1.1 } : { icon: "route", title: "Direct", text: mode === "off" ? "the proxy is off" : "no proxy named", kind: "muted", grow: 1.1 },
        { icon: "globe", title: plural(rows.length, "destination"), text: proxyName ? `${viaProxy} through the proxy, ${rows.length - viaProxy} direct` : "all direct", kind: "ok" }],
      links: [allowMode === "off" ? "" : allowMode === "enforce" ? "allow-list enforced" : "allow-list monitored", ""] });

    const out = el("div", { class: "eg-dest-test", "aria-live": "polite" });
    const all = K.button("Test all", { icon: "play", title: "Test every destination, one at a time" });
    const testers = [];
    const groups = new Map();
    for (const d of rows) {
      if (!groups.has(d.feature)) groups.set(d.feature, []);
      groups.get(d.feature).push(d);
    }
    const allowChip = (d) => {
      if (d.through) return K.chip("off", "Not checked: ClickHouse's own call");
      const counts = [d.blocked ? `${d.blocked} refused` : "", d.would_block ? `${d.would_block} let through` : ""].filter(Boolean).join(", ");
      if (d.allowed) return K.chip(allowMode === "off" ? "off" : "ok", allowMode === "off" ? "Listed (list off)" : "On the list");
      return el("span", { class: "eg-chipline" }, K.chip(allowMode === "enforce" ? "error" : allowMode === "monitor" ? "warn" : "off", allowMode === "enforce" ? "Blocked" : "Not on the list"),
        counts ? el("span", { class: "kit-hint", text: counts + " in a day" }) : null);
    };
    // The address policy's answer (#416): refused, counted as private in
    // monitor, allowed, or judged at the call when the name does not
    // resolve here.
    const policyChip = (d) => {
      const p = d.policy;
      if (d.through || !p) return null;
      const s = p.result === "refused" ? "error" : p.result === "monitor" ? "warn" : p.result === "allowed" ? "ok" : "off";
      const c = K.chip(s, (POLICY_TEXT[p.result] || p.result) + (d.internal || p.internal ? ", internal" : ""));
      c.title = p.reason || (p.addrs || []).join(", ");
      return c;
    };
    const cards = [];
    for (const [feature, list] of groups) {
      const items = list.map((d) => {
        const route = d.route || {};
        let goes = route.via === "proxy" ? "Through the proxy" : route.reason === "not HTTP" ? "Direct, not HTTP" : `Direct${route.reason ? ", " + route.reason : ""}`;
        if (d.through === "clickhouse") goes = "By ClickHouse: " + goes.toLowerCase();
        const last = el("span", { class: "eg-last" });
        const drawLast = (o) => fill(last, !o ? el("span", { class: "kit-hint", text: "Not tried yet" }) : el("span", { class: "eg-chipline", title: o.error || "" },
          K.chip(o.error || o.status >= 500 ? "error" : "ok", o.error ? "Failed" : "HTTP " + o.status), el("span", { class: "kit-hint", text: `${ago(o.at)}${o.via ? ", " + o.via : ""}` })));
        drawLast(d.last);
        const errLine = el("div", { class: "eg-dest-err" });
        const showErr = (o) => fill(errLine, o && o.error ? el("span", { class: "kit-err" }, K.icon("error", "sm"), el("span", { text: o.error })) : null,
          d.policy && (d.policy.result === "refused" || d.policy.result === "monitor") ? el("span", { class: "kit-hint", text: d.policy.reason }) : null);
        showErr(d.last);
        let btn = null;
        if (d.url) {
          btn = K.button("Test", { size: "sm", icon: "play", label: `Test ${d.url}` });
          const run = async () => {
            btn.disabled = true;
            const res = await runTest(d.url);
            btn.disabled = false;
            const o = { at: new Date().toISOString(), via: (res.route || {}).via || "", status: res.status, error: res.ok ? "" : res.error };
            drawLast(o); showErr(o);
            fill(out, testView(res));
            return res;
          };
          btn.addEventListener("click", run);
          testers.push(run);
        }
        return el("li", { class: "eg-dest" },
          el("div", { class: "eg-dest-main" }, el("div", { class: "eg-dest-name", text: d.name || feature }), el("code", { class: "eg-dest-url", text: d.url || d.host })),
          el("div", { class: "eg-dest-facts" },
            K.chip(route.via === "proxy" ? "info" : "off", goes), allowChip(d), policyChip(d), last),
          el("div", { class: "eg-dest-act" }, btn), errLine);
      });
      cards.push(el("div", { class: "eg-group" },
        el("div", { class: "eg-group-head" }, el("span", { class: "eg-group-icon" }, glyph(FEATURE_ICON[feature] || "external")), el("span", { text: feature }), el("span", { class: "kit-hint", text: String(list.length) })),
        el("ul", { class: "eg-dest-list" }, ...items)));
    }
    v.testAll = async () => {
      all.disabled = true;
      for (const run of testers) await run(); // one at a time, each bounded by the server
      all.disabled = false;
    };
    all.addEventListener("click", v.testAll);
    fill(box, map, el("div", { class: "kit-actions eg-dest-bar" }, all, el("span", { class: "kit-hint", text: "A test sends no credentials and only reaches the host." })), el("div", { class: "eg-groups" }, ...cards), out);
  }

  window.LoglineEgress = { settings: (box) => settings(box) };
})();
