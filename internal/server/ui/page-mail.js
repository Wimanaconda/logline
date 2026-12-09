/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings, Email (docs/ALERTS.md, "Email"): the SMTP server alerts send
   mail through. The password is write-only: it is sealed with the master
   key and never shown again; an empty one on a save keeps what is
   stored. A provider's preset only fills the form: nothing is sent or
   saved until the owner tests or saves. Built from the settings kit
   (kit.js). Reads GET /api/mail; PUT /api/mail saves and POST
   /api/mail/test sends the test message with the saved settings. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, ago } = L;
  const K = L;
  const NS = "http://www.w3.org/2000/svg";

  // Two line icons the kit does not have yet (an envelope and a paper
  // plane), drawn like kit.js's.
  const LOCAL_ICONS = { mail: [{ r: [3, 5, 18, 14, 2] }, "M3.8 6.8L12 12.5l8.2-5.7"], send: ["M20.5 3.5L10 14", "M20.5 3.5l-6.5 17-4-6.5-6.5-4z"] };
  function localIcon(name) {
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "sv-ic");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    for (const part of LOCAL_ICONS[name]) {
      let n;
      if (typeof part === "string") { n = document.createElementNS(NS, "path"); n.setAttribute("d", part); }
      else { n = document.createElementNS(NS, "rect"); ["x", "y", "width", "height", "rx"].forEach((k, i) => n.setAttribute(k, part.r[i])); }
      svg.append(n);
    }
    return svg;
  }
  const swapIcon = (node, sel, name) => { const box = node.querySelector(sel); if (box) box.replaceChildren(localIcon(name)); return node; };

  const mono = (t) => el("span", { class: "kit-mono", text: t });
  const SEC = {
    starttls: { label: "STARTTLS", hint: "Port 587. Starts plain, then encrypts. The usual choice.", port: 587 },
    tls: { label: "TLS from the start", hint: "Port 465. Encrypted from the first byte.", port: 465 },
    none: { label: "None", hint: "Port 25. Not encrypted: a relay on this host or its network only.", port: 25 },
  };

  // The providers' documented SMTP settings. Each preset fills the host,
  // the port and the security, and says what the username and password
  // are; SendGrid's username is the literal word apikey, so it fills that
  // too. A region chooser builds the host for SES and Mailgun.
  const SES_REGIONS = [
    ["us-east-1", "US East (N. Virginia)"], ["us-east-2", "US East (Ohio)"], ["us-west-1", "US West (N. California)"], ["us-west-2", "US West (Oregon)"],
    ["ca-central-1", "Canada (Central)"], ["sa-east-1", "South America (Sao Paulo)"],
    ["eu-west-1", "Europe (Ireland)"], ["eu-west-2", "Europe (London)"], ["eu-west-3", "Europe (Paris)"], ["eu-central-1", "Europe (Frankfurt)"], ["eu-north-1", "Europe (Stockholm)"],
    ["ap-south-1", "Asia Pacific (Mumbai)"], ["ap-southeast-1", "Asia Pacific (Singapore)"], ["ap-southeast-2", "Asia Pacific (Sydney)"],
    ["ap-northeast-1", "Asia Pacific (Tokyo)"], ["ap-northeast-2", "Asia Pacific (Seoul)"], ["ap-northeast-3", "Asia Pacific (Osaka)"],
    ["us-gov-west-1", "AWS GovCloud (US-West)"], ["us-gov-east-1", "AWS GovCloud (US-East)"],
  ];
  const MAILGUN_REGIONS = [["us", "US"], ["eu", "EU"]];
  const PRESETS = [
    { id: "google", label: "Google", hint: "Gmail and Google Workspace", host: "smtp.gmail.com", port: 587, security: "starttls",
      user: "Your full Google address", pass: "An app password",
      tip: "Sign in as the full Gmail or Workspace address with an app password, not the account's own password: turn on 2-Step Verification, then make one at myaccount.google.com/apppasswords. Gmail sends as that address unless the From address is set up under Send mail as. A Workspace admin may instead use the SMTP relay service (smtp-relay.gmail.com)." },
    { id: "microsoft", label: "Microsoft 365", hint: "Exchange Online mailboxes", host: "smtp.office365.com", port: 587, security: "starttls",
      user: "The mailbox's full address", pass: "The mailbox's password",
      tip: "Sign in as a licensed mailbox with its password (or an app password when the account uses per-user MFA). SMTP AUTH must be turned on for that mailbox in the Microsoft 365 admin center. Microsoft turns password sign-in for SMTP off by default for existing tenants at the end of December 2026 (an admin can turn it back on) and will remove it later; Logline signs in with a password only." },
    { id: "ses", label: "Amazon SES", hint: "Pick the region below", region: "ses", security: "starttls", port: 587,
      user: "The SMTP user name", pass: "The SMTP password",
      tip: "Use SES SMTP credentials made in the SES console under SMTP settings, for the region picked here (they differ by region). They are not your AWS access keys. The From address must be a verified identity, and a new account sends only to verified addresses until it leaves the sandbox." },
    { id: "sendgrid", label: "SendGrid", hint: "Twilio SendGrid", host: "smtp.sendgrid.net", port: 587, security: "starttls", username: "apikey",
      user: "The word apikey, exactly", pass: "An API key",
      tip: "The username is the literal word apikey. The password is an API key with the Mail Send permission, made under Settings, API Keys. The From address must be a verified sender or on an authenticated domain." },
    { id: "mailgun", label: "Mailgun", hint: "Pick US or EU below", region: "mailgun", security: "starttls", port: 587,
      user: "The SMTP login, such as postmaster@mg.example.com", pass: "That login's SMTP password",
      tip: "Use the domain's SMTP credentials, under Sending, Domain settings, SMTP credentials. Pick the region your domain is in: EU domains use smtp.eu.mailgun.org." },
    { id: "postmark", label: "Postmark", hint: "Transactional stream", host: "smtp.postmarkapp.com", port: 587, security: "starttls",
      user: "The Server API token", pass: "The same Server API token",
      tip: "Use the server's Server API token (under the server's API Tokens) as both the username and the password. Postmark takes ports 25, 2525 and 587 with STARTTLS; it does not offer 465. The From address must be a confirmed sender signature or domain." },
    { id: "other", label: "Other", hint: "Any SMTP server", user: "", pass: "",
      tip: "Fill in the server your mail provider or your own relay gives. Most use port 587 with STARTTLS; some use 465 with TLS from the start." },
  ];
  const regionHost = (p, r) => p.region === "ses" ? `email-smtp.${r}.amazonaws.com` : p.region === "mailgun" ? (r === "eu" ? "smtp.eu.mailgun.org" : "smtp.mailgun.org") : p.host;
  // presetOf names the preset a saved host is, with its region.
  function presetOf(host) {
    const h = String(host || "").toLowerCase();
    if (!h) return { id: "" };
    const ses = /^email-smtp\.([a-z0-9-]+)\.amazonaws\.com$/.exec(h);
    if (ses) return { id: "ses", region: ses[1] };
    if (h === "smtp.mailgun.org") return { id: "mailgun", region: "us" };
    if (h === "smtp.eu.mailgun.org") return { id: "mailgun", region: "eu" };
    const p = PRESETS.find((x) => x.host === h);
    return { id: p ? p.id : "other" };
  }

  async function page(box, note) {
    const res = await api("/api/mail");
    if (!res.ok) return L.failed(box, res.body.error);
    const m = res.body.mail || {}, secs = res.body.securities || ["starttls", "tls", "none"];
    const v = { box, m, secs, reload: (n) => page(box, n) };
    box.replaceChildren(el("div", { class: "kit-page ml-page" },
      swapIcon(K.pageHeader({
        title: "Email", icon: "info", docs: "ALERTS.md",
        lead: "The mail server alerts send email through. Pick your mail service to fill in its settings, add the sign-in, save, then send yourself a test.",
        actions: [K.button("Refresh", { icon: "refresh", kind: "ghost", onClick: () => v.reload() })],
      }), ".kit-head-icon", "mail"),
      typeof note === "string" && note ? el("div", { class: "kit-callouts" }, K.callout({ state: "ok", title: note })) : null,
      cards(v),
      formSection(v),
      testSection(v)));
  }

  const jump = (id) => {
    const n = document.getElementById(id);
    if (!n) return;
    n.scrollIntoView({ behavior: "smooth", block: "start" });
    const f = n.querySelector("input:not([type=radio]), button.primary");
    if (f) setTimeout(() => f.focus({ preventScroll: true }), 350);
  };

  // ---- the status row ------------------------------------------------------------------
  function cards(v) {
    const m = v.m;
    const pr = PRESETS.find((p) => p.id === presetOf(m.host).id);
    const server = m.configured
      ? K.statusCard({ state: "ok", stateText: "Set", icon: "server", title: "Mail server", value: mono(`${m.host}:${m.port}`),
        detail: `${(SEC[m.security] || { label: m.security }).label}${pr && pr.id !== "other" ? `, ${pr.label}` : ""}.` })
      : K.statusCard({ state: "off", stateText: "Off", icon: "server", title: "Mail server", value: "Not set",
        detail: "Alerts with an email action record a failure until a server is set.", action: { label: "Set it up", onClick: () => jump("ml-provider") } });
    const sender = m.from
      ? K.statusCard({ state: "ok", stateText: "Set", icon: "upload", title: "Sent from", value: mono(m.from), detail: "The From line of every alert email." })
      : K.statusCard({ state: "off", stateText: "Not set", icon: "upload", title: "Sent from", value: "Not set", detail: "Set with the server." });
    const signin = !m.configured ? K.statusCard({ state: "off", stateText: "Not set", icon: "key", title: "Sign-in", value: "Not set", detail: "Most services need a username and a password." })
      : !m.username ? K.statusCard({ state: "info", stateText: "None", icon: "key", title: "Sign-in", value: "No sign-in", detail: "Sends without a username: fine for a relay that trusts this host." })
      : m.password_set ? K.statusCard({ state: "ok", stateText: "Stored", icon: "key", title: "Sign-in", value: mono(m.username), detail: "The password is sealed with the master key and never shown." })
      : K.statusCard({ state: "warn", stateText: "No password", icon: "key", title: "Sign-in", value: mono(m.username), detail: "A username without a password: most servers refuse that.", action: { label: "Add the password", onClick: () => jump("ml-server") } });
    const changed = m.updated_at && !String(m.updated_at).startsWith("0001-")
      ? K.statusCard({ state: "info", stateText: "Changed", icon: "history", title: "Last change", value: cap(ago(m.updated_at)), detail: m.updated_by ? `By ${m.updated_by}.` : "" })
      : K.statusCard({ state: "off", stateText: "Never", icon: "history", title: "Last change", value: "Never", detail: "Not saved from this page yet." });
    return K.statusRow([server, sender, signin, changed]);
  }
  const cap = (t) => String(t).replace(/^./, (c) => c.toUpperCase());

  // ---- provider and server ----------------------------------------------------------------
  function formSection(v) {
    const m = v.m;
    const f = {
      host: K.input({ value: m.host || "", placeholder: "smtp.example.com", name: "host" }),
      port: K.input({ type: "number", min: "1", max: "65535", inputmode: "numeric", value: m.port ? String(m.port) : "", placeholder: "default", name: "port" }),
      username: K.input({ value: m.username || "", placeholder: "empty: no sign-in", name: "username" }),
      password: K.input({ type: "password", autocomplete: "new-password", placeholder: m.password_set ? "Stored; leave empty to keep it" : "", name: "password" }),
      from: K.input({ value: m.from || "", placeholder: "Logline <logline@example.com>", name: "from" }),
    };
    const portWrap = el("span", { class: "kit-num ml-port" }, f.port, el("span", { class: "kit-num-unit", text: "port" }));
    portWrap.control = f.port;
    let security = m.security || "starttls";
    const seg = K.segmented({ name: "ml-security", label: "Security", value: security,
      options: v.secs.map((s) => ({ value: s, label: (SEC[s] || { label: s }).label, hint: (SEC[s] || {}).hint, icon: s === "none" ? "off" : "lock" })),
      onChange: (s) => {
        // A port that is one of the defaults follows the security.
        const p = Number(f.port.value);
        if (!f.port.value || [25, 465, 587].includes(p)) f.port.value = String((SEC[s] || {}).port || "");
        security = s;
      } });

    // The provider tiles, and the region for the two that have one.
    const was = presetOf(m.host);
    let chosen = was.id;
    const regionSel = K.select({ options: [], name: "region" });
    const regionField = K.field({ label: "Region", control: regionSel, tip: "The region your account or domain sends from. The host follows it." });
    const tipBox = el("div");
    const userField = K.field({ label: "Username", control: f.username, tip: "Empty sends without signing in: only for a relay that trusts this host." });
    const passField = K.field({ label: "Password", control: f.password, tip: "Sealed with this host's master key and never shown again. Leave it empty to keep the stored one." });
    const describe = (p) => {
      tipBox.replaceChildren(p ? K.callout({ state: "info", title: `${p.label}:`, text: p.tip }) : "");
      setHint(userField, p && p.user ? `${p.user}.` : "");
      setHint(passField, p && p.pass ? `${p.pass}.` : m.password_set ? "A password is stored." : "");
    };
    const fillRegion = (p, region) => {
      regionField.hidden = !p || !p.region;
      if (!p || !p.region) return;
      const opts = p.region === "ses" ? SES_REGIONS : MAILGUN_REGIONS;
      regionSel.replaceChildren(...opts.map(([val, label]) => el("option", { value: val, text: p.region === "ses" ? `${label} (${val})` : label })));
      regionSel.value = region || opts[0][0];
    };
    const apply = (id) => {
      const p = PRESETS.find((x) => x.id === id);
      chosen = id;
      fillRegion(p, null);
      describe(p);
      if (!p) return;
      if (p.id === "other") {
        if (presetOf(f.host.value).id !== "other") { f.host.value = ""; f.port.value = ""; }
        f.host.focus();
        return;
      }
      f.host.value = regionHost(p, regionSel.value);
      f.port.value = String(p.port);
      seg.value = p.security;
      security = p.security;
      if (p.username) f.username.value = p.username;
      filled.replaceChildren(K.callout({ state: "info", title: "Filled in, not saved.", text: `The server, port and security are ${p.label}'s. Add the sign-in, then Save; nothing is sent until you test.` }));
    };
    regionSel.addEventListener("change", () => {
      const p = PRESETS.find((x) => x.id === chosen);
      if (p && p.region) f.host.value = regionHost(p, regionSel.value);
    });
    const tiles = K.segmented({ name: "ml-provider", label: "Mail service", value: was.id,
      options: PRESETS.map((p) => ({ value: p.id, label: p.label, hint: p.hint, icon: p.id === "other" ? "server" : "cloud" })), onChange: apply });
    const filled = el("div");
    fillRegion(PRESETS.find((x) => x.id === was.id), was.region);
    describe(PRESETS.find((x) => x.id === was.id));

    const msg = el("div");
    const save = K.button("Save", { kind: "primary", type: "submit", icon: "check" });
    const off = m.configured ? K.button("Turn email off", { kind: "ghost danger", icon: "off", onClick: async () => {
      if (!confirm("Turn email off? The server, the sign-in and the From address are cleared, and alerts' email actions fail until a server is set again.")) return;
      const put = await api("/api/mail", { method: "PUT", body: { host: "", port: 0, security: "", username: "", password: "", from: "" } });
      if (!put.ok) { msg.replaceChildren(K.callout({ state: "error", title: "Not changed.", text: put.body.error })); return; }
      v.reload("Email is off.");
    } }) : null;
    const form = el("form", { class: "kit-form", autocomplete: "off" },
      el("div", { class: "kit-grid ml-grid" },
        K.field({ label: "SMTP host", control: f.host, tip: "The server's name, without a port or https://. Empty turns email off.", hint: "Filled by the service above, or type your own." }),
        K.field({ label: "Port", control: portWrap, tip: "Empty uses the security's own: 587 for STARTTLS, 465 for TLS, 25 for none." })),
      K.field({ label: "Security", control: seg }),
      el("div", { class: "kit-grid ml-grid" }, userField, passField,
        K.field({ label: "From", control: f.from, tip: "The sender alerts show. Many services accept only an address they have verified.", hint: "A name and an address, or an address alone." })),
      el("div", { class: "kit-actions" }, save, el("span", { class: "kit-spacer" }), off), msg);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      save.disabled = true;
      const body = { host: f.host.value.trim(), port: Number(f.port.value) || 0, security, username: f.username.value.trim(), password: f.password.value, from: f.from.value.trim() };
      const put = await api("/api/mail", { method: "PUT", body });
      save.disabled = false;
      if (!put.ok) { msg.replaceChildren(K.callout({ state: "error", title: "Not saved.", text: put.body.error })); return; }
      v.reload(body.host ? "Saved. Send a test to check it." : "Saved: email is off.");
    });

    return el("div", null,
      K.section({ id: "ml-provider", title: "Mail service", icon: "cloud",
        status: was.id ? { state: "ok", text: `Saved: ${(PRESETS.find((x) => x.id === was.id) || {}).label}` } : { state: "off", text: "Not chosen" },
        intro: "Pick the service you send through: its server, port and security are filled in below. Nothing is sent or saved until you test or save.",
        children: [tiles, el("div", { class: "ml-region" }, regionField), tipBox, filled] }),
      K.section({ id: "ml-server", title: "Server and sign-in", icon: "server",
        status: m.configured ? { state: "ok", text: "Set" } : { state: "off", text: "Off" },
        intro: el("span", null, "Where the mail goes and how this host signs in. Messages are plain text. ", K.tip("The password is sealed with the master key and never shown again. A save with an empty password keeps the stored one.", "About the password")),
        children: [form] }));
  }
  function setHint(field, text) {
    let h = field.querySelector(".kit-hint");
    if (!h) {
      h = el("p", { class: "kit-hint" });
      field.insertBefore(h, field.querySelector(".kit-err"));
      const c = field.control;
      if (c) { h.id = c.id + "-hint"; c.setAttribute("aria-describedby", [c.getAttribute("aria-describedby"), h.id].filter(Boolean).join(" ")); }
    }
    h.textContent = text;
    h.hidden = !text;
  }

  // ---- test -------------------------------------------------------------------------------
  function testSection(v) {
    const m = v.m;
    if (!m.configured) return swapIcon(K.section({ id: "ml-test", title: "Send a test", icon: "play", status: { state: "off", text: "Save first" },
      children: [K.emptyState({ art: "target", title: "Nothing to test yet", text: "Save a mail server above, then send yourself a message from here." })] }), ".kit-sec-icon", "send");
    const to = K.input({ type: "email", placeholder: "you@example.com", required: "required", name: "to" });
    const out = el("div");
    const send = K.button("Send a test", { kind: "primary", type: "submit" });
    send.prepend(localIcon("send"));
    const form = el("form", { class: "ml-test", autocomplete: "off" },
      K.field({ label: "Send a test message to", control: to, hint: "Sent with the saved settings: save any change first." }),
      el("div", { class: "kit-actions" }, send), out);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      send.disabled = true;
      out.replaceChildren(K.callout({ state: "run", title: "Sending..." }));
      const r = await api("/api/mail/test", { method: "POST", body: { to: to.value.trim() } });
      send.disabled = false;
      out.replaceChildren(r.ok ? K.callout({ state: "ok", title: `Sent to ${r.body.to}.`, text: "Check the inbox, and the spam folder." })
        : K.callout({ state: "error", title: "Not sent.", text: r.body.error }));
    });
    return swapIcon(K.section({ id: "ml-test", title: "Send a test", icon: "play", status: { state: "info", text: `Via ${m.host}` },
      intro: "A short plain-text message through the saved server, so you know alerts will arrive.", children: [form] }), ".kit-sec-icon", "send");
  }

  window.LoglineMail = { page };
})();
