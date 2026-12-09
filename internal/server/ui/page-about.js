/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Settings, About: the versions, who is signed in with which
   capabilities, the guides and the vendored libraries; for
   services.control, the support cases (docs/SELF-LOGGING.md, "Sending a
   bundle"). Three ways to reach the maintainers, each a case on
   logline.cloud that this host follows by its claim code: a diagnostic
   bundle with a description, a message, and the cases this host sent, each
   with its conversation (#settings/about/case/<id>: the replies, a reply
   box, Check for replies; docs/SELF-LOGGING.md, "The conversation"). Nothing
   leaves the host until Send is clicked: Prepare builds the bundle and
   lists every file in it, readable here, and Send tells the engine to
   upload it from its own disk; the browser never holds the archive.
   The send itself is app.js's postCase (the panic banner and the Health
   page's bug reports use it too). Built from the settings kit (kit.js).
   Loaded after app.js and kit.js. */
(function () {
  "use strict";
  const L = window.Logline, A = window.LoglineApp;
  const { el, fmtBytes, fmtDate, docLink } = L;
  const K = L;
  // Called through window.Logline and LoglineApp each time, so a test can stand in for them.
  const api = (...a) => L.api(...a);
  const postCase = (...a) => A.postCase(...a);
  const SUPPORT_URL = "https://logline.cloud/account/support";
  const CLAIM_URL = "https://logline.cloud/account/support/claim";
  const LICENSE_URL = "https://logline.cloud/license";
  const ext = (href, text) => el("a", { href, target: "_blank", rel: "noopener noreferrer", text });

  const PARTS = [
    ["config", "Configuration", "engine.env, install.json, ClickHouse's files, the units and the generated Vector configuration, every secret redacted"],
    ["stores", "The engine's stores", "inputs, sourcetypes, roles, users, SSO, dashboards, retention, searches, mail, lookups and collectors, every secret redacted"],
    ["logs", "Logs", "the services' journals and index=_internal for the window"],
    ["doctor", "Doctor and the host", "doctor's report, the host facts, the versions, the backup status and ClickHouse's parts, errors and merges"],
  ];
  const SINCE = [["1h", "The last hour"], ["6h", "The last 6 hours"], ["24h", "The last 24 hours"], ["168h", "The last 7 days"]];
  const GUIDES = [
    ["SEARCH.md", "Searching", "The search language, time ranges, fields and jobs.", "terminal"],
    ["DASHBOARDS.md", "Dashboards", "Panels, inputs, sharing and scheduled reports.", "gauge"],
    ["INGESTION.md", "Inputs and sourcetypes", "Getting events in, and the sourcetype library.", "upload"],
    ["AUTH.md", "Accounts and roles", "Users, roles, SSO and API tokens.", "lock"],
    ["HEALTH.md", "Health", "The checks, and what to do when one fails.", "shield"],
    ["INSTALL.md", "Installation", "Installing, upgrading and the host's layout.", "server"],
    ["LICENSING.md", "Licensing", "Open source under the Apache License 2.0, and what that means for you.", "seal"],
    ["COMPATIBILITY.md", "SPL compatibility", "Which commands and functions work as you know them.", "check-circle"],
  ];
  const CASE_STATE = {
    open: ["info", "Open", "Sent; the Logline team has not answered yet."],
    answered: ["ok", "Answered", "The Logline team replied: open the case to read it and answer."],
    waiting: ["info", "Waiting on them", "You replied; the next word is the Logline team's."],
    closed: ["off", "Closed", "Settled. A reply opens it again."],
  };
  const TIP = {
    caps: "What your role lets you do. An administrator changes roles under Settings, Roles and SSO.",
    window: "How far back the logs and the engine's own log (index=_internal) in the bundle go.",
    reply: "This host follows each case it sent by the case's claim code. While a case is open the engine checks for replies every few minutes; each reply lands in the inbox, and you answer from the case here. Claim the case on logline.cloud with its code to see it on your account's support page too.",
  };

  async function page(box) {
    // #settings/about/case/<id> is a case's conversation.
    const m = /^#settings\/about\/case\/([^/?#]+)/.exec(location.hash);
    if (m && L.can("services.control")) return conversation(box, decodeURIComponent(m[1]));
    const h = await api("/api/health", { noAuthRedirect: true });
    const b = h.body || {}; // degraded still carries the version
    const me = L.me() || {};
    const admin = L.can("services.control");
    const ch = b.clickhouse || {};
    box.replaceChildren(el("div", { class: "kit-page ab-page" },
      K.pageHeader({
        title: "About Logline", icon: "info", docs: admin ? "SELF-LOGGING.md" : null,
        lead: admin
          ? "Logline is a single-host logging platform: Vector takes the events in, ClickHouse stores them, and the engine searches them and serves this page. Here are the versions, your access and the guides, and a way to reach the maintainers when something is wrong."
          : "Logline is a single-host logging platform: Vector takes the events in, ClickHouse stores them, and the engine searches them and serves this page. Here are the versions, your access and the guides.",
      }),
      K.statusRow([
        K.statusCard({ state: "ok", stateText: "Running", icon: "server", title: "Engine", value: el("span", { class: "kit-mono", text: b.version || "unknown" }), detail: "Serves this page, the API and the searches." }),
        K.statusCard({ state: ch.version ? "ok" : "error", stateText: ch.version ? "Reachable" : "Unreachable", icon: "database", title: "ClickHouse",
          value: el("span", { class: "kit-mono", text: ch.version || "No answer" }), detail: ch.version ? "Stores the events." : (ch.error || "The engine cannot reach it."),
          action: ch.version ? null : { label: "Open Health", href: "#health" } }),
        K.statusCard({ state: "ok", stateText: "Open source", icon: "seal", title: "License", value: "Apache 2.0 (open source)",
          detail: "Logline needs no license file, key or check-in.", action: { label: "Read the license", href: LICENSE_URL, external: true } }),
        K.statusCard({ state: "info", stateText: cap(me.role || "signed in"), icon: "lock", title: "You", value: me.display_name || me.name || "", detail: `Signed in as ${me.name || "?"}, role ${me.role || "?"}.` }),
      ]),
      admin ? helpSection() : null,
      admin ? casesSection() : null,
      accessSection(me),
      guidesSection(),
      K.section({ id: "ab-third", title: "Third-party code in the UI", icon: "file",
        children: el("p", { class: "kit-hint ab-para" }, "ECharts and GridStack, vendored with their licenses and checksums: ",
          el("a", { href: "/static/vendor/README.md", target: "_blank", rel: "noopener noreferrer", text: "vendor/README.md" }), ". Everything else is plain HTML, CSS and JavaScript.") })));
    if (admin) renderCases(box.querySelector(".ab-cases"));
  }
  const cap = (t) => String(t || "").replace(/^./, (x) => x.toUpperCase());

  function accessSection(me) {
    const caps = (me.access && me.access.capabilities) || [];
    return K.section({ id: "ab-access", title: "Your access", icon: "lock",
      intro: el("span", null, `What the role ${me.role || ""} lets you do on this host. `, K.tip(TIP.caps, "About capabilities")),
      children: caps.length ? el("ul", { class: "ab-caps" }, ...caps.map((c) => el("li", null, el("code", { text: c })))) : el("p", { class: "kit-muted", text: "None." }) });
  }

  function guidesSection() {
    return K.section({ id: "ab-guides", title: "Guides", icon: "book", intro: "The documentation on logline.cloud; each opens in a new tab.",
      children: el("ul", { class: "ab-guides" }, ...GUIDES.map(([p, t, d, ic]) => {
        const a = docLink(p, t);
        a.classList.add("ab-guide");
        a.replaceChildren(el("span", { class: "ab-guide-icon" }, K.icon(ic)), el("span", { class: "ab-guide-text" }, el("strong", { text: t }), el("span", { text: d })), K.icon("external", "ab-guide-ext"));
        return el("li", null, a);
      })) });
  }

  // ---- reaching the maintainers ---------------------------------------------------------------
  function helpSection() {
    const out = el("div", { class: "ab-outcome" });
    const forms = { bundle: diagnosticsForm(out), message: messageForm(out) };
    const holder = el("div");
    const show = (k) => { holder.replaceChildren(forms[k]); out.replaceChildren(); };
    const choose = K.segmented({ name: "ab-kind", label: "What to send", value: "bundle", onChange: show, options: [
      { value: "bundle", label: "Diagnostics and a description", icon: "archive", hint: "For a problem: you see every file before it goes." },
      { value: "message", label: "A message", icon: "file", hint: "A question, a request, a note. Nothing else is sent." }] });
    show("bundle");
    const steps = el("ol", { class: "ab-steps" },
      el("li", null, el("strong", { text: "Write it here. " }), "Say what happened; for a problem, prepare a bundle and look through it."),
      el("li", null, el("strong", { text: "Send. " }), "It opens a case on logline.cloud with a claim code, which this host keeps to follow it. Nothing leaves the host before you click Send."),
      el("li", null, el("strong", { text: "Read the reply here. " }), "Replies land in your inbox and under Cases this host sent, below; answer from the case. Claim the case on logline.cloud with its code to see it at ", ext(SUPPORT_URL, "logline.cloud/account/support"), " too."));
    return K.section({ id: "ab-help", title: "Get help from the maintainers", icon: "external",
      intro: el("span", null, "Each message becomes a support case with its own id; the replies come back here. ", K.tip(TIP.reply, "About where replies arrive")),
      children: [steps, K.field({ label: "What to send", control: choose }), holder, out] });
  }

  function casesSection() {
    return K.section({ id: "ab-cases", title: "Cases this host sent", icon: "history",
      intro: "Open a case to read the conversation and answer it. While a case is open the engine checks for replies every few minutes.",
      actions: [K.button("Check for replies", { size: "sm", icon: "refresh", onClick: (e) => checkReplies(e.currentTarget, () => refreshCases()) })],
      children: el("div", { class: "ab-cases" }, el("p", { class: "kit-muted", text: "Loading..." })) });
  }

  // checkReplies asks the engine to check now (at most once a minute)
  // and says what came of it next to the button.
  async function checkReplies(button, then) {
    button.disabled = true;
    const r = await api("/api/support/sync", { body: {} });
    button.disabled = false;
    const note = button.parentElement && button.parentElement.querySelector(".ab-sync-note") || el("span", { class: "kit-hint ab-sync-note", role: "status" });
    if (!note.parentElement) button.after(note);
    note.textContent = r.ok ? "Checked just now." : cap(r.body.error || "the check failed").replace(/\.?$/, ".");
    if (r.ok && then) then(r.body);
  }

  // outcome says what a send did: the case id with a link, where the
  // replies arrive, and its claim code.
  function outcome(r) {
    const b = r.body || {};
    if (!r.ok && !(r.status === 409 && b.id)) return K.callout({ state: "error", title: "Not sent.", text: b.error || "failed" });
    const caseURL = b.url || SUPPORT_URL;
    const idLink = el("a", { class: "ab-case-id", href: caseURL, target: "_blank", rel: "noopener noreferrer", text: b.id });
    const lines = [];
    if (!r.ok) lines.push(K.callout({ state: "warn", title: "The bundle did not reach it.", text: `The case is open without one: ${b.error || "the upload failed"}. Prepare and send again to attach it, or answer on the case's page.` }));
    lines.push(el("p", { class: "ab-para" }, "We'll answer here: you'll see replies in your inbox, and in ", el("a", { href: caseHref(b.id), text: "the case's conversation" }), ", where you can answer."));
    if (b.claim) lines.push(el("p", { class: "ab-para" }, "This host follows the case by its claim code, ", el("code", { class: "ab-claim", text: b.claim }),
      ". To see it on your account's support page too, sign in at ", ext(CLAIM_URL, "logline.cloud/account/support/claim"), " and enter the code; the case then shows at ", ext(SUPPORT_URL, "logline.cloud/account/support"), "."));
    return el("div", { class: "ab-sent kit-rise " + (r.ok ? "is-ok" : "is-warn"), role: "status" },
      el("div", { class: "ab-sent-head" }, el("span", { class: "ab-sent-icon" }, K.icon(r.ok ? "check-circle" : "alert")),
        el("div", null, el("div", { class: "ab-sent-title" }, "Case ", idLink, " opened."), el("div", { class: "kit-hint", text: "Keep the case id: the maintainers use it to find your case." }))),
      ...lines,
      el("div", { class: "kit-actions" },
        K.button("Open the conversation", { kind: "primary", size: "sm", icon: "chat", href: caseHref(b.id) }),
        K.button("The case at logline.cloud", { size: "sm", icon: "external", href: caseURL, external: true })));
  }
  const caseHref = (id) => "#settings/about/case/" + encodeURIComponent(id);

  // progressBar is the upload's bar: a value while the request goes out,
  // moving without one while the engine uploads the bundle.
  function progressBar() {
    const fill = el("span", { class: "ab-bar-fill" });
    const bar = el("span", { class: "ab-bar", role: "progressbar", "aria-valuemin": "0", "aria-valuemax": "100", "aria-label": "Sending" }, fill);
    const label = el("span", { class: "kit-hint" });
    const wrap = el("div", { class: "ab-upload", hidden: "" }, bar, label);
    return {
      wrap,
      start(bytes) { wrap.hidden = false; bar.classList.remove("is-busy"); fill.style.setProperty("width", "0%"); label.textContent = bytes ? `Sending ${fmtBytes(bytes)} to logline.cloud` : "Sending to logline.cloud"; },
      update(frac, done) {
        if (done) { bar.classList.add("is-busy"); bar.removeAttribute("aria-valuenow"); label.textContent = "logline.cloud is taking it in..."; return; }
        fill.style.setProperty("width", Math.round(frac * 100) + "%"); bar.setAttribute("aria-valuenow", String(Math.round(frac * 100)));
      },
      stop() { wrap.hidden = true; },
    };
  }

  function diagnosticsForm(result) {
    const since = K.select({ options: SINCE, value: "24h" });
    const parts = PARTS.map(([id, label, hint]) => ({ id, row: K.checkRow({ label, desc: hint + ".", checked: true }) }));
    const subject = K.input({ maxlength: "200", value: `Diagnostics ${new Date().toISOString().slice(0, 10)}` });
    const desc = el("textarea", { rows: "4", maxlength: "20000", placeholder: "What happened, what you expected, since when. The maintainers read this first." });
    const prepare = K.button("Prepare", { icon: "archive" });
    const send = K.button("Send", { kind: "primary", type: "submit", icon: "upload", disabled: true });
    const manifest = el("div", { class: "ab-manifest" }), drawer = el("div", { class: "ab-drawer", hidden: "" });
    const bar = progressBar(), msg = el("div");
    let token = null, bytes = 0;
    const say = (text) => msg.replaceChildren(K.callout({ state: "error", text }));
    const invalidate = () => { if (token) { token = null; send.disabled = true; manifest.replaceChildren(K.callout({ state: "info", text: "The window or the parts changed: prepare the bundle again." })); drawer.hidden = true; } };
    since.addEventListener("change", invalidate);
    parts.forEach((p) => p.row.control.addEventListener("change", invalidate));
    const chosen = () => parts.filter((p) => p.row.control.checked).map((p) => p.id);
    const showFile = async (name) => {
      drawer.hidden = false;
      drawer.replaceChildren(el("div", { class: "ab-drawer-bar" }, el("strong", { text: name }), el("span", { class: "kit-muted", text: "loading" })));
      const res = await fetch(`/api/support/bundle/${token}/file?name=${encodeURIComponent(name)}`, { headers: { "X-Logline-Client": "web" } });
      const text = await res.text();
      let shown = text;
      if (!res.ok) { try { shown = JSON.parse(text).error || text; } catch (e) { /* not JSON: show as is */ } }
      drawer.replaceChildren(el("div", { class: "ab-drawer-bar" }, el("strong", { text: name + (res.ok ? ", as it goes out" : "") }), el("span", { class: "kit-spacer" }),
        K.button("Close", { size: "sm", kind: "ghost", icon: "x", onClick: () => { drawer.hidden = true; } })), el("pre", { text: shown }));
      drawer.scrollIntoView({ behavior: "smooth", block: "nearest" });
    };
    prepare.addEventListener("click", async () => {
      msg.replaceChildren(); result.replaceChildren();
      if (!chosen().length) { say("Choose at least one part."); return; }
      prepare.disabled = true; prepare.querySelector("span").textContent = "Preparing";
      manifest.replaceChildren(el("p", { class: "kit-muted", text: "Building the bundle: doctor's checks, the journals and the ClickHouse queries take a few seconds." }));
      const r = await api("/api/support/prepare", { body: { since: since.value, parts: chosen() } });
      prepare.disabled = false; prepare.querySelector("span").textContent = "Prepare again";
      if (!r.ok) { token = null; send.disabled = true; manifest.replaceChildren(); say(r.body.error || "failed"); return; }
      token = r.body.token; bytes = r.body.manifest.bytes;
      send.disabled = false;
      const m = r.body.manifest;
      manifest.replaceChildren(el("div", { class: "ab-manifest-panel kit-rise" },
        K.callout({ state: "ok", title: "Ready to send:", text: `${m.files.length} files, ${fmtBytes(m.bytes)} compressed, ${SINCE.find((c) => c[0] === since.value)[1].toLowerCase()}. Kept here for an hour, then removed unless sent. Open any file to read it as it goes out.` }),
        el("div", { class: "sv-tablewrap ab-tablewrap" }, el("table", { class: "sv-table ab-table" },
          el("thead", null, el("tr", null, el("th", { text: "File" }), el("th", { class: "num", text: "Size" }))),
          el("tbody", null, ...m.files.map((f) => el("tr", null,
            el("td", null, el("button", { class: "ab-file", type: "button", text: f.name, onclick: () => showFile(f.name) })),
            el("td", { class: "num", text: fmtBytes(f.size) })))))),
        m.missing && m.missing.length ? el("details", { class: "ab-missing" }, el("summary", { text: `Not included (${m.missing.length})` }), el("ul", null, ...m.missing.map((x) => el("li", { class: "kit-muted", text: x })))) : "",
        el("p", { class: "kit-hint ab-para", text: `Redacted: ${m.redaction}. Never in a bundle: ${(m.excluded || []).join(", ")}.` })));
    });
    const form = el("form", { class: "kit-form ab-form" },
      el("div", { class: "kit-grid two" },
        K.field({ label: "Subject", control: subject }),
        K.field({ label: "Logs from", tip: TIP.window, control: since })),
      el("div", null, el("div", { class: "kit-label ab-label", text: "What goes in the bundle" }), el("div", { class: "kit-checks ab-parts" }, ...parts.map((p) => p.row))),
      K.field({ label: "Description", hint: "Required. The maintainers read this first.", control: desc, wide: true }),
      el("div", { class: "kit-actions" }, prepare, send, el("span", { class: "kit-hint", text: "Prepare first: you see every file before anything is sent." })),
      msg, manifest, drawer, bar.wrap);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      msg.replaceChildren();
      if (!token) { say("Prepare the bundle first, so you can see what goes out."); return; }
      if (!subject.value.trim()) { say("A subject is needed."); return; }
      if (!desc.value.trim()) { say("Say what the maintainers should look at."); return; }
      send.disabled = true; prepare.disabled = true;
      bar.start(bytes);
      const r = await postCase({ token, kind: "bundle", subject: subject.value.trim(), text: desc.value }, bar.update.bind(bar));
      bar.stop(); prepare.disabled = false;
      result.replaceChildren(outcome(r));
      result.scrollIntoView({ behavior: "smooth", block: "nearest" });
      if (r.ok) { token = null; manifest.replaceChildren(); drawer.hidden = true; desc.value = ""; prepare.querySelector("span").textContent = "Prepare"; refreshCases(); }
      else if (r.status === 404) { token = null; manifest.replaceChildren(K.callout({ state: "info", text: "The bundle expired; prepare it again." })); }
      else send.disabled = false;
    });
    return form;
  }

  function messageForm(result) {
    const subject = K.input({ maxlength: "200", placeholder: "What it is about" });
    const text = el("textarea", { rows: "6", maxlength: "20000", placeholder: "Your message" });
    const go = K.button("Send", { kind: "primary", type: "submit", icon: "upload" });
    const msg = el("div");
    const form = el("form", { class: "kit-form ab-form" },
      K.field({ label: "Subject", control: subject }),
      K.field({ label: "Message", control: text, wide: true, hint: "Arrives as a case on logline.cloud, which this host follows by its claim code." }),
      el("div", { class: "kit-actions" }, go), msg);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      msg.replaceChildren();
      if (!subject.value.trim() || !text.value.trim()) { msg.replaceChildren(K.callout({ state: "error", text: "A subject and a message are needed." })); return; }
      go.disabled = true;
      const r = await postCase({ kind: "message", subject: subject.value.trim(), text: text.value });
      go.disabled = false;
      result.replaceChildren(outcome(r));
      result.scrollIntoView({ behavior: "smooth", block: "nearest" });
      if (r.ok) { subject.value = ""; text.value = ""; refreshCases(); }
    });
    return form;
  }

  const refreshCases = () => { const b = document.querySelector(".ab-cases"); if (b) renderCases(b); };

  // renderCases lists what this host sent, with its state, the replies
  // and its claim code. A case opens its conversation.
  async function renderCases(box) {
    if (!box) return;
    const r = await api("/api/support/cases");
    if (!r.ok) return L.failed(box, r.body.error);
    drawCases(box, r.body);
  }
  function drawCases(box, b) {
    const rows = b.cases || [];
    const conv = b.conversation || {};
    const parts = [];
    if (conv.error) parts.push(K.callout({ state: "warn", title: "The last check for replies failed:", text: conv.error }));
    if (!rows.length) parts.push(K.emptyState({ art: "empty", title: "No case sent from this host", text: "A message or a bundle sent above shows here, and its replies with it." }));
    else parts.push(el("div", { class: "sv-tablewrap ab-tablewrap" }, el("table", { class: "sv-table ab-table ab-cases-table" },
      el("thead", null, el("tr", null, ...["Case", "Subject", "State", "Replies", "Last word", "Sent", "By", "Claim code"].map((t) => el("th", { text: t })))),
      el("tbody", null, ...rows.map((c) => {
        const replies = c.replies || [];
        const last = replies[replies.length - 1];
        const lastWord = last ? `${last.author === "staff" ? (last.name || "Logline team") : (last.name || "You")}, ${fmtDate(last.at)}` : "";
        const tr = el("tr", { class: "ab-case-row", tabindex: "0", title: "Open the conversation" },
          el("td", null, el("a", { class: "ab-case-id", href: caseHref(c.id), text: c.id })), el("td", { class: "ab-subject", text: c.subject || "" }), el("td", null, stateChip(c)),
          el("td", { class: "num", text: String(replies.length) }), el("td", { class: "kit-muted", text: lastWord }),
          el("td", { text: c.at && !c.at.startsWith("0001") ? fmtDate(c.at) : "" }), el("td", { text: c.actor || "" }),
          el("td", null, c.claim ? el("code", { class: "ab-claim", text: c.claim }) : ""));
        const open = (e) => { if (e.target.closest("a")) return; location.hash = caseHref(c.id); };
        tr.addEventListener("click", open);
        tr.addEventListener("keydown", (e) => { if (e.key === "Enter") open(e); });
        return tr;
      })))));
    if (rows.some((c) => c.claim)) parts.push(el("p", { class: "kit-hint ab-para" }, "This host follows each case by its claim code. Claim a case at ", ext(CLAIM_URL, "logline.cloud/account/support/claim"),
      " to see it on your account's support page too."));
    parts.push(el("p", { class: "kit-hint ab-para", text: checkedLine(b) + ` Cases go to ${b.server}.` }));
    box.replaceChildren(...parts);
  }
  const stateChip = (c) => {
    const st = c.state ? CASE_STATE[c.state] : null;
    return st ? el("span", { title: st[2] }, K.chip(st[0], st[1])) : el("span", { class: "kit-muted", text: "Not reported yet" });
  };
  // checkedLine says when the engine last asked for replies and how often.
  function checkedLine(b) {
    const conv = b.conversation || {};
    const every = Math.max(1, Math.round((conv.poll_seconds || 600) / 60));
    const when = conv.synced_at ? `Last checked for replies ${fmtDate(conv.synced_at)}; ` : "";
    return cap(`${when}while a case is open the engine checks every ${every} ${every === 1 ? "minute" : "minutes"}.`);
  }

  // ---- a case's conversation ------------------------------------------------------------------
  // The thread as bubbles (the Logline team's on the left, this host's
  // on the right), the case's state, its link on logline.cloud, a reply
  // box and Check for replies.
  async function conversation(box, id) {
    box.replaceChildren(el("div", { class: "kit-page ab-page" }, el("p", { class: "kit-muted", text: "Loading the conversation..." })));
    const r = await api("/api/support/cases");
    if (!r.ok) return L.failed(box, r.body.error);
    drawConversation(box, id, r.body);
  }
  function drawConversation(box, id, data, keep) {
    const c = (data.cases || []).find((x) => x.id === id);
    const crumbs = el("nav", { class: "ab-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#settings/about", text: "About" }), el("span", { "aria-hidden": "true", text: " / " }), el("span", { "aria-current": "page", text: id }));
    if (!c) {
      box.replaceChildren(el("div", { class: "kit-page ab-page" }, crumbs, K.emptyState({ art: "empty", title: `No case ${id} on this host`, text: "It was not sent from here, or it was closed long ago. Cases this host sent are listed under About.", action: { label: "Back to About", href: "#settings/about" } })));
      return;
    }
    const replies = c.replies || [];
    const thread = el("ol", { class: "ab-thread", "aria-label": "The conversation" },
      ...replies.map((m) => {
        const staff = m.author === "staff";
        return el("li", { class: "ab-msg " + (staff ? "is-staff" : "is-mine") },
          el("div", { class: "ab-msg-head" }, el("strong", { text: staff ? (m.name || "Logline team") : (m.name || "You") }), el("span", { class: "kit-muted", text: staff ? "· Logline team" : "· this host" }),
            el("span", { class: "ab-msg-when kit-muted", title: m.at, text: fmtDate(m.at) })),
          el("div", { class: "ab-msg-text", text: m.text }));
      }));
    const opened = el("li", { class: "ab-msg is-mine is-opened" },
      el("div", { class: "ab-msg-head" }, el("strong", { text: c.actor || "This host" }), el("span", { class: "kit-muted", text: "· opened the case" }), c.at && !c.at.startsWith("0001") ? el("span", { class: "ab-msg-when kit-muted", text: fmtDate(c.at) }) : ""),
      el("div", { class: "ab-msg-text kit-muted", text: `${c.subject || "(no subject)"}${c.parts && c.parts.length ? `, with a bundle (${c.parts.join(", ")})` : ""}. The full text is on logline.cloud.` }));
    thread.prepend(opened);
    if (!replies.length) thread.append(el("li", { class: "ab-thread-empty kit-muted", text: "No reply yet. The Logline team answers here; you'll see it in your inbox too." }));

    const text = el("textarea", { class: "ab-reply-box", rows: "4", maxlength: "20000", placeholder: c.state === "closed" ? "The case is closed; a reply opens it again." : "Your reply. Ctrl+Enter sends it.", "aria-label": "Your reply" });
    const send = K.button("Send", { kind: "primary", icon: "send", type: "submit" });
    const msg = el("div", { role: "status" });
    const form = el("form", { class: "ab-reply" }, text, el("div", { class: "kit-actions" }, send, el("span", { class: "kit-hint", text: `Sent as ${(L.me() || {}).name || "you"} to the case on logline.cloud.` })), msg);
    if (keep) text.value = keep;
    const submit = async () => {
      const t = text.value.trim();
      if (!t) { msg.replaceChildren(K.callout({ state: "error", text: "Write a reply first." })); return; }
      send.disabled = true;
      const r = await api(`/api/support/cases/${encodeURIComponent(id)}/reply`, { body: { text: t } });
      send.disabled = false;
      if (!r.ok) { msg.replaceChildren(K.callout({ state: "error", title: "Not sent.", text: r.body.error || "failed" })); return; }
      const fresh = await api("/api/support/cases");
      if (fresh.ok) drawConversation(box, id, fresh.body);
    };
    form.addEventListener("submit", (e) => { e.preventDefault(); submit(); });
    text.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); } });

    const check = K.button("Check for replies", { size: "sm", icon: "refresh", onClick: (e) => checkReplies(e.currentTarget, (body) => drawConversation(box, id, body, text.value)) });
    const head = el("header", { class: "ab-conv-head" },
      el("div", { class: "ab-conv-title" }, el("h2", { text: c.subject || id }),
        el("div", { class: "ab-conv-meta" }, el("code", { class: "ab-case-id", text: id }), stateChip(c), c.updated_at ? el("span", { class: "kit-muted", text: "updated " + fmtDate(c.updated_at) }) : "",
          c.claim ? el("span", { class: "kit-muted" }, "claim code ", el("code", { class: "ab-claim", text: c.claim })) : "")),
      el("div", { class: "kit-actions" }, check, c.url ? K.button("On logline.cloud", { size: "sm", icon: "external", href: c.url, external: true }) : ""));
    const conv = data.conversation || {};
    box.replaceChildren(el("div", { class: "kit-page ab-page ab-conv" }, crumbs, head,
      conv.error ? K.callout({ state: "warn", title: "The last check for replies failed:", text: conv.error }) : "",
      thread, form,
      el("p", { class: "kit-hint ab-para", text: checkedLine(data) })));
  }

  window.LoglineAbout = { page };
})();
