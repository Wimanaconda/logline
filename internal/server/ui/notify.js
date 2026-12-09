/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Chat and paging (docs/NOTIFICATIONS.md). Loaded after app.js and
   kit.js, before saved.js, detections.js and inbox.js, which use what
   it hands over as window.LoglineNotify:

   - Settings, Chat and paging, built from the settings kit: a status
     row (the destinations, the last day, what is failing, what is in
     use, the links back), the destinations as cards with their last
     day, a picker of the products with what each needs, a guided form
     per type (how to get the
     webhook or the key in that product, the severity routing, the rate
     limit, the retries), one destination's page with its delivery log,
     what sends to it, a preview, Send test (preview, confirm, send) and
     Delete (what uses it, confirm, take it off them, delete).
   - The action editor: a Slack, Teams, PagerDuty or chat action's
     destination, mention, fields, rows, severity routing and (for
     PagerDuty) how it resolves, with a preview drawn the way the
     product shows the message and Send test; the alert editor and the
     Detections panel both use it.
   - The inbox's notices to a chat destination, for its settings.

   The styles are the nf-* rules in notify.css over the sv-* ones. */
(function () {
  "use strict";
  const L = window.Logline;
  const { $, el, api, fmtNum, fmtTime, ago, docLink, failed } = L;
  const can = (c) => L.can(c);
  const enc = encodeURIComponent;
  const SEVERITIES = ["info", "low", "medium", "high", "critical"];
  const cap = (t) => t ? t.charAt(0).toUpperCase() + t.slice(1) : t;
  const plural = (n, w, ws) => `${fmtNum(n)} ${n === 1 ? w : (ws || w + "s")}`;
  const isSet = (t) => !!t && !String(t).startsWith("0001-");
  let uid = 0;
  const nid = (p) => `nf-${p}-${++uid}`;

  // ---- icons and buttons, drawn as saved.js draws them ---------------------------
  const ICONS = {
    slack: ["M9.5 3.5l-2 17", "M16.5 3.5l-2 17", "M4 9h16.5", "M3.5 15H20"],
    teams: [{ r: [3, 6, 12, 12, 2] }, "M6.5 9.5h5", "M9 9.5v6", { c: [18.5, 8.5, 2] }, "M16 13h3.5a1.5 1.5 0 0 1 1.5 1.5V17a3 3 0 0 1-5 2.2"],
    pagerduty: [{ r: [3, 7, 18, 11.5, 2.5] }, { r: [6, 10, 8, 5.5, 1] }, { c: [17.5, 12.75, 1.3] }, "M15.5 7V4.5", "M8 20.5h8"],
    chat: ["M4 5.5h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H10l-5 3.5v-3.5H4a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1z", "M7.5 10h9", "M7.5 13.5h6"],
    plus: ["M12 5v14", "M5 12h14"],
    send: ["M3.5 11.5L20.5 4l-7.5 17-2.5-7z", "M10.5 14L20.5 4"],
    pencil: ["M4 20h4L19 9l-4-4L4 16z", "M13.5 6.5l4 4"],
    trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 13h10l1-13", "M9 7V4h6v3"],
    power: ["M12 3.5v8", "M6.6 6.6a7.5 7.5 0 1 0 10.8 0"],
    eye: ["M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12z", { c: [12, 12, 2.8] }],
    refresh: ["M20 11a8 8 0 1 0-2.3 5.7", "M20 4.5V11h-6.5"],
    alert: ["M12 3.5L2.5 20h19z", "M12 10v4.5", "M12 17.4v.1"],
    info: [{ c: [12, 12, 9] }, "M12 11v5.5", "M12 7.6v.1"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    external: ["M14 4h6v6", "M20 4l-9 9", "M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"],
    book: ["M4 5.5A2.5 2.5 0 0 1 6.5 3H20v15H6.5A2.5 2.5 0 0 0 4 20.5z", "M4 20.5A2.5 2.5 0 0 0 6.5 23H20"],
    gauge: ["M4 17a8 8 0 1 1 16 0", "M12 17l4-5"],
    clock: [{ c: [12, 12, 9] }, "M12 7.5V12l3 2"],
    bell: ["M6 9a6 6 0 0 1 12 0c0 6 2.5 8 2.5 8h-17S6 15 6 9z", "M10 20.5a2.2 2.2 0 0 0 4 0"],
    route: [{ c: [6, 18, 2.5] }, { c: [18, 6, 2.5] }, "M8.5 18H15a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h6.5"],
    shield: ["M12 3l7.5 3v5.5c0 4.7-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.8-7.5-9.5V6z"],
    lock: [{ r: [5, 11, 14, 9.5, 2] }, "M8 11V8a4 4 0 0 1 8 0v3"],
  };
  const NS = "http://www.w3.org/2000/svg";
  function icon(name, cls) {
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "sv-ic" + (cls ? " " + cls : ""));
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    for (const part of ICONS[name] || []) {
      let n;
      if (typeof part === "string") { n = document.createElementNS(NS, "path"); n.setAttribute("d", part); }
      else if (part.c) { n = document.createElementNS(NS, "circle"); ["cx", "cy", "r"].forEach((k, i) => n.setAttribute(k, part.c[i])); }
      else if (part.r) { n = document.createElementNS(NS, "rect"); ["x", "y", "width", "height", "rx"].forEach((k, i) => n.setAttribute(k, part.r[i])); }
      svg.append(n);
    }
    return svg;
  }
  function btn(text, opts = {}) {
    const cls = ["sv-btn", "kit-btn", opts.kind || "", opts.size || ""].filter(Boolean).join(" ");
    const attrs = { class: cls, title: opts.title || null, "aria-label": opts.label || null };
    const kids = [opts.icon ? icon(opts.icon) : null, text ? el("span", { text }) : null];
    if (opts.href) return el("a", { ...attrs, href: opts.href, target: opts.external ? "_blank" : null, rel: opts.external ? "noopener noreferrer" : null }, ...kids);
    return el("button", { ...attrs, type: opts.type || "button", onclick: opts.onclick || null, disabled: opts.disabled ? "disabled" : null }, ...kids);
  }
  const typeIcon = (type, cls) => el("span", { class: "sv-act-icon t-" + type + (cls ? " " + cls : "") }, icon(type));
  const sevChip = (s) => el("span", { class: "nf-sev sev-" + s }, el("i", { class: "dot", "aria-hidden": "true" }), cap(s));
  const spinner = (text) => el("div", { class: "sv-working" }, el("span", { class: "sv-spinner", "aria-hidden": "true" }), text);
  // fill puts kids in box, leaving out the null ones (replaceChildren
  // would write "null").
  const fill = (box, ...kids) => box.replaceChildren(...kids.filter((k) => k != null && k !== false));
  const extLink = (href, text) => el("a", { href, target: "_blank", rel: "noopener noreferrer" }, text, " ", icon("external", "sm"));

  // ---- what each type is --------------------------------------------------------------
  const TYPES = {
    slack: { name: "Slack", action: "Post to Slack", blurb: "A message in a channel: the severity's colour, the facts, the inbox items, the top values, the first rows and buttons back to Logline.",
      mention: "Call out @here, @channel, a member ID (U0123ABCD) or a user group ID (S0123ABCD), separated by spaces." },
    teams: { name: "Microsoft Teams", action: "Post to Microsoft Teams", blurb: "An Adaptive Card in a channel or chat, posted by a Teams workflow, with a band in the severity's colour, a fact set, a table of rows and buttons.",
      mention: "@mention people by their sign-in address (alice@example.com); other words go in as text." },
    pagerduty: { name: "PagerDuty", action: "Page with PagerDuty", blurb: "An incident on a service through the Events API v2, one per inbox item: acknowledged when someone takes the item, resolved when it closes." },
    chat: { name: "Chat webhook", action: "Post to a chat webhook", blurb: "Mattermost, Rocket.Chat, Google Chat and others: a Slack-like message with a coloured attachment, or plain text where only text is taken.",
      mention: "Text put first in the message: @all, @here, @channel as the service reads them." },
  };
  const ORDER = ["slack", "teams", "pagerduty", "chat"];
  const KIND_TEXT = { firing: "Fired", repeat: "Fired again", test: "Test", resolve: "Resolved", ack: "Acknowledged", notice: "Inbox notice" };
  const STATUS_TEXT = { sent: "Sent", failed: "Failed", rate_limited: "Rate limited", skipped: "Skipped" };

  // How to get the URL or the key, in each product, in a few steps.
  function guide(type, mode, format) {
    const steps = (...xs) => el("ol", null, ...xs.map((x) => el("li", null, ...(Array.isArray(x) ? x : [x]))));
    const c = (t) => el("code", { text: t });
    const box = (title, ...body) => el("aside", { class: "nf-guide t-" + type, "aria-label": title }, el("h4", null, icon("book"), title), ...body);
    if (type === "slack" && mode === "bot") {
      return box("Getting a bot token in Slack",
        steps(["Open your Slack app at ", extLink("https://api.slack.com/apps", "api.slack.com/apps"), " (or create one, From scratch)."],
          ["Under OAuth & Permissions, add the bot scope ", c("chat:write"), "; add ", c("chat:write.public"), " too to post in channels the app has not joined."],
          ["Install the app to the workspace, then copy the Bot User OAuth Token, ", c("xoxb-…"), "."],
          ["In the channel, ", c("/invite @your-app"), ", unless the public scope covers it. Give the channel as ", c("#name"), " or its ID from the channel's details."]),
        el("p", { class: "muted" }, "With a bot, an item's later firings and its resolution are replies in the thread of its first message, not new messages. GovSlack: set the Web API URL below to ", c("https://slack-gov.com/api"), "."),
        el("p", { class: "muted" }, extLink("https://api.slack.com/methods/chat.postMessage", "Slack: chat.postMessage")));
    }
    if (type === "slack") {
      return box("Getting a webhook URL in Slack",
        steps(["Open ", extLink("https://api.slack.com/apps", "api.slack.com/apps"), " and create an app, From scratch, in your workspace (or open the one you use for alerts)."],
          "Under Features, turn on Incoming Webhooks.",
          "Press Add New Webhook to Workspace, pick the channel and allow it.",
          ["Copy the URL, ", c("https://hooks.slack.com/services/…"), ", and paste it here."]),
        el("p", { class: "muted", text: "The URL is the secret: whoever holds it can post to the channel. It is kept encrypted with the master key and never shown again. A webhook posts to one channel; a bot token also replies in threads." }),
        el("p", { class: "muted" }, extLink("https://api.slack.com/messaging/webhooks", "Slack: sending messages using incoming webhooks")));
    }
    if (type === "teams") {
      return box("Getting a workflow URL in Teams",
        steps("In Teams, open the channel (or chat) the cards go to, then More options (…), Workflows.",
          ["Pick the template ", el("strong", { text: "Post to a channel when a webhook request is received" }), " (in a chat: post to a chat)."],
          "Name it, check the team and channel, and create it.",
          "Copy the URL the workflow shows at the end and paste it here."),
        el("p", { class: "muted", text: "The URL carries a signature that lets anyone holding it post: it is kept encrypted and never shown again. The old Office 365 connector webhooks are being retired by Microsoft; a workflow takes the same Adaptive Cards." }),
        el("p", { class: "muted" }, extLink("https://support.microsoft.com/office/create-incoming-webhooks-with-workflows-for-microsoft-teams-8ae491c7-0394-4861-ba59-055e33f75498", "Microsoft: incoming webhooks with Workflows")));
    }
    if (type === "pagerduty") {
      return box("Getting an integration key in PagerDuty",
        steps("In PagerDuty, open the service that should be paged (Services, Service Directory).",
          "On its Integrations tab, Add an integration, and pick Events API V2.",
          ["Copy the Integration Key, 32 letters and digits, and paste it here."],
          ["An account in the EU service region sends to ", c("events.eu.pagerduty.com"), ": pick EU below."]),
        el("p", { class: "muted", text: "Each inbox item is one incident, with the item's dedup key: a repeat firing adds to it, someone taking the item acknowledges it, closing the item resolves it. An alert kept out of the inbox resolves when its condition clears." }),
        el("p", { class: "muted" }, extLink("https://developer.pagerduty.com/docs/events-api-v2/overview/", "PagerDuty: Events API v2")));
    }
    return box("Getting a webhook URL",
      el("p", null, el("strong", { text: "Mattermost" }), ": Integrations, Incoming Webhooks, Add Incoming Webhook; pick the channel and copy the URL. Format: Slack-compatible."),
      el("p", null, el("strong", { text: "Rocket.Chat" }), ": Administration, Workspace, Integrations, New, Incoming; turn it on, pick the channel, save, and copy the Webhook URL. Format: Slack-compatible."),
      el("p", null, el("strong", { text: "Google Chat" }), ": in the space, Apps and integrations, Webhooks, Add webhook; copy the URL (it carries its key and token). Format: Text only, since Google Chat refuses Slack's attachments."),
      el("p", { class: "muted", text: format === "text" ? "Text only sends {\"text\": …} with *bold*, `code` and <url|text> links." : "Slack-compatible sends a text line and one attachment with a colour, a title, fields and a footer." }),
      el("p", { class: "muted" }, extLink("https://developers.mattermost.com/integrate/webhooks/incoming/", "Mattermost"), " · ", extLink("https://docs.rocket.chat/use-rocket.chat/workspace-administration/integrations", "Rocket.Chat"), " · ", extLink("https://developers.google.com/workspace/chat/quickstart/webhooks", "Google Chat")));
  }

  // ---- the destinations, read once a quarter of a minute ------------------------------
  let cache = null, cacheAt = 0;
  async function load(force) {
    if (!force && cache && Date.now() - cacheAt < 15000) return cache;
    const r = await api("/api/destinations");
    if (!r.ok) return { error: r.body.error, destinations: [] };
    cache = r.body; cacheAt = Date.now();
    return cache;
  }
  const invalidate = () => { cache = null; };

  // ---- form parts, as the alert editor draws them --------------------------------------
  function field(label, control, hint, opts = {}) {
    const hintId = nid("hint"), errId = nid("err");
    const target = opts.input || control;
    const lab = opts.group ? el("div", { class: "sv-label", id: nid("lbl"), text: label }) : el("label", { class: "sv-label", for: target.id || (target.id = nid("f")), text: label });
    if (opts.group) control.setAttribute("aria-labelledby", lab.id);
    const err = el("p", { class: "sv-err", id: errId, hidden: "hidden" }, icon("alert"), el("span"));
    target.setAttribute("aria-describedby", [hint ? hintId : null, errId].filter(Boolean).join(" "));
    const hintEl = hint ? el("p", { class: "sv-hint", id: hintId }, ...(Array.isArray(hint) ? hint : [hint])) : null;
    const wrap = el("div", { class: "sv-field" + (opts.span ? " span" : "") }, lab, control, hintEl, err);
    wrap.setError = (m) => {
      err.hidden = !m; err.lastChild.textContent = m || ""; wrap.classList.toggle("invalid", !!m);
      if (m) target.setAttribute("aria-invalid", "true"); else target.removeAttribute("aria-invalid");
    };
    wrap.focusTarget = target;
    return wrap;
  }
  function seg(name, options, value, cls) {
    const group = el("div", { class: "sv-seg " + (cls || ""), role: "radiogroup" });
    const n = nid(name);
    for (const [v, t, sub] of options) {
      const inp = el("input", { type: "radio", name: n, value: v, id: nid(name) });
      if (v === value) inp.checked = true;
      group.append(el("label", { class: "sv-seg-opt", for: inp.id }, inp, el("span", { class: "sv-seg-face" }, el("span", { class: "sv-seg-title", text: t }), sub ? el("span", { class: "sv-seg-sub", text: sub }) : null)));
    }
    if (!group.querySelector("input:checked")) group.querySelector("input").checked = true;
    Object.defineProperty(group, "value", { get: () => group.querySelector("input:checked").value, set: (v) => { for (const i of group.querySelectorAll("input")) i.checked = i.value === v; } });
    return group;
  }
  // The severities as chips to tick; none ticked or all ticked is every one.
  function sevChecks(selected) {
    const box = el("div", { class: "nf-checks", role: "group" });
    const all = !selected || !selected.length;
    for (const s of SEVERITIES) {
      const c = el("input", { type: "checkbox", value: s });
      c.checked = all || selected.includes(s);
      box.append(el("label", { class: "nf-check sev-" + s }, c, el("span", null, el("i", { class: "dot", "aria-hidden": "true" }), cap(s))));
    }
    Object.defineProperty(box, "value", { get: () => { const v = [...box.querySelectorAll("input:checked")].map((c) => c.value); return v.length === SEVERITIES.length || !v.length ? [] : v; } });
    return box;
  }
  const sevText = (list) => !list || !list.length ? "every severity" : list.map(cap).join(", ") + " only";
  // ---- drawing a message the way its product shows it ---------------------------------
  // Slack's mrkdwn: ``` blocks, *bold*, _italic_, `code`, <url|text>,
  // <!here>, <@U…>, <!subteam^S…>, > quotes; the &amp; escapes undone.
  function mrkdwn(text) {
    const out = [];
    const unesc = (s) => s.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
    const parts = String(text || "").split(/```/);
    parts.forEach((part, i) => {
      if (i % 2 === 1) { out.push(el("pre", { class: "nf-pre", text: unesc(part.replace(/^\n/, "")) })); return; }
      part.split("\n").forEach((line, j, lines) => {
        if (line.startsWith(">")) { out.push(el("div", { class: "nf-quote" }, ...inline(line.slice(1), unesc))); return; }
        out.push(...inline(line, unesc));
        if (j < lines.length - 1) out.push(el("br"));
      });
    });
    return out;
  }
  function inline(s, unesc) {
    const nodes = [];
    const re = /<([^>|]+)(?:\|([^>]+))?>|\*([^*\n]+)\*|_([^_\n]+)_|`([^`\n]+)`/g;
    let at = 0, m;
    while ((m = re.exec(s))) {
      if (m.index > at) nodes.push(document.createTextNode(unesc(s.slice(at, m.index))));
      if (m[1] !== undefined) {
        const t = m[1];
        if (t === "!here" || t === "!channel" || t === "!everyone") nodes.push(el("span", { class: "nf-mention", text: "@" + t.slice(1) }));
        else if (t.startsWith("@")) nodes.push(el("span", { class: "nf-mention", text: "@" + t.slice(1) }));
        else if (t.startsWith("!subteam^")) nodes.push(el("span", { class: "nf-mention", text: "@" + t.slice(9) }));
        else nodes.push(el("a", { href: t, target: "_blank", rel: "noopener noreferrer", text: unesc(m[2] || t) }));
      } else if (m[3] !== undefined) nodes.push(el("b", { text: unesc(m[3]) }));
      else if (m[4] !== undefined) nodes.push(el("i", { text: unesc(m[4]) }));
      else nodes.push(el("code", { text: unesc(m[5]) }));
      at = re.lastIndex;
    }
    if (at < s.length) nodes.push(document.createTextNode(unesc(s.slice(at))));
    return nodes;
  }
  const sevClass = (m) => "sev-" + ((m && m.severity) || "medium");
  function slackText(t) { return el("div", null, ...mrkdwn(t && t.text)); }
  function drawSlack(p, m, opts) {
    const att = (p.attachments || [])[0] || {};
    const blocks = (att.blocks || []).map((b) => {
      if (b.type === "header") return el("div", { class: "nf-sk-header", text: b.text.text });
      if (b.type === "section") return el("div", null, b.text ? slackText(b.text) : null, b.fields ? el("div", { class: "nf-sk-fields" }, ...b.fields.map(slackText)) : null);
      if (b.type === "context") return el("div", { class: "nf-sk-context" }, ...b.elements.flatMap((e) => mrkdwn(e.text)));
      if (b.type === "actions") return el("div", { class: "nf-sk-buttons" }, ...b.elements.map((e) => el("a", { class: "nf-sk-btn" + (e.style === "primary" ? " primary" : ""), href: e.url, target: "_blank", rel: "noopener noreferrer", text: e.text.text })));
      if (b.type === "divider") return el("hr");
      return null;
    });
    const when = new Date((m && m.at) || Date.now());
    return el("div", { class: "nf-slack", role: "img", "aria-label": "The message as Slack shows it" },
      opts && opts.channel ? el("div", { class: "nf-muted", text: opts.channel }) : null,
      el("div", { class: "nf-slack-row" }, el("span", { class: "nf-avatar", text: "LL", "aria-hidden": "true" }),
        el("div", { class: "nf-slack-body" },
          el("div", { class: "nf-slack-name" }, el("b", { text: "Logline" }), el("span", { class: "nf-app", text: "APP" }), el("span", { class: "nf-slack-time", text: when.toTimeString().slice(0, 5) })),
          el("div", null, ...mrkdwn(p.text)),
          el("div", { class: "nf-att" }, el("span", { class: "nf-att-bar " + sevClass(m) + (m && m.kind === "resolve" ? " resolved" : "") }), el("div", { class: "nf-att-body" }, ...blocks)),
          opts && opts.threads ? el("div", { class: "nf-thread", text: "Later firings of the item and its resolution reply here, in the thread" }) : null)));
  }
  // Teams' markdown in a TextBlock: **bold**, [text](url), - lists, <at>x</at>.
  function mdText(s) {
    const nodes = [];
    const re = /\*\*([^*]+)\*\*|\[([^\]]+)\]\(([^)]+)\)|<at>([^<]+)<\/at>/g;
    let at = 0, m;
    s = String(s || "");
    while ((m = re.exec(s))) {
      if (m.index > at) nodes.push(document.createTextNode(s.slice(at, m.index)));
      if (m[1] !== undefined) nodes.push(el("b", { text: m[1] }));
      else if (m[2] !== undefined) nodes.push(el("a", { href: m[3], target: "_blank", rel: "noopener noreferrer", text: m[2] }));
      else nodes.push(el("span", { class: "nf-at", text: m[4] }));
      at = re.lastIndex;
    }
    if (at < s.length) nodes.push(document.createTextNode(s.slice(at)));
    return nodes;
  }
  function acElement(e) {
    if (e.type === "TextBlock") {
      const cls = ["nf-tb", (e.size || "").toLowerCase() === "small" ? "small" : "", (e.size || "").toLowerCase() === "large" ? "large" : "", (e.weight || "").toLowerCase() === "bolder" ? "bolder" : "",
        e.isSubtle ? "subtle" : "", e.fontType === "Monospace" ? "mono" : "", e.color ? "c-" + e.color.toLowerCase() : ""].filter(Boolean).join(" ");
      return el("div", { class: cls }, ...mdText(e.text));
    }
    if (e.type === "Container") return el("div", { class: "nf-ac-container " + (e.style || "default") }, ...(e.items || []).map(acElement));
    if (e.type === "FactSet") return el("dl", { class: "nf-facts" }, ...(e.facts || []).flatMap((f) => [el("dt", { text: f.title }), el("dd", { text: f.value })]));
    if (e.type === "Table") return el("table", null, el("tbody", null, ...(e.rows || []).map((r, i) => el("tr", null, ...(r.cells || []).map((c) => el(i === 0 && e.firstRowAsHeader ? "th" : "td", null, ...(c.items || []).map(acElement)))))));
    return null;
  }
  function drawTeams(p) {
    const card = (((p.attachments || [])[0] || {}).content) || {};
    return el("div", { class: "nf-teams", role: "img", "aria-label": "The card as Teams shows it" },
      el("div", { class: "nf-ac" }, el("div", { class: "nf-ac-body" }, ...(card.body || []).map(acElement)),
        (card.actions || []).length ? el("div", { class: "nf-ac-actions" }, ...card.actions.map((a) => el("a", { class: "nf-ac-btn" + (a.style === "positive" ? " positive" : ""), href: a.url, target: "_blank", rel: "noopener noreferrer", text: a.title }))) : null));
  }
  function drawPagerDuty(p, m) {
    const pl = p.payload || {};
    const action = p.event_action || "trigger";
    const state = { trigger: "Triggered", acknowledge: "Acknowledged", resolve: "Resolved" }[action];
    const kv = (pairs) => el("dl", { class: "sv-dl" }, ...pairs.filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [el("dt", { text: k }), el("dd", null, v)]));
    const items = (m && m.items) || [];
    return el("div", { class: "nf-pd", role: "img", "aria-label": "The incident as PagerDuty shows it" },
      el("div", { class: "nf-pd-top" }, pl.severity ? el("span", { class: "nf-pd-sev " + pl.severity, text: pl.severity }) : null, el("span", { class: "nf-pd-state " + action, text: state }),
        el("span", { class: "muted", text: "dedup key " }), el("code", { text: p.dedup_key || "" })),
      pl.summary ? el("div", { class: "nf-pd-title", text: pl.summary }) : null,
      kv([["Source", pl.source], ["Component", pl.component], ["Group", pl.group], ["Class", pl.class], ["Client", p.client_url ? el("a", { href: p.client_url, target: "_blank", rel: "noopener noreferrer", text: p.client || "Logline" }) : p.client],
        ["Links", (p.links || []).length ? el("span", null, ...p.links.flatMap((l, i) => [i ? el("br") : null, el("a", { href: l.href, target: "_blank", rel: "noopener noreferrer", text: l.text || l.href })])) : null]]),
      pl.custom_details ? el("details", null, el("summary", { text: "Custom details" }), el("pre", { class: "nf-pd-details", text: JSON.stringify(pl.custom_details, null, 2) })) : null,
      action === "trigger" ? el("div", { class: "nf-pd-follow" }, icon("route"), el("span", { text: items.length
        ? `Follows #${items[0].id}: acknowledged when someone takes the item, resolved when it closes (unless the action says otherwise).`
        : "No inbox item: resolved when the alert's condition clears, unless the action says never." })) : null);
  }
  function drawChat(p, m, format) {
    if (format === "text") return el("div", { class: "nf-chatmsg", role: "img", "aria-label": "The message as the chat shows it" },
      el("div", { class: "nf-slack-row" }, el("span", { class: "nf-avatar", text: "LL", "aria-hidden": "true" }), el("div", { class: "nf-slack-body" }, el("div", { class: "nf-slack-name" }, el("b", { text: "Logline" })), el("div", { class: "nf-bubble" }, ...mrkdwn(p.text)))));
    const a = (p.attachments || [])[0] || {};
    return el("div", { class: "nf-chatmsg", role: "img", "aria-label": "The message as the chat shows it" },
      el("div", { class: "nf-slack-row" }, el("span", { class: "nf-avatar", text: "LL", "aria-hidden": "true" }),
        el("div", { class: "nf-slack-body" }, el("div", { class: "nf-slack-name" }, el("b", { text: "Logline" }), el("span", { class: "nf-app", text: "BOT" })), el("div", null, p.text),
          el("div", { class: "nf-legacy" }, el("span", { class: "nf-att-bar " + sevClass(m) + (m && m.kind === "resolve" ? " resolved" : "") }),
            el("div", { class: "nf-legacy-body" }, a.title_link ? el("a", { href: a.title_link, target: "_blank", rel: "noopener noreferrer" }, el("b", { text: a.title })) : el("b", { text: a.title }),
              a.text ? el("div", null, ...mdChat(a.text)) : null,
              (a.fields || []).length ? el("div", { class: "nf-legacy-fields" }, ...a.fields.map((f) => el("div", { class: f.short ? "" : "long" }, el("b", { text: f.title }), el("div", { text: f.value })))) : null,
              a.footer ? el("div", { class: "nf-muted", text: a.footer }) : null)))));
  }
  // The attachments' text: Mattermost markdown, [text](url) and ``` blocks.
  function mdChat(s) {
    const out = [];
    String(s).split(/```/).forEach((part, i) => {
      if (i % 2 === 1) { out.push(el("pre", { class: "nf-pre", text: part.replace(/^\n/, "") })); return; }
      part.split("\n").forEach((line, j, lines) => { out.push(...mdText(line)); if (j < lines.length - 1) out.push(el("br")); });
    });
    return out;
  }
  // The preview: the drawing, the JSON, and the notes on what it shows.
  function previewView(res) {
    const drawing = res.type === "slack" ? drawSlack(res.payload, res.message, { channel: res.mode === "bot" ? res.channel : "", threads: res.mode === "bot" })
      : res.type === "teams" ? drawTeams(res.payload) : res.type === "pagerduty" ? drawPagerDuty(res.payload, res.message) : drawChat(res.payload, res.message, res.format);
    const json = el("pre", { class: "nf-json", hidden: "hidden", tabindex: "0", text: JSON.stringify(res.payload, null, 2) });
    const tabDraw = el("button", { type: "button", role: "tab", "aria-selected": "true", text: "As " + (TYPES[res.type] || {}).name + " shows it" });
    const tabJSON = el("button", { type: "button", role: "tab", "aria-selected": "false", text: "JSON" });
    const pick = (draw) => { tabDraw.setAttribute("aria-selected", String(draw)); tabJSON.setAttribute("aria-selected", String(!draw)); drawing.hidden = !draw; json.hidden = draw; };
    tabDraw.addEventListener("click", () => pick(true)); tabJSON.addEventListener("click", () => pick(false));
    const tabs = el("div", { class: "nf-tabs", role: "tablist" }, tabDraw, tabJSON);
    tabs.addEventListener("keydown", (e) => { if (e.key === "ArrowRight" || e.key === "ArrowLeft") { const toJSON = json.hidden; pick(!toJSON); (toJSON ? tabJSON : tabDraw).focus(); } });
    return el("div", { class: "nf-preview" }, tabs, drawing, json, (res.notes || []).length ? el("ul", { class: "nf-notes" }, ...res.notes.map((n) => el("li", { text: n }))) : null);
  }

  // ---- Send test: the preview, a confirm, the send with its tries, the answer ---------
  // req is what /api/destinations/test takes; where names the place the
  // message goes, in words.
  function testFlow(box, req, where, onClose) {
    const steps = el("ol", { class: "nf-steps" }, el("li", { class: "on", text: "Preview" }), el("li", { text: "Confirm" }), el("li", { text: "Send" }));
    const step = (i) => [...steps.children].forEach((li, j) => { li.className = j < i ? "done" : j === i ? "on" : ""; });
    const body = el("div", null, spinner("Drawing the test message…"));
    const close = btn("", { kind: "ghost", size: "sm", icon: "x", label: "Close", onclick: () => { fill(box); if (onClose) onClose(); } });
    fill(box, el("section", { class: "nf-flow kit-rise", "aria-label": "Send a test message" }, el("div", { class: "nf-flow-head" }, el("h3", null, icon("send"), el("span", { text: "Send a test message" })), close), steps, body));
    (async () => {
      const pv = await api("/api/destinations/preview", { body: req });
      if (!pv.ok) { fill(body, L.callout({ state: "error", text: pv.body.error })); return; }
      step(1);
      const send = btn(`Send to ${where}`, { kind: "primary", icon: "send" });
      const cancel = btn("Cancel", { kind: "ghost", onclick: () => close.click() });
      const pdNote = pv.body.type === "pagerduty" ? L.callout({ state: "warn", title: "This pages whoever is on call.",
        text: "A PagerDuty test opens an incident on the service, marked as a test, and resolves it a moment later. The service's notification rules decide who hears of it." }) : null;
      fill(body, previewView(pv.body), pdNote, el("p", { class: "sv-hint", text: "The test is marked as one and ignores the severity routing. It is logged on the destination and audited." }), el("div", { class: "nf-act-foot" }, send, cancel));
      send.focus();
      send.addEventListener("click", async () => {
        step(2);
        send.disabled = true;
        fill(body, spinner(`Sending to ${where}; a failure is tried again…`));
        const r = await api("/api/destinations/test", { body: req });
        const s = r.body.sent || {};
        step(3);
        const ok = r.ok && s.status === "sent";
        fill(body, L.callout({ state: ok ? "ok" : "error", title: ok ? `Sent to ${where}.` : "The test did not get through.",
          text: el("div", { class: "nf-result" }, s.code ? el("span", null, "Answer ", el("code", { text: String(s.code) })) : null, s.attempts ? el("span", { text: plural(s.attempts, "try", "tries") }) : null,
            !ok ? el("span", { text: s.error || r.body.error || "" }) : el("span", { class: "muted", text: "Look for it there now." })) }),
          el("div", { class: "nf-act-foot" }, btn("Send another", { onclick: () => testFlow(box, req, where, onClose) }), btn("Done", { kind: "ghost", onclick: () => close.click() })));
        invalidate();
      });
    })();
  }

  // ---- Settings, Chat and paging ---------------------------------------------------------
  // #settings/destinations                the list
  // #settings/destinations/new[/<type>]   the type picker, the form
  // #settings/destinations/<id>[/edit]    one destination, its form
  // Built from the settings kit (kit.js): the header, the status row,
  // then sections; the kit's icons where it has them, this file's for
  // the products and the rest.
  const K = L;
  const lf = { q: "", type: "" };
  function settings(box) {
    const parts = location.hash.replace(/^#/, "").split("?")[0].split("/").slice(2).map(decodeURIComponent);
    if (!parts.length || !parts[0]) return renderList(box);
    if (parts[0] === "new") return parts[1] && TYPES[parts[1]] ? renderForm(box, parts[1], null) : renderPicker(box);
    if (parts[1] === "edit") return renderEdit(box, parts[0]);
    return renderDetail(box, parts[0]);
  }
  const go = (h) => { location.hash = h; };
  const crumbs = (...xs) => el("nav", { class: "nf-crumbs", "aria-label": "Breadcrumb" }, ...xs.flatMap((x, i) => [i ? el("span", { "aria-hidden": "true", text: "/" }) : null, x]));
  // What each product needs, in a line, for the picker.
  const NEED = {
    slack: "A webhook URL from a Slack app, or a bot token (xoxb-) to reply in threads.",
    teams: "A workflow URL, made from the channel's Workflows menu.",
    pagerduty: "An Events API v2 integration key from the service to page.",
    chat: "An incoming-webhook URL from Mattermost, Rocket.Chat or Google Chat.",
  };
  const TIP = {
    severities: "Only these severities reach this destination, whatever an alert's action asks. Leave them all ticked to take every one; untick to keep, say, low and info out of a paging service.",
    rate: "Past this many messages a minute, a message waits up to 5 seconds, then is dropped and logged as rate limited. A resolve or an acknowledge always goes.",
    retries: "No answer, a 5xx or a 429 is tried again after 1, 4 and 16 seconds (after a 429's Retry-After instead). Each try is logged.",
    follow: "With PagerDuty, an incident is acknowledged when someone takes its inbox item and resolved when the item closes. With a Slack bot, later firings and the resolution reply in the item's thread.",
    internal: "For a server inside your network, such as a self-hosted chat at a private address. The outbound address policy then lets it reach private and loopback addresses; cloud metadata and this deployment's own ports stay refused.",
    mode: "A webhook posts to the one channel it was made for. A bot token posts to any channel the app is in, and replies in threads.",
    region: "Accounts in PagerDuty's EU service region send to events.eu.pagerduty.com. Another URL is for a proxy or relay of your own.",
    format: "Mattermost and Rocket.Chat read Slack's message format, with a coloured bar and fields. Google Chat takes plain text only.",
    apiURL: "Only for GovSlack or a Slack-compatible server; leave it empty for Slack.",
  };

  // own(name) is an icon of this file's set as a kit card or section
  // icon; sec and head put one where the kit's own set has none.
  function sec(o) {
    const s = K.section(Object.assign({}, o, { icon: null }));
    if (o.icon) {
      const h = s.querySelector(".kit-sec-title");
      (h.querySelector(".kit-sec-toggle") || h).prepend(el("span", { class: "kit-sec-icon" + (o.iconClass ? " " + o.iconClass : "") }, ICONS[o.icon] ? icon(o.icon) : K.icon(o.icon)));
    }
    return s;
  }
  function head(o, glyph, type) {
    const h = K.pageHeader(o);
    h.prepend(el("div", { class: "kit-head-icon" + (type ? " nf-kindbadge t-" + type : "") }, icon(glyph)));
    return h;
  }
  const card = (o) => {
    const c = K.statusCard(Object.assign({}, o, { icon: ICONS[o.icon] ? null : o.icon }));
    if (ICONS[o.icon]) c.querySelector(".kit-card-icon").replaceChildren(icon(o.icon));
    return c;
  };
  // A field from the kit, with what the form's checks use.
  const F = (o) => { const f = K.field(o); f.focusTarget = f.control; return f; };
  // A field over a group of checkboxes (the kit's): the label names the group.
  const groupField = (o) => { const f = K.groupField(o); f.focusTarget = f.control; return f; };
  const chipOf = (d) => {
    if (d.disabled) return K.chip("off", "Off");
    const last = d.stats && d.stats.last;
    if (!last) return K.chip("off", "Not used yet");
    const st = { sent: "ok", failed: "error", rate_limited: "warn", skipped: "off" }[last.status] || "off";
    const c = K.chip(st, `${STATUS_TEXT[last.status] || last.status} ${ago(last.at)}`);
    c.title = `${STATUS_TEXT[last.status] || last.status} ${fmtTime(last.at).slice(0, 19)}${last.error ? ": " + last.error : ""}`;
    return c;
  };
  // logPill is a delivery's status, for the log's rows.
  const logPill = (status) => K.chip({ sent: "ok", failed: "error", rate_limited: "warn", skipped: "off" }[status] || "off", STATUS_TEXT[status] || status);
  // The last day, hour by hour, as bars a sixth of the busiest hour high.
  function spark(hours, type) {
    const top = Math.max(1, ...(hours || []).map(([s, f]) => s + f));
    return el("div", { class: "nf-spark t-" + type, "aria-hidden": "true" }, ...(hours || []).map(([s, f]) => {
      const n = s + f;
      const h = n === 0 ? 0 : Math.max(1, Math.ceil((n / top) * 6));
      const q = (x) => x === 0 ? 0 : Math.max(1, Math.round((x / n) * 3));
      return el("i", { class: "h" + h, title: `${s} sent, ${f} failed` }, s ? el("b", { class: "s q" + q(s) }) : null, f ? el("b", { class: "f q" + q(f) }) : null);
    }));
  }
  function whereText(d) {
    if (d.type === "slack" && d.mode === "bot") return `Bot in ${d.channel}`;
    if (d.type === "slack") return "Incoming webhook" + (d.hint ? " · " + d.hint : "");
    if (d.type === "pagerduty") return `Events API v2 · ${d.region === "eu" ? "EU" : d.region === "custom" ? d.hint : "US"}`;
    if (d.type === "chat") return (d.format === "text" ? "Text only" : "Slack-compatible") + (d.hint ? " · " + d.hint : "");
    return "Workflow" + (d.hint ? " · " + d.hint : "");
  }

  // The kinds to pick from: each product's mark, its name and what you
  // need from it.
  function kindPicker(mayEdit) {
    return el("ul", { class: "nf-kinds" }, ...ORDER.map((t) => el("li", null,
      el(mayEdit ? "a" : "div", { class: "nf-kind t-" + t, href: mayEdit ? "#settings/destinations/new/" + t : null, title: TYPES[t].blurb },
        el("span", { class: "nf-kind-badge" }, icon(t)),
        el("span", { class: "nf-kind-text" }, el("span", { class: "nf-kind-name", text: TYPES[t].name }),
          el("span", { class: "nf-kind-need" }, el("b", { text: "You need: " }), NEED[t])),
        mayEdit ? el("span", { class: "nf-kind-go" }, K.icon("next")) : null))));
  }
  // How a message reaches the team, in three steps.
  const flowStrip = () => el("ol", { class: "nf-flowstrip" },
    el("li", null, el("span", { class: "nf-flow-icon" }, icon("bell")), el("span", null, el("b", { text: "Something fires" }), el("span", { text: "An alert, a detection or an inbox notice." }))),
    el("li", null, el("span", { class: "nf-flow-icon" }, icon("route")), el("span", null, el("b", { text: "Its action picks a destination" }), el("span", { text: "With the severities it sends at." }))),
    el("li", null, el("span", { class: "nf-flow-icon" }, icon("send")), el("span", null, el("b", { text: "Logline posts or pages" }), el("span", { text: "Tries again on a failure, and logs each delivery." }))));

  async function renderList(box) {
    fill(box, spinner("Loading…"));
    const data = await load(true);
    if (data.error) return failed(box, data.error);
    const list = data.destinations || [];
    const mayEdit = !!data.can_edit;
    const header = head({ title: "Chat and paging", docs: "NOTIFICATIONS.md",
      lead: "Where alerts post and page: Slack, Microsoft Teams, PagerDuty and chat webhooks. Set a destination up once here; alerts, detections and the inbox's notices then pick it. Its secret is kept encrypted and never shown again.",
      actions: mayEdit ? [K.button("New destination", { kind: "primary", icon: "plus", href: "#settings/destinations/new" })] : [] }, "chat");
    const notes = [];
    const failing = list.filter((d) => !d.disabled && d.stats && d.stats.last && d.stats.last.status === "failed");
    if (failing.length) notes.push(K.callout({ state: "error", title: failing.length === 1 ? `${failing[0].name} failed its last delivery.` : `${failing.length} destinations failed their last delivery.`,
      text: failing.length === 1 ? failing[0].stats.last.error || "" : failing.map((d) => `${d.name}: ${d.stats.last.error || "failed"}`).join("; "), action: failing.length === 1 ? { label: "Open it", href: "#settings/destinations/" + enc(failing[0].id) } : null }));
    if (!data.public_url) notes.push(K.callout({ state: "warn", title: "Messages carry no links back yet.", text: "Set the public URL so a message's buttons open the inbox item and the alert.",
      action: { label: "Set the public URL", href: "#settings/auth" } }));

    // The status row.
    const counts = {};
    for (const d of list) counts[d.type] = (counts[d.type] || 0) + 1;
    const off = list.filter((d) => d.disabled).length;
    const sum = (k) => list.reduce((n, d) => n + ((d.stats || {})[k] || 0), 0);
    const sent = sum("sent"), lost = sum("failed") + sum("rate_limited"), retried = sum("retried");
    const hours = Array.from({ length: 24 }, (_, i) => [list.reduce((n, d) => n + (((d.stats || {}).hours || [])[i] || [0, 0])[0], 0), list.reduce((n, d) => n + (((d.stats || {}).hours || [])[i] || [0, 0])[1], 0)]);
    const used = list.filter((d) => (d.used_by || []).length).length;
    const cards = [
      list.length ? card({ state: "ok", stateText: "Set up", icon: "chat", title: "Destinations", value: plural(list.length, "destination"),
        detail: ORDER.filter((t) => counts[t]).map((t) => `${counts[t]} ${TYPES[t].name}`).join(", ") + (off ? `; ${off} turned off.` : ".") })
        : card({ state: "off", stateText: "None yet", icon: "chat", title: "Destinations", value: "None yet", detail: "Alerts reach the inbox and email only.",
          action: mayEdit ? { label: "Add one", icon: "plus", onClick: () => go("#settings/destinations/new") } : null }),
      card({ state: !list.length ? "off" : lost ? "warn" : sent ? "ok" : "off", stateText: lost ? `${fmtNum(lost)} not delivered` : sent ? "Delivering" : "Quiet", icon: "send", title: "Last day",
        value: `${fmtNum(sent)} sent`, detail: lost || retried ? `${fmtNum(lost)} not delivered, ${fmtNum(retried)} needed a retry.` : "Nothing failed.", extra: list.length ? spark(hours, "all") : null }),
      failing.length ? card({ state: "error", stateText: "Failing", icon: "alert", title: "Failing now", value: plural(failing.length, "destination"), detail: failing.map((d) => d.name).join(", "),
        action: { label: "Open " + (failing.length === 1 ? "it" : failing[0].name), onClick: () => go("#settings/destinations/" + enc(failing[0].id)) } })
        : card({ state: list.length ? "ok" : "off", stateText: list.length ? "All delivering" : "Nothing yet", icon: "check-circle", title: "Failing now", value: "None", detail: list.length ? "Every destination's last delivery went through, or none was sent." : "" }),
      card({ state: !list.length ? "off" : used === list.length ? "ok" : "info", stateText: !list.length ? "Nothing yet" : used === list.length ? "All in use" : `${list.length - used} unused`, icon: "bell", title: "In use",
        value: `${used} of ${list.length}`, detail: "Picked by an alert, a detection or the inbox's notices. One nothing picks sends nothing." }),
      card({ state: data.public_url ? "ok" : "warn", stateText: data.public_url ? "Set" : "Not set", icon: "external", title: "Links back", value: data.public_url ? "Buttons work" : "No buttons",
        detail: data.public_url ? "A message's buttons open the inbox item and the alert." : "Messages need the public URL to link back.", action: data.public_url ? null : { label: "Set the public URL", href: "#settings/auth" } }),
    ];

    const add = sec({ id: "nf-add", title: list.length ? "Add a destination" : "Pick where alerts go", icon: "plus",
      intro: mayEdit ? "Pick the product. The form says where to find its webhook URL or key, and a test message shows the result before any alert uses it." : "An administrator adds destinations here; then alerts can post and page.",
      children: [flowStrip(), kindPicker(mayEdit)] });
    if (!list.length) {
      fill(box, el("div", { class: "kit-page nf-page" }, header, notes.length ? el("div", { class: "kit-callouts" }, ...notes) : null, K.statusRow(cards), add));
      return;
    }
    const q = K.input({ type: "search", placeholder: "Filter by name, channel, alert…", "aria-label": "Filter the destinations", value: lf.q });
    const chips = el("div", { class: "nf-chips", role: "group", "aria-label": "Type" });
    const grid = el("div", { class: "nf-grid" });
    const drawChips = () => fill(chips, ...[["", "All", list.length], ...ORDER.filter((t) => counts[t]).map((t) => [t, TYPES[t].name, counts[t]])].map(([t, label, n]) =>
      el("button", { type: "button", class: "nf-chip", "aria-pressed": String(lf.type === t), onclick: () => { lf.type = t; drawChips(); draw(); } }, t ? icon(t) : null, label, el("span", { class: "n", text: String(n) }))));
    const draw = () => {
      const shown = list.filter((d) => (!lf.type || d.type === lf.type) && (!lf.q || [d.name, d.id, d.description, d.channel, d.hint, ...(d.used_by || []).map((u) => u.title)].join(" ").toLowerCase().includes(lf.q)));
      fill(grid, ...shown.map(destCard));
      if (!shown.length) fill(grid, K.emptyState({ art: "empty", title: "Nothing matches", text: "No destination matches the filter." }));
    };
    q.addEventListener("input", () => { lf.q = q.value.trim().toLowerCase(); draw(); });
    drawChips(); draw();
    const mine = sec({ id: "nf-list", title: "Your destinations", icon: "send", status: failing.length ? { state: "error", text: `${failing.length} failing` } : { state: "ok", text: plural(list.length, "destination") },
      intro: "Each card shows its last day hour by hour (sent, and failed in red), what sends to it and the severities it takes. Open one for its log, a sample message and Send test.",
      children: [el("div", { class: "nf-toolbar" }, q, chips), grid] });
    fill(box, el("div", { class: "kit-page nf-page" }, header, notes.length ? el("div", { class: "kit-callouts" }, ...notes) : null, K.statusRow(cards), mine, add));
  }
  function destCard(d) {
    const href = "#settings/destinations/" + enc(d.id);
    const st = d.stats || {};
    const used = d.used_by || [];
    const c = el("article", { class: "nf-card t-" + d.type + (d.disabled ? " off" : "") },
      el("div", { class: "nf-card-top" }, typeIcon(d.type), el("div", { class: "nf-card-title" }, el("a", { href, text: d.name }), el("div", { class: "nf-card-sub", text: `${d.type_name} · ${whereText(d)}` })), chipOf(d)),
      spark(st.hours, d.type),
      el("div", { class: "nf-card-meta" }, el("span", null, icon("send"), `${fmtNum(st.sent || 0)} sent in a day`),
        (st.failed || st.rate_limited) ? el("span", { class: "nf-bad" }, icon("alert"), `${fmtNum((st.failed || 0) + (st.rate_limited || 0))} not delivered`) : null,
        st.retried ? el("span", null, icon("refresh"), `${fmtNum(st.retried)} retried`) : null),
      el("div", { class: "nf-card-foot" }, el("span", { class: "nf-card-used", title: used.map((u) => u.title).join(", ") || null }, icon("bell"), " ", used.length ? `Sends for ${used.length === 1 ? used[0].title : plural(used.length, "alert or notice", "alerts and notices")}` : "Nothing sends here yet"),
        el("span", { class: "nf-sev-chips" }, ...(d.severities && d.severities.length ? d.severities.map(sevChip) : [el("span", { class: "kit-muted", text: "All severities" })]))));
    c.addEventListener("click", (e) => { if (!e.target.closest("a, button")) go(href); });
    return c;
  }

  function renderPicker(box) {
    if (!can("settings.write")) return failed(box, "Adding a destination needs the settings.write capability.");
    fill(box, el("div", { class: "kit-page nf-page" }, crumbs(el("a", { href: "#settings/destinations", text: "Chat and paging" }), el("span", { "aria-current": "page", text: "New" })),
      head({ title: "Where should it go?", docs: "NOTIFICATIONS.md", lead: "Pick the product your team works in. Next, the form says where to find its webhook URL or key, and a test shows the message before any alert uses it." }, "send"),
      sec({ id: "nf-add", title: "Pick a product", icon: "plus", intro: "Each needs one thing from the product, named under it.", children: [kindPicker(true), flowStrip()] })));
    const first = box.querySelector(".nf-kind");
    if (first) first.focus();
  }

  async function renderEdit(box, id) {
    fill(box, spinner("Loading…"));
    const r = await api("/api/destinations/" + enc(id));
    if (!r.ok) return failed(box, r.body.error);
    renderForm(box, r.body.destination.type, r.body.destination);
  }

  // A secret: a password box with Show, empty on edit to keep what is stored.
  function secretBox(placeholder) {
    const inp = K.input({ type: "password", autocomplete: "off", placeholder });
    const show = btn("Show", { kind: "ghost", size: "sm", icon: "eye", onclick: () => { const v = inp.type === "password"; inp.type = v ? "text" : "password"; show.lastChild.textContent = v ? "Hide" : "Show"; } });
    const wrap = el("div", { class: "nf-secret" }, inp, show);
    wrap.input = wrap.control = inp;
    return wrap;
  }
  const switchOf = (o) => { const w = K.toggle(o); w.input = w.querySelector("input"); return w; };

  // The form for one type: where it goes (with the guide beside it),
  // then what it takes, then the save bar with a test of the form as it
  // stands.
  async function renderForm(box, type, d) {
    if (!can("settings.write")) return failed(box, "Changing a destination needs the settings.write capability.");
    const data = await load();
    const editing = !!d;
    d = d || { type, severities: [], per_minute: 0 };
    const rules = [];
    const name = K.input({ value: d.name || "", maxlength: "80", placeholder: type === "pagerduty" ? "On-call: platform" : type === "teams" ? "SecOps channel" : "#soc-alerts" });
    const nameF = F({ label: "Name", hint: "How the alert editor lists it.", control: name });
    rules.push([nameF, () => name.value.trim() ? "" : "Give it a name."]);
    const desc = K.input({ value: d.description || "", maxlength: "500", placeholder: "Optional: who reads it, when" });
    const where = el("div", { class: "kit-grid two" }, nameF, F({ label: "Description", hint: "Optional.", control: desc }));
    const typeBox = el("div", { class: "kit-form nf-typebox" });
    const guideBox = el("div", { class: "nf-guidebox" });
    let mode = null, url = null, token = null, channel = null, apiURL = null, format = null, region = null, endpoint = null, key = null;
    const keepText = editing && d.secret_set ? "Set; leave empty to keep it" : "";
    const secretRule = (wrap, label, test) => rules.push([wrap, () => { const v = wrap.focusTarget.value.trim(); if (!v) return editing && d.secret_set ? "" : `${label} is required.`; return test ? test(v) : ""; }]);
    const urlTest = (v) => /^https?:\/\/\S+$/i.test(v) ? "" : "The URL starts with https:// (or http:// for a server of your own).";
    const drawType = () => {
      fill(typeBox);
      if (type === "slack") {
        if (!mode) mode = K.segmented({ name: nid("mode"), label: "How it posts", value: d.mode || "webhook", onChange: () => { drawType(); dirty(); },
          options: [{ value: "webhook", label: "Incoming webhook", hint: "One channel, the simplest.", icon: "external" }, { value: "bot", label: "Bot token", hint: "Any channel the app is in; replies in threads.", icon: "key" }] });
        typeBox.append(F({ label: "How it posts", tip: TIP.mode, control: mode }));
        if (mode.value === "bot") {
          token = token || secretBox(keepText || "xoxb-…");
          channel = channel || K.input({ value: d.channel || "", placeholder: "#soc-alerts" });
          apiURL = apiURL || K.input({ value: d.api_url || "", placeholder: "https://slack.com/api", class: "kit-input kit-mono" });
          const tf = F({ label: "Bot token", hint: "Kept encrypted with the master key; never shown again.", control: token });
          secretRule(tf, "The bot token", (v) => /^xox[a-z]-/.test(v) ? "" : "A bot token starts with xoxb-.");
          const cf = F({ label: "Channel", hint: "#name, or the channel's ID (C0123ABCD).", control: channel });
          rules.push([cf, () => channel.value.trim() ? "" : "Name the channel."]);
          typeBox.append(el("div", { class: "kit-grid two" }, tf, cf), F({ label: "Web API URL", tip: TIP.apiURL, hint: "Leave empty for Slack; GovSlack's is https://slack-gov.com/api.", control: apiURL }));
        } else {
          url = url || secretBox(keepText || "https://hooks.slack.com/services/…");
          const uf = F({ label: "Webhook URL", hint: "Kept encrypted with the master key; never shown again.", control: url });
          secretRule(uf, "The webhook URL", urlTest);
          typeBox.append(uf);
        }
      } else if (type === "teams") {
        url = url || secretBox(keepText || "https://…logic.azure.com/workflows/…");
        const uf = F({ label: "Workflow URL", hint: "The URL the workflow's webhook trigger gives. Kept encrypted; never shown again.", control: url });
        secretRule(uf, "The workflow URL", urlTest);
        typeBox.append(uf);
      } else if (type === "pagerduty") {
        key = key || secretBox(keepText || "32 letters and digits");
        region = region || K.segmented({ name: nid("region"), label: "Service region", value: d.region || "us",
          options: [{ value: "us", label: "US", hint: "events.pagerduty.com" }, { value: "eu", label: "EU", hint: "events.eu.pagerduty.com" }, { value: "custom", label: "Another URL", hint: "A proxy of your own." }] });
        endpoint = endpoint || K.input({ value: d.endpoint || "", placeholder: "https://pd-proxy.example.com/v2/enqueue", class: "kit-input kit-mono" });
        const kf = F({ label: "Integration key", hint: "From the service's Events API V2 integration. Kept encrypted; never shown again.", control: key });
        secretRule(kf, "The integration key", (v) => /^[A-Za-z0-9]{32}$/.test(v) ? "" : "The key is 32 letters and digits.");
        const ef = F({ label: "Events URL", hint: "Where the events go instead of PagerDuty's own.", control: endpoint });
        rules.push([ef, () => region.value === "custom" && !/^https?:\/\/\S+$/i.test(endpoint.value.trim()) ? "Give the URL events go to." : ""]);
        ef.hidden = region.value !== "custom";
        region.addEventListener("change", () => { ef.hidden = region.value !== "custom"; });
        typeBox.append(kf, F({ label: "Service region", tip: TIP.region, control: region }), ef);
      } else {
        format = format || K.segmented({ name: nid("format"), label: "Message format", value: d.format || "slack",
          options: [{ value: "slack", label: "Slack-compatible", hint: "Mattermost, Rocket.Chat." }, { value: "text", label: "Text only", hint: "Google Chat, and anything taking {\"text\"}." }] });
        url = url || secretBox(keepText || "https://chat.example.com/hooks/…");
        const uf = F({ label: "Webhook URL", hint: "Kept encrypted with the master key; never shown again.", control: url });
        secretRule(uf, "The webhook URL", urlTest);
        typeBox.append(F({ label: "Message format", tip: TIP.format, control: format }), uf);
      }
      fill(guideBox, guide(type, mode ? mode.value : "", format ? format.value : "slack"));
    };
    drawType();
    if (format) format.addEventListener("change", () => { fill(guideBox, guide(type, "", format.value)); });

    // What it takes.
    const sevs = sevChecks(d.severities);
    const followDefault = d.follow == null ? true : !!d.follow;
    const followText = { pagerduty: ["Follow the inbox items", "Acknowledge an incident when someone takes its item; resolve it when the item closes."],
      slack: ["Follow the inbox items", "With a bot token, an item's later firings and its resolution reply in its thread."],
      teams: ["Follow the inbox items", "Nothing follows in Teams yet: each firing is its own card."], chat: ["Follow the inbox items", "Nothing follows in a chat webhook: each firing is its own message."] }[type];
    const followW = switchOf({ label: followText[0], desc: followText[1], checked: followDefault });
    const follow = followW.input;
    const perMinW = K.numberUnit({ value: d.per_minute || (data.defaults || {}).per_minute || 30, min: 1, max: (data.limits || {}).per_minute || 600, unit: "a minute" });
    const perMin = perMinW.control;
    const perF = F({ label: "At most", tip: TIP.rate, hint: "Past it a message waits, then is dropped.", control: perMinW });
    rules.push([perF, () => { const n = Number(perMin.value); return n >= 1 && n <= 600 ? "" : "1 to 600."; }]);
    const retries = K.select({ value: String(d.retries == null ? 2 : d.retries), options: [["0", "None"], ["1", "1 retry"], ["2", "2 retries"], ["3", "3 retries"], ["4", "4 retries"], ["5", "5 retries"]] });
    const disabledW = switchOf({ label: "Turned on", desc: "Off keeps the destination and its actions, and sends nothing.", checked: !d.disabled });
    const disabled = disabledW.input;
    const internalW = switchOf({ label: "An internal service", desc: "A server inside your network, such as a self-hosted chat.", checked: !!d.internal });
    const internal = internalW.input;
    const sw = (w, t, label) => el("div", { class: "nf-switchrow" }, w, t ? K.tip(t, label) : null);
    const takes = el("div", { class: "kit-form" },
      groupField({ label: "Severities it takes", tip: TIP.severities, hint: "Only these reach it, whatever an alert's action says; all ticked is every one.", control: sevs }),
      el("div", { class: "kit-grid" }, perF, F({ label: "Tries after a failure", tip: TIP.retries, hint: "After 1, 4 and 16 seconds.", control: retries })),
      el("div", { class: "nf-switches" }, sw(followW, TIP.follow, "About following the inbox items"), sw(disabledW), sw(internalW, TIP.internal, "About internal services")));

    const buildBody = () => {
      const b = { name: name.value.trim(), description: desc.value.trim(), type, severities: sevs.value, per_minute: Number(perMin.value) || 0, retries: Number(retries.value), disabled: !disabled.checked, internal: internal.checked };
      if (!follow.checked) b.follow = false;
      if (type === "slack") {
        b.mode = mode.value;
        if (b.mode === "bot") { b.token = token.input.value.trim(); b.channel = channel.value.trim(); b.api_url = apiURL.value.trim(); } else b.url = url.input.value.trim();
      } else if (type === "pagerduty") { b.routing_key = key.input.value.trim(); b.region = region.value; b.endpoint = endpoint.value.trim(); } else { b.url = url.input.value.trim(); if (type === "chat") b.format = format.value; }
      if (editing) b.id = d.id;
      return b;
    };
    const initial = JSON.stringify(buildBody());
    let isDirty = false;
    const state = el("span", { class: "sv-save-state", "aria-live": "polite" });
    const drawState = () => { state.className = "sv-save-state" + (isDirty ? " dirty" : ""); fill(state, el("i", { class: "dot", "aria-hidden": "true" }), isDirty ? "Unsaved changes" : editing ? "No changes" : "Not saved yet"); };
    function dirty() { isDirty = JSON.stringify(buildBody()) !== initial; drawState(); }
    const msg = el("div", { class: "sv-save-msg", role: "alert" });
    const validate = () => {
      let first = null;
      for (const [w, test] of rules) { const hidden = !w.isConnected || w.closest("[hidden]"); const m = hidden ? "" : test(); w.setError(m); if (m && !first) first = w; }
      if (first) first.focusTarget.focus();
      return !first;
    };
    const flowBox = el("div");
    const testBtn = btn("Send a test", { icon: "send", title: "Sends a test message with the settings as they are in the form, saved or not", onclick: () => {
      if (!validate()) return;
      testFlow(flowBox, { draft: buildBody(), action: { rows: 3, fields: ["user", "host"], mention: "" } }, name.value.trim() || TYPES[type].name);
      flowBox.scrollIntoView({ block: "nearest" });
    } });
    const save = btn(editing ? "Save changes" : "Add destination", { kind: "primary", icon: "check", type: "submit" });
    const cancel = btn("Cancel", { kind: "ghost", onclick: () => { if (isDirty && !confirm("Leave without saving your changes?")) return; go(editing ? "#settings/destinations/" + enc(d.id) : "#settings/destinations"); } });
    const bar = el("div", { class: "sv-savebar" }, el("div", { class: "sv-savebar-in" }, state, msg, el("span", { class: "spacer" }), testBtn, cancel, save));
    const form = el("form", { class: "nf-form", autocomplete: "off", novalidate: "novalidate" },
      sec({ id: "nf-where", title: "Where it goes", icon: type, iconClass: "nf-kindbadge t-" + type, intro: editing ? "Leave a secret empty to keep the stored one." : "Name it, and paste what the product gave you. The guide beside the form says where to find it.",
        children: [el("div", { class: "kit-form" }, where, typeBox)] }),
      sec({ id: "nf-takes", title: "What it takes", icon: "route", intro: "Which severities reach it, how fast, and how hard to try.", children: [takes] }),
      flowBox, bar);
    form.addEventListener("input", dirty); form.addEventListener("change", dirty);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      fill(msg);
      if (!validate()) { msg.textContent = "A field needs a look."; return; }
      save.disabled = true;
      const body = buildBody();
      const r = editing ? await api("/api/destinations/" + enc(d.id), { method: "PUT", body }) : await api("/api/destinations", { body });
      save.disabled = false;
      if (!r.ok) { msg.textContent = r.body.error; return; }
      isDirty = false;
      invalidate();
      go("#settings/destinations/" + enc(r.body.destination.id) + (editing ? "" : "?added=1"));
    });
    fill(box, el("div", { class: "kit-page nf-page t-" + type },
      crumbs(el("a", { href: "#settings/destinations", text: "Chat and paging" }), editing ? el("a", { href: "#settings/destinations/" + enc(d.id), text: d.name }) : el("a", { href: "#settings/destinations/new", text: "New" }),
        el("span", { "aria-current": "page", text: editing ? "Edit" : TYPES[type].name })),
      head({ title: editing ? `Edit ${d.name}` : `New ${TYPES[type].name} destination`, lead: TYPES[type].blurb, docs: "NOTIFICATIONS.md" }, type, type),
      el("div", { class: "nf-form-layout" }, form, guideBox)));
    drawState();
    name.focus();
  }

  async function renderDetail(box, id) {
    fill(box, spinner("Loading…"));
    const r = await api("/api/destinations/" + enc(id));
    if (!r.ok) return failed(box, r.body.error);
    const d = r.body.destination, st = d.stats || {}, log = r.body.deliveries || [];
    const mayEdit = can("settings.write");
    const flowBox = el("div");
    const added = /[?&]added=1/.test(location.hash);
    const testReq = { destination: d.id, action: { rows: 3, fields: ["user", "host"] } };
    const toggleOn = async () => {
      const body = { ...d, disabled: !d.disabled };
      delete body.stats; delete body.used_by;
      const res = await api("/api/destinations/" + enc(d.id), { method: "PUT", body });
      if (!res.ok) { fill(flowBox, K.callout({ state: "error", text: res.body.error })); return; }
      invalidate(); renderDetail(box, id);
    };
    const actions = [
      btn("Send test", { kind: "primary", icon: "send", onclick: () => testFlow(flowBox, testReq, d.name) }),
      mayEdit ? btn("Edit", { icon: "pencil", onclick: () => go("#settings/destinations/" + enc(d.id) + "/edit") }) : null,
      mayEdit ? btn(d.disabled ? "Turn on" : "Turn off", { kind: "ghost", icon: "power", onclick: toggleOn }) : null,
      mayEdit ? btn("Delete", { kind: "ghost danger", icon: "trash", onclick: () => deleteFlow(flowBox, d) }) : null].filter(Boolean);
    const header = head({ title: d.name, actions,
      lead: el("span", { class: "nf-lead" }, el("span", { class: "nf-lead-where" }, icon(d.type === "pagerduty" ? "route" : "send"), `${d.type_name} · ${whereText(d)}`), chipOf(d), d.description ? el("span", { class: "nf-lead-desc", text: d.description }) : null) }, d.type, d.type);

    // The status row.
    const last = st.last;
    const lost = (st.failed || 0) + (st.rate_limited || 0);
    const lastState = !last ? "off" : { sent: "ok", failed: "error", rate_limited: "warn", skipped: "off" }[last.status] || "off";
    const cards = K.statusRow([
      card({ state: d.disabled ? "off" : lastState, stateText: d.disabled ? "Off" : last ? STATUS_TEXT[last.status] || last.status : "None yet", icon: "clock", title: "Last delivery",
        value: last ? ago(last.at).replace(/^./, (c) => c.toUpperCase()) : "None yet", detail: last ? (last.error || `${KIND_TEXT[last.kind] || last.kind}${last.title ? ": " + last.title : ""}`) : "Send a test to see it arrive.",
        action: !last ? { label: "Send test", icon: "play", onClick: () => testFlow(flowBox, testReq, d.name) } : null }),
      card({ state: st.sent ? "ok" : "off", stateText: st.sent ? "Delivering" : "Quiet", icon: "send", title: "Sent, last day", value: fmtNum(st.sent || 0),
        detail: st.last_ok && isSet(st.last_ok) ? "Last one " + ago(st.last_ok) + "." : "None yet.", extra: spark(st.hours, d.type) }),
      card({ state: lost ? "error" : "ok", stateText: lost ? "Some lost" : "None lost", icon: "alert", title: "Not delivered", value: fmtNum(lost),
        detail: st.rate_limited ? `${fmtNum(st.rate_limited)} rate limited; ${fmtNum(st.retried || 0)} needed a retry.` : `Failed or dropped in the last day; ${fmtNum(st.retried || 0)} needed a retry.` }),
      card({ state: d.follow === false || !(d.type === "pagerduty" || d.type === "slack" && d.mode === "bot") ? "off" : "info", stateText: d.follow === false ? "Off" : d.type === "pagerduty" || d.type === "slack" && d.mode === "bot" ? "On" : "Not here", icon: "route", title: "Following", value: fmtNum(r.body.following || 0),
        detail: d.type === "pagerduty" ? "Open incidents on inbox items." : d.type === "slack" && d.mode === "bot" ? "Threads on open items." : "Nothing follows in this product." }),
      card({ state: "info", stateText: "Limits", icon: "gauge", title: "Rate limit", value: `${fmtNum(d.per_minute || 30)} a minute`,
        detail: `${plural((d.retries == null ? 2 : d.retries), "retry", "retries")} after a failure; ${sevText(d.severities)}.` }),
    ]);

    // The log, filtered by status and alert.
    const lfl = { status: "", alert: "", shown: 25 };
    const alerts = [...new Set(log.map((x) => x.alert).filter(Boolean))].sort();
    const alertSel = K.select({ attrs: { "aria-label": "Alert" }, options: [["", "Every alert"], ...alerts.map((a) => [a, a])] });
    const counts = {};
    for (const x of log) counts[x.status] = (counts[x.status] || 0) + 1;
    const chipBox = el("div", { class: "nf-chips", role: "group", "aria-label": "Status" });
    const tableBox = el("div");
    const drawChips = () => fill(chipBox, ...[["", "All", log.length], ...["sent", "failed", "rate_limited", "skipped"].filter((s) => counts[s]).map((s) => [s, STATUS_TEXT[s], counts[s]])].map(([s, t, n]) =>
      el("button", { type: "button", class: "nf-chip", "aria-pressed": String(lfl.status === s), onclick: () => { lfl.status = s; lfl.shown = 25; drawChips(); drawLog(); } }, t, el("span", { class: "n", text: String(n) }))));
    const drawLog = () => {
      const all = log.filter((x) => (!lfl.status || x.status === lfl.status) && (!lfl.alert || x.alert === lfl.alert));
      const rows = all.slice(0, lfl.shown);
      const more = all.length > rows.length ? btn(`Show ${fmtNum(Math.min(50, all.length - rows.length))} more of ${fmtNum(all.length - rows.length)}`, { kind: "ghost", size: "sm", onclick: () => { lfl.shown += 50; drawLog(); } }) : null;
      if (!rows.length) {
        fill(tableBox, log.length ? K.emptyState({ art: "empty", title: "No deliveries match", text: "Try another status or alert." })
          : K.emptyState({ art: "history", title: "Nothing sent yet", text: "Send a test, or add it to an alert's actions.", action: { label: "Send test", icon: "play", onClick: () => testFlow(flowBox, testReq, d.name) } }));
        return;
      }
      fill(tableBox, el("div", { class: "sv-tablewrap flat" }, el("table", { class: "sv-table nf-log" },
        el("thead", null, el("tr", null, ...["Time", "What", "Status", "Tries", "Answer", "Took"].map((h, i) => el("th", { class: ["c-time", "", "c-status", "c-tries", "c-code", "c-took"][i], text: h })))),
        el("tbody", null, ...rows.map((x) => el("tr", null,
          el("td", { class: "c-time" }, el("time", { datetime: x.at, title: fmtTime(x.at).slice(0, 23), text: ago(x.at) })),
          el("td", null, el("div", null, x.alert ? el("a", { href: "#saved/" + enc(x.alert), text: x.title || x.alert }) : el("span", { text: x.title || KIND_TEXT[x.kind] || x.kind })),
            el("div", { class: "kind" }, KIND_TEXT[x.kind] || x.kind, x.severity ? " · " + x.severity : "", x.by ? " · by " + x.by : "", ...(x.items || []).slice(0, 4).flatMap((n) => [" · ", el("a", { href: "#inbox/" + n, text: "#" + n })]), (x.items || []).length > 4 ? ` · ${x.items.length - 4} more` : ""),
            x.error ? el("div", { class: "err", text: x.error }) : null),
          el("td", { class: "c-status" }, logPill(x.status)),
          el("td", { class: "c-tries", text: x.attempts ? String(x.attempts) : "" }),
          el("td", { class: "c-code", text: x.code ? String(x.code) : "" }),
          el("td", { class: "c-took", text: x.ms != null ? (x.ms < 1000 ? Math.round(x.ms) + " ms" : (x.ms / 1000).toFixed(1) + " s") : "" })))))), more);
    };
    alertSel.addEventListener("change", () => { lfl.alert = alertSel.value; drawLog(); });
    drawChips(); drawLog();
    const logSec = sec({ id: "nf-log", title: "Deliveries", icon: "clock", status: !log.length ? { state: "off", text: "None yet" } : counts.failed ? { state: "warn", text: `${fmtNum(counts.failed)} failed of ${fmtNum(log.length)}` } : { state: "ok", text: plural(log.length, "delivery", "deliveries") },
      actions: [btn("", { kind: "ghost", size: "sm", icon: "refresh", label: "Refresh", title: "Refresh", onclick: () => renderDetail(box, id) })],
      intro: "The last 300 messages: when, about what, how it went, how many tries, the answer's status code. Never the secret, never the message.",
      children: [el("div", { class: "nf-toolbar" }, chipBox, alerts.length ? alertSel : null), tableBox] });

    const facts = K.kvGrid([["Type", d.type_name], ["Sends to", d.target], ["Secret", d.secret_set ? "Set, encrypted, never shown" : "Not set"], ["Severities", sevText(d.severities)],
      ["Follows items", d.follow === false ? "No" : d.type === "pagerduty" ? "Acknowledges and resolves" : d.type === "slack" && d.mode === "bot" ? "Replies in threads" : "Nothing to follow"],
      ["Internal service", d.internal ? "Yes: may reach private addresses" : "No"],
      ["Added", `${fmtTime(d.created_at).slice(0, 16)} by ${d.created_by || "?"}`], d.updated_at !== d.created_at ? ["Changed", `${ago(d.updated_at)} by ${d.updated_by || "?"}`] : null].filter((p) => p && p[1] != null && p[1] !== ""));
    const settingsSec = sec({ id: "nf-settings", title: "Settings", icon: "lock", actions: mayEdit ? [btn("Edit", { size: "sm", icon: "pencil", onclick: () => go("#settings/destinations/" + enc(d.id) + "/edit") })] : null, children: [facts] });
    const used = d.used_by || [];
    const usedSec = sec({ id: "nf-used", title: "What sends here", icon: "bell", status: used.length ? { state: "ok", text: String(used.length) } : { state: "off", text: "Nothing" },
      children: [used.length ? el("ul", { class: "nf-used-list" }, ...used.map((u) => el("li", null,
        el("span", { class: "nf-used-icon" }, icon(u.kind === "inbox" ? "bell" : u.kind === "detection" ? "shield" : "alert")),
        el("div", null,
          u.kind === "inbox" ? el("a", { href: "#inbox", text: u.title }) : el("a", { href: u.kind === "detection" ? "#detections/" + enc(u.id === "intel-match" ? "threat-intel" : u.id.replace(/^sigma-/, "")) : "#saved/" + enc(u.id), text: u.title }),
          el("div", { class: "kit-hint", text: u.kind === "inbox" ? "the inbox settings" : `${u.kind}${u.severity ? " · " + u.severity : ""}${u.enabled ? "" : " · schedule off"}${u.owner ? " · " + u.owner : ""}` })))))
        : K.emptyState({ art: "target", title: "Nothing sends here yet", text: "Add it from an alert's actions (Saved searches, Edit, Actions), a detection's panel, or the inbox's settings." })] });
    const pvBox = el("div", null, spinner("Drawing a sample…"));
    const pvSec = sec({ id: "nf-sample", title: "A sample message", icon: "eye", intro: "How an alert's message looks here, drawn from a made-up firing.", children: [pvBox] });
    api("/api/destinations/preview", { body: testReq }).then((pv) => fill(pvBox, pv.ok ? previewView(pv.body) : K.callout({ state: "error", text: pv.body.error })));

    fill(box, el("div", { class: "kit-page nf-page" },
      crumbs(el("a", { href: "#settings/destinations", text: "Chat and paging" }), el("span", { "aria-current": "page", text: d.name })),
      header,
      added ? K.callout({ state: "ok", title: "Added.", text: "Send a test to see it arrive, then pick it in an alert's actions." }) : null,
      flowBox, cards, el("div", { class: "nf-cols" }, el("div", { class: "nf-side" }, logSec), el("div", { class: "nf-side" }, usedSec, pvSec, settingsSec))));
  }

  // Delete: what sends to it, then a confirm (typing the name when
  // something does), then the job: each alert loses the action, the
  // destination goes.
  function deleteFlow(box, d) {
    const used = d.used_by || [];
    const steps = el("ol", { class: "nf-steps" }, el("li", { class: "done", text: "What uses it" }), el("li", { class: "on", text: "Confirm" }), el("li", { text: "Delete" }));
    const close = btn("", { kind: "ghost", size: "sm", icon: "x", label: "Close", onclick: () => fill(box) });
    const nameIn = K.input({ placeholder: d.name, "aria-label": "The destination's name" });
    const go2 = btn(used.length ? `Take it off ${plural(used.length, "user")} and delete` : "Delete", { kind: "primary danger", icon: "trash", disabled: used.length > 0 });
    nameIn.addEventListener("input", () => { go2.disabled = nameIn.value.trim() !== d.name; });
    const out = el("div");
    const body = el("div", { class: "nf-flow-body" },
      used.length ? el("div", null, el("p", { text: `${plural(used.length, "thing sends", "things send")} here. Deleting takes its action off each, as a change of its own in the configuration history:` }),
        el("ul", { class: "nf-used" }, ...used.map((u) => el("li", { text: `${u.title} (${u.kind})` }))))
        : el("p", { text: "Nothing sends here. Its delivery log goes with it; open incidents in PagerDuty stay open there." }),
      el("div", { class: "nf-confirm" }, used.length ? K.field({ label: "Type the name to go ahead", control: nameIn }) : null, go2, btn("Cancel", { kind: "ghost", onclick: () => fill(box) })), out);
    fill(box, el("section", { class: "nf-flow is-danger kit-rise", "aria-label": "Delete the destination" }, el("div", { class: "nf-flow-head" }, el("h3", null, icon("trash"), el("span", { text: `Delete ${d.name}` })), close), steps, body));
    (used.length ? nameIn : go2).focus();
    go2.addEventListener("click", async () => {
      go2.disabled = true;
      steps.children[1].className = "done"; steps.children[2].className = "on";
      fill(out, spinner(used.length ? `Taking it off ${plural(used.length, "user")}, then deleting…` : "Deleting…"));
      const r = await api("/api/destinations/" + enc(d.id) + (used.length ? "?detach=1" : ""), { method: "DELETE" });
      if (!r.ok) { fill(out, K.callout({ state: "error", text: r.body.error })); go2.disabled = false; return; }
      steps.children[2].className = "done";
      invalidate();
      go("#settings/destinations");
    });
  }

  // ---- the action editor (the alert editor and the Detections panel) -------------------
  // x is the action, changed in place; opts.alert() is the alert as the
  // editor has it (for the preview's sample), opts.alertId its id,
  // opts.onChange is called on every change. Answers the body and the
  // rules to check on save.
  function actionEditor(x, opts = {}) {
    const type = x.type;
    const rules = [];
    const body = el("div", { class: "nf-act" });
    const changed = () => { if (opts.onChange) opts.onChange(); schedulePreview(); };
    const destSel = el("select", { "aria-label": "Destination" });
    const destF = field("Destination", el("div", { class: "nf-dest-line" }, destSel,
      can("settings.write") ? btn("New", { kind: "ghost", size: "sm", icon: "plus", href: "#settings/destinations/new/" + type, title: "Add a " + TYPES[type].name + " destination (Settings, Chat and paging)" }) : null), null, { span: true, input: destSel });
    rules.push([destF, () => destSel.value ? "" : `Pick a ${TYPES[type].name} destination.`]);
    const note = el("div");
    (async () => {
      const data = await load();
      const mine = (data.destinations || []).filter((d) => d.type === type);
      fill(destSel, el("option", { value: "", text: mine.length ? "Choose…" : "No " + TYPES[type].name + " destination yet" }),
        ...mine.map((d) => el("option", { value: d.id, text: `${d.name} · ${whereText(d)}${d.disabled ? " (off)" : ""}` })));
      if (x.destination && !mine.some((d) => d.id === x.destination)) destSel.append(el("option", { value: x.destination, text: `${x.destination} (gone)` }));
      if (!x.destination && mine.length === 1) { x.destination = mine[0].id; if (opts.onChange) opts.onChange(); }
      destSel.value = x.destination || "";
      const d = mine.find((y) => y.id === destSel.value);
      fill(note, !mine.length ? el("div", { class: "sv-banner warn" }, icon("info"), el("div", { class: "sv-banner-text" }, el("strong", { text: `No ${TYPES[type].name} destination yet` }),
        el("div", null, can("settings.write") ? el("span", null, "Add one under ", el("a", { href: "#settings/destinations/new/" + type, text: "Settings, Chat and paging" }), ", then pick it here.") : "An administrator adds them under Settings, Chat and paging.")))
        : d && d.severities && d.severities.length ? el("p", { class: "sv-hint" }, `${d.name} takes ${sevText(d.severities).toLowerCase()}.`) : null);
      schedulePreview();
    })();
    destSel.addEventListener("change", () => { x.destination = destSel.value; changed(); });

    const grid = el("div", { class: "nf-act-grid" }, destF, el("div", { class: "span" }, note));
    if (type !== "pagerduty") {
      const mention = el("input", { value: x.mention || "", placeholder: type === "slack" ? "@here U0123ABCD" : type === "teams" ? "oncall@example.com" : "@all", autocomplete: "off" });
      mention.addEventListener("input", () => { x.mention = mention.value; changed(); });
      const mf = field("Mention", mention, TYPES[type].mention);
      rules.push([mf, () => mention.value.length > 200 ? "Up to 200 characters." : ""]);
      grid.append(mf);
    }
    const fields = el("input", { value: (x.fields || []).join(", "), placeholder: "user, src_ip, host", autocomplete: "off", class: "mono" });
    fields.addEventListener("input", () => { x.fields = fields.value.split(",").map((t) => t.trim()).filter(Boolean); changed(); });
    const ff = field("Include fields", fields, "Each with its commonest values over the rows: host web-1 (12), web-2 (3).");
    rules.push([ff, () => (x.fields || []).length > 10 ? "Up to 10 fields." : (x.fields || []).some((f) => !/^[A-Za-z_][A-Za-z0-9_.:@-]*$/.test(f)) ? "Field names only, separated by commas." : ""]);
    grid.append(ff);
    const rows = seg("rows", [["0", "None"], ["3", "3"], ["5", "5"], ["10", "10"], ["20", "20"]], String(x.rows || 0), "");
    if (![0, 3, 5, 10, 20].includes(x.rows || 0)) rows.append(el("span", { class: "sv-hint", text: ` ${x.rows} now` }));
    rows.addEventListener("change", () => { x.rows = Number(rows.value); changed(); });
    grid.append(field("Include the first rows", rows, type === "teams" ? "As a table on the card, six columns at most." : type === "pagerduty" ? "In the incident's custom details." : "As a monospaced table, six columns at most.", { group: true }));
    const sevs = sevChecks(x.severities);
    sevs.addEventListener("change", () => { x.severities = sevs.value; changed(); });
    grid.append(field("Send at these severities", sevs, "Severity routing: untick the ones this action leaves to others, say only high and critical to page.", { span: true, group: true }));
    if (type === "pagerduty") {
      const res = seg("resolve", [["inbox", "When the item closes", "Acknowledged when taken"], ["clear", "When the condition clears", "The next quiet run"], ["never", "Never", "Resolve it in PagerDuty"]], x.resolve || "inbox", "cards");
      res.addEventListener("change", () => { x.resolve = res.value === "inbox" ? "" : res.value; changed(); });
      grid.append(field("Resolve the incident", res, "Each inbox item is one incident, with the item's dedup key; a firing kept out of the inbox resolves when its condition clears.", { span: true, group: true }));
    }

    // The preview, drawn on demand and kept in step with the options.
    const pvBox = el("div", { hidden: "hidden" });
    const flowBox = el("div");
    let open = false, timer = null;
    const req = () => ({ destination: x.destination, action: { mention: x.mention || "", fields: x.fields || [], rows: x.rows || 0, severities: x.severities || [], resolve: x.resolve || "", message: x.message || "" },
      alert: opts.alertId || "", search: opts.alert ? opts.alert() : null });
    async function drawPreview() {
      if (!open) return;
      if (!x.destination) { fill(pvBox, el("p", { class: "sv-hint", text: "Pick a destination to see the message." })); return; }
      fill(pvBox, spinner("Drawing…"));
      const r = await api("/api/destinations/preview", { body: req() });
      fill(pvBox, r.ok ? previewView(r.body) : el("p", { class: "error", text: r.body.error }));
    }
    function schedulePreview() { if (!open) return; clearTimeout(timer); timer = setTimeout(drawPreview, 450); }
    const pvBtn = btn("Preview", { icon: "eye", size: "sm", onclick: () => { open = !open; pvBox.hidden = !open; pvBtn.setAttribute("aria-expanded", String(open)); pvBtn.lastChild.textContent = open ? "Hide preview" : "Preview"; drawPreview(); } });
    pvBtn.setAttribute("aria-expanded", "false");
    const testBtn = btn("Send test", { icon: "send", size: "sm", onclick: () => {
      if (!x.destination) { destF.setError(`Pick a ${TYPES[type].name} destination.`); destSel.focus(); return; }
      const opt = destSel.selectedOptions[0];
      testFlow(flowBox, req(), opt ? opt.textContent.split(" · ")[0] : x.destination);
    } });
    body.append(grid, el("div", { class: "nf-act-foot" }, pvBtn, testBtn), pvBox, flowBox);
    return { body, rules };
  }

  // How a chat or paging action reads on an alert's page.
  function describe(x, dests) {
    const d = (dests || []).find((y) => y.id === x.destination);
    const parts = [d ? `${d.name} · ${whereText(d)}` : `${x.destination} (no such destination)`];
    if (x.mention) parts.push(x.mention);
    if ((x.fields || []).length) parts.push("fields " + x.fields.join(", "));
    if (x.rows) parts.push(`the first ${x.rows} rows`);
    if ((x.severities || []).length) parts.push(sevText(x.severities).toLowerCase());
    if (x.type === "pagerduty") parts.push({ clear: "resolved when the condition clears", never: "never resolved from here" }[x.resolve] || "resolved with its inbox item");
    return parts.join(" · ");
  }

  // ---- the Detections panel's section ---------------------------------------------------
  // The rule's chat and paging actions, each a card from actionEditor;
  // its other actions are listed and edited on its saved search's page.
  function detectionSection(d, writer, done) {
    const acts = (d.actions || []).filter((a) => TYPES[a.type]).map((a) => ({ ...a }));
    const others = (d.actions || []).filter((a) => !TYPES[a.type]);
    const box = el("div", { class: "sv-form nf-det" });
    const list = el("div", { class: "sv-actions" });
    let rules = [];
    const msg = el("div", { class: "msg", role: "status" });
    let dirty = false;
    const save = el("button", { type: "button", class: "primary small", text: "Save the actions", disabled: "disabled" });
    const mark = () => { dirty = true; save.disabled = false; };
    const search = () => ({ id: d.search_id || "sigma-" + d.id, title: d.title, query: d.query, alert: { severity: (d.effective || {}).severity || "medium", condition: "results" }, detection: d.id, attack: d.attack || [] });
    const draw = () => {
      rules = [];
      if (!acts.length) { fill(list, el("div", { class: "sv-act-empty" }, icon("bell"), el("span", { text: "No chat or paging yet: a firing goes to index=_alerts and the inbox." }))); return; }
      fill(list, ...acts.map((x, i) => {
        const ed = actionEditor(x, { onChange: mark, alertId: d.search_id || "sigma-" + d.id, alert: search });
        rules.push(...ed.rules);
        const remove = writer ? el("button", { type: "button", class: "sv-icon-btn", "aria-label": "Remove: " + TYPES[x.type].action, title: "Remove", onclick: () => { acts.splice(i, 1); mark(); draw(); } }, icon("x")) : null;
        return el("div", { class: "sv-act-card" }, el("div", { class: "sv-act-head" }, typeIcon(x.type), el("div", { class: "sv-act-text" }, el("div", { class: "sv-act-title", text: TYPES[x.type].action }), el("div", { class: "sv-sub", text: TYPES[x.type].blurb })), remove),
          el("div", { class: "sv-act-body" }, ed.body));
      }));
      if (!writer) list.querySelectorAll("input, select").forEach((n) => { n.disabled = true; });
    };
    draw();
    const add = el("select", { "aria-label": "Add a chat or paging action" }, el("option", { value: "", text: "+ Add Slack, Teams, PagerDuty or chat…" }), ...ORDER.map((t) => el("option", { value: t, text: TYPES[t].action })));
    add.addEventListener("change", () => { if (!add.value) return; if (acts.length + others.length >= 10) { msg.textContent = "An alert has at most 10 actions."; return; } acts.push({ type: add.value, rows: 5, fields: [] }); add.value = ""; mark(); draw(); });
    save.addEventListener("click", async () => {
      let bad = 0;
      for (const [w, t] of rules) { const m = t(); w.setError(m); if (m) bad++; }
      if (bad) { msg.textContent = "A field needs a look."; msg.className = "msg bad"; return; }
      save.disabled = true;
      const body = { actions: acts.map((x) => ({ type: x.type, destination: x.destination, mention: x.mention || "", fields: x.fields || [], rows: x.rows || 0, severities: x.severities || [], resolve: x.resolve || "", message: x.message || "", mode: x.mode || "", limits: x.limits || undefined })) };
      const r = await api("/api/detections/" + enc(d.id), { method: "PUT", body });
      if (!r.ok) { msg.textContent = r.body.error; msg.className = "msg bad"; save.disabled = false; return; }
      dirty = false;
      if (done) done("Saved the actions." + (d.enabled ? " The saved search took them." : " They apply when the rule is turned on."));
    });
    box.append(el("p", { class: "muted small-note", text: "Post or page when the rule fires, each message linking to its inbox items. Severity routing and the preview are per action." }), list,
      others.length ? el("p", { class: "muted small-note" }, "Also: ", others.map((a) => a.type === "index" ? "index=_alerts" : a.type).join(", "), d.search ? el("span", null, ", set on ", el("a", { href: "#saved/" + enc(d.search), text: "its saved search" }), ".") : ".") : "",
      writer ? el("div", { class: "det-inline" }, add, save) : "", msg);
    box.isDirty = () => dirty;
    return box;
  }

  // ---- the inbox's notices, for its settings dialog ---------------------------------------
  const NOTICE_KINDS = [["assigned", "Assigned"], ["mention", "Mentions"], ["comment", "Comments"], ["status", "Status changes"], ["case", "Cases"], ["support", "Support replies"]];
  async function noticeFields(s) {
    const data = await load();
    const chats = (data.destinations || []).filter((d) => d.type !== "pagerduty");
    const sel = el("select", { class: "ib-input" }, el("option", { value: "", text: "Nowhere: the bell and email only" }), ...chats.map((d) => el("option", { value: d.id, text: `${d.name} (${d.type_name})` })));
    sel.value = s.destination || "";
    const kinds = el("div", { class: "nf-checks" }, ...NOTICE_KINDS.map(([k, t]) => {
      const c = el("input", { type: "checkbox", value: k });
      c.checked = (s.destination_kinds || ["assigned"]).includes(k);
      return el("label", { class: "nf-check" }, c, el("span", { text: t }));
    }));
    const sync = () => { kinds.hidden = !sel.value; };
    sel.addEventListener("change", sync); sync();
    const node = el("div", null, el("label", { class: "ib-label" }, "Post notices to a chat", sel), kinds,
      el("p", { class: "ib-hint" }, chats.length ? "Once per change, to the channel: an item given to someone, a mention, and the rest you tick. PagerDuty is for alerts, not notices." : "",
        !chats.length && can("settings.write") ? el("span", null, "No chat destination yet: ", el("a", { href: "#settings/destinations/new", text: "add one" }), ".") : null));
    return { node, value: () => ({ destination: sel.value, destination_kinds: sel.value ? [...kinds.querySelectorAll("input:checked")].map((c) => c.value) : [] }) };
  }

  window.LoglineNotify = { settings, actionEditor, detectionSection, noticeFields, describe, load, invalidate, TYPES, ORDER, icon, typeIcon };
})();
