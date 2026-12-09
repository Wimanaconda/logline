/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The alert inbox (docs/INBOX.md): every firing of a saved alert or a
   Sigma detection as an item to triage, grouped by rule and entity.
   Four views under one page: the inbox (views, facets, a filter bar, a
   list worked from the keyboard, bulk changes with a preview), an
   item (its events, entity summary, rule, timeline and comments, with
   the quick actions), the cases (a timeline of comments, notes, linked
   searches and events, and an export), and the metrics. It also runs
   the top bar's bell and the inbox count. Loaded after app.js, which
   hands over its helpers as window.Logline and routes #inbox here. The
   styles are the ib-* rules in inbox.css; the buttons, pills and cards
   are the Saved searches pages' sv-* ones. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtNum, fmtTime, ago, docLink } = L;
  const can = (c) => L.can(c);
  const enc = encodeURIComponent;
  const root = () => document.getElementById("page-inbox");
  const plural = (n, word, words) => `${fmtNum(n)} ${n === 1 ? word : (words || word + "s")}`;
  const isSet = (t) => !!t && !String(t).startsWith("0001-");
  const cap = (t) => t ? t.charAt(0).toUpperCase() + t.slice(1) : t;
  const reduced = () => window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const SEVS = ["critical", "high", "medium", "low", "info"];
  const STATUS = {
    new: ["New", "st-new"], in_progress: ["In progress", "st-prog"], resolved: ["Resolved", "st-done"],
    false_positive: ["False positive", "st-fp"], benign: ["Benign", "st-benign"],
  };
  const STATUS_ORDER = ["new", "in_progress", "resolved", "false_positive", "benign"];
  const closed = (s) => s === "resolved" || s === "false_positive" || s === "benign";
  const SOURCES = { detection: ["Detection", "shield"], alert: ["Alert", "bell"], health: ["Health check", "pulse"], intel: ["Threat intel", "shield"], support: ["Support", "lifebuoy"] };
  const REASONS = {
    resolved: ["Remediated", "Contained", "Expected activity", "Duplicate of another item"],
    false_positive: ["The rule matches too broadly", "Test activity", "A known tool", "Wrong data in the events"],
    benign: ["An authorized change", "Administrator activity", "A scheduled task", "A user who was told"],
  };
  const SNOOZES = [["1h", "For an hour", 3600], ["4h", "For 4 hours", 4 * 3600], ["tomorrow", "Until tomorrow, 09:00", 0], ["1w", "For a week", 7 * 86400]];
  const BUILTIN_VIEWS = [
    ["open", "Open", "status=open", "inbox"], ["mine", "Assigned to me", "status=open&assignee=mine", "user"],
    ["unassigned", "Unassigned", "status=open&assignee=none", "userx"], ["new", "New", "status=new", "spark"],
    ["urgent", "Critical and high", "status=open&severity=critical,high", "alert"], ["snoozed", "Snoozed", "status=open&snoozed=only", "clock"],
    ["closed", "Closed", "status=closed&snoozed=show", "check"], ["all", "Everything", "status=all&snoozed=show", "layers"],
  ];
  const LIST_KEYS = ["status", "severity", "assignee", "source", "rule", "tag"];

  // ---- icons ------------------------------------------------------------------------
  const ICONS = {
    inbox: ["M3.5 13.5l2.6-7.2A2 2 0 0 1 8 5h8a2 2 0 0 1 1.9 1.3l2.6 7.2", "M3.5 13.5V18a1.5 1.5 0 0 0 1.5 1.5h14a1.5 1.5 0 0 0 1.5-1.5v-4.5h-5l-1.5 2.5h-4L8.5 13.5z"],
    bell: ["M6 9a6 6 0 0 1 12 0c0 6 2.5 8 2.5 8h-17S6 15 6 9z", "M10 20.5a2.2 2.2 0 0 0 4 0"],
    shield: ["M12 3l7.5 3v5.5c0 4.7-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.8-7.5-9.5V6z"],
    pulse: ["M3 12h4l2.5-6 5 12 2.5-6h4"],
    user: [{ c: [12, 8, 3.8] }, "M4.5 20.5a7.5 7.5 0 0 1 15 0"],
    userx: [{ c: [10, 8, 3.6] }, "M3 20.5a7 7 0 0 1 12.5-4.3", "M17 15l4 4", "M21 15l-4 4"],
    users: [{ c: [9, 8, 3.5] }, "M2.5 20a6.5 6.5 0 0 1 13 0", "M16 4.6a3.5 3.5 0 0 1 0 6.8", "M18 14.2a6.5 6.5 0 0 1 3.5 5.8"],
    spark: ["M12 3v4", "M12 17v4", "M3 12h4", "M17 12h4", "M5.6 5.6l2.8 2.8", "M15.6 15.6l2.8 2.8", "M5.6 18.4l2.8-2.8", "M15.6 8.4l2.8-2.8"],
    alert: ["M12 3.5L2.5 20h19z", "M12 10v4.5", "M12 17.4v.1"],
    clock: [{ c: [12, 12, 9] }, "M12 7.5V12l3 2"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    layers: ["M12 3l9 5-9 5-9-5z", "M3 13l9 5 9-5"],
    search: [{ c: [11, 11, 6.5] }, "M20 20l-4.2-4.2"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    chevron: ["M6 9l6 6 6-6"],
    left: ["M15 6l-6 6 6 6"],
    right: ["M9 6l6 6-6 6"],
    plus: ["M12 5v14", "M5 12h14"],
    tag: ["M3.5 12.5V4.5a1 1 0 0 1 1-1h8l8 8-9 9z", { c: [8, 8, 1.3] }],
    folder: ["M3.5 6.5a1.5 1.5 0 0 1 1.5-1.5h4.5l2 2.5H19a1.5 1.5 0 0 1 1.5 1.5v8.5A1.5 1.5 0 0 1 19 19H5a1.5 1.5 0 0 1-1.5-1.5z"],
    external: ["M14 4h6v6", "M20 4l-9 9", "M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"],
    power: ["M12 3.5v8", "M6.6 6.6a7.5 7.5 0 1 0 10.8 0"],
    sliders: ["M4 6h10", "M18 6h2", "M4 12h4", "M12 12h8", "M4 18h12", "M20 18h0", { c: [16, 6, 2] }, { c: [10, 12, 2] }, { c: [18, 18, 2] }],
    trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 13h10l1-13", "M9 7V4h6v3"],
    dots: [{ c: [5, 12, 1.3] }, { c: [12, 12, 1.3] }, { c: [19, 12, 1.3] }],
    lifebuoy: [{ c: [12, 12, 9] }, { c: [12, 12, 4] }, "M5.6 5.6l3.6 3.6", "M14.8 14.8l3.6 3.6", "M18.4 5.6l-3.6 3.6", "M9.2 14.8l-3.6 3.6"],
    comment: ["M4 5.5A1.5 1.5 0 0 1 5.5 4h13A1.5 1.5 0 0 1 20 5.5v9a1.5 1.5 0 0 1-1.5 1.5H10l-4.5 4v-4h0A1.5 1.5 0 0 1 4 14.5z"],
    note: ["M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z", "M14 3v5h5", "M9 13h6", "M9 17h4"],
    link: ["M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1", "M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"],
    download: ["M12 4v11", "M7.5 10.5L12 15l4.5-4.5", "M5 19.5h14"],
    keyboard: [{ r: [2.5, 6, 19, 12, 2] }, "M6.5 10h.01", "M10 10h.01", "M13.5 10h.01", "M17 10h.01", "M7.5 14h9"],
    gear: [{ c: [12, 12, 3] }, "M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"],
    filter: ["M3.5 5h17l-6.5 8v6l-4 1.5V13z"],
    refresh: ["M20 11a8 8 0 0 0-14.6-4.5L4 8", "M4 4v4h4", "M4 13a8 8 0 0 0 14.6 4.5L20 16", "M20 20v-4h-4"],
    chart: ["M4 20V10", "M10 20V4", "M16 20v-7", "M3 20.5h18"],
    eye: ["M2.5 12s3.5-6.5 9.5-6.5 9.5 6.5 9.5 6.5-3.5 6.5-9.5 6.5S2.5 12 2.5 12z", { c: [12, 12, 2.8] }],
    bookmark: ["M7 3.5h10a1 1 0 0 1 1 1V21l-6-4-6 4V4.5a1 1 0 0 1 1-1z"],
    lock: [{ r: [5, 11, 14, 9.5, 2] }, "M8 11V8a4 4 0 0 1 8 0v3"],
    flag: ["M5 21V4", "M5 4.5h11l-2 4 2 4H5"],
    moon: ["M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z"],
    repeat: ["M17 2.5l3 3-3 3", "M4 11.5v-1a5 5 0 0 1 5-5h11", "M7 21.5l-3-3 3-3", "M20 12.5v1a5 5 0 0 1-5 5H4"],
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
    const cls = ["sv-btn", opts.kind || "", opts.size || "", opts.cls || ""].filter(Boolean).join(" ");
    const attrs = { class: cls, title: opts.title || null, "aria-label": opts.label || null, "aria-keyshortcuts": opts.keys || null };
    const kids = [opts.icon ? icon(opts.icon) : null, text ? el("span", { text }) : null, opts.kbd ? el("kbd", { class: "ib-kbd", text: opts.kbd }) : null, opts.caret ? icon("chevron", "sm") : null];
    if (opts.href) return el("a", { ...attrs, href: opts.href, target: opts.target || null, rel: opts.target ? "noopener noreferrer" : null }, ...kids);
    return el("button", { ...attrs, type: opts.type || "button", onclick: opts.onclick || null, disabled: opts.disabled ? "disabled" : null }, ...kids);
  }

  // ---- small parts --------------------------------------------------------------------
  const sevPill = (s) => el("span", { class: "sv-sev sev-" + (s || "info") }, el("i", { class: "dot", "aria-hidden": "true" }), cap(s || "info"));
  const statusPill = (s) => { const [t, c] = STATUS[s] || [s, "st-new"]; return el("span", { class: "ib-status " + c }, el("i", { class: "dot", "aria-hidden": "true" }), t); };
  const hue = (name) => { let h = 0; for (const ch of String(name)) h = (h * 31 + ch.charCodeAt(0)) >>> 0; return "c" + (1 + (h % 10)); };
  const initials = (name) => { const n = String(name).replace(/^role:/, ""); const parts = n.split(/[._@ -]+/).filter(Boolean); return ((parts[0] || "?")[0] + (parts[1] ? parts[1][0] : (parts[0] || "").slice(1, 2))).toUpperCase(); };
  function who(name, opts = {}) {
    if (!name) return el("span", { class: "ib-who none" }, el("span", { class: "ib-av nobody", "aria-hidden": "true" }, icon("user")), opts.short ? null : el("span", { text: "Unassigned" }));
    const team = name.startsWith("role:");
    const label = team ? name.slice(5) + " team" : (personName(name));
    return el("span", { class: "ib-who", title: team ? `Everyone with the ${name.slice(5)} role` : name },
      el("span", { class: "ib-av " + hue(name) + (team ? " team" : ""), "aria-hidden": "true" }, team ? icon("users") : initials(name)), opts.short ? null : el("span", { class: "ib-who-name", text: label }));
  }
  function personName(n) { const p = (st.people || []).find((x) => x.name === n); return p && p.display_name ? p.display_name : n; }
  const when = (iso, cls) => isSet(iso) ? el("time", { class: cls || null, datetime: iso, title: fmtTime(iso).slice(0, 19), text: ago(iso) }) : el("span", { class: "muted", text: "never" });
  function dur(s) {
    if (s == null || isNaN(s)) return "–";
    s = Math.max(0, Math.round(s));
    if (s < 60) return `${s} s`;
    if (s < 3600) return `${Math.round(s / 60)} min`;
    if (s < 86400) { let h = Math.floor(s / 3600), m = Math.round((s % 3600) / 60); if (m === 60) { h++; m = 0; } return m ? `${h} h ${m} min` : `${h} h`; }
    let d = Math.floor(s / 86400), h = Math.round((s % 86400) / 3600);
    if (h === 24) { d++; h = 0; }
    return h ? `${d} d ${h} h` : `${d} d`;
  }
  const since = (iso) => (Date.now() - new Date(iso).getTime()) / 1000;
  function entityChips(it, big) {
    const ent = it.entity || {};
    const keys = Object.keys(ent);
    if (!keys.length) return [el("span", { class: "ib-ent whole" + (big ? " big" : ""), text: it.overflow ? "other entities" : "the rule as a whole" })];
    return keys.map((k) => el("span", { class: "ib-ent" + (big ? " big" : "") }, el("span", { class: "k", text: k }), el("span", { class: "v", text: ent[k] })));
  }
  const techniques = (attack) => (attack || []).filter((a) => /^attack\.t\d/.test(a)).map((a) => a.slice(7).toUpperCase());
  function spark(hits, hours) {
    // The firings of the last day as a bar per hour, the latest on the right.
    const n = hours || 24, now = Date.now(), b = new Array(n).fill(0);
    for (const h of hits || []) {
      const age = (now - new Date(h.at).getTime()) / 3600000;
      if (age >= 0 && age < n) b[n - 1 - Math.floor(age)]++;
    }
    const peak = Math.max(1, ...b);
    return el("span", { class: "ib-spark", "aria-hidden": "true" }, ...b.map((v) => { const i = el("i", { class: v ? "on" : null }); if (v) i.style.height = Math.max(18, Math.round((v / peak) * 100)) + "%"; return i; }));
  }
  function searchHref(q, earliest, latest) {
    const p = new URLSearchParams();
    p.set("q", q); p.set("earliest", earliest || "-24h"); p.set("latest", latest || "now");
    return "#" + p.toString();
  }

  // ---- toasts, popovers and dialogs ---------------------------------------------------
  function toast(text, kind) {
    let box = document.getElementById("ib-toasts");
    if (!box) { box = el("div", { id: "ib-toasts", class: "ib-toasts", role: "status", "aria-live": "polite" }); document.body.append(box); }
    const t = el("div", { class: "ib-toast " + (kind || "ok") }, icon(kind === "bad" ? "alert" : "check"), el("span", { text }));
    box.append(t);
    setTimeout(() => { t.classList.add("out"); setTimeout(() => t.remove(), 300); }, kind === "bad" ? 7000 : 3500);
  }

  // A popover by an anchor: a list of choices, with a filter box when
  // asked, worked with the arrow keys, Enter, the number keys and Escape.
  let openPop = null;
  function closePop(focusBack) {
    if (!openPop) return;
    const { node, anchor, onKey, onDown } = openPop;
    node.remove();
    document.removeEventListener("keydown", onKey, true);
    document.removeEventListener("mousedown", onDown, true);
    if (anchor && anchor.setAttribute) anchor.setAttribute("aria-expanded", "false");
    openPop = null;
    if (focusBack && anchor && anchor.focus && document.body.contains(anchor)) anchor.focus();
  }
  function popover(anchor, opts) {
    closePop(false);
    const node = el("div", { class: "ib-pop" + (opts.wide ? " wide" : ""), role: "dialog", "aria-label": opts.title || "Choose" });
    const list = el("div", { class: "ib-pop-list", role: "menu" });
    let filterBox = null;
    const render = (q) => {
      const ql = (q || "").trim().toLowerCase();
      const items = opts.items().filter((x) => x.sep || !ql || (x.label + " " + (x.hint || "") + " " + (x.match || "")).toLowerCase().includes(ql));
      list.replaceChildren(...items.map((x, i) => {
        if (x.sep) return el("div", { class: "ib-pop-sep", text: x.sep });
        const b = el("button", { type: "button", role: "menuitem", tabindex: "-1", class: "ib-pop-item" + (x.current ? " current" : "") + (x.danger ? " danger" : ""),
          onclick: () => { closePop(false); x.onSelect(); } },
        x.lead || (x.icon ? icon(x.icon) : x.dot ? el("i", { class: "ib-pop-dot " + x.dot }) : el("i", { class: "ib-pop-dot none" })),
        el("span", { class: "ib-pop-text" }, el("span", { text: x.label }), x.hint ? el("span", { class: "ib-pop-hint", text: x.hint }) : null),
        x.current ? icon("check", "sm") : x.key ? el("kbd", { class: "ib-kbd", text: x.key }) : null);
        return b;
      }));
      if (!list.querySelector(".ib-pop-item")) list.append(el("div", { class: "ib-pop-empty", text: opts.empty || "Nothing matches." }));
    };
    if (opts.title) node.append(el("div", { class: "ib-pop-title", text: opts.title }));
    if (opts.filter) {
      filterBox = el("input", { type: "search", class: "ib-pop-filter", placeholder: opts.filter, "aria-label": opts.filter, autocomplete: "off" });
      filterBox.addEventListener("input", () => render(filterBox.value));
      node.append(filterBox);
    }
    node.append(list);
    if (opts.foot) node.append(opts.foot);
    render("");
    document.body.append(node);
    let r = (anchor && anchor.getBoundingClientRect) ? anchor.getBoundingClientRect() : null;
    // An anchor scrolled out of sight (a key pressed further down the
    // page) puts the popover near the top, in view.
    if (!r || r.bottom < 0 || r.top > window.innerHeight || (r.width === 0 && r.height === 0)) r = { left: window.innerWidth / 2 - 160, bottom: 72, top: 72 };
    const w = node.offsetWidth, h = node.offsetHeight;
    let left = Math.min(Math.max(8, r.left), window.innerWidth - w - 8);
    let top = r.bottom + 6;
    if (top + h > window.innerHeight - 8 && r.top - h - 6 > 8) top = r.top - h - 6;
    node.style.left = left + "px";
    node.style.top = Math.max(8, top) + "px";
    if (anchor && anchor.setAttribute) anchor.setAttribute("aria-expanded", "true");
    const items = () => [...list.querySelectorAll(".ib-pop-item")];
    const onKey = (e) => {
      const all = items(), i = all.indexOf(document.activeElement);
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closePop(true); return; }
      if (e.key === "ArrowDown") { e.preventDefault(); e.stopPropagation(); (all[i + 1] || all[0]).focus(); return; }
      if (e.key === "ArrowUp") { e.preventDefault(); e.stopPropagation(); if (i <= 0 && filterBox) filterBox.focus(); else (all[i - 1] || all[all.length - 1]).focus(); return; }
      if (e.key === "Enter" && document.activeElement === filterBox) { e.preventDefault(); e.stopPropagation(); if (all[0]) all[0].click(); return; }
      if (e.key === "Tab") { closePop(false); return; }
      if (!filterBox && /^[1-9]$/.test(e.key) && all[Number(e.key) - 1]) { e.preventDefault(); e.stopPropagation(); all[Number(e.key) - 1].click(); return; }
      if (document.activeElement !== filterBox && e.key.length === 1) e.stopPropagation();
    };
    const onDown = (e) => { if (!node.contains(e.target) && !(anchor && anchor.contains && anchor.contains(e.target))) closePop(false); };
    document.addEventListener("keydown", onKey, true);
    document.addEventListener("mousedown", onDown, true);
    openPop = { node, anchor, onKey, onDown };
    (filterBox || items()[0] || node).focus();
    return node;
  }

  // A modal dialog: a title, a body, a foot of buttons. Escape closes it.
  function dialog(title, body, foot, opts = {}) {
    const d = document.createElement("dialog");
    d.className = "ib-dialog" + (opts.wide ? " wide" : "");
    const h = el("h3", { text: title });
    const close = () => { if (d.open) d.close(); };
    d.append(el("header", { class: "ib-dialog-head" }, h, el("button", { type: "button", class: "sv-icon-btn ib-x", "aria-label": "Close", onclick: close }, icon("x"))),
      el("div", { class: "ib-dialog-body" }, ...(Array.isArray(body) ? body : [body])));
    if (foot) d.append(el("footer", { class: "ib-dialog-foot" }, ...foot));
    d.addEventListener("close", () => { d.remove(); if (opts.onClose) opts.onClose(); });
    d.addEventListener("keydown", (e) => e.stopPropagation());
    document.body.append(d);
    d.showModal();
    const first = d.querySelector("[autofocus]") || d.querySelector("textarea, input:not([type=checkbox]):not([type=radio]), select, .sv-btn.primary");
    if (first) first.focus();
    return { d, close };
  }

  // ---- the page's state ---------------------------------------------------------------
  const st = {
    view: "", params: new URLSearchParams(), data: null, people: null, roles: [], peopleAt: 0, views: [], cursor: -1, sel: new Set(),
    ids: [], itemId: 0, item: null, caseId: 0, cs: null, timer: null, metricsDays: 30, chart: null, live: null, casesFilter: "active", casesQ: "",
    density: (() => { try { return localStorage.getItem("ib-density") || "comfortable"; } catch (e) { return "comfortable"; } })(),
    gPending: false, railOpen: false,
  };
  const triage = () => !!(st.data ? st.data.can && st.data.can.triage : can("inbox.triage"));
  const admin = () => can("inbox.admin");

  // ---- routing --------------------------------------------------------------------
  // #inbox[?filter]       the inbox
  // #inbox/<n>            an item
  // #inbox/cases          the cases (#cases is the same)
  // #inbox/cases/<n>      a case (#cases/<n> too)
  // #inbox/metrics        the metrics
  function parse(hash) {
    let h = (hash || location.hash).replace(/^#/, "");
    if (h === "cases" || h.startsWith("cases/")) h = "inbox/" + h;
    const [path, query] = h.split("?");
    const parts = path.split("/");
    if (parts[1] === "cases") return parts[2] ? { view: "case", id: Number(parts[2].replace(/^C-/i, "")) } : { view: "cases" };
    if (parts[1] === "metrics") return { view: "metrics" };
    if (parts[1] && /^\d+$/.test(parts[1])) return { view: "item", id: Number(parts[1]) };
    return { view: "list", params: new URLSearchParams(query || "") };
  }
  async function route(hash) {
    const r = parse(hash);
    if (!root().firstChild) shell();
    closePop(false);
    const tab = r.view === "case" ? "cases" : r.view === "item" ? "list" : r.view;
    for (const b of root().querySelectorAll(".ib-tabs [data-tab]")) {
      const on = b.dataset.tab === tab;
      b.classList.toggle("active", on);
      if (on) b.setAttribute("aria-current", "page"); else b.removeAttribute("aria-current");
    }
    document.addEventListener("keydown", onKey);
    if (!st.timer) st.timer = setInterval(refreshQuietly, 30000);
    const prev = st.view;
    st.view = r.view;
    if (r.view !== "metrics" && st.chart) { st.chart.dispose(); st.chart = null; }
    if (r.view === "list") {
      const changed = prev !== "list" || r.params.toString() !== st.params.toString();
      st.params = r.params;
      if (changed || !st.data) await loadList();
      renderList();
    } else if (r.view === "item") {
      st.itemId = r.id;
      await renderItem(true);
    } else if (r.view === "cases") renderCases();
    else if (r.view === "case") { st.caseId = r.id; renderCase(); }
    else if (r.view === "metrics") renderMetrics();
    if (prev && prev !== r.view) window.scrollTo(0, 0);
  }
  function teardown() {
    if (st.timer) clearInterval(st.timer);
    st.timer = null;
    document.removeEventListener("keydown", onKey);
    closePop(false);
    if (st.chart) { st.chart.dispose(); st.chart = null; }
  }
  const go = (h) => { if (location.hash === h) route(h); else location.hash = h; };
  const listHash = () => "#inbox" + (st.params.toString() ? "?" + st.params.toString() : "");

  async function refreshQuietly() {
    if (document.hidden || openPop || document.querySelector("dialog[open]")) return;
    const active = document.activeElement;
    if (active && /^(INPUT|TEXTAREA|SELECT)$/.test(active.tagName)) return;
    if (st.view === "list") { await loadList(); drawList(); drawRail(); drawHead(); }
    else if (st.view === "metrics") renderMetrics(true);
  }

  function shell() {
    const tab = (id, text, href, ic) => el("a", { href, "data-tab": id, class: "ib-tab" }, icon(ic), el("span", { text }));
    root().replaceChildren(
      el("div", { class: "ib-head" },
        el("div", { class: "ib-head-text" }, el("h2", { text: "Alert inbox" }), el("p", { id: "ib-summary", class: "muted" })),
        el("nav", { class: "ib-tabs", "aria-label": "Alert inbox" }, tab("list", "Inbox", "#inbox", "inbox"), tab("cases", "Cases", "#inbox/cases", "folder"), tab("metrics", "Metrics", "#inbox/metrics", "chart")),
        el("div", { class: "ib-head-actions" },
          btn("", { kind: "ghost", icon: "keyboard", label: "Keyboard shortcuts", title: "Keyboard shortcuts (?)", onclick: help }),
          admin() ? btn("", { kind: "ghost", icon: "gear", label: "Inbox settings", title: "Inbox settings", onclick: settingsDialog }) : null)),
      el("div", { id: "ib-body" }));
  }
  function drawHead() {
    const s = document.getElementById("ib-summary");
    if (!s || !st.data) return;
    const d = st.data;
    s.replaceChildren(`${plural(d.open, "open item")}`, d.unassigned ? `, ${fmtNum(d.unassigned)} unassigned` : "", d.snoozed ? `, ${fmtNum(d.snoozed)} snoozed` : "",
      ". Every firing of a saved alert or a detection lands here, repeats of the same rule and entity in one item. ", docLink("INBOX.md", "How the inbox works"), ".");
  }

  // ---- the people, for the assignee picker and the mentions ---------------------------
  async function loadPeople() {
    if (st.people && Date.now() - st.peopleAt < 60000) return;
    const res = await api("/api/inbox/people");
    if (res.ok) { st.people = res.body.people || []; st.roles = res.body.roles || []; st.peopleAt = Date.now(); }
    else st.people = st.people || [];
  }
  async function loadViews() {
    const res = await api("/api/inbox/views");
    st.views = res.ok ? res.body.views || [] : [];
  }

  // ---- the list -----------------------------------------------------------------------
  function apiQuery() {
    const p = new URLSearchParams(st.params);
    p.set("limit", "500");
    return p.toString();
  }
  async function loadList() {
    const [res] = await Promise.all([api("/api/inbox?" + apiQuery()), loadPeople(), loadViews()]);
    if (!res.ok) { st.data = null; st.error = res.body.error; return; }
    st.error = "";
    st.data = res.body;
    const ids = new Set(st.data.items.map((i) => i.id));
    for (const id of [...st.sel]) if (!ids.has(id)) st.sel.delete(id);
    st.ids = st.data.items.map((i) => i.id);
    if (st.cursor >= st.ids.length) st.cursor = st.ids.length - 1;
  }
  const getList = (k) => (st.params.get(k) || "").split(",").map((x) => x.trim()).filter(Boolean);
  function setParams(fn) {
    const p = new URLSearchParams(st.params);
    fn(p);
    for (const [k, v] of [...p.entries()]) if (v === "") p.delete(k);
    st.cursor = -1;
    go("#inbox" + (p.toString() ? "?" + p.toString() : ""));
  }
  function toggleIn(key, value) {
    setParams((p) => {
      let cur = (p.get(key) || (key === "status" && !p.has("status") ? "open" : "")).split(",").filter((x) => x !== "");
      if (key === "assignee" && value === "") value = "none";
      if (cur.includes(value)) cur = cur.filter((x) => x !== value);
      else cur.push(value);
      if (key === "status") {
        // open and closed stand for their statuses: picking one of those
        // drops the statuses in it, and picking a status drops its group.
        const isOpen = (x) => x === "new" || x === "in_progress";
        if (value === "open") cur = cur.filter((x) => !isOpen(x));
        else if (value === "closed") cur = cur.filter((x) => !closed(x));
        else if (isOpen(value)) cur = cur.filter((x) => x !== "open");
        else if (closed(value)) cur = cur.filter((x) => x !== "closed");
        cur = cur.filter((x) => x !== "all");
        if (!cur.length) cur = ["all"];
      }
      p.set(key, cur.join(","));
    });
  }
  function currentViewId() {
    const s = st.params.toString();
    const b = BUILTIN_VIEWS.find(([, , f]) => new URLSearchParams(f).toString() === s || (s === "" && f === "status=open"));
    if (b) return b[0];
    const v = st.views.find((x) => new URLSearchParams(x.filter).toString() === s);
    return v ? v.id : "";
  }

  function renderList() {
    const body = document.getElementById("ib-body");
    if (!st.data) { body.replaceChildren(el("div", { class: "sv-banner bad" }, icon("alert"), el("div", { class: "sv-banner-text" }, el("strong", { text: "The inbox did not load" }), st.error || ""))); return; }
    drawHead();
    const q = el("input", { type: "search", id: "ib-q", value: st.params.get("q") || "", placeholder: "Search items: rule, user, host, tag, #number", "aria-label": "Search the items", autocomplete: "off" });
    let t = null;
    q.addEventListener("input", () => { clearTimeout(t); t = setTimeout(() => setParams((p) => p.set("q", q.value.trim())), 300); });
    q.addEventListener("keydown", (e) => { if (e.key === "Escape") { q.blur(); } if (e.key === "Enter") { clearTimeout(t); setParams((p) => p.set("q", q.value.trim())); } });
    const seen = el("select", { "aria-label": "Seen within" }, ...[["", "Any time"], ["1h", "Seen in the last hour"], ["24h", "Seen in the last day"], ["7d", "Seen in the last week"], ["30d", "Seen in the last 30 days"]].map(([v, x]) => el("option", { value: v, text: x })));
    seen.value = st.params.get("seen") || "";
    seen.addEventListener("change", () => setParams((p) => p.set("seen", seen.value)));
    const sort = el("select", { "aria-label": "Sort" }, ...[["priority", "Priority"], ["last_seen", "Latest firing"], ["first_seen", "Newest"], ["oldest", "Oldest"], ["count", "Most firings"], ["severity", "Severity"]].map(([v, x]) => el("option", { value: v, text: x })));
    sort.value = st.params.get("sort") || "priority";
    sort.addEventListener("change", () => setParams((p) => p.set("sort", sort.value === "priority" ? "" : sort.value)));
    const density = btn("", { kind: "ghost", icon: st.density === "compact" ? "layers" : "sliders", label: "Row density", title: st.density === "compact" ? "Comfortable rows" : "Compact rows", onclick: () => {
      st.density = st.density === "compact" ? "comfortable" : "compact";
      try { localStorage.setItem("ib-density", st.density); } catch (e) { /* private mode: lasts for this page */ }
      renderList();
    } });
    body.replaceChildren(el("div", { class: "ib-layout" + (st.railOpen ? " rail-open" : "") },
      el("aside", { id: "ib-rail", class: "ib-rail", "aria-label": "Views and filters" }),
      el("div", { class: "ib-main" },
        el("div", { class: "ib-toolbar" },
          btn("Filters", { kind: "ghost", icon: "filter", cls: "ib-rail-toggle", onclick: () => { st.railOpen = !st.railOpen; document.querySelector(".ib-layout").classList.toggle("rail-open", st.railOpen); } }),
          el("label", { class: "sv-searchbox ib-search" }, icon("search"), q, el("kbd", { class: "ib-kbd ib-slash", text: "/" })),
          seen, sort, density,
          btn("", { kind: "ghost", icon: "refresh", label: "Refresh", title: "Refresh", onclick: async () => { await loadList(); drawList(); drawRail(); drawHead(); } }),
          btn("Save view", { icon: "bookmark", onclick: saveViewDialog })),
        el("div", { id: "ib-chips", class: "ib-chips" }),
        el("div", { id: "ib-selbar", class: "ib-selbar", hidden: "hidden", role: "region", "aria-label": "Selected items" }),
        el("div", { id: "ib-list", class: "ib-list " + st.density, role: "list", "aria-label": "Items" }),
        el("p", { id: "ib-foot", class: "ib-foot muted" }))));
    drawRail();
    drawList();
  }

  function drawRail() {
    const rail = document.getElementById("ib-rail");
    if (!rail || !st.data) return;
    const f = st.data.facets || {};
    const cur = currentViewId();
    const viewBtn = (id, name, filter, ic, extra) => el("a", { class: "ib-view" + (cur === id ? " on" : ""), href: "#inbox" + (filter && filter !== "status=open" ? "?" + filter : ""), "aria-current": cur === id ? "page" : null },
      icon(ic), el("span", { class: "ib-view-name", text: name }), extra || null);
    const builtin = BUILTIN_VIEWS.map(([id, name, filter, ic]) => {
      let n = null;
      if (id === "open") n = st.data.open - st.data.snoozed;
      if (id === "unassigned") n = st.data.unassigned;
      if (id === "snoozed") n = st.data.snoozed;
      return viewBtn(id, name, filter, ic, n ? el("span", { class: "ib-count", text: fmtNum(n) }) : null);
    });
    const mine = st.views.map((v) => viewBtn(v.id, v.name, v.filter, v.shared ? "users" : "bookmark",
      v.owner === L.me().name || admin() ? el("button", { type: "button", class: "ib-view-x", "aria-label": `Delete the view ${v.name}`, title: "Delete this view", onclick: async (e) => {
        e.preventDefault(); e.stopPropagation();
        if (!confirm(`Delete the view "${v.name}"?`)) return;
        const res = await api("/api/inbox/views/" + enc(v.id), { method: "DELETE" });
        if (!res.ok) { toast(res.body.error, "bad"); return; }
        await loadViews(); drawRail(); toast("The view was deleted.");
      } }, icon("x", "sm")) : null));
    const facet = (key, title, values, label, deco) => {
      const active = key === "status" ? (st.params.has("status") ? getList("status") : ["open"]) : getList(key).map((v) => key === "assignee" && v === "none" ? "" : v);
      const rows = values.filter((v) => v.count > 0 || active.includes(v.value));
      if (!rows.length) return "";
      return el("section", { class: "ib-facet" }, el("h4", { text: title }), ...rows.map((v) => {
        const cb = el("input", { type: "checkbox" });
        cb.checked = active.includes(v.value) || (key === "assignee" && v.value === "" && getList(key).includes("none"));
        cb.addEventListener("change", () => toggleIn(key, v.value));
        return el("label", { class: "ib-facet-row" + (cb.checked ? " on" : "") }, cb, deco ? deco(v.value) : null, el("span", { class: "ib-facet-label", text: label(v), title: label(v) }), el("span", { class: "ib-count", text: fmtNum(v.count) }));
      }));
    };
    const sv = f.status || [];
    const statusVals = ["open", "new", "in_progress", "closed", "resolved", "false_positive", "benign"].map((k) => sv.find((v) => v.value === k)).filter(Boolean);
    rail.replaceChildren(
      el("div", { class: "ib-rail-close" }, btn("Done", { kind: "ghost", icon: "x", onclick: () => { st.railOpen = false; document.querySelector(".ib-layout").classList.remove("rail-open"); } })),
      el("section", { class: "ib-views" }, el("h4", { text: "Views" }), ...builtin, mine.length ? el("h4", { class: "ib-sub", text: "Saved" }) : null, ...mine),
      facet("status", "Status", statusVals, (v) => v.value === "open" ? "Open" : v.value === "closed" ? "Closed" : (STATUS[v.value] || [v.value])[0],
        (v) => v === "open" || v === "closed" ? el("i", { class: "ib-dot group " + (v === "open" ? "st-open" : "st-closed") }) : el("i", { class: "ib-dot sub " + ((STATUS[v] || [])[1] || "") })),
      facet("severity", "Severity", f.severity || [], (v) => cap(v.value), (v) => el("i", { class: "ib-dot sev sev-" + v })),
      facet("assignee", "Assignee", f.assignee || [], (v) => v.value === "" ? "Unassigned" : v.value === L.me().name ? "Me" : v.value.startsWith("role:") ? v.value.slice(5) + " team" : personName(v.value),
        (v) => v ? el("span", { class: "ib-av xs " + hue(v) }, v.startsWith("role:") ? icon("users") : initials(v)) : el("span", { class: "ib-av xs nobody" })),
      facet("source", "Source", f.source || [], (v) => (SOURCES[v.value] || [cap(v.value)])[0], (v) => icon((SOURCES[v] || [0, "bell"])[1], "sm")),
      facet("rule", "Rule", f.rule || [], (v) => v.label || v.value),
      facet("tag", "Tag", f.tag || [], (v) => v.value, () => icon("tag", "sm")));
  }

  function drawChips() {
    const box = document.getElementById("ib-chips");
    if (!box) return;
    const chips = [];
    const label = { severity: "Severity", assignee: "Assignee", source: "Source", rule: "Rule", tag: "Tag" };
    for (const k of Object.keys(label)) for (const v of getList(k)) {
      let text = v;
      if (k === "assignee") text = v === "none" ? "unassigned" : v === "me" ? "me" : v === "mine" ? "me and my teams" : v;
      if (k === "rule") { const r = ((st.data.facets || {}).rule || []).find((x) => x.value === v); if (r && r.label) text = r.label; }
      chips.push([`${label[k]}: ${text}`, () => setParams((p) => p.set(k, getList(k).filter((x) => x !== v).join(",")))]);
    }
    if (st.params.get("entity")) chips.push([`Entity: ${st.params.get("entity")}`, () => setParams((p) => p.delete("entity"))]);
    if (st.params.get("case")) chips.push([`Case: ${st.params.get("case")}`, () => setParams((p) => p.delete("case"))]);
    if (st.params.get("q")) chips.push([`Text: ${st.params.get("q")}`, () => setParams((p) => p.delete("q"))]);
    if (st.params.get("snoozed") === "only") chips.push(["Snoozed only", () => setParams((p) => p.delete("snoozed"))]);
    if (st.params.get("snoozed") === "show") chips.push(["Snoozed shown", () => setParams((p) => p.delete("snoozed"))]);
    box.replaceChildren(...chips.map(([t, rm]) => el("span", { class: "ib-chip" }, el("span", { text: t }), el("button", { type: "button", "aria-label": "Remove " + t, onclick: rm }, icon("x", "sm")))),
      chips.length > 1 ? el("button", { type: "button", class: "linkish ib-clear", text: "Clear all", onclick: () => go("#inbox") }) : "");
    box.hidden = !chips.length;
  }

  function drawList() {
    const box = document.getElementById("ib-list");
    if (!box || !st.data) return;
    drawChips();
    const items = st.data.items;
    const foot = document.getElementById("ib-foot");
    if (!items.length) {
      const anything = st.data.open > 0 || (st.data.facets.status || []).some((f) => f.count > 0);
      box.replaceChildren(el("div", { class: "sv-empty ib-empty" },
        el("div", { class: "sv-empty-icon" }, icon(anything ? "filter" : "inbox")),
        el("h3", { text: anything ? "No item matches" : "The inbox is empty" }),
        el("p", { class: "muted", text: anything ? "Nothing here under these filters. Widen them, or look at everything." : "When a saved alert or a detection fires, its firing becomes an item here: grouped by rule and entity, ready to assign, comment and close." }),
        el("div", { class: "sv-empty-actions" }, anything ? btn("Show everything", { onclick: () => go("#inbox?status=all&snoozed=show") }) : btn("Turn on detections", { kind: "primary", icon: "shield", href: "#detections" }),
          anything ? null : btn("Saved searches and alerts", { icon: "bell", href: "#saved" }))));
      foot.textContent = "";
      drawSelbar();
      return;
    }
    const w = triage();
    const now = Date.now();
    const head = el("div", { class: "ib-row ib-row-head", "aria-hidden": "true" },
      w ? el("span", { class: "ib-c-check" }, (() => { const cb = el("input", { type: "checkbox", tabindex: "-1" }); cb.checked = items.every((i) => st.sel.has(i.id)); cb.addEventListener("change", () => { items.forEach((i) => cb.checked ? st.sel.add(i.id) : st.sel.delete(i.id)); drawList(); }); return cb; })()) : el("span", { class: "ib-c-check" }),
      el("span", { class: "ib-c-sev", text: "Severity" }), el("span", { class: "ib-c-main", text: "Item" }), el("span", { class: "ib-c-spark", text: "Last 24 h" }),
      el("span", { class: "ib-c-who", text: "Assignee" }), el("span", { class: "ib-c-status", text: "Status" }), el("span", { class: "ib-c-when", text: "Last seen" }));
    const rows = items.map((it, idx) => {
      const snoozed = isSet(it.snoozed_until) && new Date(it.snoozed_until).getTime() > now;
      const row = el("div", { class: `ib-row sev-${it.severity}${idx === st.cursor ? " cursor" : ""}${st.sel.has(it.id) ? " selected" : ""}${it.status === "new" ? " is-new" : ""}${closed(it.status) ? " is-closed" : ""}`,
        role: "listitem", "data-id": it.id, "aria-current": idx === st.cursor ? "true" : null });
      row.addEventListener("click", (e) => {
        if (e.target.closest("a, button, input, label")) return;
        if (e.shiftKey && w) { toggleSel(it.id); return; }
        go("#inbox/" + it.id);
      });
      const cb = w ? el("input", { type: "checkbox", "aria-label": `Select #${it.id}` }) : null;
      if (cb) { cb.checked = st.sel.has(it.id); cb.addEventListener("change", () => { toggleSel(it.id, cb.checked); }); }
      const tech = techniques(it.attack);
      row.append(
        el("span", { class: "ib-c-check" }, cb ? el("label", { class: "ib-check" }, cb) : null),
        el("span", { class: "ib-c-sev" }, sevPill(it.severity)),
        el("div", { class: "ib-c-main" },
          el("div", { class: "ib-line1" }, el("i", { class: "ib-dot sev ib-sevdot sev-" + it.severity, title: cap(it.severity) }), el("span", { class: "ib-num", text: "#" + it.id }), el("a", { class: "ib-title", href: "#inbox/" + it.id, text: it.rule_title || it.rule }),
            el("span", { class: "ib-src", title: (SOURCES[it.source] || [it.source])[0] }, icon((SOURCES[it.source] || [0, "bell"])[1], "sm")),
            it.previous ? el("span", { class: "ib-mini", title: `Fired again after #${it.previous} was closed` }, icon("repeat", "sm"), "recurred") : null),
          el("div", { class: "ib-line2" }, ...entityChips(it),
            ...(it.tags || []).map((t) => el("span", { class: "sv-tag" }, icon("tag"), t)),
            tech.length ? el("span", { class: "ib-attack", text: tech.slice(0, 3).join(" ") }) : null,
            it.case ? el("a", { class: "ib-case-link", href: "#inbox/cases/" + it.case }, icon("folder", "sm"), "C-" + it.case) : null)),
        el("span", { class: "ib-c-spark" }, spark(it.hits), el("span", { class: "ib-times", title: `${plural(it.count, "firing")}, ${plural(it.events, "event")}`, text: "×" + fmtNum(it.count) })),
        el("span", { class: "ib-c-who" }, who(it.assignee)),
        el("span", { class: "ib-c-status" }, statusPill(it.status), snoozed ? el("span", { class: "ib-snz", title: "Snoozed until " + fmtTime(it.snoozed_until).slice(0, 16) }, icon("moon", "sm")) : null),
        el("span", { class: "ib-c-when" }, when(it.last_seen)));
      return row;
    });
    box.replaceChildren(head, ...rows);
    foot.textContent = st.data.total > items.length ? `Showing the first ${fmtNum(items.length)} of ${fmtNum(st.data.total)} items; narrow the filters to see the rest.` : `${plural(st.data.total, "item")}.`;
    drawSelbar();
  }
  function toggleSel(id, on) {
    if (on === undefined) on = !st.sel.has(id);
    if (on) st.sel.add(id); else st.sel.delete(id);
    const row = document.querySelector(`.ib-row[data-id="${id}"]`);
    if (row) { row.classList.toggle("selected", on); const cb = row.querySelector("input[type=checkbox]"); if (cb) cb.checked = on; }
    drawSelbar();
  }
  function moveCursor(d) {
    if (!st.ids.length) return;
    st.cursor = Math.max(0, Math.min(st.ids.length - 1, (st.cursor < 0 ? (d > 0 ? -1 : st.ids.length) : st.cursor) + d));
    for (const r of document.querySelectorAll(".ib-row[data-id]")) {
      const on = Number(r.dataset.id) === st.ids[st.cursor];
      r.classList.toggle("cursor", on);
      if (on) { r.setAttribute("aria-current", "true"); r.scrollIntoView({ block: "nearest", behavior: reduced() ? "auto" : "smooth" }); const a = r.querySelector(".ib-title"); if (a) a.focus({ preventScroll: true }); }
      else r.removeAttribute("aria-current");
    }
  }
  // The items an action applies to: the selection, else the one under
  // the cursor.
  function targets() {
    if (st.view === "item" && st.item) return [st.item.item.id];
    if (st.sel.size) return [...st.sel];
    if (st.cursor >= 0 && st.ids[st.cursor]) return [st.ids[st.cursor]];
    return [];
  }
  function drawSelbar() {
    const bar = document.getElementById("ib-selbar");
    if (!bar) return;
    const ids = [...st.sel];
    if (!triage() || !ids.length) { bar.hidden = true; return; }
    bar.hidden = false;
    bar.replaceChildren(el("strong", { text: plural(ids.length, "item") + " selected" }),
      el("span", { class: "ib-selbar-actions" },
        btn("Assign", { size: "sm", icon: "user", kbd: "a", onclick: (e) => assignMenu(e.currentTarget, ids) }),
        btn("Status", { size: "sm", icon: "flag", kbd: "s", onclick: (e) => statusMenu(e.currentTarget, ids) }),
        btn("Resolve", { size: "sm", icon: "check", kbd: "r", onclick: () => resolveDialog(ids, "resolved") }),
        btn("False positive", { size: "sm", kbd: "f", onclick: () => resolveDialog(ids, "false_positive") }),
        btn("Snooze", { size: "sm", icon: "moon", kbd: "z", onclick: (e) => snoozeMenu(e.currentTarget, ids) }),
        btn("Tag", { size: "sm", icon: "tag", kbd: "t", onclick: () => tagDialog(ids) }),
        btn("Add to case", { size: "sm", icon: "folder", kbd: "c", onclick: (e) => caseMenu(e.currentTarget, ids) }),
        btn("Clear", { size: "sm", kind: "ghost", onclick: () => { st.sel.clear(); drawList(); } })));
  }

  // ---- changing items -------------------------------------------------------------------
  // One item changes at once; several go through a preview, a confirm
  // and the change in batches with its progress.
  async function apply(ids, change, what) {
    if (!ids.length) return false;
    if (ids.length === 1) {
      const res = await api("/api/inbox/" + ids[0], { method: "PATCH", body: change });
      if (!res.ok) { toast(res.body.error, "bad"); return false; }
      toast(res.body.changes ? `#${ids[0]}: ${what}.` : `#${ids[0]} was already so.`);
      await after();
      return true;
    }
    return bulkFlow(ids, change, what);
  }
  async function after() {
    if (st.view === "list") { await loadList(); drawList(); drawRail(); drawHead(); }
    else if (st.view === "item") await renderItem(false);
    else if (st.view === "case") renderCase();
  }
  function bulkFlow(ids, change, what) {
    return new Promise((done) => {
      const summary = el("div", { class: "ib-bulk-sum" }, el("span", { class: "sv-spinner" }), el("span", { class: "muted", text: "Working out what changes; nothing is changed yet." }));
      const list = el("ul", { class: "ib-bulk-list" });
      const bar = el("progress", { class: "ib-progress", max: String(ids.length), value: "0", hidden: "hidden" });
      const go2 = btn("Apply", { kind: "primary", icon: "check", disabled: true });
      const cancel = btn("Cancel", { kind: "ghost", onclick: () => dlg.close() });
      let finished = false;
      const dlg = dialog(`${cap(what)}: ${plural(ids.length, "item")}`, [el("p", { class: "muted", text: `The change: ${what}. First a preview of what it changes, then it is made when you confirm.` }), summary, bar, list], [cancel, go2], { onClose: () => done(finished) });
      (async () => {
        const res = await api("/api/inbox/bulk", { body: { ids, change, dry_run: true } });
        if (!res.ok) { summary.replaceChildren(el("span", { class: "msg bad", text: res.body.error })); return; }
        const r = res.body;
        summary.replaceChildren(el("div", { class: "ib-bulk-stats" },
          el("span", { class: "ib-bulk-stat ok" }, el("b", { text: fmtNum(r.changed) }), " will change"),
          el("span", { class: "ib-bulk-stat" }, el("b", { text: fmtNum(r.unchanged) }), " already so"),
          r.failed ? el("span", { class: "ib-bulk-stat bad" }, el("b", { text: fmtNum(r.failed) }), " cannot") : null));
        list.replaceChildren(...r.results.filter((x) => !x.ok).slice(0, 8).map((x) => el("li", { class: "msg bad", text: `#${x.id}: ${x.error}` })));
        go2.disabled = !r.changed;
        go2.querySelector("span").textContent = r.changed ? `Change ${plural(r.changed, "item")}` : "Nothing to change";
        go2.focus();
      })();
      go2.addEventListener("click", async () => {
        go2.disabled = true; cancel.disabled = true;
        bar.hidden = false;
        let changed = 0, failed = [];
        for (let i = 0; i < ids.length; i += 25) {
          const chunk = ids.slice(i, i + 25);
          const res = await api("/api/inbox/bulk", { body: { ids: chunk, change } });
          if (!res.ok) { failed.push(res.body.error); break; }
          changed += res.body.changed;
          for (const x of res.body.results) if (!x.ok) failed.push(`#${x.id}: ${x.error}`);
          bar.value = String(Math.min(ids.length, i + chunk.length));
          summary.replaceChildren(el("span", { class: "muted", text: `Changed ${fmtNum(changed)} so far, ${fmtNum(Math.min(ids.length, i + chunk.length))} of ${fmtNum(ids.length)} done.` }));
        }
        finished = true;
        summary.replaceChildren(el("strong", { text: `Changed ${plural(changed, "item")}.` }), failed.length ? el("span", { class: "msg bad", text: ` ${failed.length} failed.` }) : "");
        list.replaceChildren(...failed.slice(0, 8).map((f) => el("li", { class: "msg bad", text: f })));
        cancel.disabled = false; cancel.querySelector("span").textContent = "Close";
        go2.hidden = true;
        st.sel.clear();
        await after();
        if (!failed.length) setTimeout(() => dlg.close(), 700);
        toast(`${cap(what)}: ${plural(changed, "item")}.`, failed.length ? "bad" : "ok");
      });
    });
  }

  async function assignMenu(anchor, ids) {
    if (!ids.length) return;
    await loadPeople();
    const me = L.me().name;
    const cur = ids.length === 1 && st.item && st.item.item.id === ids[0] ? st.item.item.assignee : null;
    const set = (v, label) => apply(ids, { assignee: v }, v ? `assigned to ${label}` : "unassigned");
    popover(anchor, { title: ids.length > 1 ? `Assign ${plural(ids.length, "item")}` : "Assign", filter: "Find a person or a team", empty: "No person or team by that name.", items: () => [
      { label: "Me", hint: me, lead: who(me, { short: true }), current: cur === me, onSelect: () => set(me, "you"), match: me },
      { label: "Unassigned", lead: who("", { short: true }), current: cur === "", onSelect: () => set("", "") },
      { sep: "People" },
      ...(st.people || []).filter((p) => p.name !== me).map((p) => ({ label: p.display_name || p.name, hint: p.name + (p.triage ? "" : " (reads only)"), match: p.roles.join(" "), lead: who(p.name, { short: true }), current: cur === p.name, onSelect: () => set(p.name, p.name) })),
      { sep: "Teams" },
      ...(st.roles || []).map((r) => ({ label: r + " team", hint: "everyone with the " + r + " role", lead: who("role:" + r, { short: true }), current: cur === "role:" + r, onSelect: () => set("role:" + r, "the " + r + " team") })),
    ] });
  }
  function statusMenu(anchor, ids) {
    if (!ids.length) return;
    const cur = ids.length === 1 && st.item && st.item.item.id === ids[0] ? st.item.item.status : null;
    popover(anchor, { title: "Set the status", items: () => STATUS_ORDER.map((s, i) => ({ label: STATUS[s][0], dot: STATUS[s][1], key: String(i + 1), current: cur === s,
      hint: { new: "nobody has looked yet", in_progress: "someone is on it", resolved: "dealt with", false_positive: "the rule was wrong", benign: "real, and fine" }[s],
      onSelect: () => closed(s) ? resolveDialog(ids, s) : apply(ids, { status: s }, "set to " + STATUS[s][0].toLowerCase()) })) });
  }
  function snoozeMenu(anchor, ids) {
    if (!ids.length) return;
    const at = (key, secs) => {
      if (key === "tomorrow") { const d = new Date(); d.setDate(d.getDate() + 1); d.setHours(9, 0, 0, 0); return d; }
      return new Date(Date.now() + secs * 1000);
    };
    const snoozed = ids.length === 1 && st.item && isSet(st.item.item.snoozed_until) && new Date(st.item.item.snoozed_until) > new Date();
    popover(anchor, { title: "Snooze: hide from the open view until", items: () => [
      ...SNOOZES.map(([k, label, secs], i) => ({ label, key: String(i + 1), icon: "moon", hint: fmtTime(at(k, secs).toISOString()).slice(0, 16), onSelect: () => apply(ids, { snooze_until: at(k, secs).toISOString() }, "snoozed " + label.toLowerCase()) })),
      ...(snoozed || ids.length > 1 ? [{ label: "Wake up now", key: String(SNOOZES.length + 1), icon: "bell", onSelect: () => apply(ids, { snooze_until: "0001-01-01T00:00:00Z" }, "woken up") }] : []),
    ] });
  }
  function resolveDialog(ids, status) {
    if (!ids.length) return;
    let chosen = status || "resolved";
    const note = el("textarea", { rows: "4", class: "ib-textarea", placeholder: "What was found, what was done. Shown on the item's timeline and in a case's export.", "aria-label": "Resolution note" });
    const seg = el("div", { class: "ib-seg", role: "radiogroup", "aria-label": "Close as" });
    const chips = el("div", { class: "ib-reason-chips" });
    const tune = el("p", { class: "ib-hint" });
    const drawSeg = () => {
      seg.replaceChildren(...["resolved", "false_positive", "benign"].map((s) => {
        const b = el("button", { type: "button", role: "radio", "aria-checked": String(s === chosen), class: "ib-seg-btn " + STATUS[s][1] + (s === chosen ? " on" : ""), onclick: () => { chosen = s; drawSeg(); } },
          el("i", { class: "dot" }), STATUS[s][0]);
        return b;
      }));
      chips.replaceChildren(el("span", { class: "muted", text: "Reasons:" }), ...REASONS[chosen].map((r) => el("button", { type: "button", class: "ib-reason", text: r, onclick: () => { note.value = note.value.trim() ? note.value.trim() + "\n" + r : r; note.focus(); } })));
      const it = st.item && ids.length === 1 ? st.item : null;
      tune.replaceChildren();
      if (chosen === "false_positive" && it && it.rule && it.rule.exists && it.rule.can_edit) {
        tune.append(icon("info"), "A rule that keeps matching harmless events can be tuned: ", el("a", { href: ruleHref(it.rule, true), text: it.rule.detection ? "its settings on the Detections page" : "edit the alert" }), ".");
      }
    };
    drawSeg();
    const ok = btn(ids.length > 1 ? `Close ${plural(ids.length, "item")}` : "Close the item", { kind: "primary", icon: "check" });
    const d = dialog(ids.length > 1 ? `Close ${plural(ids.length, "item")}` : `Close #${ids[0]}`, [seg, chips, el("label", { class: "ib-label" }, "Resolution note", note), tune],
      [btn("Cancel", { kind: "ghost", onclick: () => d.close() }), ok]);
    note.setAttribute("autofocus", "");
    note.focus();
    const submit = async () => { d.close(); await apply(ids, { status: chosen, resolution: note.value.trim() }, "closed as " + STATUS[chosen][0].toLowerCase()); };
    ok.addEventListener("click", submit);
    note.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); } });
  }
  function tagDialog(ids) {
    if (!ids.length) return;
    const cur = ids.length === 1 && st.item ? (st.item.item.tags || []) : [];
    const known = ((st.data && st.data.facets && st.data.facets.tag) || []).map((t) => t.value);
    const input = el("input", { type: "text", class: "ib-input", placeholder: "phishing, vip, change-1042", autocomplete: "off", "aria-label": "Tags to add" });
    const remove = new Set();
    const curBox = el("div", { class: "ib-tagset" }, ...cur.map((t) => {
      const b = el("button", { type: "button", class: "sv-tag ib-tag-rm", title: "Remove " + t, onclick: () => { remove.has(t) ? remove.delete(t) : remove.add(t); b.classList.toggle("off", remove.has(t)); } }, icon("tag"), t, icon("x", "sm"));
      return b;
    }));
    const sugg = el("div", { class: "ib-reason-chips" }, known.length ? el("span", { class: "muted", text: "Used before:" }) : null,
      ...known.filter((t) => !cur.includes(t)).slice(0, 12).map((t) => el("button", { type: "button", class: "ib-reason", text: t, onclick: () => { input.value = [input.value.trim(), t].filter(Boolean).join(", "); input.focus(); } })));
    const ok = btn("Save the tags", { kind: "primary", icon: "tag" });
    const d = dialog(ids.length > 1 ? `Tag ${plural(ids.length, "item")}` : `Tags of #${ids[0]}`, [cur.length ? el("p", { class: "muted", text: "Press a tag to take it off." }) : null, cur.length ? curBox : null,
      el("label", { class: "ib-label" }, "Add tags, separated by commas", input), sugg, el("p", { class: "ib-hint", text: "Lower-case letters, digits and _ . : -, up to 40 characters each." })], [btn("Cancel", { kind: "ghost", onclick: () => d.close() }), ok]);
    const submit = async () => {
      const add = input.value.split(",").map((t) => t.trim().toLowerCase()).filter(Boolean);
      if (!add.length && !remove.size) { d.close(); return; }
      d.close();
      await apply(ids, { add_tags: add, remove_tags: [...remove] }, [add.length ? "tagged " + add.join(", ") : "", remove.size ? "untagged " + [...remove].join(", ") : ""].filter(Boolean).join(" and "));
    };
    ok.addEventListener("click", submit);
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); submit(); } });
  }
  async function caseMenu(anchor, ids) {
    if (!ids.length) return;
    const res = await api("/api/cases?status=active");
    const cases = res.ok ? res.body.cases : [];
    popover(anchor, { title: ids.length > 1 ? `Add ${plural(ids.length, "item")} to a case` : "Add to a case", filter: cases.length ? "Find a case" : null, wide: true, items: () => [
      { label: "A new case…", icon: "plus", hint: "open a case with " + (ids.length > 1 ? "these items" : "this item"), onSelect: () => newCaseDialog(ids) },
      ...(cases.length ? [{ sep: "Open cases" }] : []),
      ...cases.map((c) => ({ label: `C-${c.id} ${c.title}`, hint: `${c.severity}, ${plural(c.items.length, "item")}${c.owner ? ", " + c.owner : ""}`, dot: "sev sev-" + c.severity,
        onSelect: async () => {
          const r = await api(`/api/cases/${c.id}/items`, { body: { add: ids } });
          if (!r.ok) { toast(r.body.error, "bad"); return; }
          toast(`Added ${plural(ids.length, "item")} to C-${c.id}${r.body.moved && r.body.moved.length ? ` (${fmtNum(r.body.moved.length)} moved from another case)` : ""}.`);
          await after();
        } })),
    ] });
  }
  async function newCaseDialog(ids, preset) {
    await loadPeople();
    const items = ids && ids.length && st.data ? st.data.items.filter((i) => ids.includes(i.id)) : (st.item && ids && ids.length === 1 ? [st.item.item] : []);
    const first = items[0];
    const title = el("input", { type: "text", class: "ib-input", value: preset && preset.title || (first ? (first.rule_title + (first.entity_label ? " on " + Object.values(first.entity || {}).join(", ") : "")) : ""), "aria-label": "Title", maxlength: "200" });
    const desc = el("textarea", { rows: "4", class: "ib-textarea", placeholder: "What is being looked into, and why.", "aria-label": "Description" });
    const sevSel = el("select", { class: "ib-select", "aria-label": "Severity" }, el("option", { value: "", text: "The items' highest" }), ...SEVS.map((s) => el("option", { value: s, text: cap(s) })));
    const owner = el("select", { class: "ib-select", "aria-label": "Owner" }, el("option", { value: "", text: "Nobody yet" }), el("option", { value: L.me().name, text: "Me" }),
      ...(st.people || []).filter((p) => p.name !== L.me().name).map((p) => el("option", { value: p.name, text: p.display_name || p.name })),
      ...(st.roles || []).map((r) => el("option", { value: "role:" + r, text: r + " team" })));
    owner.value = L.me().name;
    const msg = el("p", { class: "msg bad", hidden: "hidden" });
    const ok = btn("Open the case", { kind: "primary", icon: "folder" });
    const d = dialog("A new case", [el("label", { class: "ib-label" }, "Title", title), el("label", { class: "ib-label" }, "Description", desc),
      el("div", { class: "ib-row2" }, el("label", { class: "ib-label" }, "Severity", sevSel), el("label", { class: "ib-label" }, "Owner", owner)),
      ids && ids.length ? el("p", { class: "muted", text: `With ${plural(ids.length, "item")}: ${ids.slice(0, 8).map((i) => "#" + i).join(", ")}${ids.length > 8 ? "…" : ""}.` }) : el("p", { class: "muted", text: "Add items to it later from the inbox (c) or the case's page." }), msg],
    [btn("Cancel", { kind: "ghost", onclick: () => d.close() }), ok]);
    title.focus(); title.select();
    ok.addEventListener("click", async () => {
      const res = await api("/api/cases", { body: { title: title.value, description: desc.value, severity: sevSel.value, owner: owner.value, items: ids || [] } });
      if (!res.ok) { msg.textContent = res.body.error; msg.hidden = false; return; }
      d.close();
      st.sel.clear();
      toast(`Opened C-${res.body.id}.`);
      go("#inbox/cases/" + res.body.id);
    });
  }
  function saveViewDialog() {
    const name = el("input", { type: "text", class: "ib-input", placeholder: "Critical on the web tier", "aria-label": "Name", maxlength: "80" });
    const shared = el("input", { type: "checkbox" });
    const msg = el("p", { class: "msg bad", hidden: "hidden" });
    const ok = btn("Save the view", { kind: "primary", icon: "bookmark" });
    const filter = st.params.toString() || "status=open";
    const d = dialog("Save this view", [el("p", { class: "muted" }, "Keeps the filters, the search and the sort on screen as a view in the left column: ", el("code", { text: filter }), "."),
      el("label", { class: "ib-label" }, "Name", name),
      triage() ? el("label", { class: "inline-check ib-check-line" }, shared, el("span", null, el("strong", { text: "Share with everyone who reads the inbox" }), el("span", { class: "muted", text: " A shared view is in the configuration history." }))) : null, msg],
    [btn("Cancel", { kind: "ghost", onclick: () => d.close() }), ok]);
    const submit = async () => {
      const res = await api("/api/inbox/views", { body: { name: name.value, filter, shared: shared.checked } });
      if (!res.ok) { msg.textContent = res.body.error; msg.hidden = false; return; }
      d.close();
      await loadViews(); drawRail();
      toast(`Saved the view "${res.body.name}".`);
    };
    ok.addEventListener("click", submit);
    name.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); submit(); } });
  }
  async function settingsDialog() {
    const res = await api("/api/inbox/settings");
    if (!res.ok) { toast(res.body.error, "bad"); return; }
    const s = res.body.settings;
    const num = (v, min, max) => el("input", { type: "number", class: "ib-input num", value: String(v), min: String(min), max: String(max), inputmode: "numeric" });
    const ret = num(s.retention_days, 1, 3650), cret = num(s.case_retention_days, 1, 3650), maxOpen = num(s.max_open, 100, 100000);
    const email = el("input", { type: "checkbox" });
    email.checked = !!s.email;
    const msg = el("p", { class: "msg bad", hidden: "hidden" });
    const ok = btn("Save", { kind: "primary", icon: "check" });
    // The notices to a chat destination (docs/NOTIFICATIONS.md); without
    // the page's part the stored choice is kept as it is.
    const notices = window.LoglineNotify ? await window.LoglineNotify.noticeFields(s) : { node: null, value: () => ({ destination: s.destination || "", destination_kinds: s.destination_kinds || [] }) };
    const d = dialog("Inbox settings", [
      el("div", { class: "ib-row2" }, el("label", { class: "ib-label" }, "Keep closed items, days", ret), el("label", { class: "ib-label" }, "Keep closed cases, days", cret)),
      el("p", { class: "ib-hint", text: "A closed item goes this long after it closed; one in a case that is not closed stays with the case. The firings themselves stay in index=_alerts under its own retention." }),
      el("label", { class: "ib-label" }, "Most open items", maxOpen),
      el("p", { class: "ib-hint", text: "Past it, a rule's new entities go to the rule's one overflow item, so a runaway rule does not flood the inbox." }),
      el("label", { class: "inline-check ib-check-line" }, email, el("span", null, el("strong", { text: "Email notifications too" }),
        el("span", { class: "muted", text: res.body.mail_configured ? " To the account's address, as well as the bell." : " Settings, Email has no server yet; the bell has them either way." }))),
      notices.node,
      el("p", { class: "ib-hint", text: s.updated_by ? `Last changed by ${s.updated_by}, ${ago(s.updated_at)}.` : "The defaults." }), msg],
    [btn("Cancel", { kind: "ghost", onclick: () => d.close() }), ok]);
    ok.addEventListener("click", async () => {
      const r = await api("/api/inbox/settings", { method: "PUT", body: { retention_days: Number(ret.value), case_retention_days: Number(cret.value), max_open: Number(maxOpen.value), email: email.checked, ...notices.value() } });
      if (!r.ok) { msg.textContent = r.body.error; msg.hidden = false; return; }
      d.close();
      toast("The inbox settings were saved.");
    });
  }

  // ---- one item -----------------------------------------------------------------------
  function ruleHref(rule, edit) {
    if (rule.detection) return "#detections/" + enc(rule.detection);
    return "#saved/" + enc(rule.id) + (edit ? "/edit" : "");
  }
  async function renderItem(fresh) {
    const body = document.getElementById("ib-body");
    if (fresh) { st.live = null; body.replaceChildren(el("div", { class: "sv-loading" }, el("span", { class: "sv-spinner" }), el("span", { class: "muted", text: "Loading the item…" }))); }
    const [res] = await Promise.all([api("/api/inbox/" + st.itemId), loadPeople()]);
    if (st.view !== "item") return;
    if (!res.ok) {
      body.replaceChildren(el("div", { class: "sv-empty" }, el("div", { class: "sv-empty-icon" }, icon("inbox")), el("h3", { text: res.status === 404 ? `There is no item #${st.itemId}` : "The item did not load" }),
        el("p", { class: "muted", text: res.status === 404 ? "It may have been removed after its retention, or deleted." : res.body.error }), el("div", { class: "sv-empty-actions" }, btn("Back to the inbox", { href: listHash() }))));
      return;
    }
    st.item = res.body;
    const it = st.item.item, rule = st.item.rule || {};
    const w = st.item.can && st.item.can.triage;
    const pos = st.ids.indexOf(it.id);
    const prev = pos > 0 ? st.ids[pos - 1] : 0, next = pos >= 0 && pos < st.ids.length - 1 ? st.ids[pos + 1] : 0;
    const now = Date.now();
    const snoozed = isSet(it.snoozed_until) && new Date(it.snoozed_until).getTime() > now;
    const [srcText, srcIcon] = SOURCES[it.source] || [cap(it.source), "bell"];
    const crumbs = el("nav", { class: "sv-crumbs ib-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: listHash(), text: "Alert inbox" }), el("span", { "aria-hidden": "true", text: "/" }), el("span", { "aria-current": "page", text: "#" + it.id }),
      el("span", { class: "spacer" }),
      pos >= 0 ? el("span", { class: "ib-pager" }, el("span", { class: "muted", text: `${fmtNum(pos + 1)} of ${fmtNum(st.ids.length)}` }),
        btn("", { kind: "ghost", size: "sm", icon: "left", label: "Previous item (k)", title: "Previous item (k)", disabled: !prev, onclick: () => prev && go("#inbox/" + prev) }),
        btn("", { kind: "ghost", size: "sm", icon: "right", label: "Next item (j)", title: "Next item (j)", disabled: !next, onclick: () => next && go("#inbox/" + next) })) : null);
    const actions = el("div", { class: "sv-hero-actions ib-actions" });
    if (w) {
      const meName = L.me().name;
      if (it.assignee !== meName) actions.append(btn("Assign to me", { icon: "user", kbd: "m", onclick: () => apply([it.id], { assignee: meName }, "assigned to you") }));
      actions.append(btn("Assign", { icon: "users", kbd: "a", caret: true, onclick: (e) => assignMenu(e.currentTarget, [it.id]) }),
        btn("Status", { icon: "flag", kbd: "s", caret: true, onclick: (e) => statusMenu(e.currentTarget, [it.id]) }));
      if (!closed(it.status)) actions.append(btn("Resolve", { kind: "primary", icon: "check", kbd: "r", onclick: () => resolveDialog([it.id], "resolved") }),
        btn("False positive", { kbd: "f", onclick: () => resolveDialog([it.id], "false_positive") }));
      else actions.append(btn("Reopen", { icon: "repeat", onclick: () => apply([it.id], { status: "in_progress" }, "reopened") }));
    }
    const more = btn("", { kind: "ghost", icon: "dots", label: "More actions", title: "More actions" });
    more.addEventListener("click", () => popover(more, { title: "More", items: () => [
      ...(w ? [{ label: "Snooze…", icon: "moon", key: "z", onSelect: () => snoozeMenu(more, [it.id]) }, { label: "Tags…", icon: "tag", key: "t", onSelect: () => tagDialog([it.id]) },
        { label: it.case ? "Move to another case…" : "Add to a case…", icon: "folder", key: "c", onSelect: () => caseMenu(more, [it.id]) },
        { label: "Change the severity…", icon: "alert", onSelect: () => popover(more, { title: "Severity", items: () => SEVS.map((s) => ({ label: cap(s), dot: "sev sev-" + s, current: s === it.severity, onSelect: () => apply([it.id], { severity: s }, "severity " + s) })) }) }] : []),
      ...(it.query && can("search") ? [{ label: "Open in search", icon: "search", hint: "the rule's search, narrowed to this entity", onSelect: () => openInSearch() }] : []),
      ...(rule.exists ? [{ label: rule.detection ? "The rule on the Detections page" : "The alert on the Saved searches page", icon: rule.detection ? "shield" : "bell", onSelect: () => go(ruleHref(rule, false)) }] : []),
      ...(rule.exists && rule.can_edit && rule.enabled ? [{ label: "Turn the rule off…", icon: "power", danger: true, onSelect: () => disableRule(rule) }] : []),
      ...(admin() ? [{ label: "Delete the item…", icon: "trash", danger: true, onSelect: () => deleteItem(it) }] : []),
    ] }));
    actions.append(more);
    const hero = el("section", { class: "sv-hero ib-hero sev-" + it.severity },
      el("div", { class: "sv-hero-main" },
        el("div", { class: "sv-hero-icon ib-hero-icon" }, icon(srcIcon)),
        el("div", { class: "sv-hero-text" },
          el("p", { class: "sv-eyebrow" }, `#${it.id} · ${srcText}`, it.detection ? ` · ${it.detection}` : ""),
          el("h2", { tabindex: "-1", id: "ib-item-title", text: it.rule_title || it.rule }),
          el("div", { class: "ib-ents" }, ...entityChips(it, true)),
          el("div", { class: "sv-badges ib-badges" }, sevPill(it.severity), statusPill(it.status), who(it.assignee),
            snoozed ? el("span", { class: "ib-badge" }, icon("moon", "sm"), "Snoozed until " + fmtTime(it.snoozed_until).slice(0, 16)) : null,
            it.case && st.item.case ? el("a", { class: "ib-badge link", href: "#inbox/cases/" + it.case }, icon("folder", "sm"), `C-${it.case} ${st.item.case.title}`) : null,
            ...(it.tags || []).map((t) => el("span", { class: "sv-tag" }, icon("tag"), t))))),
      actions);
    const ackS = isSet(it.ack_at) ? (new Date(it.ack_at) - new Date(it.created_at)) / 1000 : null;
    const openS = closed(it.status) && isSet(it.resolved_at) ? (new Date(it.resolved_at) - new Date(it.created_at)) / 1000 : since(it.created_at);
    const stat = (label, value, sub) => el("div", { class: "sv-stat" }, el("div", { class: "sv-stat-label", text: label }), el("div", { class: "sv-stat-value" }, value), sub ? el("div", { class: "sv-stat-sub" }, sub) : null);
    const strip = el("div", { class: "sv-strip ib-hitstrip", title: "The latest firings, oldest first" }, ...(it.hits || []).slice(-40).map((h) => el("i", { class: "r-fired", title: `${fmtTime(h.at).slice(0, 19)}: ${plural(h.count, "row")}${h.via && h.via !== "schedule" ? ", " + h.via : ""}` })));
    const stats = el("div", { class: "sv-stats ib-stats" },
      stat("First seen", when(it.first_seen), fmtTime(it.first_seen).slice(0, 16)),
      stat("Last seen", when(it.last_seen), (() => { const h = (it.hits || [])[(it.hits || []).length - 1]; return h ? `${plural(h.count, "row")}, ${h.via || "schedule"}` : ""; })()),
      stat("Firings", fmtNum(it.count), strip),
      stat("Events", fmtNum(it.events), "rows the firings carried"),
      stat(closed(it.status) ? "Time to close" : "Open for", dur(openS), closed(it.status) ? `closed by ${it.resolved_by || "?"}` : isSet(it.ack_at) ? `acknowledged in ${dur(ackS)} by ${it.ack_by}` : el("span", { class: "bad", text: "not acknowledged yet" })));
    const banners = [];
    if (it.resolution && closed(it.status)) banners.push(el("div", { class: "sv-banner ok ib-resolution" }, icon("check"), el("div", { class: "sv-banner-text" }, el("strong", { text: `${STATUS[it.status][0]}${it.resolved_by ? " by " + it.resolved_by : ""}` }), it.resolution)));
    if (it.previous) banners.push(el("div", { class: "sv-banner" }, icon("repeat"), el("div", { class: "sv-banner-text" }, el("strong", { text: "It came back" }), "The same rule fired for the same entity after ", el("a", { href: "#inbox/" + it.previous, text: "#" + it.previous }), " was closed.")));
    if (it.overflow) banners.push(el("div", { class: "sv-banner warn" }, icon("alert"), el("div", { class: "sv-banner-text" }, el("strong", { text: "The rule's overflow item" }), "The rule matched more entities at once than the inbox opens items for (25 a firing, or past the open items' ceiling); the rest are here together.")));
    const cols = el("div", { class: "sv-cols ib-cols" },
      el("div", { class: "sv-col-main" }, it.source === "support" ? supportCard(it) : eventsCard(it), timelineCard(it, w)),
      el("div", { class: "sv-col-side" }, entityCard(it), it.source === "support" ? "" : ruleCard(it, rule), relatedCard(st.item.related || [])));
    body.replaceChildren(el("div", { class: "ib-item" }, crumbs, hero, ...banners, stats, cols));
    if (fresh) { const h = document.getElementById("ib-item-title"); if (h) h.focus({ preventScroll: true }); }
  }
  function openInSearch() {
    const it = st.item && st.item.item;
    if (!it || !it.query) return;
    const ent = it.entity || {};
    const narrow = Object.keys(ent).sort().map((k) => `${k}=${JSON.stringify(ent[k])}`).join(" ");
    const first = new Date(new Date(it.first_seen).getTime() - 3600 * 1000).toISOString(), last = new Date(new Date(it.last_seen).getTime() + 60000).toISOString();
    go(searchHref(it.query + (narrow ? " | search " + narrow : ""), first, last));
  }
  async function disableRule(rule) {
    if (!confirm(`Turn off "${rule.title}"? It stops running and firing until it is turned on again; its items stay.`)) return;
    let res;
    if (rule.detection) res = await api("/api/detections/bulk", { body: { action: "disable", ids: [rule.detection] } });
    else {
      const cur = await api("/api/saved/" + enc(rule.id));
      if (!cur.ok) { toast(cur.body.error, "bad"); return; }
      const sv = cur.body.search;
      if (sv.schedule) sv.schedule.enabled = false;
      res = await api("/api/saved/" + enc(rule.id), { method: "PUT", body: sv });
    }
    if (!res.ok) { toast(res.body.error, "bad"); return; }
    toast(`"${rule.title}" is off.`);
    await renderItem(false);
  }
  async function deleteItem(it) {
    if (!confirm(`Delete #${it.id} for good? Its timeline and comments go with it; the firings stay in index=_alerts.`)) return;
    const res = await api("/api/inbox/" + it.id, { method: "DELETE" });
    if (!res.ok) { toast(res.body.error, "bad"); return; }
    toast(`Deleted #${it.id}.`);
    go(listHash());
  }

  // supportCard is a support reply's item (docs/INBOX.md, "Support
  // replies"): the Logline team's replies on the case, newest first, the
  // way to the whole conversation, and a reply box for the accounts that
  // may answer (services.control), which posts to the case on
  // logline.cloud.
  function supportCard(it) {
    const caseId = (it.entity || {}).case || "";
    const href = "#settings/about/case/" + enc(caseId);
    const replies = (it.rows || []).map((r) => r.fields || {});
    const card = el("section", { class: "sv-card ib-support" },
      el("div", { class: "sv-card-head" }, icon("lifebuoy"), el("h3", { text: `Support case ${caseId}` }), el("span", { class: "spacer" }),
        btn("Open the conversation", { size: "sm", icon: "comment", href })),
      replies[0] && replies[0].subject ? el("p", { class: "muted ib-pad ib-support-subject", text: replies[0].subject }) : "",
      el("ol", { class: "ib-support-list" }, ...replies.map((f) => el("li", { class: "ib-support-msg" },
        el("div", { class: "ib-support-head" }, el("strong", { text: f.from || "Logline team" }), el("span", { class: "muted", text: "· Logline team" }), el("span", { class: "spacer" }), f.at ? when(f.at, "ib-tl-when") : ""),
        el("div", { class: "ib-support-text", text: f.reply || "" })))));
    if (replies.length >= 50) card.append(el("p", { class: "ib-hint", text: "The newest 50 replies; the conversation has them all." }));
    if (can("services.control") && caseId) {
      const ta = el("textarea", { rows: "3", class: "ib-textarea", placeholder: "Answer the Logline team… (Ctrl+Enter sends)", "aria-label": "Your reply to the Logline team" });
      const send = btn("Reply", { kind: "primary", size: "sm", icon: "comment", disabled: true });
      const submit = async () => {
        const text = ta.value.trim();
        if (!text) return;
        send.disabled = true;
        const res = await api(`/api/support/cases/${enc(caseId)}/reply`, { body: { text } });
        if (!res.ok) { toast(res.body.error, "bad"); send.disabled = false; return; }
        ta.value = "";
        toast(`Sent to ${caseId}. The answer comes back here.`);
      };
      ta.addEventListener("input", () => { send.disabled = !ta.value.trim(); });
      ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); } });
      send.addEventListener("click", submit);
      card.append(el("div", { class: "ib-compose ib-support-reply" }, ta, el("div", { class: "ib-compose-foot" }, el("span", { class: "muted ib-hint", text: `Goes to the case on logline.cloud as ${L.me().name}.` }), el("span", { class: "spacer" }), send)));
    }
    return card;
  }

  function eventsCard(it) {
    const card = el("section", { class: "sv-card ib-events" });
    const tabs = el("div", { class: "ib-mini-tabs", role: "tablist" });
    const body = el("div", { class: "ib-events-body" });
    const kept = (it.rows || []).map((r) => Object.assign({ _fired: r.at }, r.fields));
    const draw = (mode) => {
      tabs.replaceChildren(
        el("button", { type: "button", role: "tab", "aria-selected": String(mode === "kept"), class: mode === "kept" ? "on" : "", onclick: () => draw("kept") }, `Kept with the item (${fmtNum(kept.length)})`),
        it.query && can("search") ? el("button", { type: "button", role: "tab", "aria-selected": String(mode === "live"), class: mode === "live" ? "on" : "", onclick: () => draw("live") }, "Search again", el("kbd", { class: "ib-kbd", text: "e" })) : "");
      if (mode === "kept") {
        if (st.item.rows_hidden) body.replaceChildren(el("p", { class: "muted ib-pad", text: "Your index access does not cover the indexes this rule searched, so its events are not shown to you." }));
        else if (!kept.length) body.replaceChildren(el("p", { class: "muted ib-pad", text: it.health ? "A health check's firing carries the check's state; the Health page has it now." : "The firings carried no rows." }));
        else body.replaceChildren(eventsTable(kept, it.columns, it.id), el("p", { class: "ib-hint", text: `The newest firings' rows, up to 50. ${it.events > kept.length ? `The firings carried ${fmtNum(it.events)} in all; Search again finds them.` : ""}` }));
      } else liveEvents(body);
    };
    st.drawEvents = draw;
    card.append(el("div", { class: "sv-card-head" }, icon("layers"), el("h3", { text: "Matching events" }), el("span", { class: "spacer" }), tabs,
      it.query && can("search") ? btn("Open in search", { size: "sm", kind: "ghost", icon: "external", onclick: openInSearch }) : null), body);
    draw(st.live ? "live" : "kept");
    return card;
  }
  async function liveEvents(body) {
    if (st.live && st.live.id === st.itemId) { drawLive(body); return; }
    body.replaceChildren(el("div", { class: "sv-working" }, el("span", { class: "sv-spinner" }), el("span", { text: "Running the rule's search over the item's time, narrowed to its entity, as you…" })));
    const res = await api(`/api/inbox/${st.itemId}/events?limit=200`);
    st.live = { id: st.itemId, res };
    drawLive(body);
  }
  function drawLive(body) {
    const { res } = st.live;
    const it = st.item.item;
    if (!res.ok) { body.replaceChildren(el("div", { class: "sv-banner bad" }, icon("alert"), el("div", { class: "sv-banner-text" }, el("strong", { text: "The search failed" }), res.body.error))); return; }
    const r = res.body;
    body.replaceChildren(el("p", { class: "ib-hint ib-livehead" }, el("code", { text: r.query }), ` from ${fmtTime(r.earliest).slice(0, 16)} to ${fmtTime(r.latest).slice(0, 16)}: ${plural(r.count, "row")} in ${Math.round(r.elapsed_ms)} ms.`),
      r.rows.length ? eventsTable(r.rows, r.columns, it.id) : el("p", { class: "muted ib-pad", text: "No events now: they may be past their index's retention." }));
  }
  function eventsTable(rows, columns, itemId) {
    const all = [];
    for (const c of columns || []) if (!all.includes(c)) all.push(c);
    for (const r of rows) for (const k of Object.keys(r)) if (!all.includes(k)) all.push(k);
    const order = ["_time", ...all.filter((c) => c !== "_time" && c !== "_raw" && c !== "_fired" && !c.startsWith("_"))].filter((c) => all.includes(c));
    const shown = order.slice(0, 7);
    const t = el("table", { class: "sv-table ib-evtable" });
    t.append(el("thead", null, el("tr", null, el("th", { class: "ib-ev-x", "aria-label": "Expand" }), ...shown.map((c) => el("th", { text: c })))));
    const tb = el("tbody");
    rows.slice(0, 200).forEach((r) => {
      const tr = el("tr", { class: "ib-evrow" });
      const exp = el("button", { type: "button", class: "ib-ev-btn", "aria-expanded": "false", "aria-label": "Show every field" }, icon("right", "sm"));
      tr.append(el("td", { class: "ib-ev-x" }, exp), ...shown.map((c) => { const v = r[c]; const s = v == null ? "" : c === "_time" || c === "_fired" ? fmtTime(v).slice(0, 19) : typeof v === "object" ? JSON.stringify(v) : String(v); return el("td", { title: s.length > 60 ? s : null, text: s.length > 140 ? s.slice(0, 140) + "…" : s }); }));
      const detail = el("tr", { class: "ib-evdetail", hidden: "hidden" }, el("td", { colspan: String(shown.length + 1) },
        el("dl", { class: "sv-dl ib-kv" }, ...Object.keys(r).filter((k) => k !== "_fired").sort().flatMap((k) => [el("dt", { text: k }), el("dd", { text: typeof r[k] === "object" ? JSON.stringify(r[k]) : String(r[k]) })])),
        triage() ? el("div", { class: "ib-evactions" }, btn("Link this event to a case", { size: "sm", icon: "link", onclick: (e) => linkEvent(e.currentTarget, r, itemId) })) : null));
      exp.addEventListener("click", () => { const open = detail.hidden; detail.hidden = !open; exp.setAttribute("aria-expanded", String(open)); exp.classList.toggle("open", open); });
      tb.append(tr, detail);
    });
    t.append(tb);
    return el("div", { class: "sv-tablewrap flat ib-evwrap" }, t);
  }
  async function linkEvent(anchor, row, itemId) {
    const ev = Object.assign({}, row);
    delete ev._fired;
    const res = await api("/api/cases?status=active");
    const cases = res.ok ? res.body.cases : [];
    const it = st.item && st.item.item;
    popover(anchor, { title: "Link the event to a case", wide: true, empty: "No open case. Open one first.", items: () => cases.map((c) => ({ label: `C-${c.id} ${c.title}`, dot: "sev sev-" + c.severity, current: it && it.case === c.id,
      onSelect: async () => {
        const r = await api(`/api/cases/${c.id}/entries`, { body: { kind: "event", event: ev, item: itemId } });
        if (!r.ok) { toast(r.body.error, "bad"); return; }
        toast(`Linked the event to C-${c.id}.`);
      } })) });
  }

  function timelineCard(it, w) {
    const entries = [];
    for (const a of it.activity || []) entries.push({ at: a.at, a });
    // Firings after the first one, collapsed when they come in a row.
    const hits = (it.hits || []).slice(1);
    for (const h of hits) entries.push({ at: h.at, hit: h });
    entries.sort((x, y) => new Date(x.at) - new Date(y.at));
    const out = [];
    for (const e of entries) {
      const last = out[out.length - 1];
      if (e.hit && last && last.hits) { last.hits.push(e.hit); continue; }
      out.push(e.hit ? { at: e.at, hits: [e.hit] } : e);
    }
    const list = el("ol", { class: "ib-timeline" }, ...out.map((e) => e.hits ? hitEntry(e.hits) : activityEntry(e.a, it)));
    const card = el("section", { class: "sv-card ib-tl-card" }, el("div", { class: "sv-card-head" }, icon("comment"), el("h3", { text: "Timeline" }), el("span", { class: "muted", text: plural((it.activity || []).filter((a) => a.kind === "comment").length, "comment") })), list);
    if (w) card.append(composer((text) => api(`/api/inbox/${it.id}/comments`, { body: { text } }), "Comment, or @mention someone… (Ctrl+Enter sends)"));
    return card;
  }
  function hitEntry(hits) {
    const n = hits.length, rows = hits.reduce((a, h) => a + h.count, 0);
    const first = hits[0], last = hits[n - 1];
    return el("li", { class: "ib-tl fired" }, el("span", { class: "ib-tl-dot" }, icon("bell", "sm")),
      el("div", { class: "ib-tl-body" }, el("div", { class: "ib-tl-line" }, el("strong", { text: n === 1 ? "Fired again" : `Fired ${fmtNum(n)} more times` }), el("span", { class: "muted", text: ` with ${plural(rows, "row")}` }),
        el("span", { class: "spacer" }), n === 1 ? when(first.at, "ib-tl-when") : el("span", { class: "ib-tl-when muted", title: `${fmtTime(first.at).slice(0, 19)} to ${fmtTime(last.at).slice(0, 19)}`, text: `${ago(first.at)} to ${ago(last.at)}` }))));
  }
  function activityEntry(a, it) {
    const by = a.by ? personName(a.by) : "Logline";
    let ic = "flag", line = [], text = null, cls = "";
    switch (a.kind) {
      case "created": ic = "spark"; line = [el("strong", { text: "Opened" }), " by the first firing of ", el("strong", { text: it.rule_title })]; text = a.text; cls = "created"; break;
      case "recurred": ic = "repeat"; line = ["Follows ", el("a", { href: "#inbox/" + a.text.replace("#", ""), text: a.text }), ", closed before"]; break;
      case "assign": ic = "user"; line = a.to ? [el("strong", { text: by }), " assigned it to ", who(a.to)] : [el("strong", { text: by }), " unassigned it"]; break;
      case "status": ic = "flag"; line = [el("strong", { text: by }), " set the status to ", statusPill(a.to)]; text = a.text; break;
      case "resolution": ic = "note"; line = [el("strong", { text: by }), " wrote the resolution"]; text = a.text; break;
      case "severity": ic = "alert"; line = [el("strong", { text: by }), " changed the severity to ", sevPill(a.to)]; break;
      case "tags": ic = "tag"; line = [el("strong", { text: by }), a.to ? ` set the tags to ${a.to}` : " took the tags off"]; break;
      case "snooze": ic = "moon"; line = [el("strong", { text: by }), a.to ? ` snoozed it until ${fmtTime(a.to).slice(0, 16)}` : " woke it up"]; break;
      case "case": ic = "folder"; line = a.to ? [el("strong", { text: by }), " added it to ", el("a", { href: "#inbox/cases/" + a.to.replace("C-", ""), text: a.to })] : [el("strong", { text: by }), ` took it out of ${a.from}`, a.text ? ` (${a.text})` : ""]; break;
      case "comment": ic = "comment"; line = [el("strong", { text: by }), " commented"]; cls = "comment"; break;
      default: line = [el("strong", { text: by }), " " + a.kind];
    }
    return el("li", { class: "ib-tl " + cls }, a.kind === "comment" ? el("span", { class: "ib-av sm " + hue(a.by || "") }, initials(a.by || "?")) : el("span", { class: "ib-tl-dot" }, icon(ic, "sm")),
      el("div", { class: "ib-tl-body" }, el("div", { class: "ib-tl-line" }, ...line, el("span", { class: "spacer" }), when(a.at, "ib-tl-when")),
        text ? el("div", { class: a.kind === "comment" ? "ib-tl-comment" : "ib-tl-text" }, ...mentionText(text)) : null));
  }
  function mentionText(text) {
    const out = [];
    const re = /(^|[^A-Za-z0-9._-])@([a-z0-9][a-z0-9._-]{0,63})/g;
    let i = 0, m;
    while ((m = re.exec(text))) {
      const start = m.index + m[1].length;
      out.push(text.slice(i, start), el("span", { class: "ib-mention", text: "@" + m[2] }));
      i = start + 1 + m[2].length;
    }
    out.push(text.slice(i));
    return out;
  }
  // The comment box: Ctrl+Enter sends; @ suggests the people.
  function composer(send, placeholder) {
    const ta = el("textarea", { rows: "3", class: "ib-textarea ib-compose-box", placeholder, "aria-label": "Comment", id: "ib-compose" });
    const sendBtn = btn("Comment", { kind: "primary", size: "sm", icon: "comment", disabled: true });
    const sugg = el("div", { class: "ib-mention-pop", hidden: "hidden", role: "listbox" });
    let pick = 0, matches = [];
    const word = () => { const v = ta.value.slice(0, ta.selectionStart); const m = /(^|\s)@([a-z0-9._-]*)$/.exec(v); return m ? m[2] : null; };
    const drawSugg = () => {
      const w = word();
      if (w === null) { sugg.hidden = true; return; }
      matches = (st.people || []).filter((p) => p.name.startsWith(w) || (p.display_name || "").toLowerCase().startsWith(w)).slice(0, 6);
      if (!matches.length) { sugg.hidden = true; return; }
      pick = Math.min(pick, matches.length - 1);
      sugg.replaceChildren(...matches.map((p, i) => el("div", { class: "ib-mention-opt" + (i === pick ? " on" : ""), role: "option", "aria-selected": String(i === pick), onmousedown: (e) => { e.preventDefault(); take(p.name); } }, who(p.name, { short: true }), el("span", { text: p.display_name || p.name }), el("span", { class: "muted", text: p.name }))));
      sugg.hidden = false;
    };
    const take = (name) => {
      const pos = ta.selectionStart, before = ta.value.slice(0, pos).replace(/@([a-z0-9._-]*)$/, "@" + name + " ");
      ta.value = before + ta.value.slice(pos);
      ta.selectionStart = ta.selectionEnd = before.length;
      sugg.hidden = true; ta.focus(); sync();
    };
    const sync = () => { sendBtn.disabled = !ta.value.trim(); };
    const submit = async () => {
      const text = ta.value.trim();
      if (!text) return;
      sendBtn.disabled = true;
      const res = await send(text);
      if (!res.ok) { toast(res.body.error, "bad"); sendBtn.disabled = false; return; }
      ta.value = "";
      await after();
      const box = document.getElementById("ib-compose");
      if (box) box.focus();
    };
    ta.addEventListener("input", () => { sync(); drawSugg(); });
    ta.addEventListener("keydown", (e) => {
      if (!sugg.hidden) {
        if (e.key === "ArrowDown") { e.preventDefault(); pick = (pick + 1) % matches.length; drawSugg(); return; }
        if (e.key === "ArrowUp") { e.preventDefault(); pick = (pick - 1 + matches.length) % matches.length; drawSugg(); return; }
        if (e.key === "Enter" || e.key === "Tab") { e.preventDefault(); take(matches[pick].name); return; }
        if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); sugg.hidden = true; return; }
      }
      if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); submit(); }
      if (e.key === "Escape") { ta.blur(); }
    });
    ta.addEventListener("blur", () => setTimeout(() => { sugg.hidden = true; }, 150));
    sendBtn.addEventListener("click", submit);
    loadPeople();
    return el("div", { class: "ib-compose" }, el("div", { class: "ib-compose-wrap" }, ta, sugg), el("div", { class: "ib-compose-foot" }, el("span", { class: "ib-hint", text: "@ names someone, who hears of it. Ctrl+Enter sends." }), sendBtn));
  }

  function entityCard(it) {
    const sum = st.item.entity_summary || [];
    const card = el("section", { class: "sv-card ib-entity" }, el("div", { class: "sv-card-head" }, icon("user"), el("h3", { text: "Entity summary" })));
    if (it.entity && Object.keys(it.entity).length) {
      card.append(el("div", { class: "ib-ents" }, ...entityChips(it, true)),
        el("div", { class: "ib-ent-links" }, ...Object.entries(it.entity).map(([k, v]) => el("a", { href: "#inbox?status=all&snoozed=show&entity=" + enc(k + "=" + v), class: "ib-link" }, icon("inbox", "sm"), `Every item for ${k}=${v}`))));
    }
    if (!sum.length) { card.append(el("p", { class: "muted ib-small", text: st.item.rows_hidden ? "Hidden: your index access does not cover this rule's events." : "No CIM fields in the kept events." })); return card; }
    card.append(...sum.map((f) => el("div", { class: "ib-field" }, el("div", { class: "ib-field-head" }, el("span", { class: "ib-field-name", text: f.field }), el("span", { class: "muted", text: f.distinct > 5 ? `${fmtNum(f.distinct)} values` : "" })),
      ...f.top.map((v) => {
        const peak = f.top[0].count;
        const bar = el("i", { class: "ib-bar" });
        bar.style.width = Math.max(4, Math.round((v.count / peak) * 100)) + "%";
        return el("div", { class: "ib-val" }, el("span", { class: "ib-val-bar" }, bar), el("span", { class: "ib-val-text", title: v.value, text: v.value }), el("span", { class: "ib-count", text: fmtNum(v.count) }),
          can("search") ? el("a", { class: "ib-val-go", href: searchHref(`${f.field}=${JSON.stringify(v.value)}`, "-24h", "now"), title: `Search for ${f.field}=${v.value} over the last day`, "aria-label": `Search for ${f.field}=${v.value}` }, icon("search", "sm")) : null);
      }))));
    return card;
  }
  function ruleCard(it, rule) {
    const card = el("section", { class: "sv-card ib-rule" }, el("div", { class: "sv-card-head" }, icon(rule.detection ? "shield" : "bell"), el("h3", { text: "The rule" })));
    if (!rule.exists) { card.append(el("p", { class: "muted ib-small", text: `${it.rule_title} (${it.rule}) is not there any more, or not shared with you.` })); return card; }
    const tech = techniques(it.attack);
    card.append(el("a", { class: "ib-rule-title", href: ruleHref(rule, false), text: rule.title }),
      el("dl", { class: "sv-dl ib-dl" },
        el("dt", { text: "State" }), el("dd", null, rule.enabled ? el("span", { class: "sv-pill ok", text: "on" }) : el("span", { class: "sv-pill quiet", text: "off" })),
        el("dt", { text: "Runs" }), el("dd", { text: rule.schedule || "on demand" }),
        el("dt", { text: "Severity" }), el("dd", null, sevPill(rule.severity)),
        rule.throttle_s ? el("dt", { text: "Throttle" }) : null, rule.throttle_s ? el("dd", { text: dur(rule.throttle_s) + " (the actions; the inbox counts every firing)" }) : null,
        el("dt", { text: "Groups by" }), el("dd", { text: rule.group_by == null ? `the CIM fields (${(it.group_by || []).join(", ") || "none here"})` : rule.group_by.length ? rule.group_by.join(", ") : "nothing: one item for the rule" }),
        tech.length ? el("dt", { text: "ATT&CK" }) : null, tech.length ? el("dd", null, ...tech.map((t) => el("a", { class: "ib-tech", href: `https://attack.mitre.org/techniques/${t.replace(".", "/")}/`, target: "_blank", rel: "noopener noreferrer", text: t }))) : null),
      it.query ? el("pre", { class: "sv-code ib-query", text: it.query }) : el("p", { class: "muted ib-small", text: `Watches the ${it.health} health check.` }));
    if (rule.can_edit) card.append(el("div", { class: "ib-rule-actions" },
      btn(rule.detection ? "Tune on the Detections page" : "Edit the alert", { size: "sm", icon: "sliders", href: ruleHref(rule, true) }),
      rule.enabled ? btn("Turn off", { size: "sm", kind: "ghost danger", icon: "power", onclick: () => disableRule(rule) }) : null));
    return card;
  }
  function relatedCard(rel) {
    const card = el("section", { class: "sv-card ib-related" }, el("div", { class: "sv-card-head" }, icon("layers"), el("h3", { text: "Same entity, other items" })));
    if (!rel.length) { card.append(el("p", { class: "muted ib-small", text: "Nothing else about this entity in the inbox." })); return card; }
    card.append(el("ul", { class: "ib-mini-list" }, ...rel.map((r) => el("li", null, el("a", { href: "#inbox/" + r.id, class: "ib-mini-item" }, el("i", { class: "ib-dot sev sev-" + r.severity }),
      el("span", { class: "ib-mini-title", text: `#${r.id} ${r.rule_title}` }), statusPill(r.status), when(r.last_seen, "muted"))))));
    return card;
  }

  // ---- the cases ----------------------------------------------------------------------
  async function renderCases() {
    const body = document.getElementById("ib-body");
    body.replaceChildren(el("div", { class: "sv-loading" }, el("span", { class: "sv-spinner" })));
    const [res] = await Promise.all([api("/api/cases"), loadPeople()]);
    if (st.view !== "cases") return;
    if (!res.ok) { body.replaceChildren(el("p", { class: "error", text: res.body.error })); return; }
    const all = res.body.cases || [];
    const counts = { active: all.filter((c) => c.status !== "closed").length, open: all.filter((c) => c.status === "open").length, in_progress: all.filter((c) => c.status === "in_progress").length, closed: all.filter((c) => c.status === "closed").length, all: all.length };
    const s = document.getElementById("ib-summary");
    if (s) s.replaceChildren(`${plural(counts.active, "active case")}. A case gathers items under one investigation, with a timeline and an export. `, docLink("INBOX.md", "About cases"), ".");
    const chip = (k, t) => el("button", { type: "button", class: "sv-chip", "aria-pressed": String(st.casesFilter === k), onclick: () => { st.casesFilter = k; renderCases(); } }, t, el("b", { text: fmtNum(counts[k]) }));
    const q = el("input", { type: "search", value: st.casesQ, placeholder: "Search cases", "aria-label": "Search cases" });
    const rows = () => all.filter((c) => (st.casesFilter === "all" || (st.casesFilter === "active" ? c.status !== "closed" : c.status === st.casesFilter))
      && (!st.casesQ || `C-${c.id} ${c.title} ${c.owner || ""} ${(c.tags || []).join(" ")}`.toLowerCase().includes(st.casesQ.toLowerCase())));
    const tableBox = el("div");
    const draw = () => {
      const list = rows();
      if (!list.length) {
        tableBox.replaceChildren(el("div", { class: "sv-empty" }, el("div", { class: "sv-empty-icon" }, icon("folder")), el("h3", { text: all.length ? "No case matches" : "No cases yet" }),
          el("p", { class: "muted", text: all.length ? "Try another filter." : "Open one from an item (c), from a selection in the inbox, or here. A case keeps the items, comments, notes, linked searches and events of one investigation together." }),
          triage() || can("inbox.triage") ? el("div", { class: "sv-empty-actions" }, btn("New case", { kind: "primary", icon: "plus", onclick: () => newCaseDialog([]) })) : null));
        return;
      }
      const t = el("table", { class: "sv-table ib-cases" });
      t.append(el("thead", null, el("tr", null, ...[["Case", "c-title"], ["Severity", "c-sev"], ["Status", "c-st"], ["Owner", "c-owner"], ["Items", "c-items num"], ["Updated", "c-upd"]].map(([x, c]) => el("th", { class: c, text: x })))));
      const tb = el("tbody");
      for (const c of list) {
        const tr = el("tr", { class: "sv-row", tabindex: "0" });
        tr.addEventListener("click", (e) => { if (!e.target.closest("a")) go("#inbox/cases/" + c.id); });
        tr.addEventListener("keydown", (e) => { if (e.key === "Enter") go("#inbox/cases/" + c.id); });
        const sevs = SEVS.filter((x) => c.severities && c.severities[x]).map((x) => el("i", { class: "ib-dot sev sev-" + x, title: `${c.severities[x]} ${x}` }));
        tr.append(el("td", { class: "c-title" }, el("div", { class: "sv-name" }, el("span", { class: "ib-num", text: "C-" + c.id }), el("a", { href: "#inbox/cases/" + c.id, text: c.title })),
          el("div", { class: "sv-sub", text: c.description || (c.tags || []).join(", ") || `opened by ${c.created_by}, ${ago(c.created_at)}` })),
        el("td", { class: "c-sev" }, sevPill(c.severity)), el("td", { class: "c-st" }, caseStatus(c.status)), el("td", { class: "c-owner" }, who(c.owner)),
        el("td", { class: "c-items num" }, el("span", { class: "ib-sevdots" }, ...sevs), `${fmtNum(c.open_items)} open of ${fmtNum(c.items.length)}`), el("td", { class: "c-upd" }, when(c.updated_at)));
        tb.append(tr);
      }
      t.append(tb);
      tableBox.replaceChildren(el("div", { class: "sv-tablewrap" }, t));
    };
    q.addEventListener("input", () => { st.casesQ = q.value.trim(); draw(); });
    body.replaceChildren(el("div", { class: "ib-cases-page" },
      el("div", { class: "ib-cases-bar" }, el("div", { class: "sv-chips" }, chip("active", "Active"), chip("open", "Open"), chip("in_progress", "In progress"), chip("closed", "Closed"), chip("all", "All")),
        el("label", { class: "sv-searchbox ib-search" }, icon("search"), q),
        triage() || can("inbox.triage") ? btn("New case", { kind: "primary", icon: "plus", onclick: () => newCaseDialog([]) }) : null),
      tableBox));
    draw();
  }
  const CASE_STATUS = { open: ["Open", "st-new"], in_progress: ["In progress", "st-prog"], closed: ["Closed", "st-done"] };
  const caseStatus = (s) => { const [t, c] = CASE_STATUS[s] || [s, ""]; return el("span", { class: "ib-status " + c }, el("i", { class: "dot" }), t); };

  async function renderCase() {
    const body = document.getElementById("ib-body");
    const [res] = await Promise.all([api("/api/cases/" + st.caseId), loadPeople()]);
    if (st.view !== "case") return;
    if (!res.ok) {
      body.replaceChildren(el("div", { class: "sv-empty" }, el("div", { class: "sv-empty-icon" }, icon("folder")), el("h3", { text: res.status === 404 ? `There is no case C-${st.caseId}` : "The case did not load" }),
        el("p", { class: "muted", text: res.body.error }), el("div", { class: "sv-empty-actions" }, btn("Back to the cases", { href: "#inbox/cases" }))));
      return;
    }
    st.cs = res.body;
    const c = st.cs.case, items = st.cs.items || [];
    const w = st.cs.can && st.cs.can.triage;
    const s = document.getElementById("ib-summary");
    if (s) s.replaceChildren(`C-${c.id}, opened by ${c.created_by} ${ago(c.created_at)}.`);
    const patch = async (ch, what) => {
      const r = await api("/api/cases/" + c.id, { method: "PATCH", body: ch });
      if (!r.ok) { toast(r.body.error, "bad"); return; }
      toast(`C-${c.id}: ${what}.`);
      renderCase();
    };
    const actions = el("div", { class: "sv-hero-actions ib-actions" });
    if (w) {
      const stBtn = btn("Status", { icon: "flag", caret: true });
      stBtn.addEventListener("click", () => popover(stBtn, { title: "The case's status", items: () => ["open", "in_progress", "closed"].map((x, i) => ({ label: CASE_STATUS[x][0], dot: CASE_STATUS[x][1], key: String(i + 1), current: c.status === x,
        onSelect: () => x === "closed" ? closeCaseDialog(c, items) : patch({ status: x }, "set to " + CASE_STATUS[x][0].toLowerCase()) })) }));
      const owner = btn("Owner", { icon: "user", caret: true });
      owner.addEventListener("click", () => popover(owner, { title: "Give the case to", filter: "Find a person or a team", items: () => [
        { label: "Me", lead: who(L.me().name, { short: true }), current: c.owner === L.me().name, onSelect: () => patch({ owner: L.me().name }, "yours") },
        { label: "Nobody", lead: who("", { short: true }), current: !c.owner, onSelect: () => patch({ owner: "" }, "without an owner") },
        { sep: "People" }, ...(st.people || []).filter((p) => p.name !== L.me().name).map((p) => ({ label: p.display_name || p.name, hint: p.name, lead: who(p.name, { short: true }), current: c.owner === p.name, onSelect: () => patch({ owner: p.name }, "given to " + p.name) })),
        { sep: "Teams" }, ...(st.roles || []).map((r) => ({ label: r + " team", lead: who("role:" + r, { short: true }), current: c.owner === "role:" + r, onSelect: () => patch({ owner: "role:" + r }, "given to the " + r + " team") })),
      ] }));
      const sev = btn("Severity", { icon: "alert", caret: true });
      sev.addEventListener("click", () => popover(sev, { title: "Severity", items: () => SEVS.map((x, i) => ({ label: cap(x), dot: "sev sev-" + x, key: String(i + 1), current: c.severity === x, onSelect: () => patch({ severity: x }, "severity " + x) })) }));
      actions.append(stBtn, owner, sev);
      if (c.status !== "closed") actions.append(btn("Close the case", { kind: "primary", icon: "check", onclick: () => closeCaseDialog(c, items) }));
    }
    const exp = btn("Export", { icon: "download", caret: true });
    exp.addEventListener("click", () => popover(exp, { title: "Export the case", items: () => [
      { label: "Markdown", hint: "a .md file: facts, items, timeline", icon: "note", onSelect: () => { location.href = `/api/cases/${c.id}/export?format=md`; } },
      { label: "PDF", hint: "the same, laid out on A4 pages", icon: "download", onSelect: () => { location.href = `/api/cases/${c.id}/export?format=pdf`; } },
    ] }));
    actions.append(exp);
    if (w || admin()) {
      const more = btn("", { kind: "ghost", icon: "dots", label: "More actions" });
      more.addEventListener("click", () => popover(more, { title: "More", items: () => [
        ...(w ? [{ label: "Rename…", icon: "note", onSelect: () => editCaseText(c, "title") }, { label: "Edit the description…", icon: "note", onSelect: () => editCaseText(c, "description") },
          { label: "Tags…", icon: "tag", onSelect: () => editCaseText(c, "tags") }] : []),
        ...(admin() ? [{ label: "Delete the case…", icon: "trash", danger: true, onSelect: async () => {
          if (!confirm(`Delete C-${c.id} for good? Its items stay in the inbox and leave the case.`)) return;
          const r = await api("/api/cases/" + c.id, { method: "DELETE" });
          if (!r.ok) { toast(r.body.error, "bad"); return; }
          toast(`Deleted C-${c.id}.`); go("#inbox/cases");
        } }] : []),
      ] }));
      actions.append(more);
    }
    const hero = el("section", { class: "sv-hero ib-hero sev-" + c.severity },
      el("div", { class: "sv-hero-main" }, el("div", { class: "sv-hero-icon ib-hero-icon" }, icon("folder")),
        el("div", { class: "sv-hero-text" }, el("p", { class: "sv-eyebrow", text: `Case C-${c.id}` }), el("h2", { text: c.title }),
          el("div", { class: "sv-badges ib-badges" }, sevPill(c.severity), caseStatus(c.status), who(c.owner), ...(c.tags || []).map((t) => el("span", { class: "sv-tag" }, icon("tag"), t))),
          c.description ? el("p", { class: "sv-desc ib-desc", text: c.description }) : null)),
      actions);
    const open = items.filter((i) => !closed(i.status)).length;
    const stat = (label, value, sub) => el("div", { class: "sv-stat" }, el("div", { class: "sv-stat-label", text: label }), el("div", { class: "sv-stat-value" }, value), sub ? el("div", { class: "sv-stat-sub" }, sub) : null);
    const stats = el("div", { class: "sv-stats" }, stat("Items", fmtNum(items.length), `${fmtNum(open)} open`), stat("Opened", when(c.created_at), "by " + c.created_by),
      stat("Updated", when(c.updated_at), c.updated_by ? "by " + c.updated_by : ""), stat(c.status === "closed" ? "Closed" : "Age", c.status === "closed" ? when(c.closed_at) : dur(since(c.created_at)), c.status === "closed" ? "by " + c.closed_by : ""));
    const banners = c.status === "closed" && c.resolution ? [el("div", { class: "sv-banner ok" }, icon("check"), el("div", { class: "sv-banner-text" }, el("strong", { text: "Resolution" }), c.resolution))] : [];
    body.replaceChildren(el("div", { class: "ib-item" },
      el("nav", { class: "sv-crumbs", "aria-label": "Breadcrumb" }, el("a", { href: "#inbox/cases", text: "Cases" }), el("span", { "aria-hidden": "true", text: "/" }), el("span", { "aria-current": "page", text: "C-" + c.id })),
      hero, ...banners, stats,
      el("div", { class: "sv-cols ib-cols" }, el("div", { class: "sv-col-main" }, caseItemsCard(c, items, w), caseTimelineCard(c, w)),
        el("div", { class: "sv-col-side" }, caseSideCard(c, items)))));
  }
  function editCaseText(c, field) {
    const input = field === "description" ? el("textarea", { rows: "6", class: "ib-textarea" }) : el("input", { type: "text", class: "ib-input" });
    input.value = field === "tags" ? (c.tags || []).join(", ") : c[field] || "";
    const ok = btn("Save", { kind: "primary", icon: "check" });
    const d = dialog({ title: "Rename the case", description: "The description", tags: "The case's tags" }[field], [el("label", { class: "ib-label" }, cap(field), input)], [btn("Cancel", { kind: "ghost", onclick: () => d.close() }), ok]);
    ok.addEventListener("click", async () => {
      const body = field === "tags" ? { tags: input.value.split(",").map((t) => t.trim()).filter(Boolean) } : { [field]: input.value };
      const r = await api("/api/cases/" + c.id, { method: "PATCH", body });
      if (!r.ok) { toast(r.body.error, "bad"); return; }
      d.close(); renderCase();
    });
  }
  function closeCaseDialog(c, items) {
    const open = items.filter((i) => !closed(i.status));
    const res = el("textarea", { rows: "4", class: "ib-textarea", placeholder: "What the investigation found and how it ended.", "aria-label": "Resolution" });
    res.value = c.resolution || "";
    const all = el("input", { type: "checkbox" });
    all.checked = open.length > 0;
    const ok = btn("Close the case", { kind: "primary", icon: "check" });
    const d = dialog(`Close C-${c.id}`, [el("label", { class: "ib-label" }, "Resolution", res),
      open.length ? el("label", { class: "inline-check ib-check-line" }, all, el("span", null, el("strong", { text: `Resolve its ${plural(open.length, "open item")} too` }), el("span", { class: "muted", text: " with this resolution." }))) : null],
    [btn("Cancel", { kind: "ghost", onclick: () => d.close() }), ok]);
    ok.addEventListener("click", async () => {
      const r = await api("/api/cases/" + c.id, { method: "PATCH", body: { status: "closed", resolution: res.value, close_items: all.checked } });
      if (!r.ok) { toast(r.body.error, "bad"); return; }
      d.close(); toast(`Closed C-${c.id}.`); renderCase();
    });
  }
  function caseItemsCard(c, items, w) {
    const card = el("section", { class: "sv-card" }, el("div", { class: "sv-card-head" }, icon("inbox"), el("h3", { text: "Items" }), el("span", { class: "muted", text: fmtNum(items.length) }), el("span", { class: "spacer" }),
      w ? btn("Add items", { size: "sm", icon: "plus", onclick: () => addItemsDialog(c) }) : null));
    if (!items.length) { card.append(el("p", { class: "muted ib-small", text: "No items yet. Add them here, or from the inbox: select items and press c." })); return card; }
    card.append(el("ul", { class: "ib-case-items" }, ...items.map((it) => el("li", { class: "ib-case-item sev-" + it.severity },
      sevPill(it.severity), el("div", { class: "ib-c-main" }, el("div", { class: "ib-line1" }, el("span", { class: "ib-num", text: "#" + it.id }), el("a", { class: "ib-title", href: "#inbox/" + it.id, text: it.rule_title })),
        el("div", { class: "ib-line2" }, ...entityChips(it), el("span", { class: "muted", text: `×${fmtNum(it.count)}, last ${ago(it.last_seen)}` }))),
      statusPill(it.status), who(it.assignee, { short: true }),
      w ? el("button", { type: "button", class: "sv-icon-btn", "aria-label": `Take #${it.id} out of the case`, title: "Take it out of the case", onclick: async () => {
        const r = await api(`/api/cases/${c.id}/items`, { body: { remove: [it.id] } });
        if (!r.ok) { toast(r.body.error, "bad"); return; }
        toast(`Took #${it.id} out of C-${c.id}.`); renderCase();
      } }, icon("x")) : null))));
    return card;
  }
  async function addItemsDialog(c) {
    const res = await api("/api/inbox?status=all&snoozed=show&limit=300");
    const all = res.ok ? res.body.items.filter((i) => i.case !== c.id) : [];
    const chosen = new Set();
    const q = el("input", { type: "search", class: "ib-input", placeholder: "Filter: rule, entity, #number", "aria-label": "Filter the items" });
    const list = el("div", { class: "ib-pick-list" });
    const ok = btn("Add", { kind: "primary", icon: "plus", disabled: true });
    const draw = () => {
      const ql = q.value.trim().toLowerCase();
      const rows = all.filter((i) => !ql || `#${i.id} ${i.rule_title} ${i.entity_label || ""} ${i.assignee || ""}`.toLowerCase().includes(ql)).slice(0, 100);
      list.replaceChildren(...rows.map((i) => {
        const cb = el("input", { type: "checkbox" });
        cb.checked = chosen.has(i.id);
        cb.addEventListener("change", () => { cb.checked ? chosen.add(i.id) : chosen.delete(i.id); ok.disabled = !chosen.size; ok.querySelector("span").textContent = chosen.size ? `Add ${plural(chosen.size, "item")}` : "Add"; });
        return el("label", { class: "ib-pick" }, cb, el("i", { class: "ib-dot sev sev-" + i.severity }), el("span", { class: "ib-num", text: "#" + i.id }), el("span", { class: "ib-pick-title", text: i.rule_title }),
          el("span", { class: "muted ib-pick-ent", text: i.entity_label || "" }), i.case ? el("span", { class: "ib-mini", text: "in C-" + i.case }) : null, statusPill(i.status));
      }));
      if (!rows.length) list.append(el("p", { class: "muted", text: "No item matches." }));
    };
    q.addEventListener("input", draw);
    const d = dialog(`Add items to C-${c.id}`, [q, list, el("p", { class: "ib-hint", text: "An item is in one case at most; one in another case moves here." })], [btn("Cancel", { kind: "ghost", onclick: () => d.close() }), ok], { wide: true });
    draw();
    ok.addEventListener("click", async () => {
      const r = await api(`/api/cases/${c.id}/items`, { body: { add: [...chosen] } });
      if (!r.ok) { toast(r.body.error, "bad"); return; }
      d.close(); toast(`Added ${plural(chosen.size, "item")}.`); renderCase();
    });
  }
  function caseTimelineCard(c, w) {
    const ICON = { created: "spark", comment: "comment", note: "note", search: "search", event: "link", item: "inbox", status: "flag", severity: "alert", owner: "user", title: "note", description: "note", tags: "tag" };
    const list = el("ol", { class: "ib-timeline" }, ...(c.entries || []).map((e) => {
      const by = e.by ? personName(e.by) : "Logline";
      let line, body = null;
      switch (e.kind) {
        case "created": line = [el("strong", { text: by }), " opened the case"]; body = e.text ? el("div", { class: "ib-tl-text", text: e.text }) : null; break;
        case "comment": line = [el("strong", { text: by }), " commented"]; body = el("div", { class: "ib-tl-comment" }, ...mentionText(e.text)); break;
        case "note": line = [el("strong", { text: by }), " attached a note", e.title ? ": " : "", e.title ? el("strong", { text: e.title }) : ""]; body = e.text ? el("div", { class: "ib-tl-note" }, ...mentionText(e.text)) : null; break;
        case "search": line = [el("strong", { text: by }), " linked a search", e.title ? ": " : "", e.title ? el("strong", { text: e.title }) : ""];
          body = el("div", { class: "ib-tl-search" }, el("pre", { class: "sv-code", text: e.query }), el("div", { class: "ib-tl-search-foot" }, el("span", { class: "muted", text: `${e.earliest || "-24h"} to ${e.latest || "now"}` }),
            can("search") ? btn("Run it", { size: "sm", icon: "search", href: searchHref(e.query, e.earliest, e.latest) }) : null)); break;
        case "event": line = [el("strong", { text: by }), " linked an event", e.item ? " from " : "", e.item ? el("a", { href: "#inbox/" + e.item, text: "#" + e.item }) : ""];
          body = el("dl", { class: "sv-dl ib-kv ib-tl-event" }, ...Object.keys(e.event || {}).sort().slice(0, 30).flatMap((k) => [el("dt", { text: k }), el("dd", { text: typeof e.event[k] === "object" ? JSON.stringify(e.event[k]) : String(e.event[k]) })])); break;
        case "item": line = [el("strong", { text: by }), ` ${e.to} `, el("a", { href: "#inbox/" + e.item, text: "#" + e.item })]; break;
        case "status": line = [el("strong", { text: by }), " set the status to ", caseStatus(e.to)]; body = e.text ? el("div", { class: "ib-tl-text", text: e.text }) : null; break;
        case "severity": line = [el("strong", { text: by }), " set the severity to ", sevPill(e.to)]; break;
        case "owner": line = e.to ? [el("strong", { text: by }), " gave the case to ", who(e.to)] : [el("strong", { text: by }), " took the owner off"]; break;
        case "title": line = [el("strong", { text: by }), ` renamed it from "${e.from}"`]; break;
        case "description": line = [el("strong", { text: by }), " changed the description"]; break;
        case "tags": line = [el("strong", { text: by }), e.to ? ` set the tags to ${e.to}` : " took the tags off"]; break;
        default: line = [el("strong", { text: by }), " " + e.kind];
      }
      const removable = w && ["comment", "note", "search", "event"].includes(e.kind) && (e.by === L.me().name || admin());
      return el("li", { class: "ib-tl " + (e.kind === "comment" ? "comment" : "") },
        e.kind === "comment" ? el("span", { class: "ib-av sm " + hue(e.by || "") }, initials(e.by || "?")) : el("span", { class: "ib-tl-dot" }, icon(ICON[e.kind] || "flag", "sm")),
        el("div", { class: "ib-tl-body" }, el("div", { class: "ib-tl-line" }, ...line, el("span", { class: "spacer" }), when(e.at, "ib-tl-when"),
          removable ? el("button", { type: "button", class: "ib-tl-rm", "aria-label": "Remove this entry", title: "Remove", onclick: async () => {
            if (!confirm("Remove this entry from the case's timeline?")) return;
            const r = await api(`/api/cases/${c.id}/entries/${e.id}`, { method: "DELETE" });
            if (!r.ok) { toast(r.body.error, "bad"); return; }
            renderCase();
          } }, icon("x", "sm")) : null), body));
    }));
    const card = el("section", { class: "sv-card ib-tl-card" }, el("div", { class: "sv-card-head" }, icon("comment"), el("h3", { text: "Timeline" })), list);
    if (w) card.append(caseComposer(c));
    return card;
  }
  function caseComposer(c) {
    let kind = "comment";
    const tabs = el("div", { class: "ib-mini-tabs", role: "tablist", "aria-label": "Add to the timeline" });
    const box = el("div", { class: "ib-case-compose" });
    const draw = () => {
      tabs.replaceChildren(...[["comment", "Comment", "comment"], ["note", "Note", "note"], ["search", "Linked search", "search"], ["event", "Linked event", "link"]].map(([k, t, ic]) =>
        el("button", { type: "button", role: "tab", "aria-selected": String(k === kind), class: k === kind ? "on" : "", onclick: () => { kind = k; draw(); } }, icon(ic, "sm"), t)));
      const post = (body) => api(`/api/cases/${c.id}/entries`, { body });
      if (kind === "comment") { box.replaceChildren(composer((text) => post({ kind: "comment", text }), "Comment, or @mention someone… (Ctrl+Enter sends)")); return; }
      const msg = el("p", { class: "msg bad", hidden: "hidden" });
      const send = async (body) => { const r = await post(body); if (!r.ok) { msg.textContent = r.body.error; msg.hidden = false; return; } toast("Added to the timeline."); renderCase(); };
      if (kind === "note") {
        const title = el("input", { type: "text", class: "ib-input", placeholder: "Title: the ticket, the analysis, the call", "aria-label": "Title" });
        const text = el("textarea", { rows: "6", class: "ib-textarea", placeholder: "The note: pasted output, findings, steps taken. Kept as text, up to 32 KiB.", "aria-label": "Note" });
        box.replaceChildren(el("label", { class: "ib-label" }, "Title", title), el("label", { class: "ib-label" }, "Note", text), msg,
          el("div", { class: "ib-compose-foot" }, el("span", { class: "ib-hint", text: "An attachment as text: it goes in the export." }), btn("Attach the note", { size: "sm", kind: "primary", icon: "note", onclick: () => send({ kind: "note", title: title.value, text: text.value }) })));
      } else if (kind === "search") {
        const title = el("input", { type: "text", class: "ib-input", placeholder: "What it shows", "aria-label": "Title" });
        const q = el("textarea", { rows: "3", class: "ib-textarea mono", placeholder: "index=linux process=sudo user=alice | stats count by host", "aria-label": "Query" });
        const e1 = el("input", { type: "text", class: "ib-input mono", value: "-24h", "aria-label": "Earliest" }), e2 = el("input", { type: "text", class: "ib-input mono", value: "now", "aria-label": "Latest" });
        box.replaceChildren(el("label", { class: "ib-label" }, "Title", title), el("label", { class: "ib-label" }, "Search", q), el("div", { class: "ib-row2" }, el("label", { class: "ib-label" }, "Earliest", e1), el("label", { class: "ib-label" }, "Latest", e2)), msg,
          el("div", { class: "ib-compose-foot" }, el("span", { class: "ib-hint", text: "A link anyone on the case can run again." }), btn("Link the search", { size: "sm", kind: "primary", icon: "search", onclick: () => send({ kind: "search", title: title.value, query: q.value, earliest: e1.value, latest: e2.value }) })));
      } else {
        const json = el("textarea", { rows: "6", class: "ib-textarea mono", placeholder: '{"_time": "2026-11-17T09:12:03Z", "host": "web-1", "user": "alice", "process": "sudo"}', "aria-label": "The event as JSON" });
        box.replaceChildren(el("p", { class: "ib-hint", text: "Paste the event as JSON, or open an item's events and use Link this event to a case." }), json, msg,
          el("div", { class: "ib-compose-foot" }, el("span"), btn("Link the event", { size: "sm", kind: "primary", icon: "link", onclick: () => {
            let ev; try { ev = JSON.parse(json.value); } catch (err) { msg.textContent = "That is not JSON: " + err.message; msg.hidden = false; return; }
            if (!ev || typeof ev !== "object" || Array.isArray(ev)) { msg.textContent = "The event is one JSON object of fields."; msg.hidden = false; return; }
            send({ kind: "event", event: ev });
          } })));
      }
    };
    draw();
    return el("div", { class: "ib-compose-block" }, tabs, box);
  }
  function caseSideCard(c, items) {
    const bySev = {}, byStatus = {}, entities = {};
    for (const it of items) {
      bySev[it.severity] = (bySev[it.severity] || 0) + 1;
      byStatus[it.status] = (byStatus[it.status] || 0) + 1;
      for (const [k, v] of Object.entries(it.entity || {})) entities[k + "=" + v] = (entities[k + "=" + v] || 0) + 1;
    }
    const card = el("section", { class: "sv-card" }, el("div", { class: "sv-card-head" }, icon("layers"), el("h3", { text: "At a glance" })));
    const bar = el("div", { class: "ib-sevbar", "aria-label": "Items by severity" });
    for (const s of SEVS) if (bySev[s]) { const seg = el("i", { class: "sev-" + s, title: `${bySev[s]} ${s}` }); seg.style.flex = String(bySev[s]); bar.append(seg); }
    card.append(items.length ? bar : el("p", { class: "muted ib-small", text: "No items." }),
      el("dl", { class: "sv-dl ib-dl" }, ...SEVS.filter((s) => bySev[s]).flatMap((s) => [el("dt", null, sevPill(s)), el("dd", { text: fmtNum(bySev[s]) })]),
        ...STATUS_ORDER.filter((s) => byStatus[s]).flatMap((s) => [el("dt", null, statusPill(s)), el("dd", { text: fmtNum(byStatus[s]) })])));
    const ents = Object.entries(entities).sort((a, b) => b[1] - a[1]).slice(0, 10);
    if (ents.length) card.append(el("h4", { class: "ib-side-h", text: "Entities" }), el("div", { class: "ib-ents wrap" }, ...ents.map(([k, n]) => {
      const [f, v] = [k.slice(0, k.indexOf("=")), k.slice(k.indexOf("=") + 1)];
      return el("a", { class: "ib-ent", href: "#inbox?status=all&snoozed=show&entity=" + enc(k) }, el("span", { class: "k", text: f }), el("span", { class: "v", text: v }), n > 1 ? el("span", { class: "ib-count", text: String(n) }) : null);
    })));
    return card;
  }

  // ---- the metrics --------------------------------------------------------------------
  async function renderMetrics(quiet) {
    const body = document.getElementById("ib-body");
    if (!quiet) body.replaceChildren(el("div", { class: "sv-loading" }, el("span", { class: "sv-spinner" }), el("span", { class: "muted", text: "Counting…" })));
    const res = await api("/api/inbox/metrics?days=" + st.metricsDays);
    if (st.view !== "metrics") return;
    if (!res.ok) { body.replaceChildren(el("p", { class: "error", text: res.body.error })); return; }
    const m = res.body;
    const s = document.getElementById("ib-summary");
    if (s) s.replaceChildren(`How the inbox did over the last ${plural(m.days, "day")}: what came in, how fast it was picked up and closed, and which rules make the noise. `, docLink("INBOX.md", "About the metrics"), ".");
    const range = el("div", { class: "ib-seg", role: "radiogroup", "aria-label": "Window" }, ...[[7, "7 days"], [30, "30 days"], [90, "90 days"]].map(([d, t]) =>
      el("button", { type: "button", role: "radio", "aria-checked": String(d === st.metricsDays), class: "ib-seg-btn" + (d === st.metricsDays ? " on" : ""), onclick: () => { st.metricsDays = d; renderMetrics(); } }, t)));
    const noise = m.closed ? Math.round(((m.false_positives + m.benign) / m.closed) * 100) : null;
    const tile = (label, value, sub, cls) => el("div", { class: "ib-tile " + (cls || "") }, el("div", { class: "ib-tile-label", text: label }), el("div", { class: "ib-tile-value" }, value), sub ? el("div", { class: "ib-tile-sub" }, sub) : null);
    const sevBar = el("div", { class: "ib-sevbar big" });
    for (const sv of SEVS) if (m.open_by_severity[sv]) { const seg = el("i", { class: "sev-" + sv, title: `${m.open_by_severity[sv]} ${sv}` }); seg.style.flex = String(m.open_by_severity[sv]); sevBar.append(seg); }
    const tiles = el("div", { class: "ib-tiles" },
      tile("Open now", fmtNum(m.open), m.open ? sevBar : "nothing open", "wide"),
      tile("Unacknowledged", fmtNum(m.unacknowledged), `${fmtNum(m.unassigned)} unassigned, ${fmtNum(m.snoozed)} snoozed`, m.unacknowledged ? "warn" : ""),
      tile("Opened", fmtNum(m.created), `${plural(m.firings, "firing")} in the window`),
      tile("Closed", fmtNum(m.closed), noise == null ? "none in the window" : `${noise}% false positive or benign`, noise != null && noise >= 50 ? "warn" : ""),
      tile("Time to acknowledge", m.acknowledge.n ? dur(m.acknowledge.median_s) : "–", m.acknowledge.n ? `median of ${fmtNum(m.acknowledge.n)}; 90% within ${dur(m.acknowledge.p90_s)}` : "no item acknowledged yet"),
      tile("Time to resolve", m.resolve.n ? dur(m.resolve.median_s) : "–", m.resolve.n ? `median of ${fmtNum(m.resolve.n)}; 90% within ${dur(m.resolve.p90_s)}` : "no item closed yet"));
    const chartBox = el("div", { class: "ib-chart", role: "img", "aria-label": "Items opened and closed, and firings, per day" });
    const sevRows = el("div", { class: "ib-sevlist" }, ...SEVS.map((sv) => {
      const n = m.open_by_severity[sv] || 0, peak = Math.max(1, ...SEVS.map((x) => m.open_by_severity[x] || 0));
      const bar = el("i", { class: "sev-" + sv }); bar.style.width = (n ? Math.max(3, (n / peak) * 100) : 0) + "%";
      return el("a", { class: "ib-sevrow", href: "#inbox?severity=" + sv }, sevPill(sv), el("span", { class: "ib-sevrow-bar" }, bar), el("b", { text: fmtNum(n) }));
    }));
    const ruleTable = (rows, noisy) => {
      if (!rows.length) return el("p", { class: "muted ib-small", text: noisy ? "No rule is noisy: none fired often and was mostly closed as nothing." : "No rule fired in the window." });
      const t = el("table", { class: "sv-table ib-rules" });
      t.append(el("thead", null, el("tr", null, el("th", { text: "Rule" }), noisy ? null : el("th", { class: "num", text: "Items" }), el("th", { class: "num", text: "Firings" }), el("th", { class: "num", text: "Open" }), el("th", { class: "num", text: "Noise", title: "closed as false positive or benign" }), noisy && triage() ? el("th", { class: "ib-rule-btns", "aria-label": "Actions" }) : null)));
      t.append(el("tbody", null, ...rows.map((r) => {
        const rate = r.closed ? Math.round(r.noise_rate * 100) : null;
        return el("tr", null, el("td", null, el("div", { class: "sv-name" }, el("i", { class: "ib-dot sev sev-" + r.severity }), el("a", { href: "#inbox?status=all&snoozed=show&rule=" + enc(r.rule), text: r.title || r.rule })), el("div", { class: "sv-sub", text: (SOURCES[r.source] || [r.source])[0] + (r.detection ? " · " + r.detection : "") })),
          noisy ? null : el("td", { class: "num", text: fmtNum(r.items) }), el("td", { class: "num", text: fmtNum(r.firings) }), el("td", { class: "num", text: fmtNum(r.open) }),
          el("td", { class: "num" }, rate == null ? el("span", { class: "muted", text: "–" }) : el("span", { class: "ib-rate" + (rate >= 50 ? " high" : ""), text: rate + "%" })),
          noisy && triage() ? el("td", { class: "ib-rule-btns" }, btn("", { size: "sm", kind: "ghost", icon: "sliders", label: `Tune ${r.title}`, title: r.detection ? "Tune on the Detections page" : "Edit the alert", href: r.detection ? "#detections/" + enc(r.detection) : "#saved/" + enc(r.rule) + "/edit" }),
            btn("", { size: "sm", kind: "ghost danger", icon: "power", label: `Turn ${r.title} off`, title: "Turn the rule off", onclick: () => disableRule({ id: r.rule, title: r.title, detection: r.detection }).then(() => renderMetrics(true)) })) : null);
      })));
      return el("div", { class: "sv-tablewrap flat" }, t);
    };
    const people = m.assignees.length ? el("ul", { class: "ib-people" }, ...m.assignees.slice(0, 10).map((p) => el("li", null, who(p.name), el("span", { class: "ib-people-n" }, el("b", { text: fmtNum(p.open) }), " open"),
      el("span", { class: "muted", text: `${fmtNum(p.closed)} closed${p.resolve_median_s ? ", median " + dur(p.resolve_median_s) : ""}` })))) : el("p", { class: "muted ib-small", text: "Nobody has items yet." });
    const oldest = m.oldest_open.length ? el("ul", { class: "ib-mini-list" }, ...m.oldest_open.map((r) => el("li", null, el("a", { href: "#inbox/" + r.id, class: "ib-mini-item" }, el("i", { class: "ib-dot sev sev-" + r.severity }),
      el("span", { class: "ib-mini-title", text: `#${r.id} ${r.rule_title}` }), el("span", { class: "muted", text: "open " + dur(since(r.created_at)) }))))) : el("p", { class: "muted ib-small", text: "Nothing open." });
    const card = (ic, title, ...kids) => el("section", { class: "sv-card" }, el("div", { class: "sv-card-head" }, icon(ic), el("h3", { text: title })), ...kids);
    body.replaceChildren(el("div", { class: "ib-metrics" },
      el("div", { class: "ib-metrics-bar" }, range, el("span", { class: "muted", text: `Since ${fmtTime(m.since).slice(0, 10)} (UTC days). Cases: ${fmtNum(m.cases.open + m.cases.in_progress)} active, ${fmtNum(m.cases.opened_in_window)} opened, ${fmtNum(m.cases.closed_in_window)} closed.` })),
      tiles,
      el("div", { class: "ib-metrics-grid" },
        card("chart", "Opened, closed and firings per day", chartBox),
        card("alert", "Open by severity", sevRows)),
      el("div", { class: "ib-metrics-grid even" },
        card("bell", "Top rules", el("p", { class: "ib-hint", text: "The rules that opened the most items in the window." }), ruleTable(m.top_rules, false)),
        card("filter", "Noisy rules", el("p", { class: "ib-hint", text: "Many firings, mostly closed as false positive or benign: tune them on the Detections page, or turn them off." }), ruleTable(m.noisy_rules, true))),
      el("div", { class: "ib-metrics-grid even" }, card("users", "Workload", people), card("clock", "Oldest open", oldest))));
    drawChart(chartBox, m);
  }
  function drawChart(box, m) {
    if (!window.echarts) { box.textContent = "The chart library did not load."; return; }
    if (st.chart) st.chart.dispose();
    const cs = getComputedStyle(document.documentElement), v = (n) => cs.getPropertyValue(n).trim();
    st.chart = echarts.init(box, null, { renderer: "canvas" });
    const days = m.series.map((d) => d.day.slice(5));
    st.chart.setOption({
      animation: !reduced(),
      grid: { left: 36, right: 36, top: 34, bottom: 26 },
      legend: { top: 0, left: 0, textStyle: { color: v("--muted") }, itemWidth: 12, itemHeight: 8 },
      tooltip: { trigger: "axis", backgroundColor: v("--panel"), borderColor: v("--border"), textStyle: { color: v("--text") } },
      xAxis: { type: "category", data: days, axisLine: { lineStyle: { color: v("--border") } }, axisLabel: { color: v("--muted"), hideOverlap: true } },
      yAxis: [{ type: "value", minInterval: 1, splitLine: { lineStyle: { color: v("--border"), opacity: 0.5 } }, axisLabel: { color: v("--muted") } },
        { type: "value", minInterval: 1, splitLine: { show: false }, axisLabel: { color: v("--muted") } }],
      series: [
        { name: "Opened", type: "bar", stack: "x", data: m.series.map((d) => d.created), itemStyle: { color: v("--st-new"), borderRadius: [2, 2, 0, 0] }, barMaxWidth: 18 },
        { name: "Closed", type: "bar", data: m.series.map((d) => d.closed), itemStyle: { color: v("--st-done"), borderRadius: [2, 2, 0, 0] }, barMaxWidth: 18 },
        { name: "Firings", type: "line", yAxisIndex: 1, smooth: 0.25, symbol: "none", data: m.series.map((d) => d.firings), lineStyle: { color: v("--warn"), width: 2 }, areaStyle: { color: v("--warn"), opacity: 0.08 } },
      ],
    });
    const redraw = () => { if (st.chart) renderMetrics(true); };
    if (!st.themeHooked) { L.theme.listeners.push(() => { if (st.view === "metrics") redraw(); }); st.themeHooked = true; }
    if (!st.resizeHooked) { window.addEventListener("resize", () => { if (st.chart) st.chart.resize(); }); st.resizeHooked = true; }
  }

  // ---- the keyboard -------------------------------------------------------------------
  const SHORTCUTS = [
    ["Moving", [["j", "the next item"], ["k", "the previous item"], ["o or Enter", "open the item"], ["u or Escape", "back to the list"], ["/", "search the items"], ["g then i", "the inbox"], ["g then c", "the cases"], ["g then m", "the metrics"]]],
    ["Choosing", [["x", "select the item"], ["Shift+x", "select every item shown, or none"], ["Shift+click", "select a row"]]],
    ["Acting (on the selection, or the item under the cursor)", [["a", "assign…"], ["m", "assign to me"], ["s", "set the status…"], ["r", "resolve…"], ["f", "false positive…"], ["z", "snooze…"], ["t", "tags…"], ["c", "add to a case…"]]],
    ["On an item", [["e", "search its events again"], ["n", "write a comment"], ["Ctrl+Enter", "send the comment"]]],
    ["Anywhere", [["?", "this sheet"]]],
  ];
  function help() {
    dialog("Keyboard shortcuts", el("div", { class: "ib-keys" }, ...SHORTCUTS.map(([title, keys]) => el("section", null, el("h4", { text: title }),
      el("dl", null, ...keys.flatMap(([k, t]) => [el("dt", null, ...k.split(/( or | then |\+)/).map((p) => / or | then |\+/.test(p) ? el("span", { class: "muted", text: p.trim() === "+" ? "+" : " " + p.trim() + " " }) : el("kbd", { class: "ib-kbd", text: p }))), el("dd", { text: t })]))))),
    null, { wide: true });
  }
  function onKey(e) {
    if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
    const t = e.target;
    if (t && (/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName) || t.isContentEditable)) return;
    if (document.querySelector("dialog[open]") || openPop) return;
    if (!document.getElementById("page-inbox") || document.getElementById("page-inbox").hidden) return;
    const k = e.key;
    if (st.gPending) {
      st.gPending = false;
      const dest = { i: "#inbox", c: "#inbox/cases", m: "#inbox/metrics" }[k];
      if (dest) { e.preventDefault(); go(dest); }
      return;
    }
    if (k === "g") { st.gPending = true; setTimeout(() => { st.gPending = false; }, 1200); return; }
    if (k === "?" || (k === "/" && e.shiftKey)) { e.preventDefault(); help(); return; }
    const anchorFor = (sel) => document.querySelector(sel) || document.activeElement;
    if (st.view === "list") {
      if (k === "j" || k === "ArrowDown") { e.preventDefault(); moveCursor(1); return; }
      if (k === "k" || k === "ArrowUp") { e.preventDefault(); moveCursor(-1); return; }
      if (k === "/") { e.preventDefault(); const q = document.getElementById("ib-q"); if (q) q.focus(); return; }
      if ((k === "o" || k === "Enter") && st.cursor >= 0) { e.preventDefault(); go("#inbox/" + st.ids[st.cursor]); return; }
      if (k === "Escape" && st.sel.size) { st.sel.clear(); drawList(); return; }
      if (k === "x" && triage() && st.cursor >= 0) { e.preventDefault(); toggleSel(st.ids[st.cursor]); return; }
      if (k === "X" && triage()) { e.preventDefault(); const all = st.ids.every((id) => st.sel.has(id)); st.ids.forEach((id) => all ? st.sel.delete(id) : st.sel.add(id)); drawList(); return; }
    }
    if (st.view === "item" && st.item) {
      const pos = st.ids.indexOf(st.item.item.id);
      if (k === "j" && pos >= 0 && pos < st.ids.length - 1) { e.preventDefault(); st.cursor = pos + 1; go("#inbox/" + st.ids[pos + 1]); return; }
      if (k === "k" && pos > 0) { e.preventDefault(); st.cursor = pos - 1; go("#inbox/" + st.ids[pos - 1]); return; }
      if (k === "u" || k === "Escape") { e.preventDefault(); go(listHash()); return; }
      if (k === "e" && st.drawEvents && st.item.item.query) { e.preventDefault(); st.drawEvents("live"); return; }
      if (k === "n") { const c = document.getElementById("ib-compose"); if (c) { e.preventDefault(); c.focus(); c.scrollIntoView({ block: "center" }); } return; }
    }
    if ((st.view === "list" || st.view === "item") && triage()) {
      const ids = targets();
      if (!ids.length) return;
      const anchor = anchorFor(st.view === "item" ? ".ib-actions" : `.ib-row[data-id="${ids[0]}"] .ib-c-who`);
      switch (k) {
        case "a": e.preventDefault(); assignMenu(anchor, ids); return;
        case "m": e.preventDefault(); apply(ids, { assignee: L.me().name }, "assigned to you"); return;
        case "s": e.preventDefault(); statusMenu(anchor, ids); return;
        case "r": e.preventDefault(); resolveDialog(ids, "resolved"); return;
        case "f": e.preventDefault(); resolveDialog(ids, "false_positive"); return;
        case "z": e.preventDefault(); snoozeMenu(anchor, ids); return;
        case "t": e.preventDefault(); tagDialog(ids); return;
        case "c": e.preventDefault(); caseMenu(anchor, ids); return;
      }
    }
  }

  // ---- the top bar: the inbox count and the bell ---------------------------------------
  const bellSt = { timer: null, data: null };
  function bell() {
    const nav = document.getElementById("nav-inbox"), menu = document.getElementById("bell-menu");
    if (!nav || !menu) return;
    const on = can("inbox.read");
    nav.hidden = !on; menu.hidden = !on;
    if (!on) return;
    const b = document.getElementById("bell"), panel = document.getElementById("bell-panel");
    if (!b.dataset.wired) {
      b.dataset.wired = "1";
      b.addEventListener("click", (e) => { e.stopPropagation(); panel.hidden ? openBell() : closeBell(); });
      document.addEventListener("mousedown", (e) => { if (!panel.hidden && !panel.contains(e.target) && !b.contains(e.target)) closeBell(); });
      document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !panel.hidden) { closeBell(); b.focus(); } });
      document.addEventListener("visibilitychange", () => { if (!document.hidden) pollBell(); });
    }
    pollBell();
    if (!bellSt.timer) bellSt.timer = setInterval(pollBell, 30000);
  }
  async function pollBell() {
    if (!can("inbox.read")) return;
    const res = await api("/api/notifications", { noAuthRedirect: true });
    if (!res.ok) return;
    bellSt.data = res.body;
    const n = res.body.unread || 0, fresh = res.body.inbox_new || 0;
    const count = document.getElementById("bell-count"), ic = document.getElementById("inbox-count");
    count.hidden = !n; count.textContent = n > 99 ? "99+" : String(n);
    document.getElementById("bell").setAttribute("aria-label", n ? `Notifications, ${n} unread` : "Notifications");
    ic.hidden = !fresh; ic.textContent = fresh > 999 ? "999+" : String(fresh);
    ic.title = `${fresh} new ${fresh === 1 ? "item" : "items"}`;
    const panel = document.getElementById("bell-panel");
    if (!panel.hidden) drawBell();
  }
  function openBell() {
    const panel = document.getElementById("bell-panel");
    panel.hidden = false;
    document.getElementById("bell").setAttribute("aria-expanded", "true");
    drawBell();
    pollBell();
  }
  function closeBell() {
    document.getElementById("bell-panel").hidden = true;
    document.getElementById("bell").setAttribute("aria-expanded", "false");
  }
  function drawBell() {
    const panel = document.getElementById("bell-panel");
    const d = bellSt.data || { items: [], unread: 0 };
    const KIND = { assigned: "user", mention: "comment", comment: "comment", status: "flag", case: "folder", support: "lifebuoy" };
    const markAll = el("button", { type: "button", class: "linkish", text: "Mark all read", disabled: d.unread ? null : "disabled", onclick: async () => { await api("/api/notifications/read", { body: { all: true } }); pollBell(); } });
    const items = (d.items || []).slice(0, 30);
    panel.replaceChildren(
      el("div", { class: "bell-head" }, el("strong", { text: "Notifications" }), d.unread ? el("span", { class: "bell-pill", text: `${d.unread} new` }) : null, el("span", { class: "spacer" }), markAll),
      items.length ? el("ul", { class: "bell-list" }, ...items.map((n) => {
        const href = n.item ? "#inbox/" + n.item : n.case ? "#inbox/cases/" + n.case : "#inbox";
        const a = el("a", { href, class: "bell-item" + (n.read ? "" : " unread"), onclick: async () => { closeBell(); if (!n.read) { await api("/api/notifications/read", { body: { ids: [n.id] } }); pollBell(); } } },
          el("span", { class: "bell-ic sev-" + (n.severity || "info") }, icon(KIND[n.kind] || "bell", "sm")),
          el("span", { class: "bell-text" }, el("span", { class: "bell-title", text: n.title }), el("span", { class: "bell-sub", text: n.text }), el("span", { class: "bell-when", text: ago(n.at) })),
          n.read ? null : el("i", { class: "bell-dot", "aria-label": "unread" }));
        return el("li", null, a);
      })) : el("div", { class: "bell-empty" }, icon("bell"), el("p", { text: "Nothing yet. You hear here when an item or a case is given to you, someone mentions you, or someone changes or comments on yours." })),
      el("div", { class: "bell-foot" }, el("a", { href: "#inbox?assignee=mine", onclick: closeBell, text: "My items" }), el("a", { href: "#inbox", onclick: closeBell, text: "Open the inbox" })));
  }

  window.LoglineInbox = { route, teardown, bell };
})();
