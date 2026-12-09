/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The settings pages' shared kit (kit.css): the pieces every settings
   page is built from, so they look and read alike. Loaded after app.js,
   before the page scripts; each helper is on window.Logline beside el()
   and docLink():

     icon(name, cls)                     a line icon (the sv-ic set; an unknown name warns once)
     button(text, {kind, size, icon, onClick, href, title, label, disabled})
     chip(state, text)                   a state word with its icon
     pageHeader({title, lead, docs, icon, actions})
     section({id, title, icon, intro, status, actions, children, collapsible, open})
     tip(text, label)                    an "i" button whose tooltip hover, focus and tap show
     callout({state, title, text, action})
     statusCard({state, stateText, title, icon, value, detail, extra, action})
     statusRow(cards)
     field({label, hint, tip, control, error})
     select({options, value, name, disabled, onChange})
     input(attrs)
     numberUnit({value, min, max, step, unit, name, type, placeholder})
     groupField({label, hint, tip, control, error})  a field over a group of boxes
     chipField({values, placeholder, label, validate, onChange, addText, max})
     toggle({label, desc, checked, name, disabled, onChange})
     segmented({name, label, options, value, onChange})
     checkRow({label, desc, tip, checked, name, disabled, onChange})
     emptyState({art, title, text, action})
     meter({used, total, warn, crit, format, label, text})
     timeline({items, days, limit, empty, legend, byDay, row, sort})
     kvGrid(pairs)
     donut(parts, {total, label, size})  parts of a whole as a ring
     bar(parts, {label})                 parts of a whole as one stacked bar
     commandBox(text, {label})           a line to copy and run elsewhere
     howSteps(steps, {label})            a numbered "how this works" strip
     flow({nodes, links, label})         a route: source, hops, destination
     stepTimes(steps)                    a run's steps, each with its time as a bar

   States are ok, warn, error, off and info (run for a step under way).
   Nothing here is shown by colour alone: every state has a word and an
   icon. No inline scripts or handlers (the CSP); styles set from here
   go through the CSSOM, which the CSP allows. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el } = L;
  const NS = "http://www.w3.org/2000/svg";
  let uid = 0;
  const nid = (p) => `kit-${p}-${++uid}`;
  // kids turns a string, a node, an array or nothing into children.
  const kids = (x) => (x == null || x === false ? [] : Array.isArray(x) ? x.filter((k) => k != null && k !== false) : [x]);
  const reduced = () => window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // ---- the arrival rise, once a page ----------------------------------------------
  // Sections and tiles rise when a page is first shown. Drawn again on the
  // same page (a redraw after a save, a refresh, a timer), the same one
  // keeps still: a page is its hash without the query, and a piece is
  // known by its id or title.
  let riseView = null;
  const risen = new Set();
  function rises(key) {
    const v = location.hash.split("?")[0];
    if (v !== riseView) { riseView = v; risen.clear(); }
    if (risen.has(key)) return false;
    risen.add(key);
    return true;
  }
  const riseClass = (key) => (rises(key) ? " kit-rise" : "");

  // ---- icons ---------------------------------------------------------------------
  // 24 px line icons, drawn with currentColor; a string is a path, {c}
  // a circle, {r} a rounded rectangle.
  const ICONS = {
    archive: [{ r: [3, 4, 18, 5, 1.5] }, "M5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9", "M10 13h4"],
    cloud: ["M7 18.5a4.5 4.5 0 0 1-.6-9 6 6 0 0 1 11.5 1.7A3.7 3.7 0 0 1 17.5 18.5z"],
    upload: ["M12 15V4.5", "M7.5 9L12 4.5 16.5 9", "M4.5 15.5v2.5a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-2.5"],
    folder: ["M3.5 7a2 2 0 0 1 2-2h4l2 2.5h7a2 2 0 0 1 2 2V17a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z"],
    server: [{ r: [3.5, 4, 17, 7, 1.5] }, { r: [3.5, 13, 17, 7, 1.5] }, "M7 7.5h.01", "M7 16.5h.01", "M11 7.5h6", "M11 16.5h6"],
    disk: ["M3.5 13.5l2.6-7.2A2 2 0 0 1 8 5h8a2 2 0 0 1 1.9 1.3l2.6 7.2", { r: [3.5, 13.5, 17, 6, 1.5] }, "M16.5 16.5h.01", "M7 16.5h5"],
    database: ["M4.5 6c0-1.4 3.4-2.5 7.5-2.5s7.5 1.1 7.5 2.5-3.4 2.5-7.5 2.5S4.5 7.4 4.5 6z", "M4.5 6v12c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5V6", "M4.5 12c0 1.4 3.4 2.5 7.5 2.5s7.5-1.1 7.5-2.5"],
    clock: [{ c: [12, 12, 8.5] }, "M12 7.5V12l3 2"],
    calendar: [{ r: [3.5, 5, 17, 15, 2] }, "M3.5 10h17", "M8 3v4", "M16 3v4"],
    lock: [{ r: [5, 10.5, 14, 10, 2] }, "M8 10.5V7.5a4 4 0 0 1 8 0v3", "M12 14.5v2"],
    key: [{ c: [8, 15, 4] }, "M11 12l8.5-8.5", "M16 6.5l2.5 2.5", "M14 8.5l2 2"],
    shield: ["M12 3l7.5 3v5.5c0 4.6-3.2 8.2-7.5 9.5-4.3-1.3-7.5-4.9-7.5-9.5V6z", "M9 12l2.2 2.2L15.5 10"],
    history: ["M4 12a8 8 0 1 0 2.4-5.7", "M4 4.5V8h3.5", "M12 8v4.5l3 1.8"],
    restore: ["M4.5 12a7.5 7.5 0 1 0 2.2-5.3", "M4.5 4v4h4", "M12 9v6", "M9.5 12.5L12 15l2.5-2.5"],
    play: ["M8 5.5v13l10.5-6.5z"],
    refresh: ["M20 11a8 8 0 0 0-14.6-4.5", "M4 4.5V8h3.5", "M4 13a8 8 0 0 0 14.6 4.5", "M20 19.5V16h-3.5"],
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    "check-circle": [{ c: [12, 12, 8.5] }, "M8.5 12.2l2.4 2.4 4.6-4.8"],
    alert: ["M12 3.5L2.5 20h19z", "M12 10v4.5", "M12 17.4v.1"],
    error: [{ c: [12, 12, 8.5] }, "M9 9l6 6", "M15 9l-6 6"],
    off: [{ c: [12, 12, 8.5] }, "M8.5 12h7"],
    info: [{ c: [12, 12, 8.5] }, "M12 11v5.5", "M12 7.6v.1"],
    x: ["M6 6l12 12", "M18 6L6 18"],
    plus: ["M12 5v14", "M5 12h14"],
    chevron: ["M6.5 9.5L12 15l5.5-5.5"],
    next: ["M9 6l6 6-6 6"],
    book: ["M4 5.5A2.5 2.5 0 0 1 6.5 3H20v15H6.5A2.5 2.5 0 0 0 4 20.5z", "M4 20.5A2.5 2.5 0 0 0 6.5 23H20v-5"],
    external: ["M14 4.5h5.5V10", "M19.5 4.5L11 13", "M17 14v4.5a1.5 1.5 0 0 1-1.5 1.5h-10A1.5 1.5 0 0 1 4 18.5v-10A1.5 1.5 0 0 1 5.5 7H10"],
    file: ["M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z", "M14 3v5h5"],
    terminal: [{ r: [3, 4.5, 18, 15, 2] }, "M7 9.5l3 2.5-3 2.5", "M12.5 15h4.5"],
    gauge: ["M4.5 17a8 8 0 1 1 15 0", "M12 13l4-4", { c: [12, 13, 1.2] }],
    copy: [{ r: [9, 9, 11, 11, 2] }, "M5 15V6a2 2 0 0 1 2-2h8"],
    trash: ["M4 7h16", "M10 11v6", "M14 11v6", "M6 7l1 13h10l1-13", "M9 7V4h6v3"],
    seal: ["M12 2.8l2.2 1.6 2.7-.1.8 2.6 2.2 1.6-.9 2.5.9 2.5-2.2 1.6-.8 2.6-2.7-.1L12 19.2l-2.2-1.6-2.7.1-.8-2.6-2.2-1.6.9-2.5-.9-2.5 2.2-1.6.8-2.6 2.7.1z", "M9 11l2 2 4-4"],
    run: [{ c: [12, 12, 8.5] }, "M10 8.8v6.4l5-3.2z"],
    // Round 3's: the ones the pages drew for themselves (agents.js,
    // egress.js, page-mail.js), the same lines, and a few more.
    plug: ["M9 3.5v5", "M15 3.5v5", "M6.5 8.5h11v3a5.5 5.5 0 0 1-11 0z", "M12 17v3.5"],
    network: [{ c: [12, 5, 2.5] }, { c: [5, 19, 2.5] }, { c: [19, 19, 2.5] }, "M12 7.5V12", "M12 12l-5.3 5.2", "M12 12l5.3 5.2"],
    table: [{ r: [3.5, 4.5, 17, 15, 2] }, "M3.5 9.5h17", "M3.5 14.5h17", "M9.5 9.5v10"],
    pulse: ["M3 12h4l2.5-6 5 12 2.5-6h4"],
    heart: ["M12 20s-7.5-4.6-7.5-10.2A4.3 4.3 0 0 1 12 7.2a4.3 4.3 0 0 1 7.5 2.6C19.5 15.4 12 20 12 20z"],
    "arrow-in": ["M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4", "M3.5 12H14", "M10 8l4 4-4 4"],
    "arrow-out": ["M10 4H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h4", "M9.5 12h11", "M16.5 8l4 4-4 4"],
    "arrow-up": ["M12 19V5", "M6 11l6-6 6 6"],
    "arrow-down": ["M12 5v14", "M6 13l6 6 6-6"],
    globe: [{ c: [12, 12, 8.5] }, "M3.5 12h17", "M12 3.5c2.4 2.3 3.6 5.2 3.6 8.5s-1.2 6.2-3.6 8.5c-2.4-2.3-3.6-5.2-3.6-8.5s1.2-6.2 3.6-8.5z"],
    route: [{ c: [6, 18, 2.5] }, { c: [18, 6, 2.5] }, "M8.5 18H15a3 3 0 0 0 0-6H9a3 3 0 0 1 0-6h6.5"],
    search: [{ c: [10.5, 10.5, 6.5] }, "M15.5 15.5l5 5"],
    pause: ["M9 5.5v13", "M15 5.5v13"],
    edit: ["M4 20l1-4L16 5a2.1 2.1 0 0 1 3 3L8 19z", "M14 7l3 3"],
    download: ["M12 4.5V15", "M7.5 10.5L12 15l4.5-4.5", "M4.5 15.5v2.5a2 2 0 0 0 2 2h11a2 2 0 0 0 2-2v-2.5"],
    filter: ["M4 5h16l-6 7.5V19l-4 1.5v-8z"],
    sparkle: ["M12 3.5l1.8 5.2 5.2 1.8-5.2 1.8L12 17.5l-1.8-5.2L5 10.5l5.2-1.8z", "M18.5 16v4", "M16.5 18h4"],
    layers: ["M12 3.5l8.5 4.5-8.5 4.5L3.5 8z", "M3.5 12l8.5 4.5 8.5-4.5", "M3.5 16l8.5 4.5 8.5-4.5"],
    list: ["M9 6.5h11", "M9 12h11", "M9 17.5h11", "M4.5 6.5h.01", "M4.5 12h.01", "M4.5 17.5h.01"],
    grid: [{ r: [4, 4, 6.5, 6.5, 1.5] }, { r: [13.5, 4, 6.5, 6.5, 1.5] }, { r: [4, 13.5, 6.5, 6.5, 1.5] }, { r: [13.5, 13.5, 6.5, 6.5, 1.5] }],
    tag: ["M3.5 12.2V4.5a1 1 0 0 1 1-1h7.7l8.3 8.3a1.5 1.5 0 0 1 0 2.1l-6.2 6.2a1.5 1.5 0 0 1-2.1 0z", { c: [8, 8, 1.5] }],
    sliders: ["M4 7h9", "M18 7h2", { c: [15.5, 7, 2.2] }, "M4 17h3", "M12 17h8", { c: [9.5, 17, 2.2] }],
    users: [{ c: [9, 8, 3.5] }, "M2.5 20a6.5 6.5 0 0 1 13 0", "M16 4.6a3.5 3.5 0 0 1 0 6.8", "M18 14a6.5 6.5 0 0 1 3.5 6"],
    chat: ["M4 5.5h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H10l-5 3.5v-3.5H4a1 1 0 0 1-1-1v-10a1 1 0 0 1 1-1z", "M7.5 10h9", "M7.5 13.5h6"],
    mail: [{ r: [3, 5.5, 18, 13, 2] }, "M3.5 7l8.5 6 8.5-6"],
    send: ["M20.5 3.5L10 14", "M20.5 3.5l-6.5 17-4-6.5-6.5-4z"],
    webhook: [{ c: [7, 17, 2.5] }, { c: [17, 17, 2.5] }, { c: [12, 7, 2.5] }, "M10.8 9.2L8.2 14.8", "M13.2 9.2l2.6 5.6", "M9.5 17h5"],
  };
  // Other words for some of them, so a page may say what it means.
  const ALIAS = { inputs: "plug", input: "plug", index: "database", indexes: "database", warning: "alert" };
  // An unknown name draws the info icon and says so once in the console,
  // so a misspelt icon is found without breaking the page.
  const warned = new Set();
  function icon(name, cls) {
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "sv-ic" + (cls ? " " + cls : ""));
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    const parts = ICONS[name] || ICONS[ALIAS[name]];
    if (!parts && !warned.has(name)) { warned.add(name); console.warn(`kit: no icon named "${name}"; drawing the info icon`); }
    for (const part of parts || ICONS.info) {
      let n;
      if (typeof part === "string") { n = document.createElementNS(NS, "path"); n.setAttribute("d", part); }
      else if (part.c) { n = document.createElementNS(NS, "circle"); ["cx", "cy", "r"].forEach((k, i) => n.setAttribute(k, part.c[i])); }
      else { n = document.createElementNS(NS, "rect"); ["x", "y", "width", "height", "rx"].forEach((k, i) => n.setAttribute(k, part.r[i])); }
      svg.append(n);
    }
    return svg;
  }

  // ---- buttons and state words ---------------------------------------------------------
  // button is the sv-btn of app.css: kind primary, ghost or danger, size
  // sm or lg; href makes it a link.
  function button(text, o = {}) {
    const cls = ["sv-btn", "kit-btn", o.kind || "", o.size || ""].filter(Boolean).join(" ");
    const attrs = { class: cls, title: o.title || null, "aria-label": o.label || null };
    const inner = [o.icon ? icon(o.icon) : null, text ? el("span", { text }) : null];
    if (o.href) return el("a", Object.assign(attrs, { href: o.href }, o.external ? { target: "_blank", rel: "noopener noreferrer" } : {}), ...inner);
    return el("button", Object.assign(attrs, { type: o.type || "button", onclick: o.onClick || null, disabled: o.disabled ? "" : null }), ...inner);
  }
  const STATE_ICON = { ok: "check-circle", warn: "alert", error: "error", off: "off", info: "info", run: "run" };
  const STATE_WORD = { ok: "OK", warn: "Check", error: "Failing", off: "Off", info: "Note", run: "Running" };
  const stateOf = (s) => (STATE_ICON[s] ? s : "off");
  function chip(state, text) {
    const s = stateOf(state);
    return el("span", { class: "kit-chip is-" + s }, icon(STATE_ICON[s], "sm"), el("span", { text: text || STATE_WORD[s] }));
  }

  // ---- the page's header ---------------------------------------------------------------
  // What the page is for in a sentence or two, the guide, and the
  // page's own actions.
  function pageHeader({ title, lead, docs, icon: ic, actions } = {}) {
    const docURL = L.docURL || ((p) => `https://logline.cloud/docs/${String(p).replace(/\.md$/i, "").toLowerCase()}`);
    return el("header", { class: "kit-head" },
      ic ? el("div", { class: "kit-head-icon" }, icon(ic)) : null,
      el("div", { class: "kit-head-text" },
        el("h2", { class: "kit-head-title", text: title }),
        lead ? el("p", { class: "kit-head-lead" }, ...kids(lead)) : null,
        docs ? el("a", { class: "kit-head-docs", href: docURL(docs), target: "_blank", rel: "noopener noreferrer" },
          icon("book", "sm"), el("span", { text: "Read the guide" }), el("span", { class: "kit-sr", text: " (opens in a new tab)" })) : null),
      kids(actions).length ? el("div", { class: "kit-head-actions" }, ...kids(actions)) : null);
  }

  // ---- sections ----------------------------------------------------------------------
  // A titled part of the page. status is a chip, or {state, text};
  // collapsible sections open and close from their title, and keep the
  // intro in view when closed. setStatus(status) swaps the chip later
  // (a chip, {state, text}, or nothing) without drawing the page again.
  function section({ id, title, icon: ic, intro, status, actions, children, collapsible, open = true } = {}) {
    const titleId = nid("sec-t"), bodyId = nid("sec-b");
    const inner = el("div", { class: "kit-sec-inner" }, ...kids(children));
    const body = el("div", { class: "kit-sec-body", id: bodyId }, inner);
    const glyph = ic ? el("span", { class: "kit-sec-icon" }, icon(ic)) : null;
    const h = el("h3", { class: "kit-sec-title", id: titleId });
    const sec = el("section", { class: "kit-sec" + riseClass("sec:" + (id || title)) + (collapsible ? " is-collapsible" : "") + (open ? " is-open" : ""), id: id || null, "aria-labelledby": titleId });
    if (collapsible) {
      const t = el("button", { type: "button", class: "kit-sec-toggle", "aria-expanded": String(!!open), "aria-controls": bodyId },
        glyph, el("span", { text: title }), icon("chevron", "kit-chev"));
      h.append(t);
      if (!open) body.inert = true;
      t.addEventListener("click", () => setOpen(!sec.classList.contains("is-open")));
      sec.setOpen = setOpen;
    } else h.append(glyph, el("span", { text: title }));
    function setOpen(on) {
      // Clipped only while it moves, so a tooltip inside is never cut.
      if (!reduced()) {
        inner.classList.add("is-moving");
        const done = () => { inner.classList.remove("is-moving"); body.removeEventListener("transitionend", done); };
        body.addEventListener("transitionend", done);
        setTimeout(done, 400);
      }
      sec.classList.toggle("is-open", on);
      body.inert = !on;
      const t = h.querySelector(".kit-sec-toggle");
      if (t) t.setAttribute("aria-expanded", String(on));
    }
    const chipOf = (st) => (!st ? null : st instanceof Node ? st : chip(st.state, st.text));
    let chipNode = chipOf(status);
    const spacer = el("span", { class: "kit-spacer" });
    sec.append(el("div", { class: "kit-sec-head" }, h, spacer, chipNode, ...kids(actions)),
      intro ? el("p", { class: "kit-sec-intro" }, ...kids(intro)) : "", body);
    sec.body = inner;
    sec.setStatus = (st) => {
      const n = chipOf(st);
      if (chipNode && n) chipNode.replaceWith(n);
      else if (chipNode) chipNode.remove();
      else if (n) spacer.after(n);
      chipNode = n;
    };
    return sec;
  }

  // ---- tooltips ----------------------------------------------------------------------
  // An "i" button. Hover (a mouse), focus and a tap show the tip; a click
  // or tap keeps it until the next one, Escape or a click elsewhere. The
  // tip is the button's description, so a screen reader says it with
  // the button. Fixed to the viewport, so a table or a closed section
  // never clips it. Nothing a user needs lives only in a tip.
  let openTip = null;
  function tip(text, label) {
    const id = nid("tip");
    const pop = el("span", { class: "kit-tip-pop", role: "tooltip", id }, ...kids(text));
    const btn = el("button", { type: "button", class: "kit-tip-btn", "aria-label": label || "More about this", "aria-describedby": id }, icon("info"));
    const wrap = el("span", { class: "kit-tip" }, btn, pop);
    let pinned = false, hover = false;
    const place = () => {
      if (!wrap.isConnected) { hide(); return; }
      const b = btn.getBoundingClientRect(), vw = document.documentElement.clientWidth, vh = window.innerHeight;
      pop.style.setProperty("left", "0px");
      pop.style.setProperty("top", "0px");
      const p = pop.getBoundingClientRect();
      const cx = b.left + b.width / 2;
      let left = Math.round(cx - p.width / 2);
      left = Math.max(8, Math.min(left, vw - p.width - 8));
      let below = b.top - p.height - 10 < 8;
      if (below && b.bottom + p.height + 10 > vh - 8 && b.top > vh / 2) below = false;
      const top = Math.round(below ? b.bottom + 8 : b.top - p.height - 8);
      pop.style.setProperty("left", left + "px");
      pop.style.setProperty("top", top + "px");
      pop.style.setProperty("--kit-tip-arrow", Math.round(cx - left) + "px");
      pop.classList.toggle("is-below", below);
    };
    const show = () => {
      if (openTip && openTip !== api) openTip.hide();
      openTip = api;
      // Shown from the body, so no transformed, filtered or clipped
      // ancestor moves or cuts it; it goes back beside its button after.
      if (pop.parentNode !== document.body) document.body.append(pop);
      wrap.classList.add("is-open");
      pop.classList.add("is-open");
      place();
      window.addEventListener("scroll", place, true);
      window.addEventListener("resize", place);
    };
    const hide = () => {
      pinned = false;
      wrap.classList.remove("is-open");
      pop.classList.remove("is-open");
      if (pop.parentNode !== wrap) wrap.append(pop);
      if (openTip === api) openTip = null;
      window.removeEventListener("scroll", place, true);
      window.removeEventListener("resize", place);
    };
    const api = { hide };
    wrap.addEventListener("pointerenter", (e) => { if (e.pointerType === "mouse") { hover = true; show(); } });
    wrap.addEventListener("pointerleave", (e) => { if (e.pointerType === "mouse") { hover = false; if (!pinned && document.activeElement !== btn) hide(); } });
    btn.addEventListener("focus", show);
    btn.addEventListener("blur", () => { if (!hover) hide(); });
    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation(); // a tip inside a label must not tick its box
      if (wrap.classList.contains("is-open") && pinned) { hide(); return; }
      show();
      pinned = true;
    });
    return wrap;
  }
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && openTip) openTip.hide(); });
  document.addEventListener("pointerdown", (e) => { if (openTip && !e.target.closest(".kit-tip.is-open, .kit-tip-pop.is-open")) openTip.hide(); });

  // ---- callouts ------------------------------------------------------------------------
  // What needs attention, with its one way out.
  function callout({ state = "info", title, text, action } = {}) {
    const s = stateOf(state);
    return el("div", { class: "kit-callout is-" + s, role: s === "error" ? "alert" : "status" },
      el("span", { class: "kit-callout-icon" }, icon(STATE_ICON[s])),
      el("div", { class: "kit-callout-text" }, title ? el("strong", { text: title }) : null, ...kids(text).map((t) => typeof t === "string" ? el("span", { text: t }) : t)),
      action ? actionButton(action, s === "error" || s === "warn" ? "" : "ghost") : null);
  }
  // actionButton draws {label, onClick | href, kind, icon}: a button,
  // or with kind "link" a plain text link (an href, or a button that
  // looks like one for an onClick).
  const actionButton = (a, kind) => a instanceof Node ? a : a.kind === "link" ? actionLink(a) : button(a.label, { kind: a.kind || kind || "", size: a.size || "sm", icon: a.icon, onClick: a.onClick, href: a.href, external: a.external, title: a.title });
  function actionLink(a) {
    const inner = [el("span", { text: a.label }), icon(a.icon || "next", "sm")];
    if (a.href) return el("a", Object.assign({ class: "kit-link", href: a.href, title: a.title || null }, a.external ? { target: "_blank", rel: "noopener noreferrer" } : {}), ...inner);
    return el("button", { type: "button", class: "kit-link", title: a.title || null, onclick: a.onClick || null }, ...inner);
  }

  // ---- the status row ------------------------------------------------------------------
  // One tile of "is this set up?": the state as an icon and a word, a
  // headline, a sentence, and the one action when something needs doing:
  // a button, or a text link with action.kind "link".
  function statusCard({ state = "off", stateText, title, icon: ic, value, detail, extra, action } = {}) {
    const s = stateOf(state);
    return el("article", { class: "kit-card" + riseClass("card:" + title) + " is-" + s },
      el("div", { class: "kit-card-top" },
        el("span", { class: "kit-card-icon" }, icon(ic || STATE_ICON[s])),
        chip(s, stateText)),
      el("h3", { class: "kit-card-title", text: title }),
      value != null ? el("div", { class: "kit-card-value" }, ...kids(value)) : null,
      detail ? el("p", { class: "kit-card-detail" }, ...kids(detail)) : null,
      ...kids(extra),
      action ? el("div", { class: "kit-card-action" }, actionButton(action, s === "ok" || s === "off" ? "" : "primary")) : null);
  }
  const statusRow = (cards) => el("div", { class: "kit-cards" }, ...kids(cards));

  // ---- fields and controls ---------------------------------------------------------------
  // field labels a control, with a hint under it, an optional tip and
  // an error that names what is wrong. control may be a wrapper whose
  // .control is the element that takes focus.
  function field({ label, hint, tip: t, control, error, wide } = {}) {
    const c = (control && control.control) || control;
    const group = c && c.getAttribute && c.getAttribute("role") === "radiogroup";
    if (c && !c.id) c.id = nid("f");
    const labelId = nid("l"), hintId = hint ? nid("h") : null, errId = nid("e");
    const lab = group ? el("span", { class: "kit-label", id: labelId, text: label }) : el("label", { class: "kit-label", for: c ? c.id : null, id: labelId, text: label });
    if (group) c.setAttribute("aria-labelledby", labelId);
    const err = el("p", { class: "kit-err", id: errId, hidden: error ? null : "" }, icon("error", "sm"), el("span", { text: error || "" }));
    if (c && c.setAttribute) {
      const d = [c.getAttribute("aria-describedby"), hintId, errId].filter(Boolean).join(" ");
      c.setAttribute("aria-describedby", d);
      if (error) c.setAttribute("aria-invalid", "true");
    }
    const node = el("div", { class: "kit-field" + (error ? " is-invalid" : "") + (wide ? " is-wide" : "") },
      el("div", { class: "kit-field-label" }, lab, t ? tip(t, "About " + String(label).toLowerCase()) : null),
      control,
      hint ? el("p", { class: "kit-hint", id: hintId }, ...kids(hint)) : null, err);
    node.control = c;
    node.setError = (msg) => {
      err.hidden = !msg;
      err.lastChild.textContent = msg || "";
      node.classList.toggle("is-invalid", !!msg);
      if (c && c.setAttribute) { if (msg) c.setAttribute("aria-invalid", "true"); else c.removeAttribute("aria-invalid"); }
    };
    return node;
  }
  const opt = (o) => Array.isArray(o) ? { value: o[0], label: o[1] } : typeof o === "object" ? o : { value: o, label: o };
  function select({ options, value, name, disabled, onChange, attrs } = {}) {
    const s = el("select", Object.assign({ class: "kit-select", name: name || null, disabled: disabled ? "" : null }, attrs || {}),
      ...(options || []).map(opt).map((o) => el("option", { value: o.value, disabled: o.disabled ? "" : null, text: o.label })));
    if (value != null) s.value = value;
    if (onChange) s.addEventListener("change", () => onChange(s.value));
    return s;
  }
  const input = (attrs) => el("input", Object.assign({ class: "kit-input", type: "text", spellcheck: "false", autocomplete: "off" }, attrs || {}));
  // numberUnit is a number with its unit after it; type "text" takes a
  // value with a unit that is not a plain number (a size, a duration).
  function numberUnit({ value, min, max, step, unit, name, type = "number", placeholder } = {}) {
    const unitId = nid("u");
    const num = type === "number";
    const i = el("input", { class: "kit-input", type, inputmode: num ? "numeric" : null, value: value != null ? String(value) : null, min: num && min != null ? String(min) : null, max: num && max != null ? String(max) : null, step: num && step != null ? String(step) : null, name: name || null, "aria-describedby": unitId,
      placeholder: placeholder != null && placeholder !== "" ? String(placeholder) : null, spellcheck: num ? null : "false", autocomplete: num ? null : "off" });
    const w = el("span", { class: "kit-num" + (num ? "" : " is-text") }, i, el("span", { class: "kit-num-unit", id: unitId, text: unit || "" }));
    w.control = i;
    return w;
  }
  function toggle({ label, desc, checked, name, disabled, onChange } = {}) {
    const i = el("input", { type: "checkbox", role: "switch", name: name || null, disabled: disabled ? "" : null });
    i.checked = !!checked;
    if (onChange) i.addEventListener("change", () => onChange(i.checked));
    const w = el("label", { class: "kit-switch" }, i, el("span", { class: "kit-switch-track", "aria-hidden": "true" }),
      el("span", { class: "kit-switch-text" }, el("span", { class: "kit-switch-label", text: label }), desc ? el("span", { class: "kit-switch-desc", text: desc }) : null));
    // A label's own .control is already the input inside it.
    return w;
  }
  // segmented is a row of real radios: the arrow keys move between them.
  function segmented({ name, label, options, value, onChange } = {}) {
    const g = el("div", { class: "kit-seg", role: "radiogroup", "aria-label": label || null });
    const nm = name || nid("seg");
    const radios = (options || []).map(opt).map((o) => {
      const r = el("input", { type: "radio", name: nm, value: o.value });
      r.checked = o.value === value;
      r.addEventListener("change", () => { if (r.checked && onChange) onChange(o.value); });
      g.append(el("label", { class: "kit-seg-opt" }, r, el("span", { class: "kit-seg-face" }, o.icon ? icon(o.icon) : null,
        el("span", { class: "kit-seg-text" }, el("span", { class: "kit-seg-label", text: o.label }), o.hint ? el("span", { class: "kit-seg-hint", text: o.hint }) : null))));
      return r;
    });
    Object.defineProperty(g, "value", {
      get: () => { const r = radios.find((x) => x.checked); return r ? r.value : ""; },
      set: (v) => { for (const r of radios) r.checked = r.value === v; },
    });
    g.control = g;
    return g;
  }
  // checkRow is a ticked option: its words, a line of what it does, and
  // a tip beside it (outside the label, so the tip does not tick it).
  function checkRow({ label, desc, tip: t, checked, name, disabled, onChange } = {}) {
    const i = el("input", { type: "checkbox", class: "kit-checkbox", name: name || null, disabled: disabled ? "" : null });
    i.checked = !!checked;
    if (onChange) i.addEventListener("change", () => onChange(i.checked));
    const w = el("div", { class: "kit-check" + (disabled ? " is-disabled" : "") },
      el("label", { class: "kit-check-main" }, i,
        el("span", { class: "kit-check-text" }, el("span", { class: "kit-check-label", text: label }), desc ? el("span", { class: "kit-check-desc", text: desc }) : null)),
      t ? tip(t, "About " + String(label).toLowerCase()) : null);
    w.control = i;
    return w;
  }

  // groupField is a field over a group of controls (checkboxes, chips):
  // its label names the group rather than one input.
  function groupField(o = {}) {
    const f = field(o);
    const lab = f.querySelector(".kit-label");
    if (lab && lab.tagName === "LABEL") {
      const g = el("span", { class: "kit-label", id: lab.id, text: lab.textContent });
      lab.replaceWith(g);
    }
    if (o.control && o.control.setAttribute) {
      o.control.setAttribute("aria-labelledby", lab.id);
      if (!o.control.getAttribute("role")) o.control.setAttribute("role", "group");
    }
    return f;
  }

  // chipField is a list of values as removable chips with an add box
  // (allowlists, hosts, fields). Enter or Add takes what is typed;
  // several at once may be separated by commas or new lines. validate(v,
  // list) returns why a value is refused, or nothing. .values is the
  // list; setValues(list) replaces it.
  function chipField({ values, placeholder, label, validate, onChange, addText = "Add", max, name } = {}) {
    let list = (values || []).map(String);
    const listBox = el("ul", { class: "kit-chipfield-list", "aria-label": label || "Values" });
    const inp = el("input", { class: "kit-input", type: "text", spellcheck: "false", autocomplete: "off", placeholder: placeholder || null, name: name || null });
    const err = el("p", { class: "kit-err", hidden: "" }, icon("error", "sm"), el("span"));
    const live = el("span", { class: "kit-sr", role: "status" });
    const say = (msg) => { err.hidden = !msg; err.lastChild.textContent = msg || ""; if (msg) inp.setAttribute("aria-invalid", "true"); else inp.removeAttribute("aria-invalid"); };
    const changed = () => { draw(); if (onChange) onChange(list.slice()); };
    const remove = (i) => {
      const [v] = list.splice(i, 1);
      live.textContent = `Removed ${v}`;
      changed();
      inp.focus();
    };
    function draw() {
      listBox.hidden = !list.length;
      listBox.replaceChildren(...list.map((v, i) => el("li", { class: "kit-chipfield-chip" },
        el("span", { class: "kit-chipfield-text", text: v }),
        el("button", { type: "button", class: "kit-chipfield-x", "aria-label": `Remove ${v}`, title: "Remove", onclick: () => remove(i) }, icon("x")))));
    }
    // add takes one or more values; false, with the reason shown, when
    // one is refused (the ones before it stay added).
    const add = (raw) => {
      const parts = String(raw || "").split(/[\n,]+/).map((x) => x.trim()).filter(Boolean);
      if (!parts.length) return false;
      let ok = true;
      for (const v of parts) {
        let why = list.includes(v) ? `${v} is already in the list.` : max && list.length >= max ? `At most ${max}.` : validate ? validate(v, list.slice()) : "";
        if (why) { say(why); ok = false; break; }
        list.push(v);
        live.textContent = `Added ${v}`;
      }
      if (ok) say("");
      changed();
      return ok;
    };
    const take = () => { if (add(inp.value)) inp.value = ""; };
    inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); take(); } });
    inp.addEventListener("input", () => { if (!err.hidden) say(""); });
    const w = el("div", { class: "kit-chipfield" }, listBox,
      el("div", { class: "kit-chipfield-add" }, inp, button(addText, { icon: "plus", size: "sm", onClick: () => { take(); inp.focus(); } })), err, live);
    draw();
    w.control = inp;
    Object.defineProperty(w, "values", { get: () => list.slice() });
    w.setValues = (vals) => { list = (vals || []).map(String); say(""); draw(); };
    w.add = add;
    return w;
  }

  // ---- empty states ---------------------------------------------------------------------
  // Small line drawings in the theme's colours: currentColor for the
  // lines, the accent for the one thing that matters.
  const ART = {
    backup: [["r", 34, 22, 52, 14, 3], ["p", "M38 36v24a3 3 0 0 0 3 3h38a3 3 0 0 0 3-3V36"], ["p", "M52 46h16", "a"], ["p", "M60 8v10m-4-4l4 4 4-4", "a"]],
    target: [["p", "M40 58a12 12 0 0 1-1.5-23.9A16 16 0 0 1 69 29a14 14 0 0 1 12 6.5A11 11 0 0 1 80 58z"], ["p", "M60 66V44m-6 6l6-6 6 6", "a"]],
    schedule: [["c", 60, 40, 22], ["p", "M60 27v13l9 6", "a"], ["p", "M30 18l-6 6M90 18l6 6"]],
    seal: [["r", 42, 34, 36, 30, 5], ["p", "M49 34v-7a11 11 0 0 1 22 0v7"], ["p", "M60 45v8", "a"], ["c", 60, 44, 3, "a"]],
    history: [["p", "M16 40h88"], ["c", 30, 40, 5, "a"], ["c", 52, 40, 5, "a"], ["c", 74, 40, 5], ["c", 96, 40, 5, "a"], ["p", "M30 52v6M52 52v6M74 52v6M96 52v6"]],
    empty: [["r", 30, 18, 60, 44, 6, "d"], ["p", "M48 40h24", "a"]],
    done: [["c", 60, 40, 22], ["p", "M50 40l7 7 14-14", "a"]],
  };
  function art(name) {
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 120 80");
    svg.setAttribute("class", "kit-art");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    const halo = document.createElementNS(NS, "ellipse");
    [["cx", 60], ["cy", 42], ["rx", 46], ["ry", 34], ["class", "kit-art-halo"]].forEach(([k, v]) => halo.setAttribute(k, v));
    svg.append(halo);
    for (const part of ART[name] || ART.empty) {
      const [k, ...a] = part;
      let n;
      if (k === "p") { n = document.createElementNS(NS, "path"); n.setAttribute("d", a[0]); if (a[1]) n.setAttribute("class", "kit-art-a"); }
      else if (k === "c") { n = document.createElementNS(NS, "circle"); ["cx", "cy", "r"].forEach((x, i) => n.setAttribute(x, a[i])); if (a[3]) n.setAttribute("class", "kit-art-a"); }
      else { n = document.createElementNS(NS, "rect"); ["x", "y", "width", "height", "rx"].forEach((x, i) => n.setAttribute(x, a[i])); if (a[5]) n.setAttribute("class", a[5] === "d" ? "kit-art-dash" : "kit-art-a"); }
      svg.append(n);
    }
    return svg;
  }
  function emptyState({ art: a, title, text, action } = {}) {
    return el("div", { class: "kit-empty" }, art(a), title ? el("h4", { class: "kit-empty-title", text: title }) : null,
      text ? el("p", { class: "kit-empty-text" }, ...kids(text)) : null,
      action ? el("div", { class: "kit-empty-action" }, actionButton(action, "primary")) : null);
  }

  // ---- small data visuals -----------------------------------------------------------------
  // meter: used of total as a bar, with the warn and critical marks; its
  // state follows them. text is the line under it.
  function meter({ used, total, warn = 0.8, crit = 0.9, format, label, text } = {}) {
    const f = format || ((n) => String(n));
    const frac = total > 0 ? Math.max(0, Math.min(1, used / total)) : 0;
    const s = frac >= crit ? "error" : frac >= warn ? "warn" : "ok";
    const pct = Math.round(frac * 100);
    const fill = el("span", { class: "kit-meter-fill" });
    fill.style.setProperty("width", (frac * 100).toFixed(1) + "%");
    const mark = (at, cls) => { const m = el("span", { class: "kit-meter-mark " + cls }); m.style.setProperty("left", (at * 100) + "%"); return m; };
    const words = `${pct}% used: ${f(used)} of ${f(total)}`;
    return el("div", { class: "kit-meter is-" + s },
      label ? el("div", { class: "kit-meter-head" }, el("span", { text: label }), el("span", { class: "kit-meter-pct", text: pct + "%" })) : null,
      el("div", { class: "kit-meter-track", role: "meter", "aria-valuemin": "0", "aria-valuemax": "100", "aria-valuenow": String(pct), "aria-valuetext": words, "aria-label": label || "Space used" },
        fill, mark(warn, "warn"), mark(crit, "crit")),
      el("div", { class: "kit-meter-text", text: text || words }));
  }

  // timeline: runs, newest first, each {time, state, title, detail}.
  // days draws a strip of the last N days first (the worst state of
  // each day), then the list, the first limit shown. byDay puts the list
  // under a heading a day (Today, Yesterday, then the date) with each
  // row's clock time; row(item) draws a row of the page's own (an <li>);
  // sort: false keeps the order given.
  const RANK = { error: 3, warn: 2, run: 1, ok: 1 };
  function dayLabel(t) {
    const day = new Date(t); day.setHours(0, 0, 0, 0);
    const today = new Date(); today.setHours(0, 0, 0, 0);
    const diff = Math.round((today - day) / 86400000);
    if (diff === 0) return "Today";
    if (diff === 1) return "Yesterday";
    return day.toLocaleDateString(undefined, { weekday: "long", month: "long", day: "numeric", year: day.getFullYear() === today.getFullYear() ? undefined : "numeric" });
  }
  function timeline({ items, days, limit = 6, empty, legend, byDay, row: rowOf, sort = true } = {}) {
    let list = (items || []).filter((x) => x && x.time);
    if (sort) list = list.slice().sort((a, b) => new Date(b.time) - new Date(a.time));
    const out = el("div", { class: "kit-timeline" + (byDay ? " is-by-day" : "") });
    if (days) {
      const today = new Date(); today.setHours(0, 0, 0, 0);
      const cells = [];
      const counts = { ok: 0, warn: 0, error: 0, none: 0 };
      // The cells say the legend words: the strip is not only for backups.
      const L2 = legend || { ok: "Worked", warn: "Partly", error: "Failed", none: "No record" };
      for (let d = days - 1; d >= 0; d--) {
        const from = new Date(today); from.setDate(today.getDate() - d);
        const to = new Date(from); to.setDate(from.getDate() + 1);
        const hits = list.filter((x) => { const t = new Date(x.time); return t >= from && t < to; });
        const worst = hits.reduce((w, x) => (RANK[x.state] || 0) > (RANK[w] || 0) ? x.state : w, hits.length ? "ok" : "none");
        const st = worst === "run" ? "ok" : worst;
        counts[st] = (counts[st] || 0) + 1;
        const word = String(L2[st] || st).toLowerCase();
        const dayText = from.toLocaleDateString(undefined, { weekday: "short", month: "short", day: "numeric" });
        cells.push(el("span", { class: "kit-strip-cell is-" + st, title: `${dayText}: ${word}` }, el("span", { class: "kit-strip-dot" })));
      }
      out.append(el("div", { class: "kit-strip-wrap" },
        el("div", { class: "kit-strip", "aria-hidden": "true" }, ...cells),
        el("div", { class: "kit-strip-scale", "aria-hidden": "true" }, el("span", { text: `${days} days ago` }), el("span", { text: "today" })),
        el("p", { class: "kit-sr", text: `The last ${days} days: ${counts.ok} ${L2.ok.toLowerCase()}, ${counts.warn} ${L2.warn.toLowerCase()}, ${counts.error} ${L2.error.toLowerCase()}, ${counts.none} with ${L2.none.toLowerCase()}.` }),
        el("div", { class: "kit-strip-legend", "aria-hidden": "true" }, ...["ok", "warn", "error", "none"].map((k) => el("span", { class: "kit-legend is-" + k }, el("span", { class: "kit-strip-dot" }), el("span", { text: L2[k] }))))));
    }
    if (!list.length) {
      out.append(typeof empty === "string" || !empty ? el("p", { class: "kit-muted", text: empty || "Nothing yet." }) : empty);
      return out;
    }
    const clock = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    const row = rowOf || ((x) => el("li", { class: "kit-tl-item is-" + stateOf(x.state) },
      el("span", { class: "kit-tl-dot" }, icon(STATE_ICON[stateOf(x.state)], "sm")),
      el("div", { class: "kit-tl-body" },
        el("div", { class: "kit-tl-head" }, el("span", { class: "kit-tl-title" }, ...kids(x.title)), chip(x.state, x.stateText),
          el("time", { class: "kit-tl-time", datetime: new Date(x.time).toISOString(), title: L.fmtDate ? L.fmtDate(new Date(x.time).toISOString()) : "", text: byDay ? clock(x.time) : L.ago ? L.ago(x.time) : String(x.time) })),
        x.detail ? el("div", { class: "kit-tl-detail" }, ...kids(x.detail)) : null)));
    // place adds rows: in one list, or under their day's heading.
    let ol = null, day = "";
    const place = (rows) => {
      for (const x of rows) {
        if (byDay) {
          const d = dayLabel(x.time);
          if (d !== day) {
            day = d;
            ol = el("ol", { class: "kit-day-list" + (rowOf ? "" : " kit-tl") });
            const g = el("div", { class: "kit-day" }, el("h4", { class: "kit-day-title", text: d }), ol);
            if (more && more.isConnected) more.before(g); else out.append(g);
          }
        } else if (!ol) { ol = el("ol", { class: "kit-tl" }); out.append(ol); }
        ol.append(row(x));
      }
    };
    let more = null;
    place(list.slice(0, limit));
    if (list.length > limit) {
      more = button(`Show ${list.length - limit} more`, { kind: "ghost", size: "sm" });
      more.addEventListener("click", () => { place(list.slice(limit)); more.remove(); });
      out.append(more);
    }
    return out;
  }

  // donut is parts of a whole as a ring, the total inside: parts are
  // {value, state, text, key}; key adds a class k-<key> for a page's own
  // colour. Every part is also said in words (the ring's label), so the
  // colour is never the only sign; put a legend beside it.
  const fmtN = (n) => (L.fmtNum ? L.fmtNum(n) : String(n));
  function donut(parts, { total, label, size = 148 } = {}) {
    const sum = parts.reduce((n, p) => n + p.value, 0);
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 120 120");
    svg.setAttribute("class", "kit-donut-ring");
    svg.setAttribute("width", size);
    svg.setAttribute("height", size);
    svg.setAttribute("aria-hidden", "true");
    const r = 48, C = 2 * Math.PI * r;
    const base = document.createElementNS(NS, "circle");
    [["cx", 60], ["cy", 60], ["r", r], ["class", "kit-donut-track"]].forEach(([k, v]) => base.setAttribute(k, v));
    svg.append(base);
    let at = 0;
    const gap = parts.filter((p) => p.value).length > 1 ? 2.2 : 0;
    for (const p of parts) {
      if (!p.value) continue;
      const len = (p.value / sum) * C;
      const c = document.createElementNS(NS, "circle");
      [["cx", 60], ["cy", 60], ["r", r], ["class", "kit-donut-seg is-" + p.state + (p.key ? " k-" + p.key : "")],
        ["stroke-dasharray", `${Math.max(0.01, len - gap)} ${C}`], ["stroke-dashoffset", String(-at)], ["transform", "rotate(-90 60 60)"]].forEach(([k, v]) => c.setAttribute(k, v));
      svg.append(c);
      at += len;
    }
    const words = parts.filter((p) => p.value).map((p) => `${fmtN(p.value)} ${p.text.toLowerCase()}`).join(", ");
    return el("div", { class: "kit-donut", role: "img", "aria-label": `${fmtN(total != null ? total : sum)} ${label || ""}: ${words || "none"}` }, svg,
      el("div", { class: "kit-donut-mid", "aria-hidden": "true" }, el("strong", { text: fmtN(total != null ? total : sum) }), el("span", { text: label || "" })));
  }

  // bar is a whole as one stacked bar, each part {value, state, text},
  // with a legend under it.
  function bar(parts, { label } = {}) {
    const sum = parts.reduce((n, p) => n + p.value, 0);
    const track = el("div", { class: "kit-bar", role: "img", "aria-label": (label ? label + ": " : "") + (parts.filter((p) => p.value).map((p) => `${fmtN(p.value)} ${p.text.toLowerCase()}`).join(", ") || "none") });
    for (const p of parts) {
      if (!p.value) continue;
      const s = el("span", { class: "kit-bar-seg is-" + p.state, title: `${p.text}: ${fmtN(p.value)}` });
      s.style.setProperty("flex-grow", String(p.value));
      track.append(s);
    }
    if (!sum) track.append(el("span", { class: "kit-bar-seg is-none" }));
    return el("div", { class: "kit-barwrap" }, track,
      el("div", { class: "kit-bar-legend", "aria-hidden": "true" }, ...parts.filter((p) => p.value).map((p) => el("span", { class: "kit-legend is-" + p.state }, el("span", { class: "kit-strip-dot" }), el("span", { text: `${p.text} ${fmtN(p.value)}` })))));
  }

  // commandBox is a line to copy and run on another machine, with its
  // Copy button; where the clipboard is refused, the line is selected.
  function commandBox(text, { label } = {}) {
    const pre = el("pre", { class: "kit-cmd-text", tabindex: "0", "aria-label": label || "The command", text });
    const done = el("span", { class: "kit-cmd-done", role: "status" });
    const copy = button("Copy", { icon: "copy", size: "sm", kind: "primary" });
    copy.addEventListener("click", async () => {
      try {
        await navigator.clipboard.writeText(text);
        done.textContent = "Copied";
      } catch (err) {
        const r = document.createRange();
        r.selectNodeContents(pre);
        const s = getSelection();
        s.removeAllRanges();
        s.addRange(r);
        done.textContent = "Selected: copy it with the keyboard";
      }
      setTimeout(() => { done.textContent = ""; }, 4000);
    });
    return el("div", { class: "kit-cmd" }, el("div", { class: "kit-cmd-bar" }, el("span", { class: "kit-cmd-dots", "aria-hidden": "true" }, el("i"), el("i"), el("i")), done, el("span", { class: "kit-spacer" }), copy), pre);
  }

  // howSteps is a numbered "how this works" strip: steps are {icon,
  // title, text}, side by side with an arrow between, stacked on a phone.
  function howSteps(steps, { label } = {}) {
    const list = steps || [];
    const ol = el("ol", { class: "kit-how-steps" }, ...list.map((s) => el("li", { class: "kit-how-step" },
      el("span", { class: "kit-how-icon" }, s.icon instanceof Node ? s.icon : icon(s.icon || "info")),
      el("div", null, el("strong", { text: s.title }), s.text ? el("p", null, ...kids(s.text)) : null))));
    ol.style.setProperty("--kit-how-n", String(Math.max(1, list.length)));
    return el("section", { class: "kit-how" + riseClass("how:" + (label || "")), "aria-label": label || "How this works" }, ol);
  }

  // flow is a route drawn left to right (top to bottom on a phone):
  // nodes {icon, title, text, kind: accent | muted | ok, mono, grow} with
  // a dashed arrow between each two, links[i] the words on the arrow
  // after node i. label says the whole route for a screen reader.
  function flow({ nodes, links, label } = {}) {
    const ns = nodes || [], ls = links || [];
    const node = (n) => el("div", { class: "kit-flow-node" + (n.kind ? " is-" + n.kind : "") },
      el("span", { class: "kit-flow-icon" }, n.icon instanceof Node ? n.icon : icon(n.icon || "info")),
      el("div", { class: "kit-flow-text" }, el("strong", { text: n.title }), el("span", { class: "kit-hint" + (n.mono ? " is-mono" : ""), text: n.text || "" })));
    const link = (text) => el("div", { class: "kit-flow-link", "aria-hidden": "true" }, el("span", { class: "kit-flow-line" }), text ? el("span", { class: "kit-flow-link-text", text }) : null);
    const parts = [], cols = [];
    ns.forEach((n, i) => {
      if (i) { parts.push(link(ls[i - 1])); cols.push("minmax(48px, .5fr)"); }
      parts.push(node(n));
      cols.push(`minmax(0, ${n.grow || 1}fr)`);
    });
    const box = el("div", { class: "kit-flow", role: "img", "aria-label": label || ns.map((n) => n.title).join(", then ") }, ...parts);
    box.style.setProperty("--kit-flow-cols", cols.join(" "));
    return box;
  }

  // stepTimes is a run's steps, each {name, ok, ms, detail}, with its
  // time as a bar against the slowest one.
  function stepTimes(steps) {
    const list = steps || [];
    const top = Math.max(1, ...list.map((s) => s.ms || 0));
    return el("ol", { class: "kit-steps" }, ...list.map((s) => {
      const b = el("span", { class: "kit-step-bar" });
      b.style.setProperty("width", Math.max(2, ((s.ms || 0) / top) * 100).toFixed(1) + "%");
      return el("li", { class: s.ok ? "is-ok" : "is-bad" },
        el("span", { class: "kit-step-dot" }, icon(s.ok ? "check" : "x", "sm")),
        el("span", { class: "kit-step-name", text: s.name }),
        el("span", { class: "kit-step-time" }, el("span", { class: "kit-step-track" }, b), el("span", { class: "kit-step-ms", text: `${s.ms || 0} ms` })),
        s.detail ? el("span", { class: "kit-step-detail", text: s.detail }) : null);
    }));
  }

  // kvGrid: facts as label over value, wrapping to the width there is.
  const kvGrid = (pairs) => el("dl", { class: "kit-kv" }, ...(pairs || []).filter(Boolean).map(([k, v]) =>
    el("div", { class: "kit-kv-item" }, el("dt", { text: k }), el("dd", null, ...kids(v)))));

  Object.assign(L, { icon, button, chip, pageHeader, section, tip, callout, statusCard, statusRow, field, select, input, numberUnit, toggle, segmented, checkRow, emptyState, meter, timeline, kvGrid,
    groupField, chipField, donut, bar, commandBox, howSteps, flow, stepTimes });
})();
