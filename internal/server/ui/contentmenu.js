/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* The top bar's Content menu (docs/SETTINGS.md, "The top bar"): one
   button for what is built from searches, Dashboards, Saved searches and
   Detections, each with its icon and a line on what it is. The links
   keep their ids (nav-dashboards, nav-saved, nav-detections), so app.js
   lights and hides them as before; this file draws the icons, opens and
   closes the list, and lights Content while one of them is the page.

   A disclosure of links rather than an ARIA menu: the button says
   aria-expanded, the links stay links. Keyboard: Enter, Space or the
   down arrow opens it on the first link (the up arrow on the last); the
   arrows, Home and End move between the links; Escape closes it and
   gives the button its focus back; Tab out of it, a click outside it or
   a click on a link closes it. Loaded after app.js and kit.js. */
(function () {
  "use strict";
  const L = window.Logline || {};
  const wrap = document.getElementById("content-menu");
  const btn = document.getElementById("nav-content");
  const list = document.getElementById("content-list");
  if (!wrap || !btn || !list) return;
  const NS = "http://www.w3.org/2000/svg";

  // A bookmark for Saved searches: the kit has none (the Saved searches
  // page draws the same one for itself).
  const OWN = { bookmark: ["M7 3.5h10a1 1 0 0 1 1 1V21l-6-4-6 4V4.5a1 1 0 0 1 1-1z"] };
  function icon(name) {
    if (!OWN[name] && L.icon) return L.icon(name);
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("class", "sv-ic");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("focusable", "false");
    for (const d of OWN[name] || []) {
      const p = document.createElementNS(NS, "path");
      p.setAttribute("d", d);
      svg.append(p);
    }
    return svg;
  }
  for (const span of list.querySelectorAll(".cm-icon[data-icon]")) span.replaceChildren(icon(span.dataset.icon));

  const items = () => [...list.querySelectorAll("a.cm-item")].filter((a) => !a.hidden);
  const isOpen = () => !list.hidden;

  function open(focus) {
    if (!isOpen()) {
      list.hidden = false;
      btn.setAttribute("aria-expanded", "true");
      wrap.classList.add("is-open");
    }
    const all = items();
    if (focus === "first" && all[0]) all[0].focus();
    else if (focus === "last" && all.length) all[all.length - 1].focus();
    else if (focus === "current") (all.find((a) => a.classList.contains("active")) || all[0] || btn).focus();
  }
  function close(refocus) {
    if (!isOpen()) return;
    list.hidden = true;
    btn.setAttribute("aria-expanded", "false");
    wrap.classList.remove("is-open");
    if (refocus) btn.focus();
  }

  // A click (or Enter, Space) on the button toggles it; from the
  // keyboard it opens on the page's own link, else the first.
  btn.addEventListener("click", (e) => {
    if (isOpen()) close(false);
    else open(e.detail === 0 ? "current" : null);
  });
  btn.addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") { e.preventDefault(); open("first"); }
    else if (e.key === "ArrowUp") { e.preventDefault(); open("last"); }
    else if (e.key === "Escape" && isOpen()) { e.preventDefault(); close(true); }
  });
  list.addEventListener("keydown", (e) => {
    const all = items();
    const i = all.indexOf(document.activeElement);
    let to = null;
    if (e.key === "ArrowDown") to = all[(i + 1) % all.length];
    else if (e.key === "ArrowUp") to = all[(i - 1 + all.length) % all.length];
    else if (e.key === "Home") to = all[0];
    else if (e.key === "End") to = all[all.length - 1];
    else if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(true); return; }
    if (to) { e.preventDefault(); to.focus(); }
  });
  list.addEventListener("click", (e) => { if (e.target.closest("a")) close(false); });
  // Focus leaving the menu (Tab past its last link) closes it.
  wrap.addEventListener("focusout", (e) => { if (isOpen() && e.relatedTarget && !wrap.contains(e.relatedTarget)) close(false); });
  // A click anywhere else closes it; capture, so the Settings button,
  // which stops its own clicks, closes it too.
  document.addEventListener("click", (e) => { if (isOpen() && !wrap.contains(e.target)) close(false); }, true);
  // Opening it closes the Settings menu (app.js closes Settings on a
  // click outside it, which this button's click is).

  // Content is lit while one of its pages is (app.js sets .active on
  // the link, and on Saved searches for Unusual activity); the link of
  // the page itself says so to a screen reader. The button hides when
  // the account may open none of the three.
  function sync() {
    const page = location.hash.replace(/^#/, "").split(/[/?]/)[0];
    let lit = false, shown = 0;
    for (const a of list.querySelectorAll("a.cm-item")) {
      const li = a.closest("li");
      // Only when it differs: the observer below sees every write.
      if (li && li.hidden !== a.hidden) li.hidden = a.hidden;
      if (!a.hidden) shown++;
      const on = a.classList.contains("active");
      lit = lit || on;
      if (on && a.getAttribute("href") === "#" + page) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    btn.classList.toggle("active", lit);
    wrap.hidden = shown === 0;
  }
  new MutationObserver(sync).observe(list, { subtree: true, attributes: true, attributeFilter: ["class", "hidden"] });
  window.addEventListener("hashchange", () => { close(false); sync(); });
  sync();

  // ---- "Which one do I want?" ----------------------------------------------------
  // The Saved searches and Detections pages say what each is for, side
  // by side, under their headers: what it is for, what happens when it
  // matches, where its results go, and a link to the other page. current
  // is "saved" or "detections". Open until it is closed once; closed, it
  // stays closed in this browser (a convenience: it opens again where
  // the browser keeps nothing).
  const KEEP = "logline.whichOne";
  const kept = () => { try { return localStorage.getItem(KEEP) === "closed"; } catch (err) { return false; } };
  const keep = (closed) => { try { if (closed) localStorage.setItem(KEEP, "closed"); else localStorage.removeItem(KEEP); } catch (err) { /* best effort: nothing kept */ } };
  const SIDES = {
    saved: {
      title: "Saved search", icon: "bookmark", href: "#saved", go: "Open Saved searches",
      rows: [
        "Your own query, kept to run again, on a schedule, or as an emailed report.",
        "Nothing, unless you make it an alert: then your condition (any results, none, a count) runs your actions.",
        "On screen; reports and alerts send them by email, webhook or chat, and alerts reach the Inbox.",
      ],
    },
    detections: {
      title: "Detection", icon: "shield", href: "#detections", go: "Open Detections",
      rows: [
        "Ready-made threat rules in the shared Sigma format, built in or imported, that watch for attacks.",
        "It raises an alert with the rule's severity and ATT&CK tags, throttled so one attack is not a flood.",
        "An Inbox item to assign, work and close, and an event in index=_alerts; chat and paging if you add them.",
      ],
    },
  };
  const ROWS = ["For", "When it matches", "Results go"];
  function compare(current) {
    const el = L.el;
    if (!el) return document.createTextNode("");
    const other = current === "saved" ? "detections" : "saved";
    const col = (key) => {
      const s = SIDES[key], here = key === current;
      return el("div", { class: "cm-cmp-col" + (here ? " is-here" : "") },
        el("div", { class: "cm-cmp-col-head" },
          el("span", { class: "cm-icon " + (key === "saved" ? "k-saved" : "k-det") }, icon(s.icon)),
          el("strong", { text: s.title }),
          here ? el("span", { class: "cm-cmp-here", text: "This page" }) : null),
        el("dl", { class: "cm-cmp-rows" }, ...s.rows.flatMap((t, i) => [el("dt", { text: ROWS[i] }), el("dd", { text: t })])),
        here ? null : el("a", { class: "kit-link cm-cmp-go", href: s.href }, el("span", { text: s.go }), icon("next")));
    };
    // No path turns a search into a Sigma rule; an alert with a severity
    // is the way a search of your own raises alerts, so each side says so.
    const tip = current === "saved"
      ? ["To raise alerts from a search of your own, open it and make it an alert with a severity: its firings reach the Inbox like a detection's. For ready-made threat rules, ",
        el("a", { href: "#detections/import", text: "import Sigma rules" }), " on Detections."]
      : ["To raise alerts from a search of your own, there is no converter to a Sigma rule: ",
        L.can && (L.can("searches.save") || L.can("searches.admin")) ? el("a", { href: "#saved/new", text: "save the search" }) : "save the search", " and make it an alert with a severity. Its firings reach the Inbox like a detection's."];
    const d = el("details", { class: "cm-cmp" },
      el("summary", null, icon("info"), el("span", { text: "Which one do I want? Saved search or detection" }), icon("chevron")),
      el("div", { class: "cm-cmp-body" },
        el("div", { class: "cm-cmp-cols" }, col(current), col(other)),
        el("p", { class: "cm-cmp-tip" }, icon("sparkle"), el("span", null, ...tip))));
    d.open = !kept();
    d.addEventListener("toggle", () => keep(!d.open));
    return d;
  }
  // headerIcon swaps the kit's icon in a pageHeader for one of this
  // file's own (the bookmark, which the kit lacks).
  function headerIcon(head, name) {
    const box = head && head.querySelector(".kit-head-icon");
    if (box) box.replaceChildren(icon(name));
    return head;
  }

  window.LoglineContentMenu = { open, close, sync, compare, icon, headerIcon };
})();
