/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* What every page says about upgrades (docs/decisions/UPGRADE-NOTICES.md,
   #357): the banner under the top bar. It polls /api/upgrade/notice and
   says, in this order of weight:
     - the engine is not answering: restarting for the upgrade that runs,
       reconnecting by itself, and after a bounded wait what to look at;
     - an upgrade or a rollback runs, here or on another node;
     - the engine answers as another version than this page was loaded
       from: a reload brings that version's page;
     - an upgrade that just ended, ok, failed, or lost;
     - for an administrator who may upgrade, a newer release, until it is
       dismissed for that version.
   Loaded after app.js, whose helpers it uses. */
(function () {
  "use strict";
  const L = window.Logline;
  const { $, el, api, fmtTime } = L;
  const can = (c) => L.can(c);
  const UPGRADE_DOC = "https://logline.cloud/upgrade";

  // How often the notice is asked for: quick while something happens,
  // slower in a hidden tab. giveUpAfter bounds the calm wait before the
  // banner says what to look at; it keeps trying after that.
  const EVERY = 5000, HIDDEN = 30000, BUSY = 3000, AWAY = 10000;
  const giveUpAfter = 10 * 60 * 1000;

  const st = {
    pageVersion: "", // the version this page's code came from
    version: "", // the version the engine answers as now
    node: "", // this engine's node, "" on one host
    running: null, // the notice's upgrade, as last read
    available: null,
    expecting: null, // an upgrade this page started, before the notice says so
    down: 0, // polls in a row the engine did not answer
    downSince: 0,
    timer: 0,
    hidden: {}, // ended notices closed here, by id and state
  };
  try { st.hidden = JSON.parse(sessionStorage.getItem("upgrade-notice-closed") || "{}") || {}; } catch (e) { st.hidden = {}; }
  const closeKey = (r) => `${r.id}:${r.state}`;

  // The upgrade that would take this engine down: one here, or one this
  // page just started.
  const ours = (r) => r && r.state === "running" && !isWitness(r) && (!r.node || r.node === st.node);
  // The node a notice names, by its role once (#361): "the witness" when
  // the witness is named for its role, "the witness (w1)" otherwise, an
  // ingest node as one, any other node by its name.
  const isWitness = (r) => !!(r.witness || r.role === "witness");
  const nodeWords = (r) => isWitness(r)
    ? (String(r.node || "").toLowerCase() === "witness" || !r.node ? "the witness" : `the witness (${r.node})`)
    : r.role === "ingest" ? `node ${r.node} (an ingest node)` : `node ${r.node}`;
  const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);
  const restarting = () => st.down > 0 && (ours(st.running) || !!st.expecting);

  const verb = (r) => r.kind === "rollback" ? "rolled back" : "upgraded";
  const noun = (r) => r.kind === "rollback" ? "rollback" : "upgrade";
  const when = (iso) => iso ? fmtTime(iso).slice(11, 16) : "";
  const docLink = () => el("a", { href: UPGRADE_DOC, target: "_blank", rel: "noopener noreferrer", text: "What an upgrade does" });
  const button = (text, onclick) => el("button", { type: "button", class: "linkish", text, onclick });

  function line(kind, ...children) {
    return el("div", { class: "upgrade-line " + kind }, ...children);
  }

  function render() {
    const b = $("upgrade-banner");
    if (!b) return;
    const lines = [];
    const r = st.running;
    const admin = can("upgrades.run");
    if (st.down > 1 || restarting()) {
      const away = st.downSince ? Date.now() - st.downSince : 0;
      const target = (ours(r) && r) || st.expecting;
      if (target && away > giveUpAfter) {
        lines.push(line("bad", el("span", { class: "upgrade-text", text: admin
          ? `Logline has not answered for ${Math.round(away / 60000)} minutes since the ${noun(target)} to ${target.version} began restarting it. It may have stopped partway. On the host: sudo systemctl status logline, sudo logline doctor, and the log /var/log/logline/install.log; sudo logline upgrade --rollback goes back to the version of before, and the pre-upgrade backup in /var/lib/logline/backups holds the data of before. This page keeps trying.`
          : `Logline has not answered for ${Math.round(away / 60000)} minutes since the ${noun(target)} to ${target.version} began restarting it. Tell an administrator; this page keeps trying.` })));
      } else if (target) {
        lines.push(line("wait", el("span", { class: "spinner", "aria-hidden": "true" }),
          el("span", { class: "upgrade-text", text: `Logline is restarting for the ${noun(target)} to ${target.version}. Searches and this page are unavailable for a moment; the page reconnects by itself${away > 15000 ? ` (${Math.round(away / 1000)} s so far)` : ""}.` }), docLink()));
      } else {
        lines.push(line("wait", el("span", { class: "spinner", "aria-hidden": "true" }),
          el("span", { class: "upgrade-text", text: `The engine is not answering${away > 15000 ? ` (${Math.round(away / 1000)} s so far)` : ""}. This page tries again by itself.` })));
      }
    } else if (r && r.state === "running") {
      const by = r.actor ? ` (started by ${r.actor} at ${when(r.started)})` : "";
      let text;
      if (isWitness(r)) text = `${cap(nodeWords(r))} is being ${verb(r)} to ${r.version}${by}. Only its Keeper restarts; nothing that serves searches or takes in events does.`;
      else if (r.node && r.node !== st.node && r.role === "ingest") text = `${cap(nodeWords(r))} is being ${verb(r)} to ${r.version}${by}. This engine stays up and searches are not affected: ${r.node} holds no events. Events sent to ${r.node} are refused for a second or two while its Vector and engine restart; senders that retry lose nothing.`;
      else if (r.node && r.node !== st.node) text = `${cap(nodeWords(r))} is being ${verb(r)} to ${r.version}${by}. This engine stays up; searches that need ${r.node}'s data may fail for a few seconds while it restarts.`;
      else text = `Logline is being ${verb(r)} to ${r.version}${by}. It restarts in a moment: searches and this page are unavailable for a short while, and the page reconnects by itself.`;
      lines.push(line("run", el("span", { class: "spinner", "aria-hidden": "true" }), el("span", { class: "upgrade-text", text }), docLink()));
    }
    if (!st.down && st.pageVersion && st.version && st.version !== st.pageVersion) {
      lines.push(line("ok", el("span", { class: "upgrade-text", text: `Logline now answers as ${st.version}; this page was loaded from ${st.pageVersion}. Reload it for ${st.version}'s pages.` }),
        el("button", { type: "button", class: "small primary", text: "Reload", onclick: () => location.reload() })));
    }
    if (!st.down && r && r.state !== "running" && !st.hidden[closeKey(r)]) {
      // "The upgrade of the witness to 1.4.1", "The rollback of node
      // node-a to 1.4.0", "The upgrade to 1.4.1" for this engine's own.
      const what = `The ${noun(r)}${r.node && (r.node !== st.node || isWitness(r)) ? " of " + nodeWords(r) : ""} to ${r.version}`;
      const close = button("Close", () => { st.hidden[closeKey(r)] = true; try { sessionStorage.setItem("upgrade-notice-closed", JSON.stringify(st.hidden)); } catch (e) { /* private mode */ } render(); });
      const page = r.node ? "#cluster" : "#settings/upgrade";
      if (r.state === "done") {
        lines.push(line("ok", el("span", { class: "upgrade-text", text: `${what} finished.` }), close));
      } else if (r.state === "failed") {
        lines.push(line("bad", el("span", { class: "upgrade-text", text: `${what} failed${r.error ? ": " + r.error : ""}. ${admin
          ? (r.node ? "The Cluster page says what the node printed and offers its rollback." : `This host answers as ${st.version}. The Upgrade page says what state it is in, names the pre-upgrade backup and offers the rollback.`)
          : "An administrator decides what follows."}` }), admin ? el("a", { href: page, text: r.node ? "Cluster page" : "Upgrade page" }) : null, close));
      } else if (r.state === "lost" && admin) {
        lines.push(line("bad", el("span", { class: "upgrade-text", text: `${what} is no longer followed: ${r.error || "its job is gone"}. ${r.node ? "The Cluster page" : "The Upgrade page"} has the last upgrade and the history; on the host, sudo logline doctor says what state it is in.` }),
          el("a", { href: page, text: r.node ? "Cluster page" : "Upgrade page" }), close));
      }
    }
    const a = st.available;
    if (!st.down && a && !(r && r.state === "running") && admin) {
      lines.push(line("info", el("span", { class: "upgrade-text", text: `Logline ${a.version} is available${a.released ? ", released " + a.released : ""}; this host runs ${st.version}.` }),
        el("a", { href: "#settings/upgrade", text: "Upgrade page" }),
        a.notes_url ? el("a", { href: a.notes_url, target: "_blank", rel: "noopener noreferrer", text: "What is in it" }) : null,
        button("Dismiss", async () => {
          const v = a.version;
          st.available = null; render();
          await api("/api/upgrade/notice/dismiss", { method: "POST", body: { version: v } }).catch(() => null);
        })));
    }
    b.replaceChildren(...lines);
    b.hidden = !lines.length;
  }

  // poll asks once, then schedules the next ask.
  async function poll() {
    clearTimeout(st.timer);
    if (!L.me()) { st.timer = setTimeout(poll, EVERY); return; }
    let r;
    try { r = await api("/api/upgrade/notice", { noAuthRedirect: true }); }
    catch (e) { r = { ok: false, status: 0, body: {} }; }
    if (r.ok) {
      st.down = 0; st.downSince = 0;
      st.version = r.body.version || st.version;
      st.node = r.body.node || "";
      if (!st.pageVersion) st.pageVersion = st.version;
      st.running = r.body.running || null;
      st.available = r.body.available || null;
      if (st.running || (st.expecting && Date.now() - st.expecting.at > 60000)) st.expecting = null;
    } else if (r.status === 404) {
      // An engine of a release before 1.4.0 (a rollback went there): its
      // version from /api/health, for the reload.
      const h = await api("/api/health", { noAuthRedirect: true }).catch(() => ({ ok: false }));
      if (h.body && h.body.version) { st.down = 0; st.downSince = 0; st.version = h.body.version; st.running = null; st.available = null; }
    } else if (r.status === 401) {
      st.down = 0; // signed out: the sign-in screen says so
    } else if (r.status === 0 || r.status === 502 || r.status === 503 || r.status === 504) {
      if (!st.down) st.downSince = Date.now();
      st.down++;
    }
    render();
    const busy = st.down || (st.running && st.running.state === "running") || st.expecting;
    const wait = document.hidden ? HIDDEN : busy ? (Date.now() - st.downSince > giveUpAfter && st.down ? AWAY : BUSY) : EVERY;
    st.timer = setTimeout(poll, wait);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden) poll(); });

  // expect is called by the Upgrade page when it starts an upgrade or a
  // rollback here, so the banner says so before the notice is read.
  function expect(kind, version) {
    st.expecting = { kind, version, at: Date.now() };
    poll();
  }

  window.LoglineNotice = { poll, expect, restarting, state: () => st };
  poll();
})();
