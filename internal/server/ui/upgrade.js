/* Copyright 2026 Carbon Hammer LLC
   SPDX-License-Identifier: Apache-2.0 */

/* Upgrading from the UI (docs/decisions/UPGRADE-UI.md): Settings,
   Upgrade for one host, and each node's Upgrade and Roll back in the
   Cluster page's upgrade order. A release comes from logline.cloud or
   an upload and is staged by the root helper, which checks the
   manifest's signature and the binary's checksum; then the check, then
   the upgrade after the version is typed, as a job whose steps show
   one by one and which a reload finds again; then the page waits for
   the engine to answer with the new version. The Upgrade page is built
   from the settings kit (kit.js, upgrade.css) and draws the check as a
   checklist. Loaded after ops.js, whose job panel it uses, and kit.js. */
(function () {
  "use strict";
  const L = window.Logline;
  const { el, api, fmtDate, docLink, failed, fmtBytes } = L;
  const O = () => window.LoglineOps;
  const can = (c) => L.can(c);
  const badge = (kind, text) => el("span", { class: "badge " + kind, text });
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const kv = (pairs) => el("dl", { class: "kv" }, ...pairs.filter(Boolean).flatMap(([k, v]) => [el("dt", { text: k }), el("dd", null, v)]));
  const text = (attrs) => el("input", Object.assign({ type: "text", spellcheck: "false", autocomplete: "off" }, attrs || {}));
  const field = (label, input, hint) => el("label", null, label, input, hint ? el("span", { class: "muted small-note", text: hint }) : null);
  const check = (label) => {
    const box = el("input", { type: "checkbox" });
    return { box, node: el("label", { class: "check-line" }, box, " ", label) };
  };
  // Release versions compared by their numbers, a pre-release before
  // its release (as the engine's release.Less).
  const parts = (v) => {
    const m = /^v?(\d+)\.(\d+)\.(\d+)(?:[-+](.*))?$/.exec(String(v || ""));
    return m ? [Number(m[1]), Number(m[2]), Number(m[3]), m[4] || ""] : [0, 0, 0, String(v || "")];
  };
  const less = (a, b) => {
    const x = parts(a), y = parts(b);
    for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] < y[i];
    if (x[3] === y[3]) return false;
    if (!x[3]) return false;
    if (!y[3]) return true;
    return x[3] < y[3];
  };

  const UPGRADE_OPS = ["upgrade-fetch", "upgrade-stage", "upgrade-staged-check", "upgrade", "upgrade-rollback-check", "upgrade-rollback"];
  const UPGRADE_DOC = "https://logline.cloud/upgrade";

  // ---- the steps of a run, one by one -------------------------------------
  // The upgrade and the rollback print "==> <step>" lines; each phase
  // below is reached when its line appears in the job's output, and the
  // last one is the page's own: the engine answering with the version.
  const UPGRADE_PHASES = [
    { label: "Verify the staged release: its signature and its checksum", re: /^==> Verifying the staged release/m },
    { label: "The compatibility check", re: /^==> Compatibility/m },
    { label: "The pre-upgrade backup", re: /^==> Pre-upgrade backup/m },
    { label: "Keep the running binary for a rollback", re: /^==> Keeping the engine binary/m },
    { label: "Install the new version", re: /^==> Looking at this host/m },
    { label: "Restart ingestion and the engine", re: /^==> Ingestion and engine: start/m },
    { label: "Doctor", re: /^==> Doctor/m },
  ];
  const ROLLBACK_PHASES = [
    { label: "The previous ClickHouse and Vector, when they moved", re: /^==> Previous ClickHouse/m },
    { label: "The previous engine binary back in place", re: /^==> Previous engine binary/m },
    { label: "The previous version's install, with its restarts", re: /^==> The previous version's install/m },
    { label: "Doctor", re: /^==> Doctor/m },
  ];

  // phaseList draws the phases; set(output, state, answered) marks each
  // done, running, failed or waiting.
  function phaseList(defs, answerLabel) {
    const items = defs.map((d) => el("li", { class: "todo", text: d.label }));
    const answer = el("li", { class: "todo", text: answerLabel });
    const node = el("ol", { class: "phases" }, ...items, answer);
    const set = (output, state, answered) => {
      let at = -1;
      defs.forEach((d, i) => { if (d.re.test(output)) at = i; });
      items.forEach((li, i) => {
        li.className = state === "done" || i < at ? "done" : i === at ? (state === "failed" ? "fail" : "now") : "todo";
      });
      if (state === "failed" && at < 0 && items.length) items[0].className = "fail";
      answer.className = answered === true ? "done" : answered === false ? "fail" : state === "done" ? "now" : "todo";
    };
    return { node, set };
  }

  // followRun follows a job in box with its phases until it ends, then
  // waits for the engine to answer with target; resolves with true when
  // it does.
  async function followRun(box, job, defs, target, kind) {
    const words = kind === "rollback" ? `The engine answers as ${target}` : `The new engine answers as ${target}`;
    const phases = phaseList(defs, words);
    const panel = O().jobPanel(job);
    const note = el("p", { class: "muted" });
    const after = el("div");
    box.replaceChildren(phases.node, panel.node, note, after);
    const tick = setInterval(() => phases.set(panel.out.textContent, "running"), 1000);
    const end = await O().follow(job, panel, { maxAway: AWAY_MAX, waiting: `The engine and its helper are restarting for the ${kind}; the job goes on meanwhile and this page picks it up again when they answer.` });
    clearInterval(tick);
    if (!end) {
      if (!document.body.contains(panel.node)) return false;
      // The job is gone from the helper's list: nothing more to follow.
      phases.set(panel.out.textContent, "failed");
      note.className = "error";
      note.textContent = `The page lost the ${kind}'s job (${panel.note.textContent || "the helper no longer lists it"}). How it ended is in the last upgrade and the history on this page once it answers; on the host, sudo logline doctor says what state it is in, and the log is /var/log/logline/install.log.`;
      after.replaceChildren(el("button", { class: "small", type: "button", text: "Look again", onclick: () => settingsPage(document.getElementById("upgrade-body") || box) }));
      return false;
    }
    if (end.state === "unreachable") {
      phases.set(panel.out.textContent, "failed");
      note.className = "error";
      note.textContent = `The engine and its helper have not answered for ${Math.round(end.away / 60000)} minutes. The ${kind} may have stopped partway. On the host: sudo systemctl status logline logline-helper, sudo logline doctor, and the job's output in /var/lib/logline/ops/${job.id}/output.log; sudo logline upgrade --rollback goes back to the version of before.`;
      return false;
    }
    phases.set(panel.out.textContent, end.state);
    if (end.state !== "done") {
      note.className = "error";
      note.textContent = end.error ? `It stopped: ${end.error}` : "It stopped; the output above says why.";
      await failurePanel(after, kind, target, panel.out.textContent);
      return false;
    }
    return confirmVersion(note, target, (ok) => phases.set(panel.out.textContent, "done", ok));
  }

  // AWAY_MAX bounds how long the page waits for the engine to answer
  // again while a job runs; past it, it says what to look at.
  const AWAY_MAX = 10 * 60 * 1000;

  // failurePanel says, after an upgrade or a rollback failed, what state
  // the host is in, the rollback when there is one, and the pre-upgrade
  // backup (docs/decisions/UPGRADE-NOTICES.md, D357-5).
  async function failurePanel(box, kind, target, output) {
    let u = null;
    try { const r = await api("/api/upgrade"); if (r.ok) u = r.body; } catch (e) { u = null; }
    const rb = (u && u.rollback) || {};
    const parts = [];
    if (kind === "upgrade") {
      const touched = /^==> Keeping the engine binary/m.test(output) || /^==> Looking at this host/m.test(output);
      if (!touched) {
        parts.push(el("p", { text: `Nothing on this host changed: the upgrade stopped before it replaced a binary or restarted anything, and the host runs ${u ? u.version : "the version it ran"} as before. Deal with what the error says (a failed pre-upgrade backup is most often disk space, which logline doctor shows), then run the check and the upgrade again.` }));
      } else {
        parts.push(el("p", { text: `The host may be partly upgraded: ${target}'s binary can be in place, and some services restarted with ${target}'s configuration. ${u ? "The engine answers as " + u.version + "." : "The engine is not answering yet."} The log is /var/log/logline/install.log on the host, and sudo logline doctor says what runs.` }));
        if (rb.possible) {
          parts.push(el("p", null, `The rollback puts ${rb.to}'s binary back and runs its install. `,
            rb.backup ? `The pre-upgrade backup ${rb.backup} holds the data of before (sudo logline restore ${rb.backup} after the rollback, when the data is needed too). ` : "",
            el("button", { class: "small danger", type: "button", text: `Roll back to ${rb.to}...`, onclick: () => { const flow = document.getElementById("upgrade-flow") || box; rollbackFlow(flow, rb.to); flow.scrollIntoView({ block: "nearest" }); } })));
        } else {
          parts.push(el("p", { text: `No rollback from this page: ${rb.why || "the engine does not say"}. On the host, sudo logline upgrade --rollback --check says whether one is possible from there.` }));
        }
      }
    } else {
      parts.push(el("p", { text: `The host may be between versions. On the host, sudo logline doctor and the log /var/log/logline/install.log say which; ${rb.backup ? "the pre-upgrade backup " + rb.backup + " holds the data of before the upgrade" : "the pre-upgrade backups are in /var/lib/logline/backups"}. Running the rollback's check again says whether it can go on.` }));
    }
    box.replaceChildren(el("div", { class: "notice refusal" }, el("strong", { text: "What this leaves, and what to do" }), ...parts));
  }

  // confirmVersion asks the engine for its version until it says target
  // (it restarts at the end of an upgrade), for up to three minutes.
  async function confirmVersion(note, target, mark) {
    note.className = "muted";
    const until = Date.now() + 180000;
    let seen = "";
    for (;;) {
      let r;
      try { r = await api("/api/health", { noAuthRedirect: true }); } catch (e) { r = { ok: false }; }
      if (r.ok && r.body.version) {
        seen = r.body.version;
        if (seen === target) {
          mark(true);
          note.className = "notice ok-notice";
          note.replaceChildren(`The engine answers as ${target}. This page still runs the code of before: `,
            el("button", { class: "small primary", type: "button", text: "Reload the page", onclick: () => location.reload() }), ".");
          return true;
        }
      }
      if (Date.now() > until) {
        mark(false);
        note.className = "error";
        note.textContent = seen
          ? `The job ended, but three minutes later the engine still answers as ${seen}, not ${target}: the last steps did not take. Doctor on the Health page and the job's output above say why; the rollback below goes back to the version of before.`
          : `The job ended, but the engine has not answered for three minutes since. On the host: sudo systemctl status logline and journalctl -u logline -n 50 say why it does not start; sudo logline doctor checks the rest; sudo logline upgrade --rollback goes back to the version of before.`;
        return false;
      }
      note.textContent = seen ? `Waiting for the engine to answer as ${target} (it says ${seen} now)...` : "Waiting for the engine to answer again...";
      await sleep(2000);
    }
  }

  // reportView draws an `upgrade --check --json` report, passed or
  // refused alike: a headline that says which and why, then every check
  // with the refused and warned ones first (#361). where names the node
  // on the Cluster page.
  function reportView(rep, kind, where) {
    const rank = { fail: 0, warn: 1 };
    const checks = (rep.checks || []).map((c, i) => ({ c, i }))
      .sort((a, b) => ((a.c.status in rank ? rank[a.c.status] : 2) - (b.c.status in rank ? rank[b.c.status] : 2)) || a.i - b.i)
      .map((x) => x.c);
    const rows = checks.map((c) => el("tr", null, el("td", { text: c.name }), el("td", null, badge(c.status, c.status)),
      el("td", { class: "wrap-cell", text: c.message }), el("td", { class: "wrap-cell", text: c.fix || "" })));
    const r = rep.record || {};
    // A witness runs no Vector, and a record may name none: a component
    // that is not there is left out rather than shown as "- to -".
    const moves = (name, from, to) => from || to ? `; ${name} ${from || "-"} to ${to || "-"}` : "";
    const line = kind === "rollback"
      ? `Engine ${r.to_engine || "?"} back to ${r.from_engine || "?"}${moves("ClickHouse", r.to_clickhouse, r.from_clickhouse)}${moves("Vector", r.to_vector, r.from_vector)}.`
      : `Engine ${r.from_engine || "?"} to ${r.to_engine || "?"}${moves("ClickHouse", r.from_clickhouse, r.to_clickhouse)}${moves("Vector", r.from_vector, r.to_vector)}.`;
    const recorded = r.from_engine_recorded && r.from_engine_recorded !== r.from_engine
      ? ` ${r.from_engine} is what the kept engine binary reports; ${kind === "rollback" ? "the upgrade recorded" : "install.json records"} ${r.from_engine_recorded}.` : "";
    const fails = checks.filter((c) => c.status === "fail");
    const warns = checks.filter((c) => c.status === "warn");
    const what = kind === "rollback" ? "rollback" : "upgrade";
    const on = where ? ` of ${where}` : "";
    return el("div", { class: "plan" },
      fails.length ? el("div", { class: "notice refusal" },
        el("strong", { text: `The ${what}${on} would be refused: ${fails.length === 1 ? "one check" : fails.length + " checks"} failed, so nothing was changed.` }),
        el("ul", null, ...fails.map((c) => el("li", null, el("span", { text: `${c.name}: ${c.message}` }), c.fix ? el("br") : null, c.fix ? el("span", { class: "refusal-first", text: "What to do: " + c.fix }) : null))),
        warns.length ? el("p", { class: "muted", text: `${warns.length === 1 ? "One warning" : warns.length + " warnings"} besides, in the table below.` }) : null)
        : el("p", null, badge("ok", "passed"), " ", `The ${what}${on} can go ahead${warns.length ? `, with ${warns.length === 1 ? "one warning" : warns.length + " warnings"} first in the table` : ""}.`),
      el("p", { text: line + recorded }),
      el("div", { class: "table-wrap" }, el("table", { class: "grid" },
        el("thead", null, el("tr", null, ...["check", "", "what it found", "what to do"].map((h) => el("th", { text: h })))),
        el("tbody", null, ...rows))));
  }

  const parseReport = (s) => { try { const r = JSON.parse(s || ""); return r && r.checks ? r : null; } catch (e) { return null; } };

  // confirmPanel asks for the version typed before go runs.
  function confirmPanel(box, version, what, warning, go) {
    const typed = text({ placeholder: version, "aria-label": "the version" });
    const btn = el("button", { class: "primary danger", type: "button", text: `${what} ${version}`, disabled: "" });
    typed.addEventListener("input", () => { btn.disabled = typed.value.trim() !== version; });
    btn.addEventListener("click", () => {
      btn.disabled = true; typed.disabled = true;
      go({ confirm: typed.value.trim() });
    });
    box.replaceChildren(el("div", { class: "panel confirm" }, el("div", { class: "form wide" },
      typeof warning === "string" ? el("p", { text: warning }) : warning,
      el("p", null, "To go ahead, type the version, ", el("strong", { text: version }), "."),
      el("div", { class: "form-grid" }, field("The version", typed)),
      el("div", { class: "actions" }, btn))));
    typed.focus();
  }

  // ---- Settings, Upgrade ---------------------------------------------------
  // On the settings kit (kit.js, upgrade.css): the header, what this host
  // runs and what is newer as tiles, then getting a release, what is
  // staged with its check as a checklist, the rollback and the history.

  const K = L; // the kit's helpers are on window.Logline
  const UTIP = {
    verify: "The root helper checks the release's manifest against its signature, and the binary against the manifest's SHA-256 sum. Nothing it cannot verify is staged, and nothing older than this host.",
    manifest: "Only for a host that does not reach logline.cloud: the file logline.cloud/api/releases/<version> serves, downloaded beside the binary.",
    check: "Every 12 hours or so and when the engine starts, the engine asks logline.cloud for the newest release; administrators who may upgrade see a banner when it is newer.",
    rollback: "Puts the engine binary of before back and runs its install, so the configuration and the units are as before. The events table stays as it is.",
  };

  async function settingsPage(box, refresh) {
    const r = await api("/api/upgrade" + (refresh ? "?refresh=1" : ""));
    if (!r.ok) return failed(box, r.body.error);
    const u = r.body;
    const opsR = await api("/api/ops");
    const helper = opsR.ok ? opsR.body : null;
    const flow = el("div", { id: "upgrade-flow" });
    const onCluster = !!u.cluster;
    const latest = u.latest;
    const rb = u.rollback || {};
    const staged = u.staged || [];
    const reload = () => settingsPage(box);
    const jump = (id) => { const n = document.getElementById(id); if (n) n.scrollIntoView({ behavior: "smooth", block: "start" }); };
    const openRollback = () => { rollbackFlow(flow, rb.to); flow.scrollIntoView({ behavior: "smooth", block: "nearest" }); };

    // ---- the tiles.
    const ck = u.check || {};
    const stagedNewer = staged.filter((s) => less(u.version, s.manifest.version));
    const newestCard = !latest
      ? K.statusCard({ state: u.latest_error ? "warn" : "off", stateText: "Unknown", icon: "cloud", title: "Newest release", value: "Not known", detail: u.latest_error ? `logline.cloud: ${u.latest_error}` : "Not asked yet.", action: { label: "Ask now", icon: "refresh", onClick: () => settingsPage(box, true) } })
      : u.newer ? K.statusCard({ state: "warn", stateText: "Newer", icon: "cloud", title: "Newest release", value: latest.version, detail: `${latest.released ? "Released " + latest.released + ". " : ""}This host runs ${u.version}.`,
        action: stagedNewer.some((s) => s.manifest.version === latest.version) ? { label: "Upgrade", onClick: () => jump("up-staged") } : { label: "Get it", onClick: () => jump("up-get") } })
      : latest.version === u.version ? K.statusCard({ state: "ok", stateText: "Up to date", icon: "cloud", title: "Newest release", value: latest.version, detail: `${latest.released ? "Released " + latest.released + "; t" : "T"}his host runs it.` })
      : K.statusCard({ state: "info", stateText: "Later build", icon: "cloud", title: "Newest release", value: latest.version, detail: `This host runs a later build, ${u.version}.` });
    const cards = K.statusRow([
      K.statusCard({ state: "ok", stateText: "Running", icon: "server", title: "This host runs", value: u.version, detail: `${u.os}/${u.arch}.${onCluster ? ` Node ${u.cluster.this} of ${u.cluster.name}.` : ""}` }),
      newestCard,
      K.statusCard({ state: staged.length ? (stagedNewer.length ? "info" : "ok") : "off", stateText: staged.length ? `${staged.length} staged` : "None", icon: "archive", title: "Staged here",
        value: stagedNewer.length ? stagedNewer.map((s) => s.manifest.version).join(", ") : staged.length ? "Nothing newer" : "Nothing staged",
        detail: stagedNewer.length ? "Verified and ready for the check." : "A release is staged here before it runs." }),
      K.statusCard({ state: rb.possible ? "ok" : "off", stateText: rb.possible ? "Possible" : "None", icon: "restore", title: "Roll back",
        value: rb.possible ? `To ${rb.to}` : "Nothing to roll back", detail: rb.possible ? `The upgrade of ${fmtDate(rb.at)} can be undone.` : cap(rb.why || "no upgrade has run here") + ".",
        action: rb.possible && !onCluster ? { label: `Roll back...`, onClick: () => jump("up-rollback") } : null }),
    ]);

    // ---- what needs attention.
    const notes = [];
    if (helper && !helper.available) notes.push(K.callout({ state: "warn", title: "Nothing can run from this page.", text: helper.error || "The root helper is not running on this host." }));
    if (onCluster) notes.push(K.callout({ state: "info", title: `Node ${u.cluster.this} of the cluster ${u.cluster.name}.`, text: el("span", null, "A cluster is upgraded node by node, in its order, from the ", el("a", { href: "#cluster", text: "Cluster page" }), ". Here a release can be fetched or uploaded so it is staged on this node.") }));
    if (u.latest_error && latest) notes.push(K.callout({ state: "warn", title: "logline.cloud did not answer:", text: u.latest_error }));
    if (u.staged_error) notes.push(K.callout({ state: "error", title: "The staged releases:", text: u.staged_error }));

    // ---- the release notes.
    const notesSec = latest && latest.notes ? K.section({ id: "up-notes", title: `What is in ${latest.version}`, icon: "book", collapsible: true, open: !!u.newer,
      status: u.newer ? { state: "warn", text: "Newer than this host" } : { state: "ok", text: "This host has it" },
      children: [el("div", { class: "notes-text up-notes", text: latest.notes }),
        latest.notes_url ? el("p", null, el("a", { href: latest.notes_url, target: "_blank", rel: "noopener noreferrer", text: "The notes in full" })) : null] }) : null;

    // ---- getting a release onto the host.
    const getOut = el("div");
    const ver = K.input({ value: latest ? latest.version : "", placeholder: "1.4.1", list: "upgrade-versions" });
    const fetchBtn = K.button("Fetch from logline.cloud", { kind: "primary", icon: "cloud" });
    fetchBtn.addEventListener("click", async () => {
      fetchBtn.disabled = true;
      const j = await O().run(getOut, "upgrade-fetch", { version: ver.value.trim() || "latest" });
      fetchBtn.disabled = false;
      if (j && j.state === "done") reload();
    });
    const pick = K.input({ type: "file", accept: ".gz,.tgz,application/gzip,application/octet-stream" });
    const pickManifest = K.input({ type: "file", accept: ".json,application/json" });
    const upBtn = K.button("Upload and stage", { icon: "upload" });
    upBtn.addEventListener("click", () => upload(getOut, pick, pickManifest, ver.value.trim(), upBtn, reload));
    const getSec = K.section({ id: "up-get", title: "Get a release", icon: "cloud",
      intro: el("span", null, "A release is staged on this host before it runs, and only once it is verified. ", K.tip(UTIP.verify, "About verifying a release")),
      children: [
        el("datalist", { id: "upgrade-versions" }, ...[latest && latest.version].concat(staged.map((s) => s.manifest.version)).filter(Boolean).map((v) => el("option", { value: v }))),
        el("div", { class: "up-ways" },
          el("div", { class: "up-way" },
            el("div", { class: "up-way-title" }, K.icon("cloud"), el("span", { text: "From logline.cloud" })),
            K.field({ label: "Release", hint: "The newest by default; another one by its version.", control: ver }),
            el("div", { class: "kit-actions" }, fetchBtn)),
          el("div", { class: "up-way" },
            el("div", { class: "up-way-title" }, K.icon("upload"), el("span", { text: "Or upload one" })),
            K.field({ label: "The release", hint: `The file logline.cloud lists for this host (logline-linux-${u.arch}), or a .tar.gz that holds it.`, control: pick }),
            K.field({ label: "Its manifest", tip: UTIP.manifest, hint: "Only when this host does not reach logline.cloud.", control: pickManifest }),
            el("div", { class: "kit-actions" }, upBtn))),
        getOut] });

    // ---- what is staged, with the flow under it.
    const stagedBody = staged.length ? el("div", { class: "sv-tablewrap up-tablewrap" }, el("table", { class: "sv-table" },
      el("thead", null, el("tr", null, ...["Release", "Staged", "From", "Size", ""].map((h) => el("th", { class: h === "Size" ? "num" : null, text: h })))),
      el("tbody", null, ...staged.map((s) => el("tr", null,
        el("td", null, el("strong", { text: s.manifest.version }), " ", less(u.version, s.manifest.version) ? K.chip("info", "Newer") : s.manifest.version === u.version ? K.chip("ok", "Runs here") : K.chip("off", "Older")),
        el("td", { text: fmtDate(s.staged) }), el("td", { text: `${s.source}${s.actor ? ", by " + s.actor : ""}` }),
        el("td", { class: "num", text: fmtBytes(s.size) }),
        el("td", { class: "up-row-actions" }, onCluster ? el("span", { class: "kit-muted", text: "From the Cluster page" })
          : s.manifest.version === u.version ? el("span", { class: "kit-muted", text: "Runs here now" })
          : K.button(`Upgrade to ${s.manifest.version}...`, { kind: "primary", size: "sm", icon: "play", onClick: () => { upgradeFlow(flow, s.manifest.version, u); flow.scrollIntoView({ behavior: "smooth", block: "nearest" }); } })))))))
      : K.emptyState({ art: "seal", title: "No release is staged", text: "Fetch or upload one above. It is verified before it is staged, and nothing runs until you check it and confirm." });
    const stagedSec = K.section({ id: "up-staged", title: "Staged on this host", icon: "seal",
      status: staged.length ? { state: stagedNewer.length ? "info" : "ok", text: stagedNewer.length ? `${stagedNewer.length} ready` : "Nothing newer" } : { state: "off", text: "None" },
      intro: "Releases verified and ready. Upgrade runs the compatibility check first and shows it as a checklist; nothing changes until you type the version.",
      children: [stagedBody, flow] });

    // ---- the update check.
    const checkSec = K.section({ id: "up-check", title: "Checking for releases", icon: "clock", status: ck.on ? { state: "ok", text: "On" } : { state: "off", text: "Off" },
      intro: el("span", null, "Whether the engine asks logline.cloud for newer releases by itself. ", K.tip(UTIP.check, "About the update check")),
      children: [checkView(ck, reload, u)] });

    // ---- the rollback.
    const rbBody = rb.possible
      ? [K.kvGrid([["Last upgrade", `${rb.to} to ${rb.from}`], ["When", fmtDate(rb.at)], ["Goes back to", rb.to], ["Data of before", rb.backup ? el("span", { class: "kit-mono", text: rb.backup }) : "No pre-upgrade backup recorded"]]),
        rb.recorded ? el("p", { class: "kit-hint up-para", text: `The upgrade recorded ${rb.recorded}, but the binary it kept reports ${rb.to}, and that binary is what goes back.` }) : null,
        el("p", { class: "kit-hint up-para", text: `A rollback puts ${rb.to}'s engine binary back and runs its install, so the configuration and the units are ${rb.to}'s again; the events table stays as it is${rb.backup ? ", and the pre-upgrade backup " + rb.backup + " holds the data of before" : ""}.` }),
        onCluster ? K.callout({ state: "info", text: "On a cluster node the rollback runs from the Cluster page, in the reverse order." })
          : el("div", { class: "kit-actions" }, K.button(`Roll back to ${rb.to}...`, { kind: "danger", icon: "restore", onClick: openRollback }), el("span", { class: "kit-hint", text: "Its check runs first; nothing changes until you confirm." }))]
      : [K.emptyState({ art: "done", title: "Nothing to roll back", text: rb.why ? cap(rb.why) + "." : "No upgrade has run on this host." })];
    const rbSec = K.section({ id: "up-rollback", title: "Roll back", icon: "restore", status: rb.possible ? { state: "info", text: `To ${rb.to}` } : { state: "off", text: "Not possible" },
      intro: el("span", null, "Go back to the version this host ran before its last upgrade. ", K.tip(UTIP.rollback, "About rolling back")),
      children: rbBody });

    // ---- the history, and the last record.
    const rec = u.record;
    const hist = u.history || [];
    const OUTCOME = { ok: "Worked", "rolled-back": "Rolled back", running: "Running", failed: "Failed" };
    const items = hist.map((h) => ({ time: h.ended, state: h.outcome === "ok" || h.outcome === "rolled-back" ? "ok" : h.outcome === "running" ? "run" : "error", stateText: OUTCOME[h.outcome] || cap(h.outcome || "?"),
      title: h.kind === "rollback" ? `Rolled back ${h.to_engine} to ${h.from_engine}` : `Upgraded ${h.from_engine || "?"} to ${h.to_engine}`,
      detail: `By ${h.actor || "?"}${h.via ? " (" + h.via + ")" : ""}.${h.backup ? " Backup " + h.backup.split("/").pop() + "." : ""}${h.error ? " " + h.error : ""}` }));
    const histSec = K.section({ id: "up-history", title: "History", icon: "history",
      status: hist.length ? { state: items.slice().sort((a, b) => new Date(b.time) - new Date(a.time))[0].state === "error" ? "error" : "ok", text: `${hist.length} run${hist.length === 1 ? "" : "s"}` } : { state: "off", text: "None yet" },
      intro: rec ? `The last upgrade: ${rec.from_engine || "?"} to ${rec.to_engine}, ${fmtDate(rec.at)}, ${rec.outcome}${rec.error ? ": " + rec.error : ""}.` : "Every upgrade and rollback on this host since 1.4.0 began recording them.",
      children: [K.timeline({ items, limit: 6, empty: K.emptyState({ art: "history", title: "No upgrade has run here yet", text: "Each upgrade and rollback shows here once it ends." }) })] });

    const recentBox = el("div");
    box.replaceChildren(el("div", { class: "kit-page up-page" },
      K.pageHeader({ title: "Upgrade", icon: "upload", docs: "INSTALL.md",
        lead: "Move this host to a newer Logline release. Get a release, run the compatibility check, then upgrade: a backup is taken first, and the version of before is kept so you can roll back.",
        actions: [K.button("Ask logline.cloud again", { kind: "ghost", icon: "refresh", onClick: () => settingsPage(box, true) })] }),
      notes.length ? el("div", { class: "kit-callouts" }, ...notes) : null,
      cards, notesSec, getSec, stagedSec, rbSec, checkSec, histSec,
      K.section({ id: "up-recent", title: "Recent steps", icon: "terminal", intro: "The fetches, checks, upgrades and rollbacks run from this page; a running one can be followed again.", children: [recentBox] }),
      el("p", { class: "kit-hint up-para" }, "From a shell, the same: ", docLink("INSTALL.md", "docs/INSTALL.md, Upgrading"), ".")));
    O().recent(recentBox, UPGRADE_OPS);
    resume(flow);
  }

  // checkView is the update check's state and its switch: the engine
  // (the leader on a cluster) asks logline.cloud for the newest release
  // and administrators see a notice when one is newer.
  function checkView(ck, redraw, u) {
    const msg = el("div");
    const set = async (value) => {
      const r = await api("/api/upgrade/check", { method: "PUT", body: { check: value } });
      if (!r.ok) { msg.replaceChildren(K.callout({ state: "error", text: r.body.error || "not saved" })); return; }
      redraw();
    };
    const envOff = /LOGLINE_UPDATE_CHECK/.test(ck.why || "");
    const asked = ck.checked && !String(ck.checked).startsWith("0001");
    const sw = K.toggle({ label: ck.on ? "On" : "Off", desc: ck.on ? `Every ${ck.every_hours || 12} hours and when the engine starts.` : "The page asks only when told to.", checked: !!ck.on, disabled: envOff, onChange: (v) => set(v) });
    return el("div", { class: "kit-form" },
      el("div", { class: "up-check-row" }, sw,
        !envOff && ck.setting != null ? K.button("Back to the default", { kind: "ghost", size: "sm", onClick: () => set(null) }) : null),
      K.kvGrid([["Why", cap(ck.why || "the default")], ["Last asked", asked ? `${fmtDate(ck.checked)}${ck.node ? " by " + ck.node : ""}` : "Not yet"],
        ck.error ? ["Last answer", el("span", { class: "up-bad", text: "Failed: " + ck.error })] : null, ["Releases come from", el("span", { class: "kit-mono", text: u.server })]]),
      envOff ? K.callout({ state: "info", text: "Set by LOGLINE_UPDATE_CHECK in the engine's environment, so it cannot be changed here." }) : null,
      msg);
  }

  // checklist draws an `upgrade --check --json` report as a checklist,
  // passed or refused alike: a headline that says which, what moves,
  // then every check with its state, the refused and warned ones first.
  function checklist(rep, kind) {
    const rank = { fail: 0, warn: 1, skip: 3 };
    const checks = (rep.checks || []).map((c, i) => ({ c, i }))
      .sort((a, b) => ((a.c.status in rank ? rank[a.c.status] : 2) - (b.c.status in rank ? rank[b.c.status] : 2)) || a.i - b.i)
      .map((x) => x.c);
    const r = rep.record || {};
    const fails = checks.filter((c) => c.status === "fail"), warns = checks.filter((c) => c.status === "warn");
    const what = kind === "rollback" ? "rollback" : "upgrade";
    const moves = [["Engine", kind === "rollback" ? [r.to_engine, r.from_engine] : [r.from_engine, r.to_engine]],
      ["ClickHouse", kind === "rollback" ? [r.to_clickhouse, r.from_clickhouse] : [r.from_clickhouse, r.to_clickhouse]],
      ["Vector", kind === "rollback" ? [r.to_vector, r.from_vector] : [r.from_vector, r.to_vector]]]
      // A witness runs no Vector, and a record may name none.
      .filter(([, [a, b]]) => a || b);
    const recorded = r.from_engine_recorded && r.from_engine_recorded !== r.from_engine
      ? `${r.from_engine} is what the kept engine binary reports; ${kind === "rollback" ? "the upgrade recorded" : "install.json records"} ${r.from_engine_recorded}.` : "";
    const STATE = { ok: ["ok", "Passed"], warn: ["warn", "Warning"], fail: ["error", "Refused"], skip: ["off", "Skipped"] };
    const row = (c) => {
      const [s, word] = STATE[c.status] || ["info", c.status];
      return el("li", { class: "up-check is-" + s },
        el("span", { class: "up-check-mark" }, K.icon(s === "ok" ? "check" : s === "warn" ? "alert" : s === "error" ? "x" : "off")),
        el("div", { class: "up-check-body" },
          el("div", { class: "up-check-head" }, el("strong", { text: c.name }), K.chip(s, word)),
          c.message ? el("p", { text: c.message }) : null,
          c.fix && c.status !== "ok" ? el("p", { class: "up-check-fix" }, el("strong", { text: "What to do: " }), el("span", { text: c.fix })) : null));
    };
    const passed = checks.filter((c) => c.status === "ok").length;
    return el("div", { class: "up-report kit-rise" },
      fails.length ? K.callout({ state: "error", title: `The ${what} would be refused.`, text: `${fails.length === 1 ? "One check" : fails.length + " checks"} failed, so nothing was changed.${warns.length ? ` ${warns.length === 1 ? "One warning" : warns.length + " warnings"} besides.` : ""}` })
        : K.callout({ state: warns.length ? "warn" : "ok", title: `The ${what} can go ahead.`, text: warns.length ? `Read the ${warns.length === 1 ? "warning" : warns.length + " warnings"} first: ${warns.length === 1 ? "it is" : "they are"} at the top of the list.` : `All ${passed} checks passed.` }),
      moves.length ? el("div", { class: "up-moves" }, ...moves.map(([n, [a, b]]) => el("div", { class: "up-move" + (a !== b ? " is-moving" : "") },
        el("span", { class: "up-move-name", text: n }), el("span", { class: "kit-mono", text: a || "-" }), K.icon("next", "sm"), el("span", { class: "kit-mono", text: b || "-" })))) : null,
      recorded ? el("p", { class: "kit-hint up-para", text: recorded }) : null,
      el("div", { class: "up-check-count", "aria-hidden": "true" }, `${passed} passed`, warns.length ? `, ${warns.length} warning${warns.length === 1 ? "" : "s"}` : "", fails.length ? `, ${fails.length} refused` : ""),
      el("ol", { class: "up-checks", "aria-label": `The ${what}'s checks` }, ...checks.map(row)));
  }

  // downtimeWarning is the confirm's warning (docs/decisions/UPGRADE-NOTICES.md,
  // D357-3): what restarts, how long searches and the page are away, and
  // what happens to events sent meanwhile, per input kind. The figures
  // were measured on a test host with a probe every 100 ms (the decisions
  // note has the runs); the waits are the installer's.
  function downtimeWarning(o) {
    const run = o.kind === "rollback" ? "rollback" : "upgrade";
    const head = [];
    if (o.note) head.push(el("p", { text: o.note }));
    if (o.witness) {
      head.push(el("p", { text: "What restarts: the witness's Keeper (and its ClickHouse, when that version moved), which rejoins the quorum; the two data nodes keep the quorum meanwhile. Nothing that serves searches or takes in events restarts, so nobody loses the page or an event." }));
      head.push(el("p", null, el("a", { href: UPGRADE_DOC, target: "_blank", rel: "noopener noreferrer", text: "What an upgrade does (logline.cloud/upgrade)" })));
      return el("div", { class: "downtime" }, ...head);
    }
    const where = o.node ? `on ${o.node}` : "on this host";
    // "node-i's pages stay up", "this page stays up": the verb follows
    // the subject (#361).
    const other = o.node && !o.self;
    const pages = other ? `${o.node}'s pages` : "this page";
    const stays = other ? "stay up" : "stays up";
    const reconnects = other ? "reconnect by themselves" : "reconnects by itself";
    const ingest = o.role === "ingest";
    head.push(el("p", null, el("strong", { text: "This causes a short outage. " }),
      `What restarts ${where}: ClickHouse, then the root helper, Vector and the engine, one after the other, near the end of the ${run}${o.kind === "rollback" ? "" : `, after the pre-upgrade backup, which runs while everything is up${ingest ? ` (${o.node}'s files alone: it holds no events)` : ""}`}.`));
    head.push(el("p", { text: `How long, as measured on a small test host: the whole upgrade took 15 to 17 seconds and a rollback 4. ClickHouse was down about 10 seconds of an upgrade (under a second of a rollback): searches and dashboards run ${where} fail meanwhile, while ${pages} ${stays}. Then Vector was down 1 to 2 seconds and the engine under 1, and ${pages} ${reconnects}. A host with many events takes longer: the backup copies them first, and ClickHouse takes longer to stop and to open its tables. The ${run} waits up to 90 seconds for ClickHouse and 30 for the rest, and stops with the rollback named if they do not answer. Sessions stay signed in, searches that fail must be run again, and every signed-in user sees a banner while it runs.` }));
    if (o.node && ingest) {
      head.push(el("p", { text: `The other nodes stay up: their pages, their searches and the events sent to them are not touched. ${o.node} is an ingest node and holds no events, so every shard stays readable. Take it out of the load balancer first, so senders go to the other ingest nodes while it restarts; events sent to ${o.node} meanwhile fare as the table says.` }));
    } else if (o.node) {
      head.push(el("p", { text: `The other nodes stay up: their pages and the events sent to them are not touched, and searches read the other replicas of ${o.node}'s shard. A shard whose only replica is on ${o.node} cannot be read while its ClickHouse restarts (in the 1.3.0 rehearsal, 5 of 212 searches across four engines failed that way).` }));
    }
    const rows = [
      ["HEC (port 8088)", "The engine fronts it: answered 503 \"Server is busy\" or refused for the 1 to 2 seconds Vector and the engine restart. Every event it accepted was stored. Senders that retry (HEC clients with acknowledgements, Vector, most forwarders) lose nothing; a sender that does not retry loses what it sent in those seconds."],
      ["Collectors (collection agents)", "They read from where the engine last acknowledged and send again when it answers: nothing is lost."],
      ["Syslog over TCP, and TCP inputs", "Connections are refused for the 1 to 2 seconds Vector restarts; every line sent on an accepted connection was stored. Senders that reconnect and queue (rsyslog or syslog-ng with a queue) send the rest; one that drops what it cannot send loses those seconds."],
      ["Syslog over UDP, and UDP inputs", "Datagrams sent while Vector restarts are lost: nothing listens for them and UDP does not send again. Measured: 1 to 2 seconds of them (11 to 17 at ten a second)."],
      ["HTTP inputs", "Refused for the 1 to 2 seconds Vector restarts; senders that retry lose nothing."],
      ["Files and the journal on the host", "Vector reads on from where it stopped: nothing is lost."],
      ["Connector inputs", "The next poll starts from the saved checkpoint: nothing is lost."],
      ["During ClickHouse's 10 seconds", "Vector keeps taking events in, every kind above, into its disk buffer, and writes them once ClickHouse answers: nothing sent then was lost in the test."],
      ["Scheduled searches and alerts", "One that falls due while the engine restarts runs once when it is back; one whose run falls in ClickHouse's restart fails that run and runs again at its next time."],
    ];
    return el("div", { class: "downtime" }, ...head,
      el("div", { class: "table-wrap" }, el("table", { class: "grid" },
        el("thead", null, el("tr", null, el("th", { text: `Events sent ${where} meanwhile` }), el("th", { text: "What happens" }))),
        el("tbody", null, ...rows.map(([k, v]) => el("tr", null, el("td", { text: k }), el("td", { text: v })))))),
      el("p", null, el("a", { href: UPGRADE_DOC, target: "_blank", rel: "noopener noreferrer", text: "What an upgrade does, and how to prepare for one (logline.cloud/upgrade)" })));
  }

  // upload sends the release (and its manifest) to the engine, then has
  // the helper stage it.
  function upload(out, pick, pickManifest, version, btn, done) {
    const file = pick.files && pick.files[0];
    if (!file) { out.replaceChildren(el("p", { class: "error", text: "Choose the release's file first." })); return; }
    btn.disabled = true;
    const bar = el("progress", { class: "job-bar", max: "100", value: "0" });
    const words = el("span", { class: "muted", text: `Sending ${file.name}...` });
    out.replaceChildren(el("div", { class: "job-progress" }, bar, words));
    const x = new XMLHttpRequest();
    x.open("POST", "/api/upgrade/uploads?name=" + encodeURIComponent(file.name));
    x.setRequestHeader("X-Logline-Client", "web");
    x.setRequestHeader("Content-Type", "application/octet-stream");
    x.upload.onprogress = (e) => {
      if (!e.lengthComputable) return;
      bar.value = Math.floor((e.loaded / e.total) * 100);
      words.textContent = `Sending ${file.name}: ${fmtBytes(e.loaded)} of ${fmtBytes(e.total)}`;
    };
    x.onerror = () => { btn.disabled = false; out.replaceChildren(el("p", { class: "error", text: "The upload stopped: the connection to the engine closed." })); };
    x.onload = async () => {
      let body = {};
      try { body = JSON.parse(x.responseText); } catch (e) { body = { error: x.statusText }; }
      if (x.status !== 201) { btn.disabled = false; out.replaceChildren(el("p", { class: "error", text: body.error || `HTTP ${x.status}` })); return; }
      const up = body.upload;
      // The version the upload is: its manifest's, else the newest
      // release's when the sums match, else the one in the field.
      let v = body.match || version || "";
      const mf = pickManifest.files && pickManifest.files[0];
      if (mf) {
        const textBody = await mf.text();
        const r = await fetch(`/api/upgrade/uploads/${encodeURIComponent(up.id)}/manifest`, { method: "PUT", headers: { "X-Logline-Client": "web", "Content-Type": "application/json" }, body: textBody });
        let mb = {};
        try { mb = await r.json(); } catch (e) { mb = { error: r.statusText }; }
        if (!r.ok) { btn.disabled = false; out.replaceChildren(el("p", { class: "error", text: `The manifest: ${mb.error || r.status}` })); return; }
        v = mb.version || v;
      }
      const stageOut = el("div");
      out.replaceChildren(el("p", { class: "muted", text: `${up.name}, ${fmtBytes(up.size)}, SHA-256 ${up.sha256}. Staging it: the helper checks it against the release's signed manifest.` }), stageOut);
      const j = await O().run(stageOut, "upgrade-stage", { upload: up.id, version: v });
      btn.disabled = false;
      if (j && j.state === "done") done();
    };
    x.send(file);
  }

  // flowPanel is the frame of an upgrade or a rollback on this host: a
  // title with its Close, what comes first, and the parts it fills.
  function flowPanel(box, ic, title, lead, ...parts) {
    return el("div", { class: "up-flow kit-rise" },
      el("div", { class: "up-flow-head" }, el("span", { class: "up-flow-icon" }, K.icon(ic)), el("h4", { text: title }), el("span", { class: "kit-spacer" }),
        K.button("Close", { kind: "ghost", size: "sm", icon: "x", onClick: () => box.replaceChildren() })),
      el("p", { class: "kit-hint up-para", text: lead }), ...parts);
  }

  // upgradeFlow: the check of a staged release, its report, the confirm,
  // the upgrade and the new version confirmed.
  function upgradeFlow(box, version, u) {
    const checkOut = el("div"), confirmBox = el("div"), runBox = el("div");
    box.replaceChildren(flowPanel(box, "upload", `Upgrade to ${version}`,
      `First the check, as sudo logline upgrade --staged ${version} --check runs it: it verifies the staged release again and asks the new binary what would move and what it refuses. It changes nothing.`,
      checkOut, confirmBox, runBox));
    (async () => {
      const holder = el("div");
      checkOut.replaceChildren(el("p", { class: "kit-muted", text: "Running the check..." }), holder);
      const j = await O().run(holder, "upgrade-staged-check", { version });
      if (!j) return;
      const rep = parseReport(j.stdout);
      if (!rep) { checkOut.replaceChildren(K.callout({ state: "error", text: j.error || "the check did not run" }), holder); return; }
      checkOut.replaceChildren(checklist(rep, "upgrade"), el("details", { class: "small-note up-raw" }, el("summary", { text: "The check's job and what it printed" }), holder));
      if (!rep.ok) return;
      confirmPanel(confirmBox, version, "Upgrade to",
        downtimeWarning({ kind: "upgrade", from: u.version, to: version }),
        async (extra) => {
          const r = await api("/api/ops", { method: "POST", body: { op: "upgrade", params: Object.assign({ version }, extra) } });
          if (!r.ok) { runBox.replaceChildren(el("p", { class: "error", text: r.body.error || "the upgrade did not start" })); return; }
          if (window.LoglineNotice) window.LoglineNotice.expect("upgrade", version);
          confirmBox.replaceChildren();
          await followRun(runBox, r.body, UPGRADE_PHASES, version, "upgrade");
        });
    })();
  }

  // patchFlow is the upgrade started from somewhere else, a
  // vulnerability's Patch (#349): on a single host, the release fetched
  // and staged when it is not yet, then the check, the confirm with the
  // downtime it causes and the progress, as the Upgrade page runs them.
  // A cluster's nodes go one at a time from the Upgrade page.
  async function patchFlow(box, version) {
    box.replaceChildren(el("p", { class: "muted", text: "Reading what this host runs..." }));
    const r = await api("/api/upgrade");
    if (!r.ok) return failed(box, r.body.error);
    const u = r.body;
    const page = () => el("a", { href: "#settings/upgrade", text: "the Upgrade page" });
    const close = el("button", { class: "small", type: "button", text: "Close", onclick: () => box.replaceChildren() });
    const shell = (...kids) => box.replaceChildren(el("div", { class: "panel change" },
      el("div", { class: "change-head" }, el("h3", { text: `Upgrade to ${version}` }), close), ...kids));
    if (u.cluster) {
      return shell(el("p", { class: "muted" }, "On a cluster the nodes are upgraded one at a time, in order: the witness, then the data nodes with the leader last, then the ingest nodes. Start from ", page(), ", which shows each node's step."));
    }
    if (!less(u.version, version)) return shell(el("p", { class: "muted", text: `This host runs ${u.version} already.` }));
    if ((u.staged || []).some((s) => s.manifest && s.manifest.version === version)) return upgradeFlow(box, version, u);
    const out = el("div");
    const fetchBtn = el("button", { class: "primary", type: "button", text: `Fetch ${version}` });
    fetchBtn.addEventListener("click", async () => {
      fetchBtn.disabled = true;
      const j = await O().run(out, "upgrade-fetch", { version });
      if (j && j.state === "done") return patchFlow(box, version);
      fetchBtn.disabled = false;
    });
    shell(el("p", { class: "muted", text: `First ${version} is fetched from logline.cloud and staged on this host: its manifest checked against the signature, the binary against the manifest. Nothing runs yet; the check, then your confirm, come next.` }),
      el("div", { class: "actions" }, fetchBtn), out);
  }

  // rollbackFlow: the rollback's check, the confirm, the rollback.
  function rollbackFlow(box, to) {
    const checkOut = el("div"), confirmBox = el("div"), runBox = el("div");
    box.replaceChildren(flowPanel(box, "restore", `Roll back to ${to}`,
      "First the rollback's check, as sudo logline upgrade --rollback --check runs it. It changes nothing.",
      checkOut, confirmBox, runBox));
    (async () => {
      const holder = el("div");
      checkOut.replaceChildren(el("p", { class: "kit-muted", text: "Running the check..." }), holder);
      const j = await O().run(holder, "upgrade-rollback-check", { version: to });
      if (!j) return;
      const rep = parseReport(j.stdout);
      if (!rep) { checkOut.replaceChildren(K.callout({ state: "error", text: j.error || "the check did not run" }), holder); return; }
      checkOut.replaceChildren(checklist(rep, "rollback"), el("details", { class: "small-note up-raw" }, el("summary", { text: "The check's job and what it printed" }), holder));
      if (!rep.ok) return;
      confirmPanel(confirmBox, to, "Roll back to",
        downtimeWarning({ kind: "rollback", to, note: `The rollback puts ${to}'s binary back and runs its install. The events table stays as it is. ${less(to, "1.4.0") ? "Releases before 1.4.0 have no Upgrade page: once it is done the page answers as the older version, without this section." : ""}` }),
        async (extra) => {
          const r = await api("/api/ops", { method: "POST", body: { op: "upgrade-rollback", params: { version: to, confirm: extra.confirm } } });
          if (!r.ok) { runBox.replaceChildren(el("p", { class: "error", text: r.body.error || "the rollback did not start" })); return; }
          if (window.LoglineNotice) window.LoglineNotice.expect("rollback", to);
          confirmBox.replaceChildren();
          await followRun(runBox, r.body, ROLLBACK_PHASES, to, "rollback");
        });
    })();
  }

  // resume finds an upgrade or a rollback running on this host and
  // follows it again: what a reload, or another tab, sees.
  async function resume(box) {
    if (box.childElementCount) return;
    const r = await api("/api/ops");
    if (!r.ok || !r.body.available) return;
    const j = (r.body.jobs || []).find((x) => (x.op === "upgrade" || x.op === "upgrade-rollback") && x.state === "running");
    if (!j || box.childElementCount) return;
    const v = (j.params && j.params.version) || "";
    const runBox = el("div");
    box.replaceChildren(flowPanel(box, j.op === "upgrade" ? "upload" : "restore", j.op === "upgrade" ? `Upgrade to ${v}` : `Roll back to ${v}`,
      `Started by ${j.actor || "someone"}, ${fmtDate(j.started)}; it runs on the host whether this page is open or not.`, runBox));
    await followRun(runBox, j, j.op === "upgrade" ? UPGRADE_PHASES : ROLLBACK_PHASES, v, j.op === "upgrade" ? "upgrade" : "rollback");
  }

  // ---- the Cluster page: each node in the upgrade order -----------------
  // The request goes to the node through the cluster's state store and
  // the node's own engine runs the jobs through its own helper; the page
  // follows what the node writes back (docs/decisions/UPGRADE-UI.md).

  let clusterBox = null;
  const clusterFlowBox = () => clusterBox || (clusterBox = document.getElementById("cluster-upgrade"));

  // orderActions is a row's buttons in the upgrade order.
  function orderActions(c, s) {
    if (s.role === "witness") {
      // The witness runs no engine: this node relays its steps through
      // Keeper and hands it the release (#330); its shell steps stay for
      // a witness before 1.4.0.
      return el("span", { class: "node-actions" },
        el("button", { class: "small primary", type: "button", text: "Upgrade...", onclick: () => nodeFlow(c, s, "check") }),
        el("button", { class: "small danger", type: "button", text: "Roll back...", onclick: () => nodeFlow(c, s, "rollback-check") }),
        el("button", { class: "small", type: "button", text: "Shell steps", title: "For a witness before 1.4.0, which takes no request from this page", onclick: () => witnessSteps(c, s) }));
    }
    return el("span", { class: "node-actions" },
      el("button", { class: "small primary", type: "button", text: "Upgrade...", onclick: () => nodeFlow(c, s, "check") }),
      el("button", { class: "small danger", type: "button", text: "Roll back...", onclick: () => nodeFlow(c, s, "rollback-check") }));
  }

  function flowShell(title) {
    const box = clusterFlowBox();
    const close = el("button", { class: "small", type: "button", text: "Close", onclick: () => box.replaceChildren() });
    const body = el("div");
    box.replaceChildren(el("div", { class: "panel change" }, el("div", { class: "change-head" }, el("h3", { text: title }), close), body));
    box.scrollIntoView({ block: "nearest" });
    return body;
  }

  function witnessSteps(c, s) {
    const body = flowShell(`Upgrade ${who(s)}`);
    body.append(el("p", { text: `${s.node} runs a Keeper and no engine. From 1.4.0 Upgrade above reaches it through Keeper; a witness on an older release takes no request from this page and is upgraded from its shell this once. It goes first: on ${s.addr}, as root, with the new release's binary (from logline.cloud, or the one staged on a data node under /var/lib/logline/upgrades/<version>/logline):` }),
      O().copyBlock("sudo ./logline upgrade --check\nsudo ./logline upgrade"),
      el("p", { class: "muted", text: "The upgrade records the witness's version through its Keeper, and the data nodes copy it in within a minute; this table then shows it on the new version and the next node may go. Going back is sudo logline upgrade --rollback there, after the data nodes." }));
  }

  // nodeFlow opens a node's upgrade (step "check") or rollback ("rollback-check").
  async function nodeFlow(c, s, step) {
    const rollback = step === "rollback-check";
    const body = flowShell(`${rollback ? "Roll back" : "Upgrade"} ${who(s)}${s.node === c.this ? " (this node)" : ""}`);
    const u = await api("/api/upgrade");
    const latest = u.ok && u.body.latest ? u.body.latest.version : "";
    const ver = text({ value: latest, placeholder: "1.4.1" });
    const force = check("Out of order: pass the page's order and the node's own refusals of the order and of a shard with one replica (a downgrade is refused from the page: it runs from a shell on the host, sudo logline upgrade --staged VERSION --force). For a node that is gone for good, or a cluster you know is whole.");
    const out = el("div");
    const go = el("button", { class: "primary", type: "submit", text: rollback ? "Check the rollback" : "Check" });
    const form = el("form", { class: "form wide", autocomplete: "off" },
      el("p", { class: "muted", text: rollback
        ? `The rollback's check on ${s.node}: what it would put back and what it refuses (a third version in the cluster among them). Roll back in the reverse order: the ingest nodes, the data nodes from the last one upgraded, the witness last.`
        : s.role === "witness"
          ? `The check on ${who(s)}: it runs no engine, so ${c.this} asks it through Keeper (its timer looks once a minute). Unless the witness has the release staged, ${c.this} fetches it from logline.cloud and hands it over from its ClickHouse, with an account only the witness may use, once; the witness verifies the signed manifest and the sum, stages it and asks the new binary what would move. Nothing changes.`
          : `The check on ${s.node}: it fetches the release there from logline.cloud unless it is staged there already, verifies it, and asks the new binary what would move and what the cluster refuses. Nothing changes.` }),
      rollback ? null : el("div", { class: "form-grid" }, field("Release", ver)),
      rollback ? null : force.node,
      el("div", { class: "actions" }, go), out);
    body.append(form);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      go.disabled = true;
      await nodeRequest(out, c, s, { step, version: rollback ? "" : ver.value.trim(), force: !rollback && force.box.checked });
      go.disabled = false;
    });
  }

  // nodeRequest asks a node for a step and follows it; after a check
  // that passed, the confirm, the next step and the version confirmed.
  async function nodeRequest(out, c, s, req) {
    const r = await api(`/api/cluster/upgrades/${encodeURIComponent(s.node)}`, { method: "POST", body: req });
    if (!r.ok) {
      out.replaceChildren(el("div", { class: "notice refusal" }, el("strong", { text: r.body.kind === "order" ? "Not this node yet." : "Refused." }), " ", el("span", { text: r.body.error || "the request was not taken" })));
      return null;
    }
    return followNode(out, c, s, r.body);
  }

  // who names a node in the order by its role once (#361): "the witness"
  // when it is named for its role, "the witness (w1)" otherwise, any
  // other node by its name.
  const who = (s) => s.role !== "witness" ? s.node : String(s.node).toLowerCase() === "witness" ? "the witness" : `the witness (${s.node})`;
  const cap = (t) => t.charAt(0).toUpperCase() + t.slice(1);

  // followNode follows a request through the node's status until it ends.
  async function followNode(out, c, s, request) {
    const isRun = request.step === "upgrade" || request.step === "rollback";
    const defs = request.step === "rollback" ? ROLLBACK_PHASES : UPGRADE_PHASES;
    const phases = isRun ? phaseList(defs, `${s.node} records ${request.version || "the version"}`) : null;
    const state = el("p", { class: "muted", text: `Asked ${s.node} for ${request.step}${request.version ? " of " + request.version : ""}; waiting for its engine to take it...` });
    const pre = el("pre", { class: "job-output" });
    out.replaceChildren(...[phases ? phases.node : null, state, pre].filter(Boolean));
    let st = null, misses = 0;
    for (;;) {
      if (!document.body.contains(out)) return null;
      const r = await api("/api/cluster/upgrades", { noAuthRedirect: true }).catch(() => ({ ok: false }));
      if (r.ok) {
        misses = 0;
        const v = (r.body.nodes || []).find((n) => n.node === s.node) || {};
        if (v.status && v.status.request === request.id) {
          st = v.status;
          pre.textContent = st.output || "";
          pre.scrollTop = pre.scrollHeight;
          if (phases) phases.set(st.output || "", st.state === "running" ? "running" : st.state);
          state.textContent = st.state === "running" ? `Running on ${s.node} (its engine ${st.engine}, last heard ${fmtDate(st.updated)}).` : `${st.state} on ${s.node}${st.error ? ": " + st.error : ""}.`;
          state.className = st.state === "running" ? "muted" : st.state === "done" ? "" : "error";
          if (st.state !== "running") break;
        }
      } else {
        misses++;
        state.textContent = `Waiting for this engine to answer again${misses > 1 ? " (tried " + misses + " times)" : ""}; the step goes on on ${s.node}.`;
      }
      await sleep(2000);
    }
    const isCheck = request.step === "check" || request.step === "rollback-check";
    // A check that refused ends "failed" with its report on standard
    // output: drawn as the table a passed one is, the raw output behind
    // the disclosure (#361).
    const rep = isCheck ? parseReport(st.stdout) : null;
    if (st.state !== "done" && !rep) return st;
    if (isCheck) {
      const kind = request.step === "check" ? "upgrade" : "rollback";
      if (!rep) return st;
      const view = reportView(rep, kind, who(s));
      const details = el("details", { class: "small-note" }, el("summary", { text: `What ${s.node} printed` }), pre);
      const confirmBox = el("div"), next = el("div");
      out.replaceChildren(view, details, confirmBox, next);
      if (!rep.ok || st.state !== "done") return st;
      const version = kind === "upgrade" ? request.version : (rep.record && rep.record.from_engine) || "";
      const witness = s.role === "witness";
      confirmPanel(confirmBox, version, kind === "upgrade" ? `Upgrade ${s.node} to` : `Roll ${s.node} back to`,
        downtimeWarning({ kind, to: version, node: s.node, self: s.node === c.this, witness, role: s.role, note: kind === "upgrade" && witness
          ? `${cap(who(s))} keeps its binary for a rollback, installs ${version} (and the ClickHouse it pins, when that moved: its Keeper is in it) and restarts its Keeper, which rejoins the quorum. ${c.this} relays it through Keeper; this page follows it and a reload finds it again.`
          : kind === "upgrade" && s.role === "ingest"
          ? `${s.node} takes its pre-upgrade backup (its files: an ingest node holds no events), keeps its binary for a rollback, installs ${version} and restarts. It runs on ${s.node} through its own helper; this page follows it from ${c.this} and a reload finds it again.`
          : kind === "upgrade"
          ? `${s.node} takes its pre-upgrade backup (the events table's once per shard), keeps its binary for a rollback, installs ${version} and restarts. It runs on ${s.node} through its own helper; this page follows it from ${c.this} and a reload finds it again.`
          : witness
          ? `${cap(who(s))} gets the binary of before back (and the ClickHouse its Keeper runs in, when that moved) and its Keeper restarts and rejoins the quorum. A witness holds nothing to restore. ${c.this} relays it through Keeper; this page follows it and a reload finds it again.`
          : s.role === "ingest"
          ? `${s.node} puts the binary of before back and runs its install with its restarts. It holds no events, so there is no data to go back with it.`
          : `${s.node} puts the binary of before back and runs its install with its restarts; its events table stays as it is, and its shard's pre-upgrade backup holds the data of before.` }),
        async (extra) => {
          confirmBox.replaceChildren();
          // The notice the request writes reaches this page's banner too.
          if (window.LoglineNotice) setTimeout(() => window.LoglineNotice.poll(), 800);
          await nodeRequest(next, c, s, { step: kind === "upgrade" ? "upgrade" : "rollback", version, confirm: extra.confirm, force: request.force });
        });
      return st;
    }
    // The node's engine records what it runs when it starts again.
    const until = Date.now() + 180000;
    for (;;) {
      const r = await api("/api/cluster", { noAuthRedirect: true }).catch(() => ({ ok: false }));
      const n = r.ok ? (r.body.nodes || []).find((x) => x.name === s.node) : null;
      if (n && n.engine === request.version) {
        if (phases) phases.set(st.output || "", "done", true);
        state.className = "notice ok-notice";
        state.textContent = `${s.node} records ${request.version}.${s.node === c.this ? " This page still runs the code of before; reload it." : ""} The next node in the order may go.`;
        break;
      }
      if (Date.now() > until) {
        if (phases) phases.set(st.output || "", "done", false);
        state.className = "error";
        state.textContent = `${s.node} has not recorded ${request.version} in three minutes (it says ${n && n.engine ? n.engine : "nothing"}): doctor on ${s.node} says why.`;
        break;
      }
      state.textContent = `Done on ${s.node}; waiting for its engine to record ${request.version}...`;
      await sleep(3000);
    }
    return st;
  }

  // clusterResume follows a node's request that is running, so a reload
  // of the Cluster page finds it.
  async function clusterResume(c) {
    const box = clusterFlowBox();
    if (!box || box.childElementCount) return;
    const r = await api("/api/cluster/upgrades");
    if (!r.ok) return;
    const v = (r.body.nodes || []).find((n) => n.status && n.status.state === "running" && n.request && n.request.id === n.status.request);
    if (!v || box.childElementCount) return;
    const s = (c.upgrade_order || []).find((x) => x.node === v.node) || { node: v.node };
    const body = flowShell(`${v.request.step === "rollback" || v.request.step === "rollback-check" ? "Roll back" : "Upgrade"} ${v.node}`);
    await followNode(body, c, s, v.request);
  }

  window.LoglineUpgrade = { settingsPage, orderActions, clusterResume, less, patchFlow };
})();
